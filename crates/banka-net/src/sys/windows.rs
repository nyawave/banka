use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::ptr::null_mut;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use windows_sys::Win32::Foundation::{ERROR_NO_SYSTEM_RESOURCES, ERROR_NOT_ENOUGH_MEMORY};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IPPROTO_TCP, SIO_TCP_INITIAL_RTO, SOCKET, TCP_FAIL_CONNECT_ON_ICMP_ERROR,
    TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS, TCP_INITIAL_RTO_PARAMETERS, WSAEADDRINUSE, WSAEMFILE, WSAENOBUFS,
    WSAIoctl, setsockopt,
};

pub(crate) fn is_resource_error(e: &io::Error) -> bool {
    const MEMORY: i32 = ERROR_NOT_ENOUGH_MEMORY as i32;
    const RESOURCES: i32 = ERROR_NO_SYSTEM_RESOURCES as i32;
    // When it comes to outgoing connections, `WSAEADDRINUSE` stands for a lack of free ports.
    // `WSAEADDRNOTAVAIL` is about the destination, such as 0.0.0.0.
    matches!(e.raw_os_error(), Some(WSAEMFILE | WSAENOBUFS | WSAEADDRINUSE | MEMORY | RESOURCES))
}

const PATIENCE: [Duration; 3] =
    [Duration::from_millis(20), Duration::from_millis(50), Duration::from_millis(100)];

/// Windows does not believe a refusal and tries two more times, which takes two seconds. One
/// reason is that servers also refuse when too many connections wait for them. On this machine
/// that is over soon, so we try again ourselves, and faster.
pub(crate) async fn connect(
    new: impl Fn() -> io::Result<TcpSocket>,
    to: SocketAddr,
) -> io::Result<TcpStream> {
    let here = crate::policy::is_this_host(to.ip());
    let attempt = async || {
        let socket = new()?;
        prepare(&socket, here);
        socket.connect(to).await
    };
    for wait in PATIENCE.iter().filter(|_| here) {
        match attempt().await {
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => tokio::time::sleep(*wait).await,
            r => return r,
        }
    }
    attempt().await
}

fn prepare(socket: &TcpSocket, here: bool) {
    let s = socket.as_raw_socket() as SOCKET;
    let on = 1i32;
    // Otherwise "unreachable" would only be noticed at the timeout.
    // SAFETY: a valid socket and an option of four bytes.
    unsafe {
        setsockopt(s, IPPROTO_TCP, TCP_FAIL_CONNECT_ON_ICMP_ERROR, (&raw const on).cast(), 4);
    }
    if here {
        let once = TCP_INITIAL_RTO_PARAMETERS {
            Rtt: u16::MAX,
            MaxSynRetransmissions: TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS as u8,
        };
        let mut len = 0;
        let (input, size) = ((&raw const once).cast(), size_of_val(&once) as u32);
        // SAFETY: a valid socket, and buffers that outlive the call, which is not overlapped.
        unsafe { WSAIoctl(s, SIO_TCP_INITIAL_RTO, input, size, null_mut(), 0, &mut len, null_mut(), None) };
    }
}

pub(crate) async fn connect_udp(to: SocketAddr) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(to), Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    let _ = socket.set_recv_buffer_size(256 << 10);
    // Not bound to all addresses before, which looks like a server to the firewall.
    socket.connect(&to.into())?;
    UdpSocket::from_std(socket.into())
}

/// Unlike an ordinary socket, it never shares a port with another program, neither one that
/// is there already nor one that comes later and asks for it.
pub async fn listen(addr: SocketAddr) -> io::Result<TcpListener> {
    let bind = || {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        socket.set_exclusive_address(true)?;
        if addr.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
            socket.set_only_v6(false)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        // Negative numbers are taken literally, others are limited to 200 (`SOMAXCONN_HINT`).
        socket.listen(-1024)?;
        TcpListener::from_std(socket.into())
    };
    bind().map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => io::Error::new(
            e.kind(),
            "the port is in use or reserved by Windows \
             (netsh interface ipv4 show excludedportrange protocol=tcp)",
        ),
        _ => e,
    })
}

pub(crate) fn interface_addresses() -> Vec<(IpAddr, Option<u8>)> {
    let mut table = null_mut();
    // SAFETY: valid out pointer; the table is released below.
    let status = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) };
    if status != 0 || table.is_null() {
        tracing::warn!(
            "cannot list the addresses of this machine: {}",
            io::Error::from_raw_os_error(status as i32)
        );
        return Vec::new();
    }
    // SAFETY: the table has as many rows as it says, and each address is valid for its family.
    unsafe {
        let rows =
            std::slice::from_raw_parts((&raw const (*table).Table).cast(), (*table).NumEntries as usize);
        let address = |row: &MIB_UNICASTIPADDRESS_ROW| {
            let ip: IpAddr = match row.Address.si_family {
                AF_INET => Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into(),
                AF_INET6 => Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte).into(),
                _ => return None,
            };
            Some((ip, Some(row.OnLinkPrefixLength).filter(|p| *p <= 128)))
        };
        let out = rows.iter().filter_map(address).collect();
        FreeMibTable(table.cast_const().cast());
        out
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[tokio::test]
    async fn ports_are_not_shared() {
        let l = listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = l.local_addr().unwrap();
        assert!(listen(addr).await.is_err());
        let bind = |ip: Ipv4Addr| {
            let s = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            s.set_reuse_address(true).unwrap();
            s.bind(&SocketAddr::new(ip.into(), addr.port()).into()).map(|()| s)
        };
        assert!(bind(Ipv4Addr::LOCALHOST).is_err());
        let all = bind(Ipv4Addr::UNSPECIFIED).unwrap();
        all.listen(1).unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (server, _) = l.accept().await.unwrap();
        drop(all);

        drop(l);
        let l = listen(addr).await.unwrap();
        drop((l, server, client));
        listen(addr).await.unwrap();
    }

    #[tokio::test]
    async fn a_busy_server_gets_time() {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        socket.bind(&SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0).into()).unwrap();
        socket.listen(1).unwrap();
        let server = std::net::TcpListener::from(socket);
        let addr = server.local_addr().unwrap();
        let clients = (0..20).map(|_| connect(TcpSocket::new_v4, addr));
        let accept = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            (0..20).map(|_| server.accept().unwrap()).collect::<Vec<_>>()
        });
        for c in futures_util::future::join_all(clients).await {
            c.unwrap();
        }
        accept.join().unwrap();
    }

    #[tokio::test]
    async fn all_addresses_are_of_both_families() {
        let l = listen("[::]:0".parse().unwrap()).await.unwrap();
        let port = l.local_addr().unwrap().port();
        std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        std::net::TcpStream::connect(("::1", port)).unwrap();
    }

    #[tokio::test]
    async fn own_addresses_refuse_at_once() {
        let mut tried = 0;
        for (ip, _) in interface_addresses().into_iter().filter(|(ip, _)| ip.is_ipv4()) {
            // Adapters that are not connected have addresses, too, but nobody can use them.
            if std::net::TcpListener::bind((ip, 0)).is_err() {
                continue;
            }
            tried += 1;
            let addr = SocketAddr::new(ip, 9);
            let start = Instant::now();
            let e = connect(TcpSocket::new_v4, addr).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
            assert!(start.elapsed() < Duration::from_millis(400), "{:?}", start.elapsed());
        }
        assert!(tried > 0);
    }
}
