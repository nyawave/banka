use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

pub(crate) fn is_resource_error(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM | libc::EADDRNOTAVAIL)
    )
}

pub(crate) async fn connect(
    new: impl Fn() -> io::Result<TcpSocket>,
    to: SocketAddr,
) -> io::Result<TcpStream> {
    new()?.connect(to).await
}

pub(crate) async fn connect_udp(to: SocketAddr) -> io::Result<UdpSocket> {
    let any: IpAddr = if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0)).await?;
    socket.connect(to).await?;
    Ok(socket)
}

pub async fn listen(addr: SocketAddr) -> io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

fn each_interface(mut f: impl FnMut(&libc::ifaddrs)) {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out pointer; the list is released below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` points into the list returned by getifaddrs, which is still alive.
        let ifa = unsafe { &*cur };
        f(ifa);
        cur = ifa.ifa_next;
    }
    // SAFETY: `head` came from getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(head) };
}

/// # Safety
/// `sa` must be null or point to a socket address that is as long as its family demands.
unsafe fn sockaddr_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: valid according to the caller, and interpreted according to its own family.
    unsafe {
        match i32::from((*sa).sa_family) {
            libc::AF_INET => {
                let sin = sa.cast::<libc::sockaddr_in>().read_unaligned();
                Some(IpAddr::V4(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes())))
            }
            libc::AF_INET6 => {
                let sin6 = sa.cast::<libc::sockaddr_in6>().read_unaligned();
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
            }
            _ => None,
        }
    }
}

pub(crate) fn interface_addresses() -> Vec<(IpAddr, Option<u8>)> {
    let mut out = Vec::new();
    each_interface(|ifa| {
        // SAFETY: getifaddrs fills in null or complete addresses.
        let (ip, mask) = unsafe { (sockaddr_ip(ifa.ifa_addr), sockaddr_ip(ifa.ifa_netmask)) };
        let prefix = mask.map(|m| match m {
            IpAddr::V4(m) => m.to_bits().leading_ones() as u8,
            IpAddr::V6(m) => m.to_bits().leading_ones() as u8,
        });
        out.extend(ip.map(|ip| (ip, prefix)));
    });
    out
}

/// Like `if_nametoindex`, which needs a kind of socket that a confined process may not have.
pub(crate) fn interface_index(name: &str) -> Option<u32> {
    let mut found = None;
    each_interface(|ifa| {
        // SAFETY: getifaddrs fills in null or complete addresses, and always a name.
        unsafe {
            let sa = ifa.ifa_addr;
            if !sa.is_null()
                && i32::from((*sa).sa_family) == libc::AF_PACKET
                && std::ffi::CStr::from_ptr(ifa.ifa_name).to_bytes() == name.as_bytes()
            {
                found = Some(sa.cast::<libc::sockaddr_ll>().read_unaligned().sll_ifindex as u32);
            }
        }
    });
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interfaces_have_numbers() {
        assert_eq!(interface_index("lo"), Some(1));
        assert_eq!(interface_index("none"), None);
    }
}
