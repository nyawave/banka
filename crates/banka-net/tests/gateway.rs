mod common;

use std::cell::Cell;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::task::spawn_local;
use tokio::time::{sleep, timeout};

const LOCAL: &[&str] = &["127.0.0.0/8"];
const NXDOMAIN: u8 = 3;
const REFUSED: u8 = 5;

#[test]
fn transfers_in_both_directions() {
    run(async {
        const LEN: usize = 40 << 20;
        let w = World::new("open", LOCAL, |_| {}).await;
        let port = serve(|s| async move {
            let (mut r, mut w) = s.into_split();
            let up = spawn_local(async move { Pattern::new(1).verify(&mut r, LEN).await });
            Pattern::new(2).write(&mut w, LEN).await.unwrap();
            up.await.unwrap().unwrap();
        })
        .await;
        let s = w.guest.connect(LOCALHOST, port).await.unwrap();
        let (mut r, mut t) = tokio::io::split(s);
        let up = spawn_local(async move {
            Pattern::new(1).write(&mut t, LEN).await.unwrap();
            t
        });
        Pattern::new(2).verify(&mut r, LEN).await.unwrap();
        up.await.unwrap();
        assert_eq!(r.read(&mut [0; 1]).await.unwrap(), 0);
        let stats = w.stats.snapshot();
        assert!(
            stats.tcp_bytes_from_guest >= LEN as u64 && stats.tcp_bytes_to_guest >= LEN as u64,
            "{stats:?}"
        );
    });
}

#[test]
fn half_close_keeps_the_other_direction_open() {
    run(async {
        let w = World::new("open", LOCAL, |_| {}).await;
        let port = serve(|mut s| async move {
            let mut all = Vec::new();
            s.read_to_end(&mut all).await.unwrap();
            sleep(Duration::from_millis(50)).await;
            s.write_all(&all).await.unwrap();
        })
        .await;
        let mut s = w.guest.connect(LOCALHOST, port).await.unwrap();
        s.write_all(b"request").await.unwrap();
        s.shutdown().await.unwrap();
        let mut answer = Vec::new();
        s.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"request");

        let got = Rc::new(Notify::new());
        let port = serve({
            let got = got.clone();
            move |mut s| {
                let got = got.clone();
                async move {
                    s.write_all(b"bye").await.unwrap();
                    s.shutdown().await.unwrap();
                    let mut all = Vec::new();
                    s.read_to_end(&mut all).await.unwrap();
                    assert_eq!(all, b"still here");
                    got.notify_one();
                }
            }
        })
        .await;
        let mut s = w.guest.connect(LOCALHOST, port).await.unwrap();
        let mut answer = Vec::new();
        s.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"bye");
        s.write_all(b"still here").await.unwrap();
        s.shutdown().await.unwrap();
        got.notified().await;
    });
}

#[test]
fn resets_propagate() {
    run(async {
        let w = World::new("open", LOCAL, |_| {}).await;
        let port = serve(|s| async move {
            socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO)).unwrap();
        })
        .await;
        let mut s = w.guest.connect(LOCALHOST, port).await.unwrap();
        assert_eq!(s.read(&mut [0; 8]).await.unwrap_err().kind(), ErrorKind::ConnectionReset);

        let reset = Rc::new(Notify::new());
        let port = serve({
            let reset = reset.clone();
            move |mut s| {
                let reset = reset.clone();
                async move {
                    s.read_exact(&mut [0; 1]).await.unwrap();
                    let e = s.read(&mut [0; 8]).await.unwrap_err();
                    assert_eq!(e.kind(), ErrorKind::ConnectionReset);
                    reset.notify_one();
                }
            }
        })
        .await;
        let mut s = w.guest.connect(LOCALHOST, port).await.unwrap();
        s.write_all(b"x").await.unwrap();
        sleep(Duration::from_millis(50)).await;
        s.abort();
        timeout(Duration::from_secs(5), reset.notified()).await.unwrap();
    });
}

#[test]
fn refused_ports_are_refused_at_once() {
    run(async {
        let w = World::new("open", LOCAL, |_| {}).await;
        let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let refused = timeout(Duration::from_millis(500), w.guest.connect(LOCALHOST, free)).await.unwrap();
        assert_eq!(refused.err().unwrap().kind(), ErrorKind::ConnectionRefused);
        assert_eq!(w.stats.snapshot().tcp_open, 0);
    });
}

#[test]
fn server_speaks_first() {
    run(async {
        let port = serve(|mut s| async move {
            s.write_all(b"SSH-2.0-test\r\n").await.unwrap();
            let _ = s.read(&mut [0; 1]).await;
        })
        .await;
        for sniff in [false, true] {
            let w =
                World::new("open", LOCAL, |c| c.sniff_ports = if sniff { vec![port] } else { vec![] }).await;
            let mut s = w.guest.connect(LOCALHOST, port).await.unwrap();
            let mut banner = [0; 14];
            timeout(Duration::from_secs(3), s.read_exact(&mut banner)).await.unwrap().unwrap();
            assert_eq!(&banner, b"SSH-2.0-test\r\n");
        }
    });
}

#[test]
fn silence_does_not_get_around_a_rule_for_a_name() {
    run(async {
        let greeted = Rc::new(Cell::new(false));
        let port = serve({
            let greeted = greeted.clone();
            move |mut s| {
                greeted.set(true);
                async move { drop(s.write_all(b"SSH-2.0-test\r\n").await) }
            }
        })
        .await;
        let w = World::new("open", LOCAL, |c| c.sniff_ports = vec![port]).await;
        w.policy.store(policy("open", LOCAL, &["bad.test"]));
        let mut s = w.guest.connect(LOCALHOST, port).await.unwrap();
        let banner = timeout(Duration::from_secs(2), s.read(&mut [0; 1])).await;
        assert!(banner.is_err() && !greeted.get(), "{banner:?}");
    });
}

#[test]
fn many_connections_at_once() {
    run(async {
        let w = World::new("open", LOCAL, |_| {}).await;
        let port = echo_server().await;
        let mut tasks = Vec::new();
        for i in 0..500u64 {
            let g = w.guest.clone();
            tasks.push(spawn_local(async move {
                let s = g.connect_from(30_000 + i as u16, LOCALHOST, port, 16 * 1024).await.unwrap();
                let (mut r, mut t) = tokio::io::split(s);
                let up = spawn_local(async move {
                    Pattern::new(i).write(&mut t, 50_000).await.unwrap();
                    t.shutdown().await.unwrap();
                    t
                });
                Pattern::new(i).verify(&mut r, 50_000).await.unwrap();
                assert_eq!(r.read(&mut [0; 1]).await.unwrap(), 0);
                up.await.unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        while w.stats.snapshot().tcp_open > 0 {
            sleep(Duration::from_millis(20)).await;
        }
        let stats = w.stats.snapshot();
        assert_eq!((stats.tcp_total, stats.tcp_open, stats.tcp_shed), (500, 0, 0));
    });
}

#[test]
fn connection_limit() {
    run(async {
        let w = World::new("open", LOCAL, |c| c.limits.tcp_connections = 4).await;
        let port = echo_server().await;
        let mut open = Vec::new();
        for _ in 0..4 {
            open.push(w.guest.connect(LOCALHOST, port).await.unwrap());
        }
        assert!(w.guest.connect(LOCALHOST, port).await.is_err());
        assert_eq!(w.stats.snapshot().tcp_shed, 1);
        open.pop();
        sleep(Duration::from_millis(50)).await;
        w.guest.connect(LOCALHOST, port).await.unwrap();
    });
}

#[test]
fn slow_guest_slows_the_server_down() {
    run(async {
        const LEN: usize = 64 << 20;
        let w = World::new("open", LOCAL, |_| {}).await;
        let sent = Rc::new(std::cell::Cell::new(0usize));
        let port = serve({
            let sent = sent.clone();
            move |mut s| {
                let sent = sent.clone();
                async move {
                    let chunk = [7; 65536];
                    while sent.get() < LEN {
                        s.write_all(&chunk).await.unwrap();
                        sent.set(sent.get() + chunk.len());
                    }
                }
            }
        })
        .await;
        let mut s = w.guest.connect(LOCALHOST, port).await.unwrap();
        sleep(Duration::from_millis(700)).await;
        assert!(sent.get() < 24 << 20, "{} bytes were buffered", sent.get());
        let echo = echo_server().await;
        let mut other = w.guest.connect(LOCALHOST, echo).await.unwrap();
        other.write_all(b"ping").await.unwrap();
        timeout(Duration::from_millis(500), other.read_exact(&mut [0; 4])).await.unwrap().unwrap();
        let (mut total, mut buf) = (0, vec![0; 65536]);
        loop {
            match s.read(&mut buf).await.unwrap() {
                0 => break,
                n => total += n,
            }
        }
        assert_eq!(total, LEN);
    });
}

#[test]
fn survives_a_guest_that_stops_receiving() {
    run(async {
        let w = World::new("open", LOCAL, |_| {}).await;
        let port = serve(|mut s| async move {
            let _ = Pattern::new(5).write(&mut s, 8 << 20).await;
        })
        .await;
        let mut s = w.guest.connect(LOCALHOST, port).await.unwrap();
        w.guest.stall(true);
        for _ in 0..5000 {
            let mut arp = eth_header(0x0806).to_vec();
            arp.extend([0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 9]);
            arp.extend(GUEST.octets());
            arp.extend([0; 6]);
            arp.extend(GATEWAY.octets());
            w.guest.send_raw(arp);
        }
        sleep(Duration::from_millis(200)).await;
        w.guest.stall(false);
        Pattern::new(5).verify(&mut s, 8 << 20).await.unwrap();
        let answered = w.guest.other.borrow().iter().filter(|f| f[13] == 6).count() as u64;
        assert_eq!(answered + w.stats.snapshot().dropped, 5000);
    });
}

#[test]
fn addresses_that_are_never_reachable_by_default() {
    run(async {
        let w = World::new("open", &["*"], |_| {}).await;
        let port = echo_server().await;
        for ip in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "100.100.100.200"] {
            let ip: Ipv4Addr = ip.parse().unwrap();
            let r = timeout(Duration::from_secs(1), w.guest.connect(ip, port)).await.expect("no answer");
            assert_eq!(r.err().unwrap().kind(), ErrorKind::ConnectionRefused, "{ip}");
        }
        assert!(w.denied("10.1.2.3") && w.denied("169.254.169.254"));
    });
}

#[test]
fn rebinding_is_blocked() {
    run(async {
        let port = echo_server().await;
        let w = World::new("open", &[], |_| {}).await;
        w.name("evil.test", &["127.0.0.1"]);
        w.name("evil6.test", &["::ffff:10.0.0.1"]);
        w.name("mixed.test", &["10.0.0.1", "93.184.216.34"]);
        assert_eq!(w.guest.dig("evil.test", 1).await.0, NXDOMAIN);
        assert_eq!(w.guest.dig("evil6.test", 1).await.0, NXDOMAIN);
        assert_eq!(w.guest.dig("mixed.test", 1).await.1, [Ipv4Addr::new(93, 184, 216, 34)]);
        assert!(w.denied("evil.test"));
        w.policy.store(policy("open", LOCAL, &[]));
        let ip = w.guest.resolve("evil.test").await;
        assert_eq!(ip, LOCALHOST);
        let mut s = w.guest.connect(ip, port).await.unwrap();
        s.write_all(b"x").await.unwrap();
        s.read_exact(&mut [0; 1]).await.unwrap();
        w.policy.store(policy("open", &[], &[]));
        assert!(w.guest.connect(ip, port).await.is_err());
        s.write_all(b"x").await.unwrap();
        s.read_exact(&mut [0; 1]).await.unwrap();
    });
}

#[test]
fn names_decide() {
    run(async {
        let port = echo_server().await;
        let good = format!("good.test:{port}");
        let w = World::new("locked", &[&good, "127.0.0.0/8:1"], |_| {}).await;
        w.name("good.test", &["127.0.0.1"]);
        w.name("bad.test", &["127.0.0.1"]);
        assert_eq!(w.guest.dig("bad.test", 1).await, (NXDOMAIN, vec![]));
        assert!(w.denied("bad.test"));
        assert!(w.guest.connect(LOCALHOST, port).await.is_err());
        let ip = w.guest.resolve("GOOD.test").await;
        assert!(w.guest.connect(ip, port).await.is_err());
        w.policy.store(policy("locked", &[&good, &format!("127.0.0.0/8:{port}")], &[]));
        w.guest.connect(ip, port).await.unwrap();
        w.policy.store(policy("locked", &[&good, &format!("127.0.0.0/8:{port}")], &["*.test"]));
        assert_eq!(w.guest.dig("good.test", 1).await.0, NXDOMAIN);
        assert!(w.guest.connect(ip, port).await.is_err());
    });
}

#[test]
fn host_services() {
    run(async {
        let (open, closed) = (echo_server().await, echo_server().await);
        let w = World::new("open", &[&format!("host:{open}")], |_| {}).await;
        assert_eq!(w.guest.resolve("host.banka.internal").await, GATEWAY);
        let mut s = w.guest.connect(GATEWAY, open).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        s.read_exact(&mut [0; 2]).await.unwrap();
        assert!(w.guest.connect(GATEWAY, closed).await.is_err());
        assert!(w.denied("host.banka.internal"));

        let u = w.guest.udp();
        u.send_to(b"x", GATEWAY, closed);
        let icmp = w.guest.other_frame().await;
        assert_eq!((icmp[23], &icmp[34..36]), (1, &[3, 3][..]));
    });
}

#[test]
fn dns_details() {
    run(async {
        let w = World::new("open", LOCAL, |_| {}).await;
        w.name("a.test", &["127.0.0.1", "127.0.0.2"]);
        w.name("empty.test", &[]);
        assert_eq!(w.guest.dig("a.test", 1).await.1.len(), 2);
        assert_eq!(w.guest.dig("a.test", 28).await, (0, vec![]));
        assert_eq!(w.guest.dig("empty.test", 1).await, (0, vec![]));
        assert_eq!(w.guest.dig("missing.test", 1).await.0, NXDOMAIN);
        assert_eq!(w.guest.dig("missing.test", 28).await.0, NXDOMAIN);
        assert_eq!(w.guest.dig("a.test", 65).await, (0, vec![]));
        assert_eq!(w.guest.dig("a.test", 16).await.0, 0);
        assert_eq!(w.guest.dig("a.test", 252).await.0, REFUSED);
        sleep(Duration::from_millis(50)).await;
        let before = w.dns_hits.get();
        for _ in 0..20 {
            w.guest.dig("a.test", 1).await;
        }
        assert_eq!(w.dns_hits.get(), before);
        assert_eq!(w.guest.dig_at(Ipv4Addr::new(8, 8, 8, 8), "a.test", 1).await.1.len(), 2);

        let mut s = w.guest.connect(GATEWAY, 53).await.unwrap();
        for pieces in [false, true] {
            let q = dns_query("a.test", 1);
            let mut msg = (q.len() as u16).to_be_bytes().to_vec();
            msg.extend(q);
            for part in msg.chunks(if pieces { 1 } else { 100 }) {
                s.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
            let len = s.read_u16().await.unwrap();
            let mut r = vec![0; len.into()];
            s.read_exact(&mut r).await.unwrap();
            assert_eq!(dns_result(&r).1.len(), 2);
        }
    });
}

#[test]
fn ipv6_only_names_get_a_stand_in() {
    run(async {
        let Ok(l) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return eprintln!("skipped, no IPv6 on this machine");
        };
        let port = l.local_addr().unwrap().port();
        spawn_local(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"six").await.unwrap();
        });
        let w = World::new("open", &["::1/128"], |_| {}).await;
        w.name("six.test", &["::1"]);
        let ip = w.guest.resolve("six.test").await;
        assert_eq!(ip.octets()[..2], [198, 18]);
        let mut s = w.guest.connect(ip, port).await.unwrap();
        let mut all = Vec::new();
        s.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"six");
        assert!(w.guest.connect(Ipv4Addr::new(198, 18, 200, 1), port).await.is_err());
    });
}

#[test]
fn udp() {
    run(async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        spawn_local(async move {
            let mut buf = vec![0; 65536];
            loop {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                server.send_to(&buf[..n], from).await.unwrap();
            }
        });
        let w = World::new("open", LOCAL, |c| c.limits.udp_flows = 8).await;
        let u = w.guest.udp();
        for len in [0, 1, 1400, 60_000] {
            let data = vec![len as u8; len];
            u.send_to(&data, LOCALHOST, port);
            let (r, from) = timeout(Duration::from_secs(2), u.recv()).await.unwrap();
            assert_eq!((r.len(), from), (len, (LOCALHOST, port).into()));
            assert_eq!(r, data);
        }
        for _ in 0..50 {
            let u = w.guest.udp();
            u.send_to(b"x", LOCALHOST, port);
            timeout(Duration::from_secs(2), u.recv()).await.unwrap();
        }
        assert!(w.stats.snapshot().udp_open <= 8);

        for (ip, port) in [(Ipv4Addr::new(1, 1, 1, 1), 443), (Ipv4Addr::new(10, 0, 0, 1), 99)] {
            u.send_to(b"hello", ip, port);
            let icmp = w.guest.other_frame().await;
            assert_eq!((icmp[23], &icmp[34..36]), (1, &[3, 3][..]));
            assert_eq!(icmp[42 + 16..42 + 20], ip.octets());
            assert_eq!(icmp[62..64], u.port.to_be_bytes());
        }
        let free = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        u.send_to(b"hello", LOCALHOST, free);
        assert_eq!(w.guest.other_frame().await[34..36], [3, 3]);
    });
}

#[test]
fn ping_and_arp() {
    run(async {
        let w = World::new("locked", &[], |_| {}).await;
        let mut echo = eth_header(0x0800).to_vec();
        echo.extend([0x45, 0, 0, 32, 0, 1, 0, 0, 64, 1, 0, 0]);
        echo.extend(GUEST.octets());
        echo.extend(GATEWAY.octets());
        echo.extend([8, 0, 0, 0, 0xab, 0xcd, 0, 1, b'p', b'i', b'n', b'g']);
        w.guest.send_raw(echo);
        let r = w.guest.other_frame().await;
        assert_eq!((r[23], r[34], &r[38..46]), (1, 0, &[0xab, 0xcd, 0, 1, b'p', b'i', b'n', b'g'][..]));

        let mut arp = eth_header(0x0806).to_vec();
        arp.extend([0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 9]);
        arp.extend(GUEST.octets());
        arp.extend([0; 6]);
        arp.extend(GATEWAY.octets());
        w.guest.send_raw(arp);
        let r = w.guest.other_frame().await;
        assert_eq!((r[13], r[21], &r[28..32]), (6, 2, &GATEWAY.octets()[..]));
    });
}
