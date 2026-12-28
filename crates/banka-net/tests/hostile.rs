mod common;

use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn edgy32(&mut self, base: u32) -> u32 {
        match self.below(8) {
            0 => self.next() as u32,
            1 => 0,
            2 => u32::MAX,
            3 => base.wrapping_add(0x8000_0000),
            4 => base.wrapping_sub(self.below(70_000) as u32),
            5 => base.wrapping_add(self.below(1 << 21) as u32),
            _ => base.wrapping_add(self.below(3) as u32),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn segment(
    src: u16,
    port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut f = eth_header(0x0800).to_vec();
    let opt = options.len().next_multiple_of(4);
    f.extend([0x45, 0]);
    f.extend(((40 + opt + data.len()) as u16).to_be_bytes());
    f.extend([0, 0, 0x40, 0, 64, 6, 0, 0]);
    f.extend(GUEST.octets());
    f.extend(LOCALHOST.octets());
    f.extend(src.to_be_bytes());
    f.extend(port.to_be_bytes());
    f.extend(seq.to_be_bytes());
    f.extend(ack.to_be_bytes());
    f.extend([(((20 + opt) / 4) as u8) << 4, flags]);
    f.extend(window.to_be_bytes());
    f.extend([0; 4]);
    f.extend(options);
    f.resize(f.len() + opt - options.len(), 0);
    f.extend(data);
    f
}

fn last_segment(guest: &Guest, src: u16) -> Option<(u32, u32, u32)> {
    let raw = guest.raw.borrow();
    let f = raw.iter().rev().find(|f| f[36..38] == src.to_be_bytes())?;
    let be = |at: usize| u32::from_be_bytes(f[at..at + 4].try_into().unwrap());
    let payload = f.len() - 34 - usize::from(f[46] >> 4) * 4;
    Some((be(38), payload as u32 + u32::from(f[47] & 3 != 0), be(42)))
}

async fn still_works(w: &World, port: u16) {
    let mut s = w.guest.connect(LOCALHOST, port).await.unwrap();
    s.write_all(b"alive").await.unwrap();
    let mut b = [0; 5];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"alive");
}

#[test]
fn malformed_frames() {
    run(async {
        let w = World::new("open", &["127.0.0.0/8"], |_| {}).await;
        let port = echo_server().await;
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let template = segment(1000, port, 1, 0, 2, 65535, &[2, 4, 5, 0xb4], b"data");
        for round in 0..60_000u32 {
            let mut f = template.clone();
            match rng.below(5) {
                0 => f[23] = 17,
                1 => f[23] = 1,
                2 => {
                    f[23] = 17;
                    f[30..34].copy_from_slice(&GATEWAY.octets());
                    f[36..38].copy_from_slice(&53u16.to_be_bytes());
                    let len = (f.len() - 34) as u16;
                    f[38..40].copy_from_slice(&len.to_be_bytes());
                }
                _ => {}
            }
            for _ in 0..rng.below(6) {
                let at = rng.below(f.len() as u64) as usize;
                f[at] = rng.next() as u8;
            }
            if rng.below(3) == 0 {
                f.truncate(rng.below(f.len() as u64 + 1) as usize);
            }
            w.guest.send_raw(f);
            if round % 64 == 0 {
                tokio::task::yield_now().await;
            }
        }
        sleep(Duration::from_millis(200)).await;
        still_works(&w, port).await;
    });
}

#[test]
fn hostile_segments() {
    run(async {
        let w = World::new("open", &["127.0.0.0/8"], |_| {}).await;
        w.guest.capture_raw(true);
        let port = echo_server().await;
        let mut rng = Rng(0x1234_5678_9abc_def1);
        for conn in 0..400u16 {
            let src = 2000 + conn;
            let isn = if conn % 3 == 0 { u32::MAX - 100 } else { rng.next() as u32 };
            let scale = [2, 4, 0xff, 0xf0, 3, 3, rng.below(20) as u8, 0, 4, 2];
            w.guest.send_raw(segment(src, port, isn, 0, 2, rng.next() as u16, &scale, b""));
            for _ in 0..10 {
                if last_segment(&w.guest, src).is_some() {
                    break;
                }
                sleep(Duration::from_millis(1)).await;
            }
            for step in 0..60 {
                let (seq, len, ack) = last_segment(&w.guest, src).unwrap_or((0, 0, isn.wrapping_add(1)));
                let next = seq.wrapping_add(len);
                let valid = step == 0 || rng.below(3) == 0;
                let (s, a) = if valid { (ack, next) } else { (rng.edgy32(ack), rng.edgy32(next)) };
                let flags = match rng.below(12) {
                    0 => rng.next() as u8 & 0x3f,
                    1 => 0x11,
                    2 if step > 30 => 0x14,
                    3 => 0x12,
                    _ => 0x18,
                };
                let window = [0, 1, 65535, rng.next() as u16][rng.below(4) as usize];
                let sack = [1, 1, 5, 10, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
                let options: &[u8] = if rng.below(4) == 0 { &sack } else { &[] };
                let data = vec![b'x'; [0, 1, 100, 9000][rng.below(4) as usize]];
                w.guest.send_raw(segment(src, port, s, a, flags, window, options, &data));
                if rng.below(3) == 0 {
                    tokio::task::yield_now().await;
                }
            }
            sleep(Duration::from_millis(1)).await;
            w.guest.raw.borrow_mut().clear();
        }
        w.guest.capture_raw(false);
        still_works(&w, port).await;
    });
}

#[test]
fn syn_flood() {
    run(async {
        let w = World::new("open", &["127.0.0.0/8"], |c| c.limits.tcp_connections = 200).await;
        let port = echo_server().await;
        for i in 0..20_000u16 {
            w.guest.send_raw(segment(i + 1, port, 7, 0, 2, 65535, &[], b""));
            if i % 50 == 0 {
                tokio::task::yield_now().await;
            }
        }
        sleep(Duration::from_millis(100)).await;
        let stats = w.stats.snapshot();
        assert!(stats.tcp_open <= 200 && stats.tcp_shed > 0, "{stats:?}");
        assert_eq!(stats.tcp_total + stats.tcp_shed, 20_000, "every attempt is either accepted or refused");
        for i in 0..20_000u16 {
            w.guest.send_raw(segment(i + 1, port, 8, 0, 4, 0, &[], b""));
            if i % 50 == 0 {
                tokio::task::yield_now().await;
            }
        }
        sleep(Duration::from_millis(100)).await;
        still_works(&w, port).await;
    });
}

#[test]
fn dns_flood() {
    run(async {
        let w = World::new("open", &[], |c| {
            c.dns.servers = Some(vec!["127.0.0.1:9".parse().unwrap()]);
        })
        .await;
        let u = w.guest.udp();
        for i in 0..5000 {
            u.send_to(&dns_query(&format!("n{i}.test"), 1), GATEWAY, 53);
            tokio::task::yield_now().await;
        }
        let mut answer = None;
        for _ in 0..20 {
            let s = w.guest.udp();
            s.send_to(&dns_query("host.banka.internal", 1), GATEWAY, 53);
            if let Ok((r, _)) = timeout(Duration::from_millis(500), s.recv()).await {
                answer = dns_result(&r).1.first().copied();
                break;
            }
        }
        assert_eq!(answer, Some(GATEWAY));
        for _ in 0..500 {
            w.guest.send_raw(eth_header(0x86dd).to_vec());
        }
    });
}
