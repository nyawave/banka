mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

const LEN: usize = 4 << 30;
const CHUNK: usize = 256 << 10;
const ROUNDS: u32 = 5000;

fn server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                s.set_nodelay(true).unwrap();
                let mut buf = vec![0; CHUNK];
                let mut first = [0; 1];
                while s.read_exact(&mut first).is_ok() {
                    match first[0] {
                        b's' => (0..LEN / CHUNK).for_each(|_| s.write_all(&buf).unwrap()),
                        b'r' => {
                            let mut left = LEN;
                            while left > 0 {
                                left -= s.read(&mut buf).unwrap();
                            }
                            s.write_all(&first).unwrap();
                        }
                        _ => s.write_all(&first).unwrap(),
                    }
                }
            });
        }
    });
    port
}

fn rate(start: Instant) -> f64 {
    LEN as f64 / start.elapsed().as_secs_f64() / 1e9 * 8.0
}

async fn measure(what: &str, mut s: impl AsyncRead + AsyncWrite + Unpin) {
    let mut buf = vec![0; CHUNK];
    let start = Instant::now();
    s.write_all(b"s").await.unwrap();
    let mut left = LEN;
    while left > 0 {
        let want = left.min(CHUNK);
        left -= s.read(&mut buf[..want]).await.unwrap();
    }
    let down = rate(start);

    let start = Instant::now();
    s.write_all(b"r").await.unwrap();
    for _ in 0..LEN / CHUNK {
        s.write_all(&buf).await.unwrap();
    }
    s.read_exact(&mut buf[..1]).await.unwrap();
    let up = rate(start);

    let start = Instant::now();
    for _ in 0..ROUNDS {
        s.write_all(b"e").await.unwrap();
        s.read_exact(&mut buf[..1]).await.unwrap();
    }
    let trip = start.elapsed() / ROUNDS;
    println!("{what}: down {down:.1} Gbit/s, up {up:.1} Gbit/s, round trip {trip:?}");
}

async fn once(mut s: impl AsyncRead + AsyncWrite + Unpin) {
    s.write_all(b"e").await.unwrap();
    s.read_exact(&mut [0; 1]).await.unwrap();
}

#[test]
#[ignore = "takes long and proves nothing"]
fn speed() {
    run(async {
        let port = server();
        let direct = || async {
            let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.set_nonblocking(true).unwrap();
            s.set_nodelay(true).unwrap();
            tokio::net::TcpStream::from_std(s).unwrap()
        };
        measure("host only", direct().await).await;
        let w = World::new("open", &["127.0.0.0/8"], |_| {}).await;
        measure("gateway", w.guest.connect(LOCALHOST, port).await.unwrap()).await;

        for gateway in [false, true] {
            let start = Instant::now();
            for _ in 0..1000 {
                if gateway {
                    once(w.guest.connect(LOCALHOST, port).await.unwrap()).await;
                } else {
                    once(direct().await).await;
                }
            }
            println!("connection, through the gateway: {gateway}: {:?}", start.elapsed() / 1000);
        }
        let start = Instant::now();
        tokio::time::sleep(Duration::from_millis(1)).await;
        println!("sleeping for 1 ms: {:?}", start.elapsed());
    });
}
