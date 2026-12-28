mod common;

use std::cell::RefCell;
use std::convert::Infallible;
use std::io;
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use banka_net::http::{
    Body, BoxError, Buffered, Ctx, Interceptor, Outcome, PlaceholderInterceptor, Scope, Secret,
};
use banka_net::{Ca, GatewayConfig};
use bytes::Bytes;
use common::*;
use futures_util::future::LocalBoxFuture;
use futures_util::stream;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::spawn_local;
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const LOCAL: &[&str] = &["127.0.0.0/8"];
const PLACEHOLDER: &str = "sk-banka-placeholder-0123456789";
const REAL: &str = "sk-real-credential";

type Reply = Response<UnsyncBoxBody<Bytes, hyper::Error>>;

fn full(status: u16, body: impl Into<Bytes>) -> Reply {
    let body = Full::new(body.into()).map_err(|e| match e {}).boxed_unsync();
    Response::builder().status(status).body(body).unwrap()
}

async fn site(req: Request<Incoming>) -> Result<Reply, Infallible> {
    let path = req.uri().path().to_owned();
    Ok(match path.as_str() {
        "/headers" => {
            let line = |(k, v): (_, &HeaderValue)| format!("{k}: {}\n", v.to_str().unwrap_or("?"));
            full(200, req.headers().iter().map(line).collect::<String>())
        }
        "/echo" => Response::new(req.into_body().boxed_unsync()),
        "/length" => {
            let mut body = req.into_body();
            let (mut n, mut p) = (0, Pattern::new(9));
            while let Some(f) = body.frame().await {
                let data = f.unwrap().into_data().unwrap();
                assert!(data.iter().all(|b| *b == p.next()));
                n += data.len();
            }
            full(200, n.to_string())
        }
        "/sse" => {
            let events = stream::unfold(0, |i| async move {
                if i == 5 {
                    return None;
                }
                if i > 0 {
                    sleep(Duration::from_millis(200)).await;
                }
                Some((Ok(Frame::data(Bytes::from(format!("data: {i}\n\n")))), i + 1))
            });
            let body = StreamBody::new(events).boxed_unsync();
            Response::builder().header("content-type", "text/event-stream").body(body).unwrap()
        }
        "/trailers" => {
            let mut t = HeaderMap::new();
            t.insert("x-checksum", HeaderValue::from_static("abc"));
            let frames = [Ok(Frame::data(Bytes::from_static(b"body"))), Ok(Frame::trailers(t))];
            let body = StreamBody::new(stream::iter(frames)).boxed_unsync();
            Response::builder().header("trailer", "x-checksum").body(body).unwrap()
        }
        "/reflect" => {
            let mut r = full(200, "");
            r.headers_mut().insert("x-reflected", req.headers()["x-api-key"].clone());
            r
        }
        "/204" => full(204, ""),
        "/304" => full(304, ""),
        "/head" => {
            let mut r = full(200, "");
            r.headers_mut().insert("content-length", 12345.into());
            r
        }
        "/big" => {
            let mut r = full(200, "ok");
            r.headers_mut().insert("x-big", HeaderValue::from_str(&"b".repeat(200_000)).unwrap());
            r
        }
        _ => full(404, path),
    })
}

async fn serve_site(io: impl AsyncRead + AsyncWrite + Unpin + 'static) {
    let mut b = hyper::server::conn::http1::Builder::new();
    let _ = b.max_buf_size(1 << 20).serve_connection(TokioIo::new(io), service_fn(site)).await;
}

async fn https_server<F: Future<Output = ()> + 'static>(
    ca: Arc<Ca>,
    f: impl Fn(tokio_rustls::server::TlsStream<TcpStream>) -> F + 'static,
) -> u16 {
    let f = Rc::new(f);
    serve(move |s| {
        let (ca, f) = (ca.clone(), f.clone());
        async move {
            let start = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), s);
            let Ok(hello) = start.await else { return };
            let name = hello.client_hello().server_name().unwrap_or("none.test").to_owned();
            if let Ok(tls) = hello.into_stream(ca.server_config(&name).unwrap()).await {
                f(tls).await;
            }
        }
    })
    .await
}

struct Https {
    world: World,
    upstream: Arc<Ca>,
    gateway: Arc<Ca>,
    port: u16,
}

impl Https {
    async fn new(interceptor: impl Interceptor + 'static) -> Self {
        let upstream = Arc::new(Ca::ephemeral().unwrap());
        let port = https_server(upstream.clone(), serve_site).await;
        Self::with_port(interceptor, upstream, port, |_| {}).await
    }

    async fn with_port(
        interceptor: impl Interceptor + 'static,
        upstream: Arc<Ca>,
        port: u16,
        edit: impl FnOnce(&mut GatewayConfig),
    ) -> Self {
        let gateway = Arc::new(Ca::ephemeral().unwrap());
        let world = World::new("open", LOCAL, |c| {
            c.sniff_ports = vec![port];
            c.ca = Some(gateway.clone());
            c.extra_roots = vec![upstream.cert_der().clone()];
            c.interceptor = Some(Rc::new(interceptor));
            edit(c);
        })
        .await;
        for n in ["api.test", "other.test", "third.test"] {
            world.name(n, &["127.0.0.1"]);
        }
        Self { world, upstream, gateway, port }
    }

    async fn tls(&self, name: &str, trust: &Ca) -> io::Result<TlsStream<GuestTcp>> {
        let ip = self.world.guest.resolve(name).await;
        self.tls_to(ip, name, trust).await
    }

    async fn tls_to(&self, ip: Ipv4Addr, name: &str, trust: &Ca) -> io::Result<TlsStream<GuestTcp>> {
        let s = self.world.guest.connect(ip, self.port).await?;
        connector(trust).connect(ServerName::try_from(name.to_owned()).unwrap(), s).await
    }

    async fn client(&self, name: &str) -> Client {
        client(self.tls(name, &self.gateway).await.unwrap()).await
    }
}

fn connector(trust: &Ca) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(trust.cert_der().clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config).into()
}

type Client = SendRequest<UnsyncBoxBody<Bytes, io::Error>>;

async fn client(io: impl AsyncRead + AsyncWrite + Unpin + 'static) -> Client {
    let (send, conn) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(1 << 20)
        .handshake(TokioIo::new(io))
        .await
        .unwrap();
    spawn_local(async move {
        let _ = conn.await;
    });
    send
}

fn request(method: &str, path: &str, host: &str) -> Request<UnsyncBoxBody<Bytes, io::Error>> {
    let body = Full::default().map_err(|e| match e {}).boxed_unsync();
    Request::builder().method(method).uri(path).header("host", host).body(body).unwrap()
}

async fn text(r: Response<Incoming>) -> String {
    String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn exchange(mut s: impl AsyncRead + AsyncWrite + Unpin, request: &str) -> String {
    s.write_all(request.as_bytes()).await.unwrap();
    let mut all = Vec::new();
    let _ = s.read_to_end(&mut all).await;
    String::from_utf8(all).unwrap()
}

fn placeholders(hosts: &[&str]) -> PlaceholderInterceptorFor {
    PlaceholderInterceptorFor(hosts.iter().map(|h| (*h).to_owned()).collect())
}

struct PlaceholderInterceptorFor(Vec<String>);

impl PlaceholderInterceptorFor {
    fn at(&self, port: u16) -> PlaceholderInterceptor {
        let hosts = self.0.iter().map(|h| h.parse().unwrap()).collect();
        let secret = Secret::fixed("test", PLACEHOLDER, hosts, REAL.into()).unwrap();
        PlaceholderInterceptor::new(vec![secret]).with_ports(vec![port])
    }
}

impl Interceptor for PlaceholderInterceptorFor {
    fn intercepts(&self, host: &str, port: u16) -> bool {
        self.at(port).intercepts(host, port)
    }

    fn on_request<'a>(
        &'a self,
        scope: Scope<'a>,
        req: Request<Body>,
    ) -> LocalBoxFuture<'a, Result<Outcome, BoxError>> {
        Box::pin(async move { self.at(scope.port).on_request(scope, req).await })
    }

    fn on_response<'a>(
        &'a self,
        scope: Scope<'a>,
        ctx: Ctx,
        resp: Response<Body>,
    ) -> LocalBoxFuture<'a, Result<Response<Body>, BoxError>> {
        Box::pin(async move { self.at(scope.port).on_response(scope, ctx, resp).await })
    }
}

#[test]
fn secrets_are_inserted_for_their_host_only() {
    run(async {
        let h = Https::new(placeholders(&["api.test"])).await;
        let mut c = h.client("api.test").await;
        let mut req = request("GET", "/headers", "api.test");
        req.headers_mut().insert("authorization", format!("Bearer {PLACEHOLDER}").parse().unwrap());
        req.headers_mut().insert("proxy-authorization", "x".parse().unwrap());
        let seen = text(c.send_request(req).await.unwrap()).await;
        assert!(seen.contains(&format!("authorization: Bearer {REAL}\n")), "{seen}");
        assert!(!seen.contains("proxy-") && seen.contains("host: api.test\n"), "{seen}");
        assert_eq!(c.send_request(request("GET", "/x", "api.test")).await.unwrap().status(), 404);
        let r = c.send_request(request("GET", "/headers", "other.test")).await.unwrap();
        assert_eq!(r.status(), StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(h.world.stats.snapshot().intercepted_requests, 2);
        let mut req = request("GET", "/reflect", "api.test");
        req.headers_mut().insert("x-api-key", PLACEHOLDER.parse().unwrap());
        let r = c.send_request(req).await.unwrap();
        assert_eq!(r.headers()["x-reflected"], PLACEHOLDER);

        assert!(h.tls("other.test", &h.gateway).await.is_err());
        let mut c = client(h.tls("other.test", &h.upstream).await.unwrap()).await;
        let mut req = request("GET", "/headers", "other.test");
        req.headers_mut().insert("authorization", PLACEHOLDER.parse().unwrap());
        let seen = text(c.send_request(req).await.unwrap()).await;
        assert!(seen.contains(PLACEHOLDER) && !seen.contains(REAL), "{seen}");
        assert_eq!(h.world.stats.snapshot().intercepted_requests, 3);
    });
}

#[test]
fn upstream_certificates_are_verified() {
    run(async {
        let rogue = Arc::new(Ca::ephemeral().unwrap());
        let seen = Rc::new(RefCell::new(0));
        let port = https_server(rogue.clone(), {
            let seen = seen.clone();
            move |_| {
                *seen.borrow_mut() += 1;
                async {}
            }
        })
        .await;
        let h = Https::with_port(placeholders(&["api.test"]), rogue, port, |c| c.extra_roots.clear()).await;
        let mut c = h.client("api.test").await;
        let mut req = request("GET", "/headers", "api.test");
        req.headers_mut().insert("authorization", PLACEHOLDER.parse().unwrap());
        assert_eq!(c.send_request(req).await.unwrap().status(), StatusCode::BAD_GATEWAY);
    });
}

#[test]
fn a_claimed_name_does_not_open_other_addresses() {
    run(async {
        let port = serve(|s| async move {
            drop(s);
        })
        .await;
        let good = https_server(Arc::new(Ca::ephemeral().unwrap()), serve_site).await;
        let w = World::new("locked", &[&format!("good.test:{port}"), &format!("127.0.0.1:{good}")], |c| {
            c.sniff_ports = vec![port, good]
        })
        .await;
        w.name("good.test", &["127.0.0.1"]);
        let hello = "GET / HTTP/1.1\r\nHost: good.test\r\n\r\n";
        let s = w.guest.connect(Ipv4Addr::new(10, 0, 0, 1), port).await.unwrap();
        let r = exchange(s, hello).await;
        assert!(r.starts_with("HTTP/1.1 403 ") && r.contains("127.0.0.1"), "{r}");
        let s = w.guest.connect(Ipv4Addr::new(93, 184, 216, 34), port).await.unwrap();
        let r = exchange(s, "GET / HTTP/1.1\r\nHost: bad.test\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 403 ") && r.contains("bad.test"), "{r}");
        assert!(w.denied("bad.test"));
        let s = w.guest.connect(Ipv4Addr::new(93, 184, 216, 34), port).await.unwrap();
        let e = connector(&Ca::ephemeral().unwrap())
            .connect("bad.test".try_into().unwrap(), s)
            .await
            .err()
            .unwrap();
        assert!(e.to_string().contains("AccessDenied"), "{e}");
    });
}

#[test]
fn a_rule_for_an_address_does_not_lift_one_for_a_name() {
    run(async {
        let port = serve(serve_site).await;
        let w = World::new("locked", &[&format!("127.0.0.1:{port}")], |c| c.sniff_ports = vec![port]).await;
        let get = async |host: &str| {
            let s = w.guest.connect(Ipv4Addr::LOCALHOST, port).await.unwrap();
            exchange(s, &format!("GET /x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).await
        };
        let r = get("other.test").await;
        assert!(r.starts_with("HTTP/1.1 ") && !r.starts_with("HTTP/1.1 403 "), "{r}");
        w.policy.store(policy("locked", &[&format!("127.0.0.1:{port}")], &["bad.test"]));
        assert!(!get("other.test").await.starts_with("HTTP/1.1 403 "));
        let r = get("bad.test").await;
        assert!(r.starts_with("HTTP/1.1 403 ") && w.denied("bad.test"), "{r}");
    });
}

#[test]
fn plain_http_is_passed_through() {
    run(async {
        let port = serve(serve_site).await;
        let w = World::new("open", LOCAL, |c| {
            c.sniff_ports = vec![port];
            c.ca = Some(Arc::new(Ca::ephemeral().unwrap()));
            c.interceptor = Some(Rc::new(placeholders(&["api.test"])));
        })
        .await;
        w.name("api.test", &["127.0.0.1"]);
        let ip = w.guest.resolve("api.test").await;
        let s = w.guest.connect(ip, port).await.unwrap();
        let (mut r, mut t) = tokio::io::split(s);
        let head = format!(
            "GET /headers HTTP/1.1\r\nHost: api.test\r\nX-Key: {PLACEHOLDER}\r\nConnection: close\r\n\r\n"
        );
        for b in head.as_bytes() {
            t.write_all(&[*b]).await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut all = String::new();
        r.read_to_string(&mut all).await.unwrap();
        assert!(all.contains(PLACEHOLDER) && !all.contains(REAL), "{all}");
    });
}

#[test]
fn bodies_and_framing() {
    run(async {
        let h = Https::new(placeholders(&["api.test"])).await;
        let mut c = h.client("api.test").await;
        for (method, path, status) in [("GET", "/204", 204), ("GET", "/304", 304), ("HEAD", "/head", 200)] {
            let r = c.send_request(request(method, path, "api.test")).await.unwrap();
            assert_eq!(r.status(), status);
            if method == "HEAD" {
                assert_eq!(r.headers()["content-length"], "12345");
            }
            assert_eq!(text(r).await, "");
        }
        let r = c.send_request(request("GET", "/big", "api.test")).await.unwrap();
        assert_eq!(r.headers()["x-big"].len(), 200_000);
        text(r).await;

        let mut req = request("GET", "/headers", "api.test");
        req.headers_mut().insert("cookie", "c".repeat(200_000).parse().unwrap());
        assert!(text(c.send_request(req).await.unwrap()).await.len() > 200_000);

        const LEN: usize = 20 << 20;
        let chunks = stream::unfold((Pattern::new(9), LEN), |(mut p, left)| async move {
            let n = left.min(70_000);
            let data: Vec<u8> = (0..n).map(|_| p.next()).collect();
            (n > 0).then(|| (Ok(Frame::data(Bytes::from(data))), (p, left - n)))
        });
        let mut req = request("POST", "/length", "api.test");
        *req.body_mut() = StreamBody::new(chunks).boxed_unsync();
        assert_eq!(text(c.send_request(req).await.unwrap()).await, LEN.to_string());

        let mut req = request("GET", "/trailers", "api.test");
        req.headers_mut().insert("te", "trailers".parse().unwrap());
        let all = c.send_request(req).await.unwrap().into_body().collect().await.unwrap();
        assert_eq!(all.trailers().unwrap()["x-checksum"], "abc");

        let raw = h.tls("api.test", &h.gateway).await.unwrap();
        let r = exchange(
            raw,
            "GET / HTTP/1.1\r\nHost: api.test\r\nHost: other.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400 "), "{r}");
    });
}

#[test]
fn expect_continue() {
    run(async {
        let h = Https::new(placeholders(&["api.test"])).await;
        let mut s = h.tls("api.test", &h.gateway).await.unwrap();
        let head = "POST /echo HTTP/1.1\r\nHost: api.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\
                    Connection: close\r\n\r\n";
        s.write_all(head.as_bytes()).await.unwrap();
        let mut cont = [0; 25];
        timeout(Duration::from_secs(2), s.read_exact(&mut cont)).await.unwrap().unwrap();
        assert_eq!(&cont, b"HTTP/1.1 100 Continue\r\n\r\n");
        let r = exchange(s, "body").await;
        assert!(r.starts_with("HTTP/1.1 200 ") && r.contains("body"), "{r}");
    });
}

#[test]
fn events_arrive_as_they_are_sent() {
    run(async {
        let h = Https::new(placeholders(&["api.test"])).await;
        let mut c = h.client("api.test").await;
        let mut body = c.send_request(request("GET", "/sse", "api.test")).await.unwrap().into_body();
        let mut start = Instant::now();
        for i in 0..5 {
            let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(data, format!("data: {i}\n\n"));
            let wait = start.elapsed();
            assert!(wait < Duration::from_millis(350), "event {i} after {wait:?}");
            assert!(i == 0 || wait > Duration::from_millis(50), "event {i} after {wait:?}");
            start = Instant::now();
        }
        assert!(body.frame().await.is_none());
    });
}

#[test]
fn endings_without_a_closure_alert() {
    run(async {
        let upstream = Arc::new(Ca::ephemeral().unwrap());
        let port = https_server(upstream.clone(), |mut s| async move {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(s.read_u8().await.unwrap());
            }
            let length = if head.starts_with(b"GET /cut") { "Content-Length: 9\r\n" } else { "" };
            s.write_all(format!("HTTP/1.1 200 OK\r\n{length}\r\ndata").as_bytes()).await.unwrap();
            s.get_mut().0.shutdown().await.unwrap();
        })
        .await;
        let h = Https::with_port(placeholders(&["api.test"]), upstream, port, |_| {}).await;
        let r = h.client("api.test").await.send_request(request("GET", "/all", "api.test")).await.unwrap();
        assert_eq!(text(r).await, "data");
        let mut c = h.client("api.test").await;
        if let Ok(r) = c.send_request(request("GET", "/cut", "api.test")).await {
            assert!(r.into_body().collect().await.is_err());
        }
    });
}

#[test]
fn websockets() {
    run(async {
        let upstream = Arc::new(Ca::ephemeral().unwrap());
        let port = https_server(upstream.clone(), |mut s| async move {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(s.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
            assert!(
                head.contains("upgrade: websocket\r\n") && head.contains("connection: upgrade\r\n"),
                "{head}"
            );
            assert!(head.contains("sec-websocket-key: k==\r\n") && head.contains(REAL), "{head}");
            let ok = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                      Sec-WebSocket-Accept: a\r\nX-Reflected: ";
            s.write_all(format!("{ok}{REAL}\r\n\r\nfirst").as_bytes()).await.unwrap();
            let (mut r, mut w) = tokio::io::split(s);
            let _ = tokio::io::copy(&mut r, &mut w).await;
            let _ = w.shutdown().await;
        })
        .await;
        let h = Https::with_port(placeholders(&["api.test"]), upstream, port, |_| {}).await;
        let mut s = h.tls("api.test", &h.gateway).await.unwrap();
        let head = format!(
            "GET /ws HTTP/1.1\r\nHost: api.test\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Key: k==\r\nX-Api-Key: {PLACEHOLDER}\r\n\r\n"
        );
        s.write_all(head.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        while !got.ends_with(b"\r\n\r\nfirst") {
            got.push(timeout(Duration::from_secs(5), s.read_u8()).await.unwrap().unwrap());
        }
        let got = String::from_utf8(got).unwrap().to_ascii_lowercase();
        assert!(got.starts_with("http/1.1 101 ") && got.contains("sec-websocket-accept: a\r\n"), "{got}");
        assert!(got.contains(&format!("x-reflected: {PLACEHOLDER}\r\n")), "{got}");
        for len in [1, 100, 100_000] {
            let data = vec![len as u8; len];
            s.write_all(&data).await.unwrap();
            let mut back = vec![0; len];
            s.read_exact(&mut back).await.unwrap();
            assert_eq!(back, data);
        }
        s.shutdown().await.unwrap();
        assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
    });
}

struct Rewriter;

impl Interceptor for Rewriter {
    fn intercepts(&self, host: &str, _: u16) -> bool {
        host == "api.test"
    }

    fn on_request<'a>(
        &'a self,
        scope: Scope<'a>,
        req: Request<Body>,
    ) -> LocalBoxFuture<'a, Result<Outcome, BoxError>> {
        Box::pin(async move {
            Ok(match req.uri().path() {
                "/local" => Outcome::Respond(Response::new(Body::full("made up"))),
                "/fail" => return Err("details for the log".into()),
                "/token" => {
                    let uri = format!("https://other.test:{}/echo", scope.port);
                    let r = Request::post(uri).body(Body::full("token")).unwrap();
                    Outcome::Respond(scope.client.request(r).await?)
                }
                _ => {
                    let (parts, body) = req.into_parts();
                    let Buffered::Complete(body) = body.buffer(1024).await? else {
                        return Err("too large".into());
                    };
                    let body = Body::full(format!("<{}>", String::from_utf8_lossy(&body)));
                    Outcome::Forward { req: Request::from_parts(parts, body), ctx: Ctx::new(42u32) }
                }
            })
        })
    }

    fn on_response<'a>(
        &'a self,
        _: Scope<'a>,
        mut ctx: Ctx,
        mut resp: Response<Body>,
    ) -> LocalBoxFuture<'a, Result<Response<Body>, BoxError>> {
        Box::pin(async move {
            let n = ctx.take::<u32>().ok_or("no state")?;
            resp.headers_mut().insert("x-state", n.into());
            Ok(resp)
        })
    }
}

#[test]
fn interceptors_can_change_everything() {
    run(async {
        let h = Https::new(Rewriter).await;
        let mut c = h.client("api.test").await;
        let mut post = request("POST", "/echo", "api.test");
        *post.body_mut() = Full::new(Bytes::from_static(b"hello")).map_err(|e| match e {}).boxed_unsync();
        post.headers_mut().insert("content-length", 5.into());
        let r = c.send_request(post).await.unwrap();
        assert_eq!(r.headers()["x-state"], "42");
        assert_eq!(text(r).await, "<hello>");
        for (path, status, body) in [("/local", 200, "made up"), ("/token", 200, "token")] {
            let r = c.send_request(request("GET", path, "api.test")).await.unwrap();
            assert_eq!(r.status(), status);
            assert_eq!(text(r).await, body);
        }
        let r = c.send_request(request("GET", "/fail", "api.test")).await.unwrap();
        assert_eq!(r.status(), 502);
        assert!(!text(r).await.contains("details"));
    });
}

async fn http_proxy(target: u16, log: Rc<RefCell<Vec<String>>>) -> u16 {
    serve(move |mut s| {
        let log = log.clone();
        async move {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                match s.read_u8().await {
                    Ok(b) => head.push(b),
                    Err(_) => return,
                }
            }
            let head = String::from_utf8(head).unwrap();
            log.borrow_mut().push(head.clone());
            let mut up = TcpStream::connect(("127.0.0.1", target)).await.unwrap();
            if head.starts_with("CONNECT refused") {
                s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                return;
            }
            if head.starts_with("CONNECT") {
                s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            } else {
                let (method, rest) = head.split_once(" http://").unwrap();
                let (_, path) = rest.split_once('/').unwrap();
                up.write_all(format!("{method} /{path}").as_bytes()).await.unwrap();
            }
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        }
    })
    .await
}

#[test]
fn http_proxy_for_everything() {
    run(async {
        let upstream = Arc::new(Ca::ephemeral().unwrap());
        let port = https_server(upstream.clone(), serve_site).await;
        let log = Rc::new(RefCell::new(Vec::new()));
        let proxy = http_proxy(port, log.clone()).await;
        let h = Https::with_port(placeholders(&["api.test"]), upstream, port, |c| {
            c.proxy.all = Some(format!("http://us%20er:pw@127.0.0.1:{proxy}").parse().unwrap());
        })
        .await;
        h.world.zone.borrow_mut().clear();
        let ip = h.world.guest.resolve("other.test").await;
        assert_eq!(ip.octets()[0], 198);
        let mut c = client(h.tls("other.test", &h.upstream).await.unwrap()).await;
        assert_eq!(c.send_request(request("GET", "/x", "other.test")).await.unwrap().status(), 404);
        let mut c = h.client("api.test").await;
        let mut req = request("GET", "/headers", "api.test");
        req.headers_mut().insert("x-api-key", PLACEHOLDER.parse().unwrap());
        assert!(text(c.send_request(req).await.unwrap()).await.contains(REAL));
        for (line, name) in log.borrow().iter().zip(["other.test", "api.test"]) {
            assert!(line.starts_with(&format!("CONNECT {name}:{port} HTTP/1.1\r\n")), "{line}");
            assert!(line.contains("Proxy-Authorization: Basic dXMgZXI6cHc=\r\n"), "{line}");
        }
        let before = h.world.stats.snapshot().tcp_open;
        assert!(h.tls("refused.test", &h.upstream).await.is_err());
        assert!(h.world.stats.snapshot().tcp_open <= before);
    });
}

#[test]
fn plain_http_through_a_proxy() {
    run(async {
        let port = serve(serve_site).await;
        let log = Rc::new(RefCell::new(Vec::new()));
        let proxy = http_proxy(port, log.clone()).await;
        let w = World::new("open", &["*"], |c| {
            c.sniff_ports = vec![port];
            c.proxy.http = Some(format!("http://127.0.0.1:{proxy}").parse().unwrap());
        })
        .await;
        w.policy.store(policy("open", LOCAL, &["bad.test"]));
        let ip = w.guest.resolve("some.test").await;
        let mut c = client(w.guest.connect(ip, port).await.unwrap()).await;
        let r = c.send_request(request("GET", "/x", &format!("some.test:{port}"))).await.unwrap();
        assert_eq!((r.status(), text(r).await), (StatusCode::NOT_FOUND, "/x".into()));
        assert!(
            log.borrow()[0].starts_with(&format!("GET http://some.test:{port}/x HTTP/1.1\r\n")),
            "{:?}",
            log.borrow()
        );
        let r = c.send_request(request("GET", "/x", "bad.test")).await.unwrap();
        assert_eq!(r.status(), 403);
        w.name("internal.test", &["10.0.0.1"]);
        let r = c.send_request(request("GET", "/x", "internal.test")).await.unwrap();
        assert_eq!(r.status(), 403);
        for (other, status) in [("some.test:9999", 421), ("some.test:80", 421), ("some.test:x", 400)] {
            let r = c.send_request(request("GET", "/x", other)).await.unwrap();
            assert_eq!(r.status(), status, "{other}");
        }
        assert_eq!(log.borrow().len(), 1);
        let r = c.send_request(request("GET", "/x", "some.test")).await.unwrap();
        assert_eq!((r.status(), text(r).await), (StatusCode::NOT_FOUND, "/x".into()));
    });
}

#[test]
fn socks_proxy() {
    run(async {
        let echo = echo_server().await;
        let proxy = serve(move |mut s| async move {
            let mut b = [0; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(b, [5, 2, 0, 2]);
            s.write_all(&[5, 2]).await.unwrap();
            let mut auth = [0; 5];
            s.read_exact(&mut auth).await.unwrap();
            assert_eq!(&auth, b"\x01\x01u\x01p");
            s.write_all(&[1, 0]).await.unwrap();
            let mut head = [0; 5];
            s.read_exact(&mut head).await.unwrap();
            assert_eq!(head[..4], [5, 1, 0, 3]);
            let mut name = vec![0; usize::from(head[4]) + 2];
            s.read_exact(&mut name).await.unwrap();
            assert_eq!(&name[..name.len() - 2], b"git.test");
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            let mut up = TcpStream::connect(("127.0.0.1", echo)).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        })
        .await;
        let w = World::new("open", &[], |c| {
            c.proxy.all = Some(format!("socks5h://u:p@127.0.0.1:{proxy}").parse().unwrap());
        })
        .await;
        let ip = w.guest.resolve("git.test").await;
        let mut s = w.guest.connect(ip, 9418).await.unwrap();
        s.write_all(b"hello").await.unwrap();
        let mut b = [0; 5];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
    });
}

#[test]
fn garbage_instead_of_tls() {
    run(async {
        let h = Https::new(placeholders(&["api.test"])).await;
        let ip = h.world.guest.resolve("api.test").await;
        for garbage in
            [&b"\x16\x03\x01\xff\xff\x01\x00\x00"[..], b"\x16\x03\x01\x00\x01\x05", b"GET / HTTP/1.1\r\nHo"]
        {
            let mut s = h.world.guest.connect(ip, h.port).await.unwrap();
            s.write_all(garbage).await.unwrap();
            s.shutdown().await.unwrap();
            let mut all = Vec::new();
            let _ = timeout(Duration::from_secs(5), s.read_to_end(&mut all)).await.unwrap();
            assert!(all.starts_with(b"\x15\x03") || all.starts_with(b"HTTP/1.1 400 "), "{all:?}");
        }
        h.client("api.test").await;
    });
}
