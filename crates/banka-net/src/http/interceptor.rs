use std::any::Any;
use std::rc::Rc;

use futures_util::future::LocalBoxFuture;
use http::{Request, Response};

use super::{Body, BoxError, HttpClient};

#[derive(Clone, Copy)]
pub struct Scope<'a> {
    /// Host name, verified: the guest asked for it in the TLS handshake and in the request, and
    /// upstream has to present a certificate for it.
    pub host: &'a str,
    pub port: u16,
    pub client: &'a HttpClient,
}

#[derive(Default)]
pub struct Ctx(Option<Box<dyn Any>>);

impl Ctx {
    pub fn new(state: impl Any) -> Self {
        Self(Some(Box::new(state)))
    }

    pub fn take<T: Any>(&mut self) -> Option<T> {
        match self.0.take()?.downcast() {
            Ok(b) => Some(*b),
            Err(other) => {
                self.0 = Some(other);
                None
            }
        }
    }
}

pub enum Outcome {
    Forward { req: Request<Body>, ctx: Ctx },
    Respond(Response<Body>),
}

impl Outcome {
    pub fn forward(req: Request<Body>) -> Self {
        Self::Forward { req, ctx: Ctx::default() }
    }
}

pub trait Interceptor {
    fn intercepts(&self, host: &str, port: u16) -> bool;

    fn on_request<'a>(
        &'a self,
        scope: Scope<'a>,
        req: Request<Body>,
    ) -> LocalBoxFuture<'a, Result<Outcome, BoxError>>;

    /// With status 101, only the headers matter, and the extensions have to stay.
    fn on_response<'a>(
        &'a self,
        scope: Scope<'a>,
        ctx: Ctx,
        resp: Response<Body>,
    ) -> LocalBoxFuture<'a, Result<Response<Body>, BoxError>> {
        let _ = (scope, ctx);
        Box::pin(async { Ok(resp) })
    }
}

#[derive(Default)]
pub struct InterceptorChain(pub Vec<Rc<dyn Interceptor>>);

impl InterceptorChain {
    fn find(&self, host: &str, port: u16) -> Option<&Rc<dyn Interceptor>> {
        self.0.iter().find(|i| i.intercepts(host, port))
    }
}

impl Interceptor for InterceptorChain {
    fn intercepts(&self, host: &str, port: u16) -> bool {
        self.find(host, port).is_some()
    }

    fn on_request<'a>(
        &'a self,
        scope: Scope<'a>,
        req: Request<Body>,
    ) -> LocalBoxFuture<'a, Result<Outcome, BoxError>> {
        match self.find(scope.host, scope.port) {
            Some(i) => i.on_request(scope, req),
            None => Box::pin(async { Ok(Outcome::forward(req)) }),
        }
    }

    fn on_response<'a>(
        &'a self,
        scope: Scope<'a>,
        ctx: Ctx,
        resp: Response<Body>,
    ) -> LocalBoxFuture<'a, Result<Response<Body>, BoxError>> {
        match self.find(scope.host, scope.port) {
            Some(i) => i.on_response(scope, ctx, resp),
            None => Box::pin(async { Ok(resp) }),
        }
    }
}
