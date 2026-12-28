mod body;
mod client;
mod interceptor;
mod io;
mod placeholder;
mod session;

use http::header::CONTENT_TYPE;
use http::{HeaderValue, Response, StatusCode};

pub use body::{Body, Buffered};
pub use client::{HttpClient, HttpClientConfig, HttpError, load_native_roots};
pub use interceptor::{Ctx, Interceptor, InterceptorChain, Outcome, Scope};
pub use placeholder::{BadPlaceholder, Inserted, PlaceholderInterceptor, Secret, SecretString};
pub(crate) use session::{Mode, Session, raw_response, serve};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

const MAX_HEADERS: usize = 512;

pub fn text_response(status: StatusCode, text: &str) -> Response<Body> {
    let mut r = Response::new(Body::full(format!("{text}\n")));
    *r.status_mut() = status;
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r
}
