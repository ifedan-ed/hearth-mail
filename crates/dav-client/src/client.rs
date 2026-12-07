//! The signed-in client and the request plumbing every DAV call shares:
//! the connection pool, the Authorization header, the body-size cap, and
//! turning HTTP statuses into [`DavError`]s.

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{
    Method, RequestBuilder, StatusCode, Url,
    header::{self, HeaderMap, HeaderValue},
};

use crate::{
    DavError, href,
    private::{PrivateResolver, is_private},
    xml::{
        dom::Ns,
        multistatus::{Multistatus, error_href, parse_multistatus},
    },
};

/// How many DAV requests this process has sent, over every client. The
/// bridge's speed is mostly this number (a device's Sync should cost a
/// fixed few requests, never one per item), so the tests read it around a
/// step and assert it.
static REQUESTS: AtomicU64 = AtomicU64::new(0);

/// The DAV requests sent by this process so far.
pub fn requests_sent() -> u64 {
    REQUESTS.load(Ordering::Relaxed)
}

/// A user name and password (or Nextcloud app password) for Basic auth.
#[derive(Clone)]
pub struct Credentials {
    /// The login name.
    pub user: String,
    /// The password or app password.
    pub password: String,
}

impl fmt::Debug for Credentials {
    // Never the password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// Bounds on what one client does, so a slow or hostile server can't hold a
/// device's request or the server's memory.
#[derive(Debug, Clone)]
pub struct Limits {
    /// The whole request, body included.
    pub timeout: Duration,
    /// Establishing the connection.
    pub connect_timeout: Duration,
    /// The largest response body read; more is [`DavError::TooLarge`].
    pub max_body_bytes: usize,
    /// How many hrefs one multiget asks for.
    pub multiget_batch: usize,
    /// How many truncated pages one sync-collection follows before giving
    /// up with [`DavError::Protocol`] (a server that never finishes).
    pub max_sync_pages: usize,
    /// The User-Agent; Nextcloud shows it as the app password's name in
    /// Login Flow v2.
    pub user_agent: String,
    /// The server is on a private network and is only ever reached there:
    /// a name that resolves to a public address is not connected to, an
    /// address written as a public IP is refused, and redirects are not
    /// followed. This is what makes plain `http` acceptable (the bridge
    /// sends people's own passwords): nothing leaves the private network
    /// even when a name is mistyped or its DNS answer changes.
    pub private_only: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            max_body_bytes: 32 << 20,
            multiget_batch: 100,
            max_sync_pages: 100,
            user_agent: concat!("dav-client/", env!("CARGO_PKG_VERSION")).to_owned(),
            private_only: false,
        }
    }
}

/// The connections DAV clients share: one pool for a server, so a device's
/// next request reuses the connection (and the TLS session) of the last
/// instead of opening its own. Cheap to clone. Its timeouts, User-Agent and
/// [`Limits::private_only`] are those of the limits it was made with.
#[derive(Clone)]
pub struct Connections {
    http: reqwest::Client,
    private_only: bool,
}

impl Connections {
    /// A pool with `limits`' timeouts, User-Agent and reach.
    pub fn new(limits: &Limits) -> Result<Self, DavError> {
        Ok(Self {
            http: http_client(limits)?,
            private_only: limits.private_only,
        })
    }
}

impl fmt::Debug for Connections {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connections")
            .field("private_only", &self.private_only)
            .finish_non_exhaustive()
    }
}

/// A client for one person's DAV account at one DAV root.
///
/// Cheap to clone (the connection pool is shared). Every method takes
/// absolute URLs as returned by discovery; [`href::resolve`] turns anything
/// else into one.
#[derive(Clone)]
pub struct DavClient {
    http: reqwest::Client,
    base: Url,
    /// Basic auth, encoded once rather than on every request.
    authorization: HeaderValue,
    limits: Limits,
    /// `X-Forwarded-For` with the address of the device this client acts
    /// for ([`DavClient::for_client`]); none for the server's own calls.
    forwarded_for: Option<HeaderValue>,
}

impl fmt::Debug for DavClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DavClient")
            .field("base", &self.base.as_str())
            .finish_non_exhaustive()
    }
}

/// The WebDAV methods reqwest has no constant for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum DavMethod {
    Propfind,
    Report,
    Mkcalendar,
}

impl DavMethod {
    pub(crate) fn method(self) -> Method {
        let name: &[u8] = match self {
            Self::Propfind => b"PROPFIND",
            Self::Report => b"REPORT",
            Self::Mkcalendar => b"MKCALENDAR",
        };
        // Proven invariant: all three are valid HTTP method tokens.
        Method::from_bytes(name).expect("WebDAV method names are valid tokens")
    }
}

/// The Depth header of a PROPFIND or REPORT.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Depth {
    Zero,
    One,
}

impl Depth {
    fn header(self) -> HeaderValue {
        HeaderValue::from_static(match self {
            Self::Zero => "0",
            Self::One => "1",
        })
    }
}

/// A finished response: its status, final URL (after redirects, the base for
/// relative hrefs), headers and body.
pub(crate) struct Reply {
    pub status: StatusCode,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    /// The body as text.
    pub fn text(self) -> Result<String, DavError> {
        String::from_utf8(self.body).map_err(|_| crate::error::protocol("body isn't UTF-8"))
    }
}

impl DavClient {
    /// A client for the DAV root `base_url` (for Nextcloud and Hearth,
    /// `https://<host>/remote.php/dav`), signing in with `credentials`,
    /// with a connection pool of its own. A server that makes a client per
    /// request shares one pool instead: [`DavClient::with_connections`].
    pub fn new(base_url: &str, credentials: Credentials, limits: Limits) -> Result<Self, DavError> {
        let connections = Connections::new(&limits)?;
        Self::with_connections(base_url, credentials, limits, &connections)
    }

    /// As [`DavClient::new`], over `connections`. `limits.private_only`
    /// must be what the pool was made with: the pool is what keeps to
    /// private addresses.
    pub fn with_connections(
        base_url: &str,
        credentials: Credentials,
        limits: Limits,
        connections: &Connections,
    ) -> Result<Self, DavError> {
        let mut base = Url::parse(base_url)
            .map_err(|err| DavError::InvalidUrl(format!("{base_url}: {err}")))?;
        if !matches!(base.scheme(), "http" | "https") {
            return Err(DavError::InvalidUrl(format!("{base_url}: not http(s)")));
        }
        if limits.private_only != connections.private_only {
            return Err(DavError::InvalidUrl(
                "the connection pool and the limits differ on private_only".into(),
            ));
        }
        if limits.private_only {
            check_private_host(&base)?;
        }
        href::canonicalize(&mut base);
        let authorization = basic_auth(&credentials)?;
        Ok(Self {
            http: connections.http.clone(),
            base,
            authorization,
            limits,
            forwarded_for: None,
        })
    }

    /// This client acting for a device at `ip` (the ActiveSync bridge, for
    /// the phone it serves): each request says so in `X-Forwarded-For`, so
    /// a cloud that trusts this server's address as a proxy (Hearth's
    /// TRUSTED_PROXIES) counts wrong passwords against the phone's network
    /// and shows the phone's address as the password's last use, not this
    /// server's. A cloud that does not trust it ignores the header.
    pub fn for_client(mut self, ip: std::net::IpAddr) -> Self {
        self.forwarded_for = HeaderValue::from_str(&ip.to_string()).ok();
        self
    }

    /// The DAV root this client was made for.
    pub fn base_url(&self) -> &Url {
        &self.base
    }

    /// The limits this client applies.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// A request with the credentials attached.
    pub(crate) fn request(&self, method: Method, url: &Url) -> RequestBuilder {
        let request = self
            .http
            .request(method, url.clone())
            .header(header::AUTHORIZATION, self.authorization.clone());
        match &self.forwarded_for {
            Some(ip) => request.header("X-Forwarded-For", ip.clone()),
            None => request,
        }
    }

    /// A PROPFIND or REPORT with an XML body and a Depth header.
    pub(crate) fn xml_request(
        &self,
        method: DavMethod,
        url: &Url,
        depth: Depth,
        body: impl Into<reqwest::Body>,
    ) -> RequestBuilder {
        self.request(method.method(), url)
            .header("Depth", depth.header())
            .header(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            )
            .body(body)
    }

    /// Sends a request and reads the whole (capped) response, whatever the
    /// status.
    pub(crate) async fn send(&self, request: RequestBuilder) -> Result<Reply, DavError> {
        REQUESTS.fetch_add(1, Ordering::Relaxed);
        let response = request.send().await?;
        read(response, self.limits.max_body_bytes).await
    }

    /// Sends a request and fails unless the status is 2xx.
    pub(crate) async fn send_ok(&self, request: RequestBuilder) -> Result<Reply, DavError> {
        let reply = self.send(request).await?;
        check(&reply)?;
        Ok(reply)
    }

    /// A PROPFIND or REPORT whose answer must be a multistatus. Returns the
    /// URL the answer came from with the parsed body.
    pub(crate) async fn multistatus(
        &self,
        method: DavMethod,
        url: &Url,
        depth: Depth,
        body: impl Into<reqwest::Body>,
    ) -> Result<(Url, Multistatus), DavError> {
        let reply = self
            .send_ok(self.xml_request(method, url, depth, body))
            .await?;
        let url = reply.url.clone();
        let multistatus = parse_multistatus(&reply.text()?)?;
        Ok((url, multistatus))
    }
}

/// Refuses a URL whose host is written as a public IP address, for a
/// client that keeps to private networks. A host written as a name is
/// checked when it is resolved ([`PrivateResolver`]): reqwest never asks a
/// resolver about an address, so that case is settled here.
pub fn check_private_host(url: &Url) -> Result<(), DavError> {
    // An IPv6 address is in brackets in a URL; a name parses as neither.
    let host = url.host_str().unwrap_or_default();
    let literal = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>();
    let public = host.is_empty() || literal.is_ok_and(|address| !is_private(address));
    if public {
        return Err(DavError::InvalidUrl(format!(
            "{} is not an address on a private network",
            url.host_str().unwrap_or_default()
        )));
    }
    Ok(())
}

/// Builds the HTTP client both [`DavClient`] and [`crate::LoginFlow`] use.
pub(crate) fn http_client(limits: &Limits) -> Result<reqwest::Client, DavError> {
    let mut builder = reqwest::Client::builder()
        .timeout(limits.timeout)
        .connect_timeout(limits.connect_timeout)
        .user_agent(limits.user_agent.as_str());
    if limits.private_only {
        // Names resolve to private addresses or not at all, and the address
        // configured is the address used: a redirect could name a public
        // address in digits, which no resolver sees.
        builder = builder
            .dns_resolver(Arc::new(PrivateResolver))
            .redirect(reqwest::redirect::Policy::none());
    }
    builder
        .build()
        .map_err(|err| DavError::Network(format!("building the HTTP client: {err}")))
}

/// The `Authorization: Basic` value for `credentials`, marked sensitive so
/// it never shows in debug output.
fn basic_auth(credentials: &Credentials) -> Result<HeaderValue, DavError> {
    let token = STANDARD.encode(format!("{}:{}", credentials.user, credentials.password));
    let mut value = HeaderValue::try_from(format!("Basic {token}"))
        .map_err(|_| DavError::InvalidUrl("credentials can't be sent".into()))?;
    value.set_sensitive(true);
    Ok(value)
}

/// Reads a response body, stopping with [`DavError::TooLarge`] past `limit`
/// bytes so an endless body can't exhaust memory.
pub(crate) async fn read(mut response: reqwest::Response, limit: usize) -> Result<Reply, DavError> {
    let declared = response.content_length().unwrap_or(0);
    if declared > limit as u64 {
        return Err(DavError::TooLarge { limit });
    }
    let status = response.status();
    let url = response.url().clone();
    let headers = std::mem::take(response.headers_mut());
    let mut body = Vec::with_capacity(declared as usize);
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            return Err(DavError::TooLarge { limit });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Reply {
        status,
        url,
        headers,
        body,
    })
}

/// The error for an unsuccessful status, or nothing for 2xx.
pub(crate) fn check(reply: &Reply) -> Result<(), DavError> {
    match reply.status {
        status if status.is_success() => Ok(()),
        StatusCode::UNAUTHORIZED => Err(DavError::AuthRefused),
        StatusCode::NOT_FOUND | StatusCode::GONE => Err(DavError::NotFound),
        StatusCode::PRECONDITION_FAILED => Err(DavError::PreconditionFailed),
        StatusCode::FORBIDDEN | StatusCode::CONFLICT => match uid_conflict(reply) {
            Some(existing) => Err(DavError::UidConflict { existing }),
            None => Err(DavError::Status(reply.status.as_u16())),
        },
        status => Err(DavError::Status(status.as_u16())),
    }
}

/// Reads the `no-uid-conflict` precondition (RFC 4791 section 5.3.2.1, RFC
/// 6352 section 6.3.2.1) from a refused write: `Some` when the body names
/// it, holding the resource that already has the UID when the server says
/// which (the `DAV:href` inside the condition).
fn uid_conflict(reply: &Reply) -> Option<Option<Url>> {
    let body = std::str::from_utf8(&reply.body).ok()?;
    let href = [Ns::CalDav, Ns::CardDav]
        .into_iter()
        .find_map(|ns| error_href(body, ns, "no-uid-conflict"))?;
    Some(href.and_then(|href| href::resolve(&reply.url, &href).ok()))
}

/// The `ETag` header of a reply, if any.
pub(crate) fn etag_header(reply: &Reply) -> Option<String> {
    reply
        .headers
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}
