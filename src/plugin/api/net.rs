//! The one module that contacts an API: HTTPS GET and nothing else
//! (docs/design/v1.25.0/external-api-stage2.md §4). Everything a library
//! would take from its defaults or from the environment is fixed here.
//! (With the cargo feature `api-emulator-write`, `write.rs` also sends, to an
//! AWS Emulator on this machine only.)
//!
//! No type of this module has a method, a body or a URL of its own choice:
//! [`Get`] is all that can be asked for.
//!
//! There are two kinds of client. [`Client::new`] reaches public addresses
//! over HTTPS with a bearer token. [`Client::emulator`] reaches one literal
//! loopback address with an AWS signature; nothing here can send such a
//! signature anywhere else.

use super::sigv4;
use std::fmt;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use ureq::config::Config;
use ureq::http::{HeaderName, HeaderValue, Uri};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use zeroize::Zeroizing;

pub(crate) const MAX_BODY_BYTES: u64 = 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;
const CONNECT_LIMIT: Duration = Duration::from_secs(10);

/// One request: GET `https://<host><path>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Get {
    pub host: String,
    /// Path and query, percent-encoded.
    pub path: String,
    /// Literal headers of the catalog; never the credential.
    pub headers: Vec<(String, String)>,
    /// The service name of an AWS signature.
    pub service: Option<String>,
    pub timeout: Duration,
}

/// An AWS Emulator on this machine: `http://127.0.0.1:9297` or `https://…`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Endpoint {
    tls: bool,
    addr: SocketAddrV4,
}

impl Endpoint {
    /// Only a literal IPv4 loopback address with a port: no name, so nothing
    /// is resolved, and no path.
    pub fn parse(s: &str) -> Result<Endpoint, String> {
        let (tls, rest) = match (s.strip_prefix("https://"), s.strip_prefix("http://")) {
            (Some(r), _) => (true, r),
            (_, Some(r)) => (false, r),
            _ => (false, ""),
        };
        match rest.parse::<SocketAddrV4>() {
            Ok(addr) if addr.ip().is_loopback() && addr.port() != 0 => Ok(Endpoint { tls, addr }),
            _ => Err("only http:// or https:// with a loopback address and a port, such as https://127.0.0.1:9297; this Sinter never contacts AWS itself".into()),
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.tls { "https" } else { "http" };
        write!(f, "{}://{}", scheme, self.addr)
    }
}

pub(crate) struct Reply {
    pub status: u16,
    pub retry_after: Option<String>,
    pub body: Vec<u8>,
}

/// Why there is no answer. No text comes from the other side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NetError {
    /// Stopped by a rule of this module.
    Refused(String),
    /// Nothing was sent, because there was no connection.
    Connect(String),
    /// TLS did not accept the server.
    Tls(String),
    /// The request may have been received; no complete answer.
    Lost(String),
    /// The answer breaks a limit or is not HTTP.
    Answer(String),
}

impl NetError {
    pub fn text(&self) -> &str {
        match self {
            NetError::Refused(m)
            | NetError::Connect(m)
            | NetError::Tls(m)
            | NetError::Lost(m)
            | NetError::Answer(m) => m,
        }
    }
}

/// Whether an address belongs to the public Internet. Everything else
/// (loopback, private, link-local with the metadata services, shared,
/// documentation, multicast, and the forms of IPv6 that carry an IPv4
/// address) is refused.
pub(crate) fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..32).contains(&b))
                || (a == 192 && b == 168)
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // Only 2000::/3 is global unicast; the exceptions inside it are
            // 2001::/23, 2001:db8::/32, 2002::/16 and 3fff::/20.
            s[0] & 0xe000 == 0x2000
                && !(s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0xdb8))
                && s[0] != 0x2002
                && !(s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}

/// The address policy refused a resolved address.
#[derive(Debug)]
struct NotPublic;

impl fmt::Display for NotPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a public address")
    }
}
impl std::error::Error for NotPublic {}

/// Resolves the name once and admits the answer only when every address is
/// public. `ureq` connects to exactly these addresses.
#[derive(Debug, Default)]
struct PublicOnly {
    system: DefaultResolver,
    /// The one address of an emulator client, in place of every other.
    local: Option<Endpoint>,
    /// Unit tests of this crate only: no build of the library or the program
    /// has this field, so nothing can switch the policy off there.
    #[cfg(test)]
    test: Option<TestNet>,
}

/// The answer of DNS a test wants, and the loopback server that stands for
/// the accepted address. The policy judges `dns`, not the server.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct TestNet {
    pub dns: Vec<IpAddr>,
    pub server: SocketAddr,
}

impl PublicOnly {
    fn look_up(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        #[cfg(test)]
        if let Some(t) = &self.test {
            let mut out = self.empty();
            t.dns.iter().for_each(|ip| out.push((*ip, 443).into()));
            return Ok(out);
        }
        self.system
            .resolve(uri, config, timeout)
            .map_err(|e| match e {
                ureq::Error::Io(_) => ureq::Error::HostNotFound,
                e => e,
            })
    }
}

impl Resolver for PublicOnly {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        if let Some(e) = self.local {
            // `ureq` connects to exactly this address; no name is looked up.
            let own = uri.host() == Some(e.addr.ip().to_string().as_str())
                && uri.port_u16() == Some(e.addr.port());
            if !own || !e.addr.ip().is_loopback() {
                return Err(ureq::Error::Other(Box::new(NotPublic)));
            }
            let mut out = self.empty();
            out.push(e.addr.into());
            return Ok(out);
        }
        let found = self.look_up(uri, config, timeout)?;
        let all_public = |a: &SocketAddr| public(a.ip()) && a.port() == 443;
        if found.is_empty() || !found.iter().all(all_public) {
            return Err(ureq::Error::Other(Box::new(NotPublic)));
        }
        #[cfg(test)]
        if let Some(t) = &self.test {
            let mut out = self.empty();
            out.push(t.server);
            return Ok(out);
        }
        Ok(found)
    }
}

/// Read the certificates of a company CA file (PEM). They replace the
/// built-in roots.
pub(crate) fn ca_certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let mut store = rustls::RootCertStore::empty();
    let mut out = Vec::new();
    for c in CertificateDer::pem_slice_iter(pem) {
        let c = c.map_err(|_| "it is not valid PEM".to_string())?;
        out.push(c.as_ref().to_vec());
        store
            .add(c)
            .map_err(|_| "a certificate in it cannot be used as a CA".to_string())?;
    }
    if out.is_empty() {
        return Err("it has no certificate (PEM, BEGIN CERTIFICATE)".into());
    }
    Ok(out)
}

/// The connection rules of every client. `resolver` decides where it goes.
fn agent(ca: Option<&[Vec<u8>]>, resolver: PublicOnly) -> ureq::Agent {
    let roots = match ca {
        None => RootCerts::WebPki,
        Some(list) => {
            let certs: Vec<Certificate<'static>> = list
                .iter()
                .map(|der| Certificate::from_der(der).to_owned())
                .collect();
            RootCerts::new_with_certs(&certs)
        }
    };
    // rustls marks `ring` as deprecated only because it has no
    // post-quantum key exchange; the other provider (aws-lc-rs) is not
    // approved for this tree (v1.25.0 B-1).
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    // The default of ureq admits TLS 1.2 and 1.3, all that rustls has.
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .build();
    let local = resolver.local;
    let config = ureq::Agent::config_builder()
        .https_only(local.is_none_or(|e| e.tls))
        .proxy(None)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .tls_config(tls)
        .user_agent("sinter")
        .accept("")
        .accept_encoding("identity")
        .max_response_header_size(MAX_HEADER_BYTES)
        .max_idle_connections(0)
        .max_idle_connections_per_host(0)
        .timeout_resolve(Some(CONNECT_LIMIT))
        .timeout_connect(Some(CONNECT_LIMIT))
        .build();
    ureq::Agent::with_parts(config, DefaultConnector::new(), resolver)
}

/// An agent that reaches this loopback address and nothing else.
#[cfg(feature = "api-emulator-write")]
pub(super) fn local_agent(ca: Option<&[Vec<u8>]>, at: Endpoint) -> ureq::Agent {
    let resolver = PublicOnly {
        local: Some(at),
        ..PublicOnly::default()
    };
    agent(ca, resolver)
}

pub(crate) struct Client {
    agent: ureq::Agent,
    local: Option<Endpoint>,
}

impl Client {
    /// `ca`: DER certificates that replace the built-in roots.
    pub fn new(ca: Option<&[Vec<u8>]>) -> Client {
        Client::with(ca, PublicOnly::default())
    }

    /// A client that reaches this endpoint and nothing else.
    pub fn emulator(ca: Option<&[Vec<u8>]>, at: Endpoint) -> Client {
        let resolver = PublicOnly {
            local: Some(at),
            ..PublicOnly::default()
        };
        Client::with(ca, resolver)
    }

    #[cfg(test)]
    pub fn for_test(ca: Option<&[Vec<u8>]>, net: TestNet) -> Client {
        let resolver = PublicOnly {
            test: Some(net),
            ..PublicOnly::default()
        };
        Client::with(ca, resolver)
    }

    fn with(ca: Option<&[Vec<u8>]>, resolver: PublicOnly) -> Client {
        let local = resolver.local;
        Client {
            agent: agent(ca, resolver),
            local,
        }
    }

    /// Send one GET with the bearer token. No retry, no redirect.
    pub fn get(&self, r: &Get, token: &Zeroizing<String>) -> Result<Reply, NetError> {
        let uri: Uri = format!("https://{}{}", r.host, r.path)
            .parse()
            .map_err(|_| bad("host or path"))?;
        if self.local.is_some() || uri.host() != Some(r.host.as_str()) || uri.port().is_some() {
            return Err(bad("host"));
        }
        let bearer = Zeroizing::new(format!("Bearer {}", token.as_str()));
        self.ask(uri, r, &[("authorization", &bearer)])
    }

    /// Send one GET with an AWS signature to the emulator. The host of `r`
    /// is only a header and a part of the signature.
    pub fn get_signed(
        &self,
        r: &Get,
        keys: &sigv4::Keys,
        region: &str,
        secs: u64,
    ) -> Result<Reply, NetError> {
        let (Some(at), Some(service)) = (self.local, r.service.as_deref()) else {
            return Err(bad("an AWS signature is only for an emulator"));
        };
        let uri: Uri = format!("{}{}", at, r.path)
            .parse()
            .map_err(|_| bad("path"))?;
        let signed = sigv4::sign(
            keys,
            &sigv4::Request {
                method: "GET",
                body: b"",
                region,
                service,
                host: &r.host,
                path: &r.path,
                headers: &r.headers,
                secs,
            },
        );
        let mut more = vec![("host", r.host.as_str())];
        more.extend(signed.iter().map(|(k, v)| (*k, v.as_str())));
        self.ask(uri, r, &more)
    }

    fn ask(&self, uri: Uri, r: &Get, more: &[(&str, &str)]) -> Result<Reply, NetError> {
        let req = self
            .agent
            .get(uri)
            .config()
            .timeout_global(Some(r.timeout))
            .build();
        read(with_headers(req, &r.headers, more)?.call().map_err(error)?)
    }
}

/// `headers` of the catalog and `more` of Sinter itself.
pub(super) fn with_headers<B>(
    mut req: ureq::RequestBuilder<B>,
    headers: &[(String, String)],
    more: &[(&str, &str)],
) -> Result<ureq::RequestBuilder<B>, NetError> {
    for (k, v) in headers {
        let name = HeaderName::try_from(k.as_str()).map_err(|_| bad("header"))?;
        let value = HeaderValue::from_str(v).map_err(|_| bad("header"))?;
        req = req.header(name, value);
    }
    for (k, v) in more {
        let mut value = HeaderValue::from_str(v).map_err(|_| bad("credential"))?;
        value.set_sensitive(*k == "authorization");
        req = req.header(*k, value);
    }
    Ok(req.header("connection", "close"))
}

/// The answer within the limits.
pub(super) fn read(mut res: ureq::http::Response<ureq::Body>) -> Result<Reply, NetError> {
    if res.headers().len() > MAX_HEADERS {
        return Err(NetError::Answer("the answer has too many headers".into()));
    }
    let header = |n: &str| res.headers().get(n).map(|v| v.to_str().unwrap_or("?"));
    if header("content-encoding").is_some_and(|e| !e.eq_ignore_ascii_case("identity")) {
        return Err(NetError::Answer("the answer is compressed".into()));
    }
    let retry_after = header("retry-after").map(str::to_string);
    let status = res.status().as_u16();
    let body = res
        .body_mut()
        .with_config()
        .limit(MAX_BODY_BYTES)
        .read_to_vec()
        .map_err(error)?;
    Ok(Reply {
        status,
        retry_after,
        body,
    })
}

pub(super) fn bad(what: &str) -> NetError {
    NetError::Refused(format!("the request is not valid: {}", what))
}

/// A fixed text for every error of the library. Its own texts may quote the
/// answer or the request.
pub(super) fn error(e: ureq::Error) -> NetError {
    use std::io::ErrorKind as K;
    use ureq::Timeout as T;
    let connect = |m: &str| NetError::Connect(m.into());
    match e {
        ureq::Error::Other(e) if e.is::<NotPublic>() => NetError::Refused(
            "the host name leads to an address that is not public (loopback, private, link-local or reserved)".into(),
        ),
        ureq::Error::HostNotFound => connect("the host name cannot be resolved"),
        ureq::Error::ConnectionFailed => connect("no connection"),
        ureq::Error::Timeout(T::Resolve | T::Connect) => {
            connect("no connection within the time limit")
        }
        ureq::Error::Timeout(_) => {
            NetError::Lost("no complete answer within the time limit".into())
        }
        ureq::Error::Rustls(e) => tls(&e),
        ureq::Error::Tls(_) => NetError::Tls("TLS failed".into()),
        ureq::Error::Io(e) => match e.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>()) {
            Some(t) => tls(t),
            None => match e.kind() {
                K::ConnectionRefused => connect("the connection was refused"),
                K::HostUnreachable | K::NetworkUnreachable | K::NetworkDown | K::AddrNotAvailable => {
                    connect("the network cannot reach the host")
                }
                _ => NetError::Lost("the connection broke before the answer was complete".into()),
            },
        },
        ureq::Error::LargeResponseHeader(..) | ureq::Error::BodyExceedsLimit(_) => {
            NetError::Answer("the answer is larger than the limit".into())
        }
        _ => NetError::Answer("the answer is not valid HTTP".into()),
    }
}

fn tls(e: &rustls::Error) -> NetError {
    use rustls::CertificateError as C;
    use rustls::Error as E;
    let why = match e {
        E::InvalidCertificate(c) => match c {
            C::Expired | C::ExpiredContext { .. } => "the certificate has expired",
            C::NotValidYet | C::NotValidYetContext { .. } => "the certificate is not valid yet",
            C::NotValidForName | C::NotValidForNameContext { .. } => {
                "the certificate is for another name"
            }
            C::UnknownIssuer => "the certificate is not from a trusted CA",
            _ => "the certificate is not valid",
        },
        E::PeerIncompatible(_) | E::AlertReceived(_) => {
            "no common TLS version or method (1.2 or later is needed)"
        }
        _ => "the TLS handshake failed",
    };
    NetError::Tls(format!("TLS: {}", why))
}
