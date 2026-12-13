use std::{fmt::Display, net::IpAddr};

use crate::connector::connection_pool::{AuthenticatedHttpChannel, ConnectionId};

pub const ENCRYPTION_BOUNDARY: &str = "Encrypted Boundary";

#[derive(Debug, Clone)]
pub enum ServerAddress {
    Ip(IpAddr),
    Domain(String),
}

impl ServerAddress {
    pub fn parse(value: &str) -> Result<Self, crate::PwshCoreError> {
        value.parse::<IpAddr>().map_or_else(
            |_| {
                if value.trim().is_empty() {
                    Err(crate::PwshCoreError::InvalidServerAddress(
                        "server address cannot be empty",
                    ))
                } else {
                    Ok(Self::Domain(value.to_string()))
                }
            },
            |ip| Ok(Self::Ip(ip)),
        )
    }
}

impl Display for ServerAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Domain(domain) => write!(f, "{domain}"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
}

#[derive(Debug, Clone)]
pub enum HttpBody {
    Xml(String),
    Encrypted(Vec<u8>),
    /// Chunked (>16 KiB) SSPI-sealed payload sent with `multipart/x-multi-encrypted`.
    MultiEncrypted(Vec<u8>),
    Text(String),
    None,
}

impl HttpBody {
    pub fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted(_) | Self::MultiEncrypted(_))
    }

    pub fn as_encrypted_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Encrypted(bytes) | Self::MultiEncrypted(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// Returns `true` when an HTTP `Content-Type` header indicates a WinRM
    /// SSPI-sealed payload (`multipart/encrypted` or `multipart/x-multi-encrypted`).
    pub fn is_encrypted_content_type(content_type: &str) -> bool {
        let lower = content_type.to_ascii_lowercase();
        lower.contains("multipart/encrypted") || lower.contains("multipart/x-multi-encrypted")
    }

    /// Extract the `boundary` parameter from a response's `Content-Type` header,
    /// stripping optional surrounding quotes.
    pub fn extract_multipart_boundary(headers: &[(String, String)]) -> Option<String> {
        let ct = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())?;

        for param in ct.split(';').skip(1) {
            let trimmed = param.trim();
            if let Some((key, val)) = trimmed.split_once('=')
                && key.trim().eq_ignore_ascii_case("boundary")
            {
                let unquoted = val.trim().trim_matches('"').trim();
                if !unquoted.is_empty() {
                    return Some(unquoted.to_owned());
                }
            }
        }
        None
    }

    pub(crate) fn empty() -> Self {
        Self::None
    }
}

impl HttpBody {
    pub fn content_type(&self) -> &'static str {
        match self {
            Self::Xml(_) => "application/soap+xml; charset=utf-8",
            Self::Encrypted(_) => {
                r#"multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary""#
            }
            Self::MultiEncrypted(_) => {
                r#"multipart/x-multi-encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary""#
            }
            Self::Text(_) | Self::None => "text/plain; charset=utf-8",
        }
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Xml(content) | Self::Text(content) => content.is_empty(),
            Self::Encrypted(content) | Self::MultiEncrypted(content) => content.is_empty(),
            Self::None => true,
        }
    }

    /// Returns the length of the body content in bytes
    pub fn len(&self) -> usize {
        match self {
            Self::Xml(content) | Self::Text(content) => content.len(),
            Self::Encrypted(content) | Self::MultiEncrypted(content) => content.len(),
            Self::None => 0,
        }
    }

    /// Returns the body content as a string reference
    pub fn as_str(&self) -> Result<&str, crate::PwshCoreError> {
        match self {
            Self::Xml(content) | Self::Text(content) => Ok(content),
            Self::Encrypted(_) | Self::MultiEncrypted(_) => {
                Err(crate::PwshCoreError::InternalError(
                    "Cannot convert binary encrypted content to &str".to_owned(),
                ))
            }
            Self::None => Ok(""),
        }
    }
}

#[derive(Debug)]
pub struct HttpRequestAction {
    pub connection_id: ConnectionId,
    pub request: HttpRequest,
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<HttpBody>,
    pub cookie: Option<String>,
}

impl HttpRequest {
    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers.extend(headers);
        self
    }
}

pub trait Body {
    fn body_type() -> &'static str;
    fn inner(&self) -> &str;
}

#[derive(Debug)]
pub struct Xml {
    inner: String,
}

impl Xml {
    pub fn new(content: String) -> Self {
        Self { inner: content }
    }
}

impl Body for Xml {
    fn body_type() -> &'static str {
        "application/soap+xml; charset=utf-8"
    }

    fn inner(&self) -> &str {
        &self.inner
    }
}

#[derive(Debug)]
pub struct Encrypted {
    inner: String,
}

impl Encrypted {
    pub fn new(content: String) -> Self {
        Self { inner: content }
    }
}

impl Body for Encrypted {
    fn body_type() -> &'static str {
        r#"multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary""#
    }

    fn inner(&self) -> &str {
        &self.inner
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub body: HttpBody,
    /// DER-encoded leaf TLS certificate of the server, when the response came
    /// over HTTPS and the transport could surface it. Used to compute the
    /// `tls-server-end-point` channel binding (EPA) for SSPI auth. `None` for
    /// plain HTTP or transports that do not expose the peer certificate.
    pub peer_cert_der: Option<Vec<u8>>,
}

/// A targeted HTTP response that includes both the response data and the connection it came from.
/// This struct is opaque and immutable, ensuring type safety for response handling.
#[derive(Debug)]
pub struct HttpResponseTargeted {
    pub(crate) response: HttpResponse,
    pub(crate) connection_id: ConnectionId,
    pub(crate) authenticated: Option<AuthenticatedHttpChannel>,
}

impl HttpResponseTargeted {
    /// Creates a new HttpResponseTargeted from an HttpResponse and ConnectionId.
    /// This is the only way to construct this struct, ensuring controlled creation.
    pub fn new(
        response: HttpResponse,
        connection_id: ConnectionId,
        authentication_cert: Option<AuthenticatedHttpChannel>,
    ) -> Self {
        Self {
            response,
            connection_id,
            authenticated: authentication_cert,
        }
    }

    /// Gets a reference to the HTTP response data
    pub fn response(&self) -> &HttpResponse {
        &self.response
    }

    /// Gets the connection ID this response came from
    pub fn connection_id(&self) -> ConnectionId {
        self.connection_id
    }

    /// Destructures into the contained response and connection ID
    pub fn into_parts(self) -> (HttpResponse, ConnectionId) {
        (self.response, self.connection_id)
    }
}

#[derive(Debug)]
pub struct HttpBuilder {
    pub(crate) server: ServerAddress,
    pub(crate) port: u16,
    pub(crate) scheme: crate::connector::Scheme,
    // pub(crate) authentication: crate::connector::Authentication,
    pub(crate) cookie: Option<String>,
    pub(crate) headers: Vec<(String, String)>,
}

impl HttpBuilder {
    pub fn new(server: ServerAddress, port: u16, scheme: crate::connector::Scheme) -> Self {
        Self {
            server,
            port,
            scheme,
            headers: vec![],
            cookie: None,
        }
    }

    pub fn with_cookie(&mut self, cookie: String) {
        self.cookie = Some(cookie);
    }

    pub fn with_auth_header(&mut self, header: String) -> &mut Self {
        self.headers.push(("Authorization".to_string(), header));
        self
    }

    fn build_url(&self) -> String {
        let scheme_str = match self.scheme {
            crate::connector::Scheme::Http => "http",
            crate::connector::Scheme::Https => "https",
        };

        let server_str = match &self.server {
            ServerAddress::Ip(ip) => ip.to_string(),
            ServerAddress::Domain(domain) => domain.clone(),
        };

        format!(
            "{}://{}:{}{}?PSVersion=7.4.11",
            scheme_str, server_str, self.port, "/wsman"
        )
    }

    fn build_host_header(&self) -> String {
        match &self.server {
            ServerAddress::Ip(ip) => format!("{}:{}", ip, self.port),
            ServerAddress::Domain(domain) => format!("{}:{}", domain, self.port),
        }
    }

    fn build_headers(&mut self, body: Option<&HttpBody>) -> Vec<(String, String)> {
        let mut headers = vec![("Host".to_string(), self.build_host_header())];

        if let Some(body_content) = body {
            headers.push((
                "Content-Type".to_string(),
                body_content.content_type().to_string(),
            ));
            headers.push(("Content-Length".to_string(), body_content.len().to_string()));
        }

        if let Some(cookie) = &self.cookie {
            headers.push(("Cookie".to_string(), cookie.clone()));
        }

        headers.append(&mut self.headers);

        headers
    }

    pub fn post(&mut self, body: HttpBody) -> HttpRequest {
        HttpRequest {
            method: Method::Post,
            url: self.build_url(),
            headers: self.build_headers(Some(&body)),
            body: Some(body),
            cookie: self.cookie.clone(),
        }
    }
}
