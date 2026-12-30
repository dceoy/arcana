//! One-shot HTTP/1.1 exchanges: a fresh connection, one transmission, no redirects, proxies,
//! retries or reuse. Shared by downstream deliveries and the Queue API.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::target::Target;

/// Bounds the read buffer that holds each response head, interim responses included. The check runs
/// between reads, so a head may exceed it by the size of the last read, which it also bounds.
pub const MAX_RESPONSE_HEAD_BYTES: usize = 65_536;

/// The transport failed; whether the request may have been transmitted is tracked by the caller.
#[derive(Debug)]
pub struct TransportError;

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

struct Connection(JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A final response head. Dropping it closes the connection without reading the body.
pub struct Exchange {
    pub status: u16,
    pub headers: HeaderMap,
    body: Incoming,
    _connection: Connection,
}

pub struct HttpClient(TlsConnector);

impl HttpClient {
    pub fn new(roots: RootCertStore) -> Result<Self, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| "TLS configuration is invalid")?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self(TlsConnector::from(Arc::new(config))))
    }

    /// Sends one request. `sent` becomes true once any request byte may have been transmitted.
    pub async fn send(
        &self,
        target: &Target,
        request: Request<Full<Bytes>>,
        sent: &AtomicBool,
    ) -> Result<Exchange, TransportError> {
        let tcp = TcpStream::connect((target.host.as_str(), target.port))
            .await
            .map_err(|_| TransportError)?;
        let _ = tcp.set_nodelay(true);
        let stream: Box<dyn Stream> = if target.https {
            let tls = self.0.connect(target.server_name.clone(), tcp);
            Box::new(tls.await.map_err(|_| TransportError)?)
        } else {
            Box::new(tcp)
        };
        let (mut sender, connection) = http1::Builder::new()
            .max_buf_size(MAX_RESPONSE_HEAD_BYTES)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| TransportError)?;
        let connection = Connection(tokio::spawn(async move {
            let _ = connection.await;
        }));
        sent.store(true, Ordering::Relaxed);
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| TransportError)?;
        let (head, body) = response.into_parts();
        Ok(Exchange {
            status: head.status.as_u16(),
            headers: head.headers,
            body,
            _connection: connection,
        })
    }
}

impl Exchange {
    /// Reads the complete body, or returns `None` once it exceeds `cap`.
    pub async fn read_body(mut self, cap: usize) -> Result<Option<Vec<u8>>, TransportError> {
        let mut body = Vec::new();
        while let Some(frame) = self.body.frame().await {
            if let Ok(data) = frame.map_err(|_| TransportError)?.into_data() {
                if body.len() + data.len() > cap {
                    return Ok(None);
                }
                body.extend_from_slice(&data);
            }
        }
        Ok(Some(body))
    }

    /// The seconds requested by exactly one valid `Retry-After` line.
    pub fn retry_after(&self) -> Option<u64> {
        let mut values = self.headers.get_all(http::header::RETRY_AFTER).iter();
        let value = values.next()?.to_str().ok()?;
        if values.next().is_some() {
            return None;
        }
        arcana_core::retry::retry_after(value, crate::observe::now_ms())
    }
}
