use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Debug)]
pub(crate) struct Recorded {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub(crate) enum Reaction {
    Answer {
        status: u16,
        body: Vec<u8>,
    },
    Redirect {
        to: String,
    },
    /// 200 with this body after this time.
    Late {
        after: std::time::Duration,
        body: Vec<u8>,
    },
    /// This status and body after this time.
    LateStatus {
        after: std::time::Duration,
        status: u16,
        body: Vec<u8>,
    },
    Hang,
    Cut,
}

pub(crate) type Handler = Arc<dyn Fn(&Recorded) -> Reaction + Send + Sync>;

pub(crate) struct Standin {
    pub url: String,
    pub addr: std::net::SocketAddr,
    pub requests: Arc<Mutex<Vec<Recorded>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Standin {
    pub(crate) async fn start(handler: Handler) -> Standin {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::serve(listener, handler)
    }

    pub(crate) async fn start_at(handler: Handler, addr: std::net::SocketAddr) -> Standin {
        let listener = loop {
            match TcpListener::bind(addr).await {
                Ok(listener) => break listener,
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                Err(error) => panic!("{error}"),
            }
        };
        Self::serve(listener, handler)
    }

    pub(crate) async fn start_tls(
        handler: Handler,
        certificate: &'static str,
        key: &'static str,
    ) -> Standin {
        Self::start_tls_at(handler, "127.0.0.1:0", certificate, key).await
    }

    pub(crate) async fn start_tls_at(
        handler: Handler,
        addr: &str,
        certificate: &'static str,
        key: &'static str,
    ) -> Standin {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(certificate.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring supports the TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = loop {
            match TcpListener::bind(addr).await {
                Ok(listener) => break listener,
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                Err(error) => panic!("{error}"),
            }
        };
        Self::serve_tls(listener, acceptor, handler)
    }

    fn serve(listener: TcpListener, handler: Handler) -> Standin {
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(serve_forever(listener, handler, requests.clone()));
        Standin {
            url: format!("http://{addr}"),
            addr,
            requests,
            task,
        }
    }

    fn serve_tls(listener: TcpListener, acceptor: TlsAcceptor, handler: Handler) -> Standin {
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(serve_tls_forever(
            listener,
            acceptor,
            handler,
            requests.clone(),
        ));
        Standin {
            url: format!("https://{addr}"),
            addr,
            requests,
            task,
        }
    }

    pub(crate) fn stop(&self) {
        self.task.abort();
    }

    pub(crate) fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

async fn serve_forever(
    listener: TcpListener,
    handler: Handler,
    requests: Arc<Mutex<Vec<Recorded>>>,
) {
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let handler = handler.clone();
        let requests = requests.clone();
        tokio::spawn(async move {
            let mut socket = socket;
            serve_connection(&mut socket, handler, requests).await;
        });
    }
}

async fn serve_tls_forever(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    handler: Handler,
    requests: Arc<Mutex<Vec<Recorded>>>,
) {
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let acceptor = acceptor.clone();
        let handler = handler.clone();
        let requests = requests.clone();
        tokio::spawn(async move {
            if let Ok(mut tls) = acceptor.accept(socket).await {
                serve_connection(&mut tls, handler, requests).await;
            }
        });
    }
}

async fn serve_connection<S>(stream: &mut S, handler: Handler, requests: Arc<Mutex<Vec<Recorded>>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() > 1024 * 1024 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_string();
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    let recorded = Recorded {
        method,
        path,
        headers,
        body,
    };
    requests.lock().unwrap().push(recorded.clone());
    let reaction = match handler(&recorded) {
        Reaction::Late { after, body } => {
            tokio::time::sleep(after).await;
            Reaction::Answer { status: 200, body }
        }
        Reaction::LateStatus {
            after,
            status,
            body,
        } => {
            tokio::time::sleep(after).await;
            Reaction::Answer { status, body }
        }
        now => now,
    };
    match reaction {
        Reaction::Answer { status, body } => {
            let head = format!(
                "HTTP/1.1 {status} answer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
        Reaction::Cut => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 answer\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort",
                )
                .await;
        }
        Reaction::Redirect { to } => {
            let head = format!(
                "HTTP/1.1 302 found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(head.as_bytes()).await;
        }
        Reaction::Hang | Reaction::LateStatus { .. } | Reaction::Late { .. } => {
            std::future::pending::<()>().await;
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}
