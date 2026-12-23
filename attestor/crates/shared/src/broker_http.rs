//! [`crate::broker::BrokerApi`] and [`crate::broker::ProviderDirectory`] over
//! HTTPS, each peer pinned to the TLS key its tapp node attests.

use crate::broker::AccountWay;
use crate::identity::AttestorDiscovery;
use crate::Config;
use std::sync::Arc;

/// The broker of `cfg.sandbox_broker` and the providers it places orders with.
/// Asks nobody yet: a broker that is down keeps neither api nor worker from
/// starting. Without `attestor` (MOCK_TEE) peers are taken at their word over
/// their plain URLs.
pub fn connect(
    cfg: &Config,
    _app_private_key: [u8; 32],
    _attestor: Option<Arc<AttestorDiscovery>>,
) -> anyhow::Result<Option<AccountWay>> {
    anyhow::ensure!(
        cfg.sandbox_broker.is_none(),
        "this build has no sandbox broker client"
    );
    Ok(None)
}

#[cfg(test)]
pub(crate) mod standin {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Clone, Debug)]
    pub(crate) struct Recorded {
        pub method: String,
        pub path: String,
        pub headers: HashMap<String, String>,
        pub body: Vec<u8>,
    }

    #[derive(Clone)]
    pub(crate) enum Reaction {
        Answer { status: u16, body: Vec<u8> },
        Hang,
        Cut,
        Close,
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
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let header_end = loop {
                    if let Some(pos) = find_header_end(&buf) {
                        break pos;
                    }
                    match socket.read(&mut chunk).await {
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
                    match socket.read(&mut chunk).await {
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
                match handler(&recorded) {
                    Reaction::Answer { status, body } => {
                        let head = format!(
                            "HTTP/1.1 {status} answer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = socket.write_all(head.as_bytes()).await;
                        let _ = socket.write_all(&body).await;
                    }
                    Reaction::Cut => {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 200 answer\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort",
                            )
                            .await;
                    }
                    Reaction::Hang => {
                        std::future::pending::<()>().await;
                    }
                    Reaction::Close => {
                        let _ = socket.shutdown().await;
                    }
                }
            });
        }
    }

    fn find_header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
    }
}
