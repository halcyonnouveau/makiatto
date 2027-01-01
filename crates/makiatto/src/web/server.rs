//! Connection handling shared by the HTTP and HTTPS servers.
//!
//! `axum::serve` offers no way to time out a connection, so a client that
//! connects and never sends anything holds a file descriptor forever. Enough of
//! those exhaust the process limit and stop the node from accepting anyone.

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use axum::Router;
use futures::pin_mut;
use hyper::body::{Body, Buf, Bytes, Frame, Incoming, SizeHint};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tracing::{debug, error, warn};

/// How long to wait before accepting again after an error such as running out of
/// file descriptors. These don't clear instantly, and retrying in a tight loop
/// logs fast enough to fill the disk.
const RETRY_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectionTimeouts {
    /// Time allowed to complete the TLS handshake
    handshake: Duration,

    /// Time allowed to receive a full set of HTTP/1 request headers, which also
    /// limits how long a keep-alive connection can wait between requests
    header_read: Duration,

    /// Time allowed without a new request, response or download progress
    idle: Duration,
}

impl ConnectionTimeouts {
    pub(crate) fn new(request_timeout: Duration) -> Self {
        Self {
            handshake: Duration::from_secs(10),
            header_read: Duration::from_secs(30),
            // a connection is silent while its request is being handled, so this
            // has to outlast the slowest request we allow
            idle: request_timeout.saturating_add(Duration::from_secs(15)),
        }
    }
}

/// A certificate change can restart the listeners whilst the process is still
/// out of descriptors. Retry just those failures, as we do for accept.
pub(crate) async fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    loop {
        match TcpListener::bind(addr).await {
            // ENFILE and EMFILE on Linux
            Err(e) if matches!(e.raw_os_error(), Some(23 | 24)) => {
                error!("Failed to bind listener on {addr}: {e}");
                sleep(RETRY_DELAY).await;
            }
            result => return result,
        }
    }
}

/// Accept connections until dropped, serving TLS if given an acceptor.
///
/// Open connections are asked to finish their current request and close when this
/// future is dropped.
pub(crate) async fn serve(
    listener: TcpListener,
    app: Router,
    tls_acceptor: Option<TlsAcceptor>,
    timeouts: ConnectionTimeouts,
) {
    let shutdown = CancellationToken::new();
    let _shutdown_guard = shutdown.clone().drop_guard();

    loop {
        let (stream, addr) = accept(&listener).await;
        let app = app.clone();
        let tls_acceptor = tls_acceptor.clone();
        let shutdown = shutdown.clone();

        tokio::spawn(async move {
            let Some(tls_acceptor) = tls_acceptor else {
                serve_connection(stream, addr, app, timeouts, shutdown).await;
                return;
            };

            let handshake = tokio::select! {
                () = shutdown.cancelled() => return,
                result = timeout(timeouts.handshake, tls_acceptor.accept(stream)) => result,
            };
            match handshake {
                Ok(Ok(stream)) => serve_connection(stream, addr, app, timeouts, shutdown).await,
                Ok(Err(e)) => debug!("TLS handshake with {addr} failed: {e}"),
                Err(_) => debug!("TLS handshake with {addr} timed out"),
            }
        });
    }
}

async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(connection) => return connection,
            Err(e) if is_connection_error(&e) => {}
            Err(e) => {
                error!("Failed to accept connection: {e}");
                sleep(RETRY_DELAY).await;
            }
        }
    }
}

/// Whether an accept error only concerns the connection being accepted, meaning
/// the next one can be accepted straight away.
fn is_connection_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

async fn serve_connection<S>(
    stream: S,
    addr: SocketAddr,
    app: Router,
    timeouts: ConnectionTimeouts,
    shutdown: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Neither protocol detection nor HTTP/2 is covered by Hyper's HTTP/1
    // header timer. Start the first deadline before polling the connection.
    let progress = Progress(Arc::new(Mutex::new(None)));
    let watchdog = progress.clone();
    let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
        let progress = progress.clone();
        progress.record();
        let response = app.clone().oneshot(request);
        async move {
            let response = response.await?;
            progress.record();
            Ok::<_, std::convert::Infallible>(response.map(|body| TrackedBody { body, progress }))
        }
    });

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(timeouts.header_read);

    let connection = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
    pin_mut!(connection);

    let serve = async {
        tokio::select! {
            result = connection.as_mut() => result,
            () = shutdown.cancelled() => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
        }
    };
    tokio::select! {
        () = watchdog.expired(timeouts) => debug!("Connection from {addr} timed out"),
        result = serve => match result {
            Ok(()) => {}
            Err(e) if e.downcast_ref::<hyper::Error>().is_some_and(hyper::Error::is_timeout) =>
                debug!("Connection from {addr} timed out"),
            Err(e) => warn!("Error serving connection from {addr}: {e}"),
        }
    }
}

/// HTTP/2 control frames and incomplete requests must not extend the deadline.
/// Check independently of socket polls, even whilst draining after shutdown.
#[derive(Clone)]
struct Progress(Arc<Mutex<Option<Instant>>>);

impl Progress {
    fn record(&self) {
        *self.0.lock().unwrap() = Some(Instant::now());
    }

    async fn expired(&self, timeouts: ConnectionTimeouts) {
        sleep(timeouts.header_read.min(timeouts.idle)).await;
        loop {
            let Some(last) = *self.0.lock().unwrap() else {
                return;
            };
            let remaining = timeouts.idle.saturating_sub(last.elapsed());
            if remaining.is_zero() {
                return;
            }
            sleep(remaining).await;
        }
    }
}

struct TrackedBody {
    body: axum::body::Body,
    progress: Progress,
}

impl Body for TrackedBody {
    type Data = TrackedData;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let Some(frame) = std::task::ready!(Pin::new(&mut self.body).poll_frame(cx)) else {
            return Poll::Ready(None);
        };
        Poll::Ready(Some(frame.map(|frame| {
            frame.map_data(|data| TrackedData {
                data,
                progress: self.progress.clone(),
            })
        })))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

// Hyper may take many writes (or HTTP/2 window updates) to send a single
// frame. Count bytes as it consumes them, not just when it polls the body.
struct TrackedData {
    data: Bytes,
    progress: Progress,
}

impl Buf for TrackedData {
    fn remaining(&self) -> usize {
        self.data.remaining()
    }

    fn chunk(&self) -> &[u8] {
        self.data.chunk()
    }

    fn advance(&mut self, count: usize) {
        self.data.advance(count);
        if count > 0 {
            self.progress.record();
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::routing::get;
    use rustls::{
        ServerConfig,
        server::{ClientHello, ResolvesServerCert},
        sign::CertifiedKey,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::mpsc,
    };

    use super::*;

    const SHORT: Duration = Duration::from_millis(200);
    const LONG: Duration = Duration::from_secs(60);

    /// Generous upper bound for something that should happen after `SHORT`
    const SOON: Duration = Duration::from_secs(5);

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];

    #[tokio::test]
    async fn bind_reports_address_conflicts_without_retrying() {
        let listener = bind(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let error = timeout(SOON, bind(addr)).await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn shutdown_cancels_pending_handshakes() {
        let acceptor = tls_acceptor();
        let config = acceptor.config().clone();
        let (mut client, shutdown) =
            start(hello(), Some(acceptor), ConnectionTimeouts::new(LONG)).await;
        // Wait for the connection to acquire its own reference to the TLS configuration.
        timeout(SOON, async {
            while Arc::strong_count(&config) <= 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        shutdown.send(()).await.unwrap();
        assert_closed(&mut client).await;
    }

    #[tokio::test]
    async fn bounds_protocol_detection() {
        let timeouts = ConnectionTimeouts {
            header_read: SHORT,
            ..ConnectionTimeouts::new(LONG)
        };
        let (mut client, _shutdown) = start(hello(), None, timeouts).await;
        client.write_all(&PREFACE[..3]).await.unwrap();
        assert_closed(&mut client).await;
    }

    #[tokio::test]
    async fn http2_control_frames_do_not_keep_a_connection_alive() {
        let timeouts = ConnectionTimeouts {
            idle: SHORT,
            ..ConnectionTimeouts::new(LONG)
        };
        let (mut client, _shutdown) = start(hello(), None, timeouts).await;
        client.write_all(PREFACE).await.unwrap();
        client.write_all(SETTINGS).await.unwrap();
        let (mut reader, mut writer) = client.into_split();
        let ping = tokio::spawn(async move {
            let frame = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
            while writer.write_all(&frame).await.is_ok() {
                sleep(SHORT / 4).await;
            }
        });
        let mut frames = Vec::new();
        let _ = timeout(SOON, reader.read_to_end(&mut frames))
            .await
            .unwrap();
        ping.abort();
        assert!(frames.windows(8).any(|w| w == [1, 2, 3, 4, 5, 6, 7, 8]));
    }

    #[tokio::test]
    async fn closes_stalled_response_without_socket_polls() {
        let app = Router::new().route(
            "/",
            get(|| async {
                axum::body::Body::from_stream(futures::stream::pending::<io::Result<String>>())
            }),
        );
        let timeouts = ConnectionTimeouts {
            idle: SHORT,
            ..ConnectionTimeouts::new(LONG)
        };
        let (mut client, _shutdown) = start(app, None, timeouts).await;
        client.write_all(REQUEST).await.unwrap();
        client.write_all(b"G").await.unwrap();
        assert_closed(&mut client).await;
    }

    #[tokio::test]
    async fn allows_slow_http2_download_of_a_single_frame() {
        use futures::StreamExt;

        const SIZE: usize = 512 * 1024;
        let app = Router::new().route("/", get(|| async { vec![1u8; SIZE] }));
        let timeouts = ConnectionTimeouts {
            idle: SHORT,
            ..ConnectionTimeouts::new(LONG)
        };
        let (client, _shutdown) = start(app, None, timeouts).await;
        let uri = format!("http://{}/", client.peer_addr().unwrap());
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .initial_stream_window_size(32768)
                .handshake(TokioIo::new(client))
                .await
                .unwrap();
        tokio::spawn(connection);
        let request = hyper::Request::get(uri)
            .body(axum::body::Body::empty())
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        let mut body = axum::body::Body::new(response.into_body()).into_data_stream();
        let mut received = 0;
        while let Some(chunk) = body.next().await {
            received += chunk.unwrap().len();
            sleep(SHORT / 8).await;
        }
        assert_eq!(received, SIZE);
    }

    #[derive(Debug)]
    struct NoCertificate;

    impl ResolvesServerCert for NoCertificate {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            None
        }
    }

    fn tls_acceptor() -> TlsAcceptor {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoCertificate));
        TlsAcceptor::from(Arc::new(config))
    }

    async fn start(
        app: Router,
        tls_acceptor: Option<TlsAcceptor>,
        timeouts: ConnectionTimeouts,
    ) -> (TcpStream, mpsc::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
        tokio::spawn(async move {
            tokio::select! {
                () = serve(listener, app, tls_acceptor, timeouts) => {},
                _ = shutdown_rx.recv() => {},
            }
        });
        (TcpStream::connect(addr).await.unwrap(), shutdown_tx)
    }

    fn hello() -> Router {
        Router::new().route("/", get(|| async { "hello" }))
    }

    async fn read_response(client: &mut TcpStream) -> String {
        let mut response = String::new();
        while !response.ends_with("hello") {
            let mut buf = [0; 1024];
            let n = timeout(SOON, client.read(&mut buf)).await.unwrap().unwrap();
            assert_ne!(n, 0, "connection closed early, got {response:?}");
            response.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
        response
    }

    async fn assert_closed(client: &mut TcpStream) {
        let mut rest = Vec::new();
        // a reset is as good as a clean close
        let _ = timeout(SOON, client.read_to_end(&mut rest))
            .await
            .expect("connection should have been closed");
    }

    #[tokio::test]
    async fn closes_connection_that_sends_nothing() {
        let timeouts = ConnectionTimeouts {
            handshake: LONG,
            header_read: LONG,
            idle: SHORT,
        };
        let (mut client, _shutdown) = start(hello(), None, timeouts).await;

        assert_closed(&mut client).await;
    }

    #[tokio::test]
    async fn closes_connection_that_trickles_headers() {
        let timeouts = ConnectionTimeouts {
            handshake: LONG,
            header_read: SHORT,
            idle: LONG,
        };
        let (mut client, _shutdown) = start(hello(), None, timeouts).await;
        // Exercise Hyper's keep-alive header timer independently of the first request.
        client.write_all(REQUEST).await.unwrap();
        read_response(&mut client).await;
        let (mut reader, mut writer) = client.into_split();

        let trickle = tokio::spawn(async move {
            let _ = writer.write_all(b"GET / HTTP/1.1\r\nX-A: ").await;
            while writer.write_all(b"b").await.is_ok() {
                sleep(SHORT / 10).await;
            }
        });

        let mut rest = Vec::new();
        let _ = timeout(SOON, reader.read_to_end(&mut rest))
            .await
            .expect("connection should have been closed");
        trickle.abort();
    }

    #[tokio::test]
    async fn closes_connection_that_never_starts_tls() {
        let timeouts = ConnectionTimeouts {
            handshake: SHORT,
            header_read: LONG,
            idle: LONG,
        };
        let (mut client, _shutdown) = start(hello(), Some(tls_acceptor()), timeouts).await;

        assert_closed(&mut client).await;
    }

    #[tokio::test]
    async fn closes_idle_keep_alive_connection() {
        let timeouts = ConnectionTimeouts {
            handshake: LONG,
            header_read: LONG,
            idle: SHORT,
        };
        let (mut client, _shutdown) = start(hello(), None, timeouts).await;

        for _ in 0..2 {
            client.write_all(REQUEST).await.unwrap();
            assert!(
                read_response(&mut client)
                    .await
                    .starts_with("HTTP/1.1 200 OK")
            );
        }
        assert_closed(&mut client).await;
    }

    #[tokio::test]
    async fn allows_uploads_beyond_the_header_deadline() {
        let app = Router::new().route("/", axum::routing::post(|body: String| async move { body }));
        let timeouts = ConnectionTimeouts {
            header_read: SHORT,
            ..ConnectionTimeouts::new(LONG)
        };
        let (mut client, _shutdown) = start(app, None, timeouts).await;
        client
            .write_all(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhe")
            .await
            .unwrap();
        sleep(SHORT * 2).await;
        client.write_all(b"llo").await.unwrap();
        assert!(
            read_response(&mut client)
                .await
                .starts_with("HTTP/1.1 200 OK")
        );
    }

    #[tokio::test]
    async fn allows_requests_up_to_the_request_timeout() {
        let request_timeout = Duration::from_secs(60);
        let timeouts = ConnectionTimeouts::new(request_timeout);
        assert!(timeouts.idle > request_timeout);

        // slower than the header timeout, which must not apply once the headers
        // have arrived
        let app = Router::new().route(
            "/",
            get(|| async {
                sleep(SHORT * 3).await;
                "hello"
            }),
        );
        let timeouts = ConnectionTimeouts {
            header_read: SHORT,
            ..timeouts
        };
        let (mut client, _shutdown) = start(app, None, timeouts).await;

        client.write_all(REQUEST).await.unwrap();
        assert!(
            read_response(&mut client)
                .await
                .starts_with("HTTP/1.1 200 OK")
        );
    }

    #[tokio::test]
    async fn finishes_request_before_shutting_down() {
        let started = Arc::new(tokio::sync::Notify::new());
        let handler_started = started.clone();
        let app = Router::new().route(
            "/",
            get(move || async move {
                handler_started.notify_one();
                sleep(SHORT).await;
                "hello"
            }),
        );
        let (mut client, shutdown) = start(app, None, ConnectionTimeouts::new(LONG)).await;

        client.write_all(REQUEST).await.unwrap();
        timeout(SOON, started.notified()).await.unwrap();
        shutdown.send(()).await.unwrap();

        assert!(
            read_response(&mut client)
                .await
                .starts_with("HTTP/1.1 200 OK")
        );
        assert_closed(&mut client).await;
    }

    #[test]
    fn only_connection_errors_are_retried_immediately() {
        // EMFILE and ENFILE
        for errno in [24, 23] {
            assert!(!is_connection_error(&io::Error::from_raw_os_error(errno)));
        }
        assert!(is_connection_error(
            &io::ErrorKind::ConnectionAborted.into()
        ));
    }
}
