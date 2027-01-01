//! Connection handling shared by the HTTP and HTTPS servers.
//!
//! `axum::serve` offers no way to time out a connection, so a client that
//! connects and never sends anything holds a file descriptor forever. Enough of
//! those exhaust the process limit and stop the node from accepting anyone.

use std::{
    error::Error,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use axum::Router;
use futures::pin_mut;
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::{Instant, Sleep, sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tracing::{debug, error, warn};

/// How long to wait before accepting again after an error such as running out of
/// file descriptors. These don't clear instantly, and retrying in a tight loop
/// logs fast enough to fill the disk.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectionTimeouts {
    /// Time allowed to complete the TLS handshake
    handshake: Duration,

    /// Time allowed to receive a full set of HTTP/1 request headers, which also
    /// limits how long a keep-alive connection can wait between requests
    header_read: Duration,

    /// Time allowed without a single byte being read or written
    idle: Duration,
}

impl ConnectionTimeouts {
    pub(crate) fn new(request_timeout: Duration) -> Self {
        Self {
            handshake: Duration::from_secs(10),
            header_read: Duration::from_secs(30),
            // a connection is silent while its request is being handled, so this
            // has to outlast the slowest request we allow
            idle: request_timeout + Duration::from_secs(15),
        }
    }
}

/// Accept connections until told to shut down, serving TLS if given an acceptor.
///
/// Open connections are asked to finish their current request and close once this
/// returns.
pub(crate) async fn serve(
    listener: TcpListener,
    app: Router,
    tls_acceptor: Option<TlsAcceptor>,
    timeouts: ConnectionTimeouts,
    mut shutdown_rx: mpsc::Receiver<()>,
) {
    let shutdown = CancellationToken::new();
    let _shutdown_guard = shutdown.clone().drop_guard();

    loop {
        let (stream, addr) = tokio::select! {
            connection = accept(&listener) => connection,
            _ = shutdown_rx.recv() => break,
        };

        let app = app.clone();
        let tls_acceptor = tls_acceptor.clone();
        let shutdown = shutdown.clone();

        tokio::spawn(async move {
            let stream = IdleTimeout::new(stream, timeouts.idle);

            let Some(tls_acceptor) = tls_acceptor else {
                serve_connection(stream, addr, app, timeouts, shutdown).await;
                return;
            };

            match timeout(timeouts.handshake, tls_acceptor.accept(stream)).await {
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
                sleep(ACCEPT_RETRY_DELAY).await;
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
    let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
        app.clone().oneshot(request)
    });

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(timeouts.header_read);

    let connection = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
    pin_mut!(connection);

    let result = tokio::select! {
        result = connection.as_mut() => result,
        () = shutdown.cancelled() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };

    match result {
        Ok(()) => {}
        Err(e) if is_timeout(e.as_ref()) => debug!("Connection from {addr} timed out"),
        Err(e) => warn!("Error serving connection from {addr}: {e}"),
    }
}

fn is_timeout(error: &(dyn Error + 'static)) -> bool {
    let mut source = Some(error);

    while let Some(error) = source {
        let timed_out = error
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_timeout)
            || error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut);

        if timed_out {
            return true;
        }
        source = error.source();
    }

    false
}

/// Fails reads and writes once the stream has gone too long without progress.
///
/// Hyper's header timeout only starts after it has read enough to tell HTTP/1
/// and HTTP/2 apart, so on its own it never catches a client that sends nothing.
struct IdleTimeout<S> {
    stream: S,
    timeout: Duration,
    deadline: Pin<Box<Sleep>>,
}

impl<S> IdleTimeout<S> {
    fn new(stream: S, timeout: Duration) -> Self {
        Self {
            stream,
            timeout,
            deadline: Box::pin(sleep(timeout)),
        }
    }

    /// Push the deadline back if the operation finished, or fail it if the
    /// deadline has passed.
    fn check<T>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if poll.is_ready() {
            self.deadline.as_mut().reset(Instant::now() + self.timeout);
            return poll;
        }

        ready!(self.deadline.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTimeout<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.check(cx, poll)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTimeout<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.check(cx, poll)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.check(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    // flushing a socket is a no-op that always succeeds, so it must not count as
    // progress
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::routing::get;
    use rustls::{
        ServerConfig,
        server::{ClientHello, ResolvesServerCert},
        sign::CertifiedKey,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const SHORT: Duration = Duration::from_millis(200);
    const LONG: Duration = Duration::from_secs(60);

    /// Generous upper bound for something that should happen after `SHORT`
    const SOON: Duration = Duration::from_secs(5);

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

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
        let (shutdown_tx, shutdown_rx) = mpsc::channel(1);
        tokio::spawn(serve(listener, app, tls_acceptor, timeouts, shutdown_rx));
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
        let (client, _shutdown) = start(hello(), None, timeouts).await;
        let (mut reader, mut writer) = client.into_split();

        let trickle = tokio::spawn(async move {
            let _ = writer.write_all(b"GET / HTTP/1.1\r\n").await;
            while writer.write_all(b"X-A: b\r\n").await.is_ok() {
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
        let app = Router::new().route(
            "/",
            get(|| async {
                sleep(SHORT).await;
                "hello"
            }),
        );
        let (mut client, shutdown) = start(app, None, ConnectionTimeouts::new(LONG)).await;

        client.write_all(REQUEST).await.unwrap();
        sleep(SHORT / 4).await;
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
