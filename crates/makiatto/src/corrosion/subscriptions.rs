use std::{future::Future, pin::Pin, sync::Arc};

use corro_types::{api::QueryEvent, pubsub::ChangeType};
use futures::StreamExt;
use miette::Result;
use tokio::time::{Duration, sleep};
use tokio_util::{
    codec::{FramedRead, LinesCodec},
    io::StreamReader,
};
use tracing::{debug, error, info, warn};
use tripwire::Tripwire;

use crate::{
    cache::{CacheStore, SubscriptionState},
    config::Config,
    r#const::CORROSION_API_PORT,
    corrosion::consensus::DirectorElection,
    fs,
    wireguard::{WireguardManager, resolve_endpoint},
};

const MAX_BACKOFF_SECS: u64 = 300; // 5 minutes

/// If a subscription stayed up at least this long before ending, treat it as a
/// healthy run and reset the reconnect backoff.
const HEALTHY_RUN_SECS: u64 = 60;

pub struct SubscriptionWatcher {
    config: Arc<Config>,
    cache_store: CacheStore,
    director_election: Arc<DirectorElection>,
    wireguard_manager: Option<WireguardManager>,
    dns_restart_tx: tokio::sync::mpsc::Sender<()>,
    axum_restart_tx: tokio::sync::mpsc::Sender<()>,
}

impl SubscriptionWatcher {
    #[must_use]
    pub fn new(
        config: Arc<Config>,
        cache_store: CacheStore,
        director_election: Arc<DirectorElection>,
        wireguard_manager: Option<WireguardManager>,
        dns_restart_tx: tokio::sync::mpsc::Sender<()>,
        axum_restart_tx: tokio::sync::mpsc::Sender<()>,
    ) -> Self {
        Self {
            config,
            cache_store,
            director_election,
            wireguard_manager,
            dns_restart_tx,
            axum_restart_tx,
        }
    }

    /// Start watching subscriptions
    pub async fn run(&self, mut tripwire: Tripwire) {
        let peers_handle = tokio::spawn({
            let watcher = self.clone();
            let tripwire = tripwire.clone();
            async move {
                watcher
                    .watch_table(
                        tripwire,
                        "Peers",
                        "SELECT name, ipv4, wg_public_key, wg_address FROM peers",
                        "subscription_peers",
                        |event| {
                            let watcher = watcher.clone();
                            Box::pin(async move {
                                watcher.handle_peers_change(event).await?;
                                Ok(())
                            })
                        },
                    )
                    .await;
            }
        });

        let dns_handle = tokio::spawn({
            let watcher = self.clone();
            let tripwire = tripwire.clone();
            async move {
                watcher
                    .watch_table(
                        tripwire,
                        "DNS",
                        "SELECT domain, name, record_type, value FROM dns_records",
                        "subscription_dns_records",
                        |event| {
                            let watcher = watcher.clone();
                            Box::pin(async move {
                                watcher.handle_dns_change(event);
                                Ok(())
                            })
                        },
                    )
                    .await;
            }
        });

        let certificates_handle = tokio::spawn({
            let watcher = self.clone();
            let tripwire = tripwire.clone();
            async move {
                watcher.watch_table(
                    tripwire,
                    "Certificates",
                    "SELECT domain, certificate_pem, private_key_pem, expires_at, issuer FROM certificates",
                    "subscription_certificates",
                    |event| {
                        let watcher = watcher.clone();
                        Box::pin(async move {
                            watcher.handle_certificates_change(event);
                            Ok(())
                        })
                    },
                ).await;
            }
        });

        let domains_handle = tokio::spawn({
            let watcher = self.clone();
            let tripwire = tripwire.clone();
            async move {
                watcher
                    .watch_table(
                        tripwire,
                        "Domains",
                        "SELECT name FROM domains",
                        "subscription_domains",
                        |event| {
                            let watcher = watcher.clone();
                            Box::pin(async move {
                                watcher.handle_domains_change(event);
                                Ok(())
                            })
                        },
                    )
                    .await;
            }
        });

        let domain_aliases_handle = tokio::spawn({
            let watcher = self.clone();
            let tripwire = tripwire.clone();
            async move {
                watcher
                    .watch_table(
                        tripwire,
                        "Domain aliases",
                        "SELECT alias, target FROM domain_aliases",
                        "subscription_domain_aliases",
                        |event| {
                            let watcher = watcher.clone();
                            Box::pin(async move {
                                watcher.handle_domain_aliases_change(event);
                                Ok(())
                            })
                        },
                    )
                    .await;
            }
        });

        let files_handle = tokio::spawn({
            let watcher = self.clone();
            let tripwire = tripwire.clone();
            async move {
                watcher
                    .watch_table(
                        tripwire,
                        "Files",
                        "SELECT domain, path, content_hash, size, modified_at FROM files",
                        "subscription_files",
                        |event| {
                            let watcher = watcher.clone();
                            Box::pin(async move {
                                watcher.handle_files_change(event).await;
                                Ok(())
                            })
                        },
                    )
                    .await;
            }
        });

        let unhealthy_nodes_handle = tokio::spawn({
            let watcher = self.clone();
            let tripwire = tripwire.clone();
            async move {
                watcher
                    .watch_table(
                        tripwire,
                        "Unhealthy nodes",
                        "SELECT node_name, marked_unhealthy_at, failure_reason FROM unhealthy_nodes",
                        "subscription_unhealthy_nodes",
                        |event| {
                            let watcher = watcher.clone();
                            Box::pin(async move {
                                watcher.handle_unhealthy_nodes_change(event);
                                Ok(())
                            })
                        },
                    )
                    .await;
            }
        });

        let cache_persist_handle = tokio::spawn({
            let cache_store = self.cache_store.clone();
            let mut tripwire = tripwire.clone();
            async move {
                let mut interval = tokio::time::interval(Duration::from_secs(30));
                interval.tick().await;

                loop {
                    tokio::select! {
                        () = &mut tripwire => {
                            info!("Cache persistence task shutting down");
                            // Final persist on shutdown
                            if let Err(e) = cache_store.persist().await {
                                error!("Failed to persist cache on shutdown: {e}");
                            }
                            break;
                        }
                        _ = interval.tick() => {
                            if let Err(e) = cache_store.persist().await {
                                error!("Failed to persist cache: {e}");
                            } else {
                                debug!("Cache persisted successfully");
                            }
                        }
                    }
                }
            }
        });

        let watcher_handles = vec![
            peers_handle,
            dns_handle,
            certificates_handle,
            domains_handle,
            domain_aliases_handle,
            files_handle,
            unhealthy_nodes_handle,
            cache_persist_handle,
        ];

        tokio::select! {
            () = &mut tripwire => {
                info!("Subscription watcher shutting down");
                // each task also holds the tripwire and exits on its own
            }
            (res, idx, rest) = futures::future::select_all(watcher_handles) => {
                // a subscription task ended unexpectedly. Don't silently detach
                // the others (which would leave subscriptions partially working);
                // abort them so the whole unit stops and the supervisor notices.
                match res {
                    Ok(()) => warn!("Subscription watcher task {idx} exited unexpectedly"),
                    Err(e) => error!("Subscription watcher task {idx} failed: {e}"),
                }
                for handle in rest {
                    handle.abort();
                }
            }
        }
    }

    /// Generic watcher for table changes with backoff and retry logic
    async fn watch_table<F>(
        &self,
        mut tripwire: Tripwire,
        table_name: &str,
        query: &str,
        state_key: &str,
        handler: F,
    ) where
        F: Fn(&QueryEvent) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>,
    {
        let mut backoff_secs = 1u64;

        loop {
            let run_start = std::time::Instant::now();

            tokio::select! {
                () = &mut tripwire => {
                    info!("{table_name} watcher shutting down");
                    break;
                }
                result = self.subscribe(query, state_key, &handler) => {
                    if let Err(e) = result {
                        warn!("{table_name} subscription failed: {e}, retrying in {backoff_secs} seconds");
                    } else {
                        warn!("{table_name} subscription ended, retrying...");
                    }

                    // a subscription that stayed up for a while was healthy, so
                    // reset the backoff rather than letting transient drops ramp
                    // it up indefinitely
                    if run_start.elapsed() >= Duration::from_secs(HEALTHY_RUN_SECS) {
                        backoff_secs = 1;
                    }

                    sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
                }
            }
        }
    }

    /// Subscribe to a query and process events
    async fn subscribe<F>(&self, query: &str, state_key: &str, handler: F) -> Result<()>
    where
        F: Fn(&QueryEvent) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>,
    {
        let api_base = format!("http://127.0.0.1:{CORROSION_API_PORT}/v1/subscriptions");
        let client = reqwest::Client::builder()
            .tcp_keepalive(Duration::from_mins(1))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            .build()
            .map_err(|e| miette::miette!("Failed to create HTTP client: {e}"))?;

        let mut state = self
            .cache_store
            .get_subscription(state_key)
            .await
            .unwrap_or(SubscriptionState {
                query_id: None,
                last_change_id: 0,
            });

        loop {
            debug!(
                "Subscribing to query: {state_key} (new: {}, from: {})",
                state.query_id.is_none(),
                state.last_change_id
            );

            let response =
                open_subscription(&client, &api_base, query, state_key, &mut state).await?;
            self.cache_store
                .set_subscription(state_key, state.clone())
                .await;

            let reader = StreamReader::new(
                response
                    .bytes_stream()
                    .map(|result| result.map_err(std::io::Error::other)),
            );

            let codec = LinesCodec::new();
            let mut framed_stream = FramedRead::new(reader, codec);

            // track if we've observed End-of-Query - true if resuming from existing state
            let mut observed_eoq = state.last_change_id > 0;

            while let Some(line_result) = framed_stream.next().await {
                let line = line_result
                    .map_err(|e| miette::miette!("Failed to read subscription line: {e}"))?;

                let line = line.trim();
                if line.is_empty() {
                    continue;
                }

                match serde_json::from_str::<QueryEvent>(line) {
                    Ok(event) => {
                        match &event {
                            QueryEvent::EndOfQuery { change_id, .. } => {
                                observed_eoq = true;
                                if let Some(id) = change_id {
                                    state.last_change_id = id.0;
                                }
                                debug!(
                                    "End-of-query reached for {state_key}, now processing live updates"
                                );
                            }
                            QueryEvent::Change(_, _, _, change_id) => {
                                // only update state and handle changes after EOQ
                                if observed_eoq {
                                    // check for missed changes
                                    if state.last_change_id > 0
                                        && change_id.0 != state.last_change_id + 1
                                    {
                                        let expected = state.last_change_id + 1;
                                        error!(
                                            "Missed change detected for {state_key} - expected: {expected}, got: {}, forcing reconnection",
                                            change_id.0
                                        );
                                        return Err(miette::miette!(
                                            "Missed change (expected: {}, got: {}), inconsistent state",
                                            expected,
                                            change_id.0
                                        ));
                                    }

                                    state.last_change_id = change_id.0;
                                    if let Err(e) = handler(&event).await {
                                        error!("Handler error for subscription event: {e}");
                                    }
                                } else {
                                    debug!("Skipping initial query result - waiting for EOQ");
                                }
                            }
                            QueryEvent::Error(e) => {
                                warn!("Corrosion reported an error for {state_key}: {e}");
                            }
                            _ => {
                                // Handle other event types (if any)
                                if let Err(e) = handler(&event).await {
                                    error!("Handler error for subscription event: {e}");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        error!("Failed to parse subscription event: {e}");
                        error!("Raw line: {line}");
                    }
                }
            }

            // stream ended cleanly, save state and reconnect
            self.cache_store
                .set_subscription(state_key, state.clone())
                .await;

            debug!("Subscription stream ended, reconnecting to {state_key}...");
            sleep(Duration::from_secs(5)).await;
        }
    }

    /// Handle changes to peers table
    async fn handle_peers_change(&self, event: &QueryEvent) -> Result<()> {
        if let QueryEvent::Change(change_type, row_id, values, _) = event {
            info!("Peers change: {change_type:?} row {row_id}");

            if values.len() >= 4 {
                let name = values[0].as_text().unwrap_or("");
                let ipv4 = values[1].as_text().unwrap_or("");
                let public_key = values[2].as_text().unwrap_or("");
                let wg_address = values[3].as_text().unwrap_or("");

                match change_type {
                    ChangeType::Insert => {
                        info!("New peer added: {name}");
                        let endpoint = resolve_endpoint(ipv4).await;
                        if let Some(ref wg_mgr) = self.wireguard_manager {
                            wg_mgr
                                .add_peer(endpoint.as_deref(), wg_address, public_key)
                                .await?;
                        }
                    }
                    ChangeType::Delete => {
                        info!("Peer removed: {name}");
                        if let Some(ref wg_mgr) = self.wireguard_manager {
                            wg_mgr.remove_peer(wg_address, public_key).await?;
                        }
                    }
                    ChangeType::Update => {
                        info!("Peer updated: {name}");
                        let endpoint = resolve_endpoint(ipv4).await;

                        if let Some(ref wg_mgr) = self.wireguard_manager {
                            wg_mgr.remove_peer(wg_address, public_key).await?;
                            wg_mgr
                                .add_peer(endpoint.as_deref(), wg_address, public_key)
                                .await?;
                        }
                    }
                }

                if let Err(e) = self.dns_restart_tx.try_send(()) {
                    error!("Failed to signal DNS restart: {e}");
                }
            }
        }

        Ok(())
    }

    /// Handle changes to `dns_records` table
    fn handle_dns_change(&self, event: &QueryEvent) {
        if let QueryEvent::Change(change_type, row_id, _, _) = event {
            info!("DNS records change: {change_type:?} row {row_id}");

            if let Err(e) = self.dns_restart_tx.try_send(()) {
                error!("Failed to signal DNS restart: {e}");
            }
        }
    }

    fn handle_unhealthy_nodes_change(&self, event: &QueryEvent) {
        if let QueryEvent::Change(change_type, row_id, _, _) = event {
            info!("Unhealthy nodes change: {change_type:?} row {row_id}");

            if let Err(e) = self.dns_restart_tx.try_send(()) {
                error!("Failed to signal DNS restart: {e}");
            }
        }
    }

    /// Handle changes to `certificates` table
    fn handle_certificates_change(&self, event: &QueryEvent) {
        if let QueryEvent::Change(change_type, row_id, values, _) = event {
            let domain = if values.is_empty() {
                "unknown"
            } else {
                values[0].as_text().unwrap_or("unknown")
            };

            info!("Certificates change: {change_type:?} row {row_id} domain {domain}");

            if let Err(e) = self.dns_restart_tx.try_send(()) {
                error!("Failed to signal DNS restart: {e}");
            }

            if let Err(e) = self.axum_restart_tx.try_send(()) {
                error!("Failed to signal Axum restart: {e}");
            }
        }
    }

    /// Handle changes to `domains` table
    fn handle_domains_change(&self, event: &QueryEvent) {
        if let QueryEvent::Change(change_type, row_id, values, _) = event {
            let domain = if values.is_empty() {
                "unknown"
            } else {
                values[0].as_text().unwrap_or("unknown")
            };

            info!("Domains change: {change_type:?} row {row_id} domain {domain}");

            if let Err(e) = self.dns_restart_tx.try_send(()) {
                error!("Failed to signal DNS restart: {e}");
            }
        }
    }

    /// Handle changes to `domain_aliases` table
    fn handle_domain_aliases_change(&self, event: &QueryEvent) {
        if let QueryEvent::Change(change_type, row_id, values, _) = event {
            let (alias, target) = if values.len() >= 2 {
                (
                    values[0].as_text().unwrap_or("unknown"),
                    values[1].as_text().unwrap_or("unknown"),
                )
            } else {
                ("unknown", "unknown")
            };

            info!("Domain alias change: {change_type:?} row {row_id} alias {alias} -> {target}");

            if let Err(e) = self.axum_restart_tx.try_send(()) {
                error!("Failed to signal web server reload: {e}");
            }
        }
    }

    /// Handle changes to `files` table
    async fn handle_files_change(&self, event: &QueryEvent) {
        if let QueryEvent::Change(change_type, row_id, values, _) = event {
            let (domain, path, content_hash) = if values.len() >= 3 {
                (
                    values[0].as_text().unwrap_or("unknown"),
                    values[1].as_text().unwrap_or("unknown"),
                    values[2].as_text().unwrap_or("unknown"),
                )
            } else {
                ("unknown", "unknown", "unknown")
            };

            info!(
                "File change: {change_type:?} row {row_id} {domain}{path} (hash: {content_hash})"
            );

            let config = self.config.clone();
            let domain = domain.to_string();
            let path = path.to_string();
            let content_hash = content_hash.to_string();
            let change_type = *change_type;

            match change_type {
                ChangeType::Insert | ChangeType::Update => {
                    match fs::watcher::fetch_domain_file(&config, &content_hash, &domain, &path)
                        .await
                    {
                        Ok(()) => {
                            debug!("Successfully fetched file {content_hash} for {domain}{path}");
                        }
                        Err(e) => {
                            error!("Error fetching file {content_hash} for {domain}{path}: {e}");
                        }
                    }
                }
                ChangeType::Delete => {
                    match fs::watcher::delete_domain_file(&config, &domain, &path).await {
                        Ok(()) => {
                            debug!("File deleted from database: {domain}{path}");
                        }
                        Err(e) => {
                            error!("Failed to delete domain file {domain}{path}: {e}");
                        }
                    }
                }
            }
        }
    }
}

/// Open the subscription saved in `state`. Creates a new one if there isn't one
/// saved, or if Corrosion no longer has it.
async fn open_subscription(
    client: &reqwest::Client,
    api_base: &str,
    query: &str,
    state_key: &str,
    state: &mut SubscriptionState,
) -> Result<reqwest::Response> {
    if let Some(query_id) = &state.query_id {
        let from = if state.last_change_id > 0 {
            format!("?from={}", state.last_change_id)
        } else {
            String::new()
        };

        let response = client
            .get(format!("{api_base}/{query_id}{from}"))
            .send()
            .await
            .map_err(|e| miette::miette!("Failed to reconnect to subscription: {e}"))?;

        if response.status() != reqwest::StatusCode::NOT_FOUND {
            return response
                .error_for_status()
                .map_err(|e| miette::miette!("Failed to reconnect to subscription: {e}"));
        }

        // Corrosion deletes subscriptions it can't restore when it starts, so
        // asking for this ID again would never work
        warn!("Subscription {query_id} for {state_key} no longer exists, creating a new one");
        state.query_id = None;
        state.last_change_id = 0;
    }

    let response = client
        .post(api_base)
        .header("content-type", "application/json")
        .body(format!("\"{query}\""))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| miette::miette!("Failed to create subscription: {e}"))?;

    if let Some(query_id) = response.headers().get("corro-query-id")
        && let Ok(query_id) = query_id.to_str()
    {
        info!("New subscription created with ID: {query_id}");
        state.query_id = Some(query_id.to_string());
    }

    Ok(response)
}

impl Clone for SubscriptionWatcher {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            cache_store: self.cache_store.clone(),
            director_election: self.director_election.clone(),
            wireguard_manager: self.wireguard_manager.clone(),
            dns_restart_tx: self.dns_restart_tx.clone(),
            axum_restart_tx: self.axum_restart_tx.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Router, extract::Path, http::StatusCode, routing};

    use super::*;

    /// A stand-in for Corrosion's API that only knows the subscription "live".
    /// Returns its base URL and the number of subscriptions created so far.
    async fn corrosion(create_status: StatusCode) -> (String, Arc<AtomicUsize>) {
        let created = Arc::new(AtomicUsize::new(0));
        let counter = created.clone();
        let app = Router::new()
            .route(
                "/subs",
                routing::post(move || async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    (create_status, [("corro-query-id", "live")], "")
                }),
            )
            .route(
                "/subs/{id}",
                routing::get(|Path(id): Path<String>| async move {
                    match id.as_str() {
                        "live" => (StatusCode::OK, ""),
                        "broken" => (StatusCode::INTERNAL_SERVER_ERROR, ""),
                        _ => (StatusCode::NOT_FOUND, r#"{"error":"could not find it"}"#),
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/subs", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, created)
    }

    fn saved(query_id: Option<&str>, last_change_id: u64) -> SubscriptionState {
        SubscriptionState {
            query_id: query_id.map(String::from),
            last_change_id,
        }
    }

    async fn open(base: &str, state: &mut SubscriptionState) -> Result<reqwest::Response> {
        open_subscription(&reqwest::Client::new(), base, "SELECT 1", "test", state).await
    }

    #[tokio::test]
    async fn replaces_a_subscription_corrosion_no_longer_has() {
        let (base, created) = corrosion(StatusCode::OK).await;
        let mut state = saved(Some("gone"), 42);

        let response = open(&base, &mut state).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(state.query_id.as_deref(), Some("live"));
        assert_eq!(state.last_change_id, 0);
        assert_eq!(created.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn resumes_a_subscription_that_still_exists() {
        let (base, created) = corrosion(StatusCode::OK).await;
        let mut state = saved(Some("live"), 42);

        open(&base, &mut state).await.unwrap();

        assert_eq!(state.query_id.as_deref(), Some("live"));
        assert_eq!(state.last_change_id, 42);
        assert_eq!(created.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn keeps_the_saved_subscription_on_other_errors() {
        let (base, created) = corrosion(StatusCode::OK).await;
        let mut state = saved(Some("broken"), 42);

        assert!(open(&base, &mut state).await.is_err());

        assert_eq!(state.query_id.as_deref(), Some("broken"));
        assert_eq!(state.last_change_id, 42);
        assert_eq!(created.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn fails_when_a_subscription_cannot_be_created() {
        let (base, _) = corrosion(StatusCode::INTERNAL_SERVER_ERROR).await;
        let mut state = saved(None, 0);

        assert!(open(&base, &mut state).await.is_err());
        assert_eq!(state.query_id, None);
    }
}
