use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use camino::Utf8PathBuf;
use geo::{Distance, Haversine, Point, point};
use hickory_proto::rr::{
    LowerName, Name, RData, Record,
    rdata::{self, CAA, MX, TXT},
};
use hickory_server::{
    Server,
    net::runtime::Time,
    proto::op::{Header, HeaderCounts, MessageType, Metadata, OpCode, ResponseCode},
    server::{Request, RequestHandler, ResponseHandler, ResponseInfo},
    zone_handler::MessageResponseBuilder,
};
use maxminddb::Reader;
use miette::{IntoDiagnostic, Result};
use opentelemetry::trace::TraceContextExt;
use opentelemetry::{KeyValue, global};
use tokio::net::{TcpSocket, UdpSocket};
use tracing::{Level, debug, error, info, instrument, span, warn};
use tracing_opentelemetry::OpenTelemetrySpanExt;
use url::Url;

use crate::{
    config::Config,
    corrosion::{self, schema::DnsRecord},
    web::certificate::CertificateStore,
};

#[derive(thiserror::Error, Debug, miette::Diagnostic)]
pub enum Error {
    #[error("Invalid OpCode {0:}")]
    InvalidOpCode(OpCode),
    #[error("Invalid MessageType {0:}")]
    InvalidMessageType(MessageType),
    #[error("IO error: {0:}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct DnsPeer {
    point: Point,
    ipv4: Arc<str>,
    ipv6: Option<Arc<str>>,
}

#[derive(Debug)]
pub struct DnsRequest {
    op_code: OpCode,
    message_type: MessageType,
    ip: IpAddr,
    name: LowerName,
    query_type: String,
}

#[derive(Debug)]
pub struct Handler {
    peers: Arc<[DnsPeer]>,
    records: HashMap<String, Vec<DnsRecord>>,
    reader: Reader<Vec<u8>>,
}

impl Handler {
    #[must_use]
    pub fn new(
        peers: Arc<[DnsPeer]>,
        records: HashMap<String, Vec<DnsRecord>>,
        reader: Reader<Vec<u8>>,
    ) -> Self {
        Self {
            peers,
            records,
            reader,
        }
    }

    /// Build a SERVFAIL `ResponseInfo` from the request's metadata (for the
    /// framework's accounting when we can't send a real response).
    fn create_failure_response(metadata: &Metadata) -> ResponseInfo {
        let mut response = Metadata::new(metadata.id, MessageType::Response, metadata.op_code);
        response.response_code = ResponseCode::ServFail;
        Header {
            metadata: response,
            counts: HeaderCounts::default(),
        }
        .into()
    }

    fn caa_from_string(input: &str) -> Option<CAA> {
        let mut parts = input.split_whitespace();
        let issuer_critical = parts.next()? == "1";
        let tag = parts.next()?;
        let value = parts.next()?;

        match tag {
            "issue" => Some(CAA::new_issue(
                issuer_critical,
                Some(Name::from_str_relaxed(value).ok()?),
                Vec::new(),
            )),
            "issuewild" => Some(CAA::new_issuewild(
                issuer_critical,
                Some(Name::from_str_relaxed(value).ok()?),
                Vec::new(),
            )),
            "iodef" => Some(CAA::new_iodef(issuer_critical, Url::parse(value).ok()?)),
            _ => None,
        }
    }

    fn soa_from_string(input: &str) -> Option<rdata::SOA> {
        let mut parts = input.split_whitespace();
        let mname = Name::from_str_relaxed(parts.next()?).ok()?;
        let rname = Name::from_str_relaxed(parts.next()?).ok()?;
        let serial = parts.next()?.parse().ok()?;
        let refresh = parts.next()?.parse().ok()?;
        let retry = parts.next()?.parse().ok()?;
        let expire = parts.next()?.parse().ok()?;
        let minimum = parts.next()?.parse().ok()?;

        Some(rdata::SOA::new(
            mname, rname, serial, refresh, retry, expire, minimum,
        ))
    }

    fn srv_from_string(input: &str) -> Option<rdata::SRV> {
        let mut parts = input.split_whitespace();
        let priority = parts.next()?.parse().ok()?;
        let weight = parts.next()?.parse().ok()?;
        let port = parts.next()?.parse().ok()?;
        let target = Name::from_str_relaxed(parts.next()?).ok()?;

        Some(rdata::SRV::new(priority, weight, port, target))
    }

    /// Build a DNS record from stored values, returning `None` for any malformed
    /// value rather than panicking. A single bad replicated record must never be
    /// able to crash the daemon when its name is queried.
    fn generate_record(
        name: &LowerName,
        record_type: &str,
        value: &str,
        ttl: u32,
        preference: Option<i32>,
    ) -> Option<Record> {
        let rdata: RData = match record_type {
            "A" => RData::A(rdata::A(Ipv4Addr::from_str(value).ok()?)),
            "AAAA" => RData::AAAA(rdata::AAAA(Ipv6Addr::from_str(value).ok()?)),
            "CAA" => RData::CAA(Self::caa_from_string(value)?),
            "CNAME" => RData::CNAME(rdata::CNAME(Name::from_str_relaxed(value).ok()?)),
            "MX" => RData::MX(MX::new(
                preference?.try_into().ok()?,
                Name::from_str_relaxed(value).ok()?,
            )),
            "NS" => RData::NS(rdata::NS(Name::from_str_relaxed(value).ok()?)),
            "SOA" => RData::SOA(Self::soa_from_string(value)?),
            "SRV" => RData::SRV(Self::srv_from_string(value)?),
            "TXT" => RData::TXT(TXT::try_from(value.to_string()).ok()?),
            _ => return None,
        };

        Some(Record::from_rdata(name.into(), ttl, rdata))
    }

    /// Returns `(records, country_code)` where `country_code` is the ISO country code from `GeoIP`.
    #[instrument(skip(self), fields(query_name = %request.name, client_ip = %request.ip))]
    fn build_records(&self, request: &DnsRequest) -> Result<(Vec<Record>, String)> {
        // make sure the request is a query
        if request.op_code != OpCode::Query {
            return Err(Error::InvalidOpCode(request.op_code).into());
        }

        // make sure the message type is a query
        if request.message_type != MessageType::Query {
            return Err(Error::InvalidMessageType(request.message_type).into());
        }

        // get coordinates and country from GeoIP lookup
        let (coords, country) = {
            let _span = span!(Level::DEBUG, "geoip_lookup", ip = %request.ip).entered();
            let lookup = self.reader.lookup(request.ip);
            match lookup.and_then(|r| r.decode::<maxminddb::geoip2::City>()) {
                Ok(Some(response)) => {
                    let location = response.location;
                    let lat = location.latitude.unwrap_or(0.0);
                    let lon = location.longitude.unwrap_or(0.0);
                    if lat != 0.0 || lon != 0.0 {
                        debug!("GeoIP lookup found: lat={lat}, lon={lon}");
                    } else {
                        debug!("GeoIP lookup found no location data");
                    }
                    let country_code = response
                        .country
                        .iso_code
                        .map_or_else(|| "unknown".to_string(), String::from);
                    // geo's Haversine expects x = longitude, y = latitude
                    (point!(x: lon, y: lat), country_code)
                }
                Ok(None) => {
                    debug!("GeoIP lookup found no data for IP");
                    (point!(x: 0.0, y: 0.0), "unknown".to_string())
                }
                Err(e) => {
                    debug!("GeoIP lookup failed: {e}");
                    (point!(x: 0.0, y: 0.0), "unknown".to_string())
                }
            }
        };

        let lookup_name = request.name.to_string().trim_end_matches('.').to_string();

        let Some(records) = self.records.get(&lookup_name) else {
            return Ok((vec![], country));
        };

        if records.is_empty() {
            return Ok((vec![], country));
        }

        let closest_peer = self.peers.iter().min_by(|&a, &b| {
            let dist_a = Haversine.distance(coords, a.point);
            let dist_b = Haversine.distance(coords, b.point);
            dist_a
                .partial_cmp(&dist_b)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        // Check if there's a CNAME record for this name
        // If querying for A/AAAA and a CNAME exists, return the CNAME instead
        let has_cname = records.iter().any(|r| r.record_type.as_ref() == "CNAME");
        let effective_query_type =
            if has_cname && (request.query_type == "A" || request.query_type == "AAAA") {
                "CNAME"
            } else {
                &request.query_type
            };

        let result_records: Vec<Record> = records
            .iter()
            .filter(|record| record.record_type.as_ref() == effective_query_type)
            .filter_map(|record| {
                let value = if record.geo_enabled {
                    let peer = closest_peer?;
                    match record.record_type.as_str() {
                        "A" => peer.ipv4.as_ref(),
                        "AAAA" => match &peer.ipv6 {
                            Some(ipv6) if !ipv6.is_empty() => ipv6.as_ref(),
                            Some(_) | None => return None,
                        },
                        _ => record.value.as_ref(),
                    }
                } else {
                    record.value.as_ref()
                };

                let record_out = Self::generate_record(
                    &request.name,
                    &record.record_type,
                    value,
                    record.ttl,
                    Some(record.priority),
                );

                if record_out.is_none() {
                    warn!(
                        "Skipping malformed {} record for '{}': value {:?}",
                        record.record_type, lookup_name, value
                    );
                }

                record_out
            })
            .collect();

        Ok((result_records, country))
    }

    fn record_dns_metrics(
        &self,
        query_name: &str,
        query_type: &str,
        response_code: &str,
        country: &str,
        duration: Duration,
    ) {
        let meter = global::meter("dns");

        // the records map is keyed without a trailing dot, but query names from
        // the wire are fully-qualified (trailing dot) — normalise before lookup
        let lookup_name = query_name.trim_end_matches('.');

        let attributes = vec![
            KeyValue::new("query_type", query_type.to_string()),
            KeyValue::new("response_code", response_code.to_string()),
            KeyValue::new("country", country.to_string()),
            KeyValue::new(
                "geo_enabled",
                self.records
                    .get(lookup_name)
                    .is_some_and(|records| records.iter().any(|r| r.geo_enabled))
                    .to_string(),
            ),
        ];

        let counter = meter
            .u64_counter("server.query.count")
            .with_description("Total number of DNS queries")
            .build();

        counter.add(1, &attributes);

        let histogram = meter
            .f64_histogram("server.query.duration")
            .with_unit("s")
            .with_description("DNS query response time in seconds")
            .build();

        histogram.record(duration.as_secs_f64(), &attributes);

        if self
            .records
            .get(lookup_name)
            .is_some_and(|records| records.iter().any(|r| r.geo_enabled))
        {
            let peer_gauge = meter
                .u64_gauge("server.peers.available")
                .with_description("Number of available peers for geo-routing")
                .build();
            peer_gauge.record(self.peers.len() as u64, &[]);
        }
    }
}

#[async_trait::async_trait]
impl RequestHandler for Handler {
    #[instrument(
        name = "dns_request",
        skip(self, handler),
        fields(query_name, query_type, country, error, slow)
    )]
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut handler: R,
    ) -> ResponseInfo {
        let start_time = std::time::Instant::now();
        let client_ip = request.src().ip();

        let span = tracing::Span::current();

        // `request_info()` returns the single question plus the request metadata,
        // and errors when there is not exactly one question (e.g. qdcount = 0).
        // Returning FORMERR here instead of unwrapping avoids aborting the whole
        // daemon (panic = "abort") on a single malformed packet.
        let Ok(info) = request.request_info() else {
            warn!("Received DNS request with no question section from {client_ip}");
            let builder = MessageResponseBuilder::from_message_request(request);
            // best-effort: build a FORMERR using a fresh response metadata; the
            // builder copies whatever queries the request carried (possibly none)
            let mut metadata = Metadata::new(0, MessageType::Response, OpCode::Query);
            metadata.response_code = ResponseCode::FormErr;
            let response = builder.build_no_records(metadata);
            return match handler.send_response(response).await {
                Ok(sent) => sent,
                Err(e) => {
                    error!("Failed to send FORMERR response: {e}");
                    let mut m = Metadata::new(0, MessageType::Response, OpCode::Query);
                    m.response_code = ResponseCode::ServFail;
                    Header {
                        metadata: m,
                        counts: HeaderCounts::default(),
                    }
                    .into()
                }
            };
        };

        let query = info.query;
        let query_name = query.name().to_string();
        let query_type = query.query_type().to_string();

        span.record("query_name", &query_name);
        span.record("query_type", &query_type);

        let dns_request = DnsRequest {
            op_code: info.metadata.op_code,
            message_type: info.metadata.message_type,
            ip: client_ip,
            name: query.name().clone(),
            query_type: query_type.clone(),
        };

        let (records, country) = match self.build_records(&dns_request) {
            Ok(res) => res,
            Err(e) => {
                span.record("error", e.to_string());
                let trace_id = tracing::Span::current()
                    .context()
                    .span()
                    .span_context()
                    .trace_id()
                    .to_string();
                error!("Failed to build DNS records (trace_id={trace_id}): {e}");

                self.record_dns_metrics(
                    &query_name,
                    &query_type,
                    "SERVFAIL",
                    "unknown",
                    start_time.elapsed(),
                );
                return Self::create_failure_response(info.metadata);
            }
        };

        span.record("country", &country);

        let builder = MessageResponseBuilder::from_message_request(request);
        let mut metadata = Metadata::response_from_request(info.metadata);
        metadata.authoritative = true;
        let response = builder.build(metadata, records.iter(), &[], &[], &[]);

        match handler.send_response(response).await {
            Ok(sent) => {
                let duration = start_time.elapsed();

                if duration > Duration::from_millis(100) {
                    span.record("slow", duration.as_millis());
                    warn!("Slow DNS query detected: {}ms", duration.as_millis());
                }

                self.record_dns_metrics(&query_name, &query_type, "NOERROR", &country, duration);
                sent
            }
            Err(e) => {
                span.record("error", e.to_string());
                let trace_id = tracing::Span::current()
                    .context()
                    .span()
                    .span_context()
                    .trace_id()
                    .to_string();
                error!("Failed to send DNS response (trace_id={trace_id}): {e}");

                self.record_dns_metrics(
                    &query_name,
                    &query_type,
                    "SERVFAIL",
                    &country,
                    start_time.elapsed(),
                );
                Self::create_failure_response(info.metadata)
            }
        }
    }
}

pub(crate) async fn download_geolite(path: &Utf8PathBuf) -> Result<()> {
    info!("Downloading GeoLite2 database...");

    let parent = path.parent().unwrap();
    tokio::fs::create_dir_all(parent)
        .await
        .map_err(|e| miette::miette!("Couldn't create GeoLite dir: {e}"))?;

    let client = reqwest::Client::builder()
        .build()
        .map_err(|e| miette::miette!("Failed to create HTTP client: {e}"))?;

    let response = client
        .get("https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-City.mmdb")
        .send()
        .await
        .map_err(|e| miette::miette!("Failed to download GeoLite2 database: {e}"))?;

    if !response.status().is_success() {
        return Err(miette::miette!(
            "Failed to download GeoLite2 database: HTTP {}",
            response.status()
        ));
    }

    let bytes = response
        .bytes()
        .await
        .map_err(|e| miette::miette!("Failed to read response body: {e}"))?;

    // Write to a temp file and validate it actually parses as a MaxMind DB
    // before promoting it. This guards against truncated downloads or an error
    // page being served in place of the database, and makes the swap atomic.
    let temp_path = Utf8PathBuf::from(format!("{path}.tmp"));

    tokio::fs::write(&temp_path, &bytes)
        .await
        .map_err(|e| miette::miette!("Failed to write GeoLite2 database to {temp_path}: {e}"))?;

    let validate_path = temp_path.clone();
    let valid = tokio::task::spawn_blocking(move || Reader::open_readfile(&validate_path).is_ok())
        .await
        .unwrap_or(false);

    if !valid {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(miette::miette!(
            "Downloaded GeoLite2 database failed validation (not a valid MaxMind DB)"
        ));
    }

    tokio::fs::rename(&temp_path, path)
        .await
        .map_err(|e| miette::miette!("Failed to install GeoLite2 database to {path}: {e}"))?;

    info!("GeoLite2 database downloaded and validated successfully");
    Ok(())
}

/// Start a DNS server instance and return a handle to control it
///
/// # Errors
/// Returns an error if the DNS server fails to start, bind to port 53, or encounters runtime errors
///
/// # Panics
/// Panics if the socket address "[::]:853" or "[::]:53" cannot be parsed, which should never happen
pub async fn start(
    config: Arc<Config>,
    mut shutdown_rx: tokio::sync::mpsc::Receiver<()>,
) -> Result<()> {
    if !config.dns.geolite_path.exists() {
        download_geolite(&config.dns.geolite_path).await?;
    }

    let unhealthy_nodes = corrosion::get_unhealthy_nodes().await.unwrap_or_default();

    let peers: Vec<DnsPeer> = corrosion::get_peers()
        .await
        .unwrap_or_else(|_| Arc::from([]))
        .iter()
        .filter(|p| !p.is_external && !unhealthy_nodes.contains(p.name.as_ref()))
        .map(|p| DnsPeer {
            // geo's Haversine expects x = longitude, y = latitude
            point: point!(x: p.longitude, y: p.latitude),
            ipv4: p.ipv4.clone(),
            ipv6: p.ipv6.clone(),
        })
        .collect();

    let records = corrosion::get_dns_records().await.unwrap_or_default();
    let reader = Reader::open_readfile(&*config.dns.geolite_path).into_diagnostic()?;

    let cert_store = {
        let store = CertificateStore::new();
        if let Err(e) = store.load_certificates().await {
            error!("Failed to load certificates for DNS: {e}");
            None
        } else {
            info!("Loaded certificates for DNS virtual hosts");
            Some(store)
        }
    };

    let tls_config = if let Some(ref cert_store) = cert_store {
        match cert_store.build_tls_config().await {
            Ok(tls_config) => {
                let cert_resolver = tls_config.cert_resolver.clone();

                let socket = TcpSocket::new_v6()
                    .map_err(|e| miette::miette!("Failed to create IPv6 socket: {e}"))?;

                socket
                    .set_reuseaddr(true)
                    .map_err(|e| miette::miette!("Failed to set SO_REUSEADDR: {e}"))?;

                #[cfg(target_os = "linux")]
                socket
                    .set_reuseport(true)
                    .map_err(|e| miette::miette!("Failed to set SO_REUSEPORT: {e}"))?;

                socket
                    .bind("[::]:853".parse().unwrap())
                    .map_err(|e| miette::miette!("Failed to bind DoT TCP socket: {e}"))?;

                let dot_listener = socket
                    .listen(1024)
                    .map_err(|e| miette::miette!("Failed to listen on DoT socket: {e}"))?;

                let doq_socket = UdpSocket::bind("[::]:853")
                    .await
                    .map_err(|e| miette::miette!("Failed to bind DoQ UDP socket: {e}"))?;

                Some((dot_listener, doq_socket, cert_resolver))
            }
            Err(e) => {
                info!("DNS secure protocols disabled: {e}");
                None
            }
        }
    } else {
        None
    };

    let handler = Handler::new(Arc::from(peers), records, reader);
    let mut server = Server::new(handler);

    server.register_socket(
        UdpSocket::bind("[::]:53")
            .await
            .map_err(|e| miette::miette!("Failed to bind UDP socket: {e}"))?,
    );

    let dns_socket = TcpSocket::new_v6()
        .map_err(|e| miette::miette!("Failed to create IPv6 socket for DNS: {e}"))?;

    dns_socket
        .set_reuseaddr(true)
        .map_err(|e| miette::miette!("Failed to set SO_REUSEADDR for DNS: {e}"))?;

    #[cfg(target_os = "linux")]
    dns_socket
        .set_reuseport(true)
        .map_err(|e| miette::miette!("Failed to set SO_REUSEPORT for DNS: {e}"))?;

    dns_socket
        .bind("[::]:53".parse().unwrap())
        .map_err(|e| miette::miette!("Failed to bind DNS TCP socket: {e}"))?;

    let dns_listener = dns_socket
        .listen(1024)
        .map_err(|e| miette::miette!("Failed to listen on DNS socket: {e}"))?;

    // third arg is the TCP response buffer capacity (a BufStream capacity, not a
    // hard limit); 4 KiB comfortably holds typical DNS responses
    server.register_listener(dns_listener, Duration::from_secs(5), 4096);

    if let Some((dot_listener, doq_socket, cert_resolver)) = tls_config {
        server
            .register_tls_listener(dot_listener, Duration::from_secs(5), cert_resolver.clone())
            .map_err(|e| miette::miette!("Failed to register DoT listener: {e}"))?;

        server
            .register_quic_listener(doq_socket, Duration::from_secs(1), cert_resolver)
            .map_err(|e| miette::miette!("Failed to register DoQ listener: {e}"))?;

        info!("DNS over TLS (DoT) and DNS over QUIC (DoQ) enabled on port 853");
    }

    let geolite_path = config.dns.geolite_path.clone();
    let geolite_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_hours(504));
        interval.tick().await;

        loop {
            interval.tick().await;
            info!("Redownloading GeoLite database (scheduled update)");
            if let Err(e) = download_geolite(&geolite_path).await {
                error!("Failed to redownload GeoLite database: {e}");
            }
        }
    });

    info!("DNS server started");

    tokio::select! {
        result = server.block_until_done() => {
            result.map_err(|e| miette::miette!("DNS server error: {e}"))?;
        }
        _ = shutdown_rx.recv() => {
            info!("DNS server received shutdown signal");
        }
    }

    // the GeoLite refresh task is a background helper — abort it on shutdown
    // rather than letting its completion tear the DNS server down
    geolite_task.abort();

    Ok(())
}
