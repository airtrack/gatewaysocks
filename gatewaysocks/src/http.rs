use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use gateway::{tcp, udp};
use serde::{Deserialize, Serialize};
use tabled::settings::Style;
use tabled::{Table, Tabled};
use tokio::net::TcpListener;

use crate::build;

/// Runtime configuration reported by `/meta`.
pub struct RuntimeMeta {
    pub gateway_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub interface: String,
    pub socks5: SocketAddr,
    pub netstat: String,
    pub upstream_dns: Option<SocketAddr>,
    pub otel: OtelMeta,
}

/// OpenTelemetry export settings reported by `/meta`.
#[derive(Serialize)]
pub struct OtelMeta {
    pub enabled: bool,
    pub endpoint: Option<String>,
    pub metrics_endpoint: Option<String>,
    pub traces_endpoint: Option<String>,
    pub protocol: &'static str,
    pub metrics_interval_seconds: u64,
}

impl OtelMeta {
    pub fn new(endpoint: Option<&str>, metrics_interval_seconds: u64) -> Self {
        Self {
            enabled: endpoint.is_some(),
            endpoint: endpoint.map(|value| value.to_string()),
            metrics_endpoint: endpoint.map(|value| format!("{value}/v1/metrics")),
            traces_endpoint: endpoint.map(|value| format!("{value}/v1/traces")),
            protocol: "http/protobuf",
            metrics_interval_seconds,
        }
    }
}

/// Service and build metadata returned by `/meta?format=json`.
#[derive(Serialize)]
pub struct ServiceMeta {
    pub name: &'static str,
    pub version: &'static str,
    pub version_string: String,
    pub git_commit: Option<&'static str>,
    pub git_dirty: Option<bool>,
    pub build_time: &'static str,
    pub build_target: &'static str,
    pub rust_version: &'static str,
    pub api_version: u32,
    pub gateway_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub interface: String,
    pub socks5: SocketAddr,
    pub netstat: String,
    pub upstream_dns: Option<SocketAddr>,
    pub otel: OtelMeta,
}

impl ServiceMeta {
    pub fn new(runtime: RuntimeMeta) -> Self {
        let git_commit = (!build::SHORT_COMMIT.is_empty()).then_some(build::SHORT_COMMIT);

        Self {
            name: build::PROJECT_NAME,
            version: build::PKG_VERSION,
            version_string: crate::version(),
            git_commit,
            git_dirty: git_commit.map(|_| !build::GIT_CLEAN),
            build_time: build::BUILD_TIME_3339,
            build_target: build::BUILD_TARGET,
            rust_version: build::RUST_VERSION,
            api_version: 1,
            gateway_ip: runtime.gateway_ip,
            subnet_mask: runtime.subnet_mask,
            interface: runtime.interface,
            socks5: runtime.socks5,
            netstat: runtime.netstat,
            upstream_dns: runtime.upstream_dns,
            otel: runtime.otel,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Format {
    Text,
    Json,
}

#[derive(Deserialize)]
struct FormatQuery {
    format: Option<Format>,
}

struct AppState {
    tcp: tcp::StatsMap,
    udp: udp::StatsMap,
    meta: ServiceMeta,
}

#[derive(Tabled, Serialize)]
struct SocketEntry {
    #[tabled(rename = "Proto")]
    proto: &'static str,
    #[tabled(rename = "Recv-Q")]
    recv_queue: usize,
    #[tabled(rename = "Send-Q")]
    send_queue: usize,
    #[tabled(rename = "Source Address")]
    source: SocketAddrV4,
    #[tabled(rename = "Destination Address")]
    destination: SocketAddrV4,
    #[tabled(rename = "State")]
    state: &'static str,
}

#[derive(Tabled, Serialize)]
struct TcpSocketEntry {
    #[tabled(inline)]
    #[serde(flatten)]
    socket: SocketEntry,
    #[tabled(rename = "Congestion On")]
    congestion_limited: bool,
    #[tabled(rename = "Congestion State")]
    congestion_state: &'static str,
    #[tabled(rename = "Congestion Window")]
    congestion_window: usize,
    #[tabled(rename = "Congestion Times")]
    congestion_times: usize,
    #[tabled(rename = "Min-RTT")]
    min_rtt_us: usize,
    #[tabled(rename = "SRTT")]
    srtt_us: usize,
    #[tabled(rename = "Remote Window")]
    remote_window: usize,
    #[tabled(rename = "TX Bytes")]
    tx_bytes: usize,
    #[tabled(rename = "RX Bytes")]
    rx_bytes: usize,
}

#[derive(Tabled, Serialize)]
struct UdpSocketEntry {
    #[tabled(rename = "Source Address")]
    source: SocketAddrV4,
    #[tabled(rename = "TX Packets")]
    tx_packets: usize,
    #[tabled(rename = "RX Packets")]
    rx_packets: usize,
    #[tabled(rename = "TX Bytes")]
    tx_bytes: usize,
    #[tabled(rename = "RX Bytes")]
    rx_bytes: usize,
}

#[derive(Serialize)]
struct NetstatJson {
    tcp: Vec<TcpSocketEntry>,
    udp: Vec<UdpSocketEntry>,
}

#[derive(Tabled)]
struct MetaEntry {
    #[tabled(rename = "Field")]
    field: &'static str,
    #[tabled(rename = "Value")]
    value: String,
}

impl MetaEntry {
    fn new(field: &'static str, value: impl Into<String>) -> Self {
        Self {
            field,
            value: value.into(),
        }
    }
}

fn format_table<T>(rows: Vec<T>) -> String
where
    T: Tabled,
{
    let mut table = Table::new(rows);
    table.with(Style::empty());
    table.to_string()
}

fn text_response<T>(rows: Vec<T>) -> Response
where
    T: Tabled,
{
    format_table(rows).into_response()
}

fn collect_socket_entries(state: &AppState) -> Vec<SocketEntry> {
    let mut entries = Vec::new();

    state.tcp.for_each(|k, v| {
        entries.push(SocketEntry {
            proto: "tcp4",
            recv_queue: v.get_recv_queue(),
            send_queue: v.get_send_queue(),
            source: k.source,
            destination: k.destination,
            state: v.get_state().to_str(),
        });
    });

    state.udp.for_each(|k, _| {
        entries.push(SocketEntry {
            proto: "udp4",
            recv_queue: 0,
            send_queue: 0,
            source: *k,
            destination: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            state: "",
        });
    });

    entries
}

fn collect_tcp_entries(stats: &tcp::StatsMap) -> Vec<TcpSocketEntry> {
    let mut entries = Vec::new();

    stats.for_each(|k, v| {
        entries.push(TcpSocketEntry {
            socket: SocketEntry {
                proto: "tcp4",
                recv_queue: v.get_recv_queue(),
                send_queue: v.get_send_queue(),
                source: k.source,
                destination: k.destination,
                state: v.get_state().to_str(),
            },
            congestion_limited: v.get_congestion_limited(),
            congestion_state: v.get_congestion_state().to_str(),
            congestion_window: v.get_congestion_window(),
            congestion_times: v.get_congestion_times(),
            min_rtt_us: v.get_min_rtt(),
            srtt_us: v.get_srtt(),
            remote_window: v.get_remote_window(),
            tx_bytes: v.get_tx_bytes(),
            rx_bytes: v.get_rx_bytes(),
        });
    });

    entries
}

fn collect_udp_entries(stats: &udp::StatsMap) -> Vec<UdpSocketEntry> {
    let mut entries = Vec::new();

    stats.for_each(|k, v| {
        entries.push(UdpSocketEntry {
            source: *k,
            tx_packets: v.get_tx_packets(),
            rx_packets: v.get_rx_packets(),
            tx_bytes: v.get_tx_bytes(),
            rx_bytes: v.get_rx_bytes(),
        });
    });

    entries
}

fn meta_entries(meta: &ServiceMeta) -> Vec<MetaEntry> {
    let git_commit = meta.git_commit.unwrap_or("-");
    let git_dirty = meta
        .git_dirty
        .map(|dirty| dirty.to_string())
        .unwrap_or_else(|| "-".to_string());
    let interface = if meta.interface.is_empty() {
        "-"
    } else {
        meta.interface.as_str()
    };
    let upstream_dns = meta
        .upstream_dns
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "-".to_string());
    let otel_endpoint = meta
        .otel
        .endpoint
        .clone()
        .unwrap_or_else(|| "-".to_string());
    let otel_metrics = meta
        .otel
        .metrics_endpoint
        .clone()
        .unwrap_or_else(|| "-".to_string());
    let otel_traces = meta
        .otel
        .traces_endpoint
        .clone()
        .unwrap_or_else(|| "-".to_string());

    vec![
        MetaEntry::new("Name", meta.name),
        MetaEntry::new("Version", meta.version),
        MetaEntry::new("Version String", meta.version_string.as_str()),
        MetaEntry::new("Git Commit", git_commit),
        MetaEntry::new("Git Dirty", git_dirty),
        MetaEntry::new("Build Time", meta.build_time),
        MetaEntry::new("Build Target", meta.build_target),
        MetaEntry::new("Rust Version", meta.rust_version),
        MetaEntry::new("API Version", meta.api_version.to_string()),
        MetaEntry::new("Gateway IP", meta.gateway_ip.to_string()),
        MetaEntry::new("Subnet Mask", meta.subnet_mask.to_string()),
        MetaEntry::new("Interface", interface),
        MetaEntry::new("SOCKS5", meta.socks5.to_string()),
        MetaEntry::new("Netstat Listen", meta.netstat.as_str()),
        MetaEntry::new("Upstream DNS", upstream_dns),
        MetaEntry::new("OTel Enabled", meta.otel.enabled.to_string()),
        MetaEntry::new("OTel Endpoint", otel_endpoint),
        MetaEntry::new("OTel Metrics", otel_metrics),
        MetaEntry::new("OTel Traces", otel_traces),
        MetaEntry::new("OTel Protocol", meta.otel.protocol),
        MetaEntry::new(
            "OTel Interval",
            format!("{}s", meta.otel.metrics_interval_seconds),
        ),
    ]
}

async fn meta(State(state): State<Arc<AppState>>, Query(query): Query<FormatQuery>) -> Response {
    match query.format.unwrap_or(Format::Text) {
        Format::Text => text_response(meta_entries(&state.meta)),
        Format::Json => Json(&state.meta).into_response(),
    }
}

async fn netstat(State(state): State<Arc<AppState>>, Query(query): Query<FormatQuery>) -> Response {
    match query.format.unwrap_or(Format::Text) {
        Format::Text => text_response(collect_socket_entries(&state)),
        Format::Json => Json(NetstatJson {
            tcp: collect_tcp_entries(&state.tcp),
            udp: collect_udp_entries(&state.udp),
        })
        .into_response(),
    }
}

async fn netstat_tcp(
    State(state): State<Arc<AppState>>,
    Query(query): Query<FormatQuery>,
) -> Response {
    let rows = collect_tcp_entries(&state.tcp);

    match query.format.unwrap_or(Format::Text) {
        Format::Text => text_response(rows),
        Format::Json => Json(rows).into_response(),
    }
}

async fn netstat_udp(
    State(state): State<Arc<AppState>>,
    Query(query): Query<FormatQuery>,
) -> Response {
    let rows = collect_udp_entries(&state.udp);

    match query.format.unwrap_or(Format::Text) {
        Format::Text => text_response(rows),
        Format::Json => Json(rows).into_response(),
    }
}

fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/meta", get(meta))
        .route("/netstat", get(netstat))
        .route("/netstat/tcp", get(netstat_tcp))
        .route("/netstat/udp", get(netstat_udp))
        .with_state(state)
}

pub async fn serve(
    listen: &str,
    tcp_stats: tcp::StatsMap,
    udp_stats: udp::StatsMap,
    meta: ServiceMeta,
) {
    let state = Arc::new(AppState {
        tcp: tcp_stats,
        udp: udp_stats,
        meta,
    });
    let app = router(state);

    let listener = TcpListener::bind(listen).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{HeaderMap, Request, StatusCode, header};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;

    fn test_state(otel: Option<&str>) -> Arc<AppState> {
        let runtime = RuntimeMeta {
            gateway_ip: Ipv4Addr::new(10, 6, 0, 1),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            interface: "en0".to_string(),
            socks5: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 1080)),
            netstat: "127.0.0.1:3080".to_string(),
            upstream_dns: None,
            otel: OtelMeta::new(otel, 15),
        };

        Arc::new(AppState {
            tcp: tcp::StatsMap::default(),
            udp: udp::StatsMap::default(),
            meta: ServiceMeta::new(runtime),
        })
    }

    async fn request(app: Router, uri: &str) -> (StatusCode, HeaderMap, String) {
        let response = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();

        (status, headers, String::from_utf8(body.to_vec()).unwrap())
    }

    fn content_type(headers: &HeaderMap) -> &str {
        headers[header::CONTENT_TYPE].to_str().unwrap()
    }

    #[tokio::test]
    async fn netstat_defaults_to_text() {
        let app = router(test_state(None));
        let (status, headers, body) = request(app, "/netstat").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type(&headers), "text/plain; charset=utf-8");
        assert!(body.contains("Proto"));
        assert!(body.contains("Recv-Q"));
        assert!(body.contains("State"));
    }

    #[tokio::test]
    async fn netstat_json_contains_tcp_and_udp_arrays() {
        let app = router(test_state(None));
        let (status, headers, body) = request(app, "/netstat?format=json").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type(&headers), "application/json");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({"tcp": [], "udp": []})
        );
    }

    #[tokio::test]
    async fn netstat_tcp_json_is_an_array() {
        let app = router(test_state(None));
        let (status, headers, body) = request(app, "/netstat/tcp?format=json").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type(&headers), "application/json");
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!([]));
    }

    #[tokio::test]
    async fn netstat_udp_json_is_an_array() {
        let app = router(test_state(None));
        let (status, headers, body) = request(app, "/netstat/udp?format=json").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type(&headers), "application/json");
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!([]));
    }

    #[tokio::test]
    async fn unknown_format_is_rejected() {
        let app = router(test_state(None));
        let (status, _, _) = request(app, "/netstat?format=yaml").await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn meta_defaults_to_text() {
        let app = router(test_state(Some("http://127.0.0.1:4318")));
        let (status, headers, body) = request(app, "/meta").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type(&headers), "text/plain; charset=utf-8");
        assert!(body.contains("Gateway IP"));
        assert!(body.contains("10.6.0.1"));
        assert!(body.contains("OTel Enabled"));
        assert!(body.contains("http://127.0.0.1:4318/v1/metrics"));
    }

    #[tokio::test]
    async fn meta_json_reports_build_and_runtime_info() {
        let app = router(test_state(Some("http://127.0.0.1:4318")));
        let (status, headers, body) = request(app, "/meta?format=json").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type(&headers), "application/json");

        let value: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["name"], build::PROJECT_NAME);
        assert_eq!(value["version"], build::PKG_VERSION);
        assert_eq!(value["gateway_ip"], "10.6.0.1");
        assert_eq!(value["subnet_mask"], "255.255.255.0");
        assert_eq!(value["interface"], "en0");
        assert_eq!(value["socks5"], "127.0.0.1:1080");
        assert_eq!(value["netstat"], "127.0.0.1:3080");
        assert_eq!(value["otel"]["enabled"], true);
        assert_eq!(
            value["otel"]["metrics_endpoint"],
            "http://127.0.0.1:4318/v1/metrics"
        );
        assert_eq!(
            value["otel"]["traces_endpoint"],
            "http://127.0.0.1:4318/v1/traces"
        );
        assert_eq!(value["otel"]["metrics_interval_seconds"], 15);
        assert!(value.get("cargo_manifest_dir").is_none());
        assert!(value.get("commit_email").is_none());
    }

    #[tokio::test]
    async fn meta_json_reports_disabled_otel() {
        let app = router(test_state(None));
        let (_, _, body) = request(app, "/meta?format=json").await;

        let value: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["otel"]["enabled"], false);
        assert!(value["otel"]["endpoint"].is_null());
        assert!(value["otel"]["metrics_endpoint"].is_null());
    }

    #[test]
    fn tcp_json_is_flat_and_keeps_state_separate() {
        let row = TcpSocketEntry {
            socket: SocketEntry {
                proto: "tcp4",
                recv_queue: 0,
                send_queue: 0,
                source: SocketAddrV4::new(Ipv4Addr::new(10, 6, 0, 2), 52831),
                destination: SocketAddrV4::new(Ipv4Addr::new(142, 250, 72, 14), 443),
                state: "Estab",
            },
            congestion_limited: true,
            congestion_state: "Recovery",
            congestion_window: 65535,
            congestion_times: 2,
            min_rtt_us: 11800,
            srtt_us: 12300,
            remote_window: 65535,
            tx_bytes: 88123,
            rx_bytes: 204800,
        };

        let value = serde_json::to_value(row).unwrap();
        assert_eq!(value["proto"], "tcp4");
        assert_eq!(value["source"], "10.6.0.2:52831");
        assert_eq!(value["destination"], "142.250.72.14:443");
        assert_eq!(value["state"], "Estab");
        assert_eq!(value["congestion_state"], "Recovery");
        assert_eq!(value["min_rtt_us"], 11800);
        assert_eq!(value["congestion_window"], 65535);
    }

    #[test]
    fn udp_json_uses_byte_and_packet_counters() {
        let row = UdpSocketEntry {
            source: SocketAddrV4::new(Ipv4Addr::new(10, 6, 0, 2), 5353),
            tx_packets: 12,
            rx_packets: 14,
            tx_bytes: 960,
            rx_bytes: 1120,
        };

        let value = serde_json::to_value(row).unwrap();
        assert_eq!(value["source"], "10.6.0.2:5353");
        assert_eq!(value["tx_packets"], 12);
        assert_eq!(value["rx_packets"], 14);
        assert_eq!(value["tx_bytes"], 960);
        assert_eq!(value["rx_bytes"], 1120);
    }

    #[test]
    fn text_table_columns_are_unchanged() {
        let text = format_table(vec![SocketEntry {
            proto: "tcp4",
            recv_queue: 0,
            send_queue: 0,
            source: SocketAddrV4::new(Ipv4Addr::new(10, 6, 0, 2), 52831),
            destination: SocketAddrV4::new(Ipv4Addr::new(142, 250, 72, 14), 443),
            state: "Estab",
        }]);

        let header = text.lines().next().unwrap();
        let columns = [
            "Proto",
            "Recv-Q",
            "Send-Q",
            "Source Address",
            "Destination Address",
            "State",
        ];
        let positions: Vec<_> = columns
            .iter()
            .map(|column| header.find(column).unwrap())
            .collect();

        assert!(positions.windows(2).all(|window| window[0] < window[1]));
        assert!(text.contains("10.6.0.2:52831"));
        assert!(text.contains("142.250.72.14:443"));
    }

    #[test]
    fn tcp_text_columns_are_unchanged() {
        let text = format_table(vec![TcpSocketEntry {
            socket: SocketEntry {
                proto: "tcp4",
                recv_queue: 0,
                send_queue: 0,
                source: SocketAddrV4::new(Ipv4Addr::new(10, 6, 0, 2), 52831),
                destination: SocketAddrV4::new(Ipv4Addr::new(142, 250, 72, 14), 443),
                state: "Estab",
            },
            congestion_limited: false,
            congestion_state: "SlowStart",
            congestion_window: 65535,
            congestion_times: 0,
            min_rtt_us: 11800,
            srtt_us: 12300,
            remote_window: 65535,
            tx_bytes: 88123,
            rx_bytes: 204800,
        }]);

        let header = text.lines().next().unwrap();
        let columns = [
            "Proto",
            "Recv-Q",
            "Send-Q",
            "Source Address",
            "Destination Address",
            "State",
            "Congestion On",
            "Congestion State",
            "Congestion Window",
            "Congestion Times",
            "Min-RTT",
            "SRTT",
            "Remote Window",
            "TX Bytes",
            "RX Bytes",
        ];
        let positions: Vec<_> = columns
            .iter()
            .map(|column| header.find(column).unwrap())
            .collect();

        assert!(positions.windows(2).all(|window| window[0] < window[1]));
    }

    #[test]
    fn udp_text_columns_are_unchanged() {
        let text = format_table(vec![UdpSocketEntry {
            source: SocketAddrV4::new(Ipv4Addr::new(10, 6, 0, 2), 5353),
            tx_packets: 12,
            rx_packets: 14,
            tx_bytes: 960,
            rx_bytes: 1120,
        }]);

        let header = text.lines().next().unwrap();
        let columns = [
            "Source Address",
            "TX Packets",
            "RX Packets",
            "TX Bytes",
            "RX Bytes",
        ];
        let positions: Vec<_> = columns
            .iter()
            .map(|column| header.find(column).unwrap())
            .collect();

        assert!(positions.windows(2).all(|window| window[0] < window[1]));
    }
}
