use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use parking_lot::{Condvar, Mutex};

use crate::abi::lk_status_t;
use crate::diagnostics::FfiDiagnostics;
use crate::error::FfiError;
use crate::runtime::runtime;
use crate::types::{lk_dns_resolver_t, lk_proxy_provider_t};

type CookieValueCache = HashMap<(String, String), Box<[u8]>>;

#[derive(Clone, Copy, Debug, Default)]
pub enum PresetKind {
    Chrome131,
    Chrome144,
    Chrome145,
    Chrome146,
    Chrome147,
    Chrome148,
    Chrome149,
    Chrome150,
    Chrome151,
    Chrome152,
    Chrome153,
    Chrome154,
    #[default]
    Chrome155,
    Chrome156,
    Chrome157,
    Chrome158,
    Chrome159,
    Firefox133,
    Firefox147,
    Firefox156,
    Safari18,
    Safari26,
}

pub struct ClientBuilderState {
    pub attempt_limits: lkrequest::AttemptLimits,
    pub trust_anchor_policy: lkrequest::TrustAnchorPolicy,
    pub trust_anchor_bindings: Vec<lkrequest::TrustAnchorBinding>,
    pub preset: PresetKind,
    pub preset_override: Option<lkrequest::preset::ClientPreset>,
    pub tls_profile: Option<lkrequest::lktls::profile::TlsProfile>,
    pub quic_tls_profile: Option<Option<lkrequest::lktls::profile::TlsProfile>>,
    pub h2_preset: Option<PresetKind>,
    pub h2_profile: Option<lkrequest::h2::H2Profile>,
    pub dns_timeout_ms: Option<Option<u64>>,
    pub tcp_connect_timeout_ms: Option<Option<u64>>,
    pub tls_handshake_timeout_ms: Option<Option<u64>>,
    pub quic_connect_timeout_ms: Option<Option<u64>>,
    pub ttfb_timeout_ms: Option<Option<u64>>,
    pub total_timeout_ms: Option<Option<u64>>,
    pub read_idle_timeout_ms: Option<u64>,
    pub verify: bool,
    pub use_native_certs: bool,
    pub dns_source: Option<ClientDnsSource>,
    pub max_outstanding_ops: usize,
    pub ca_der_certs: Vec<Vec<u8>>,
    pub default_headers: Vec<(String, String)>,
    pub http1_title_case_headers: bool,
    pub header_order: Vec<String>,
    pub h3_header_order: Vec<String>,
    pub cookie_order: Vec<String>,
    pub ech_config: Option<Vec<u8>>,
    pub quic_profile_json: Option<Option<String>>,
    pub session_resumption: Option<lkrequest::lktls::profile::types::SessionResumptionConfig>,
    pub tls_session_cache_enabled: Option<bool>,
    pub tls_session_cache_ttl_ms: Option<u64>,
    pub tcp_fingerprint_ja4t: Option<String>,
    pub max_response_body_size: Option<usize>,
    pub max_header_count: Option<usize>,
    pub max_header_size: Option<usize>,
    pub max_headers_total_size: Option<usize>,
    pub min_transfer_rate: Option<usize>,
    pub transfer_rate_window_ms: Option<u64>,
    pub max_connections_per_session: Option<usize>,
    pub fallback_h2_to_h1: Option<bool>,
    pub fallback_proxy_to_direct: Option<bool>,
    pub fallback_retry_on_connection_close: Option<bool>,
    pub keylog_file: Option<String>,
    /// Randomization tier: 0=off, 1=extension_order, 2=recombine, 3=full.
    pub randomize_mode: u8,
    /// Layer bitmask for synthetic modes (TLS=1, H2=2, QUIC=4; 0=all).
    pub randomize_layers: u32,
    /// Outer-connection settings for `masque://` routes, from
    /// `lk_client_builder_set_masque_config`. `None` leaves the Rust-side
    /// default (OS trust store, no extra roots).
    #[cfg(feature = "masque")]
    pub masque: Option<lkrequest::proxy::MasqueOuterConfig>,
}

impl Default for ClientBuilderState {
    fn default() -> Self {
        Self {
            attempt_limits: Default::default(),
            trust_anchor_policy: Default::default(),
            trust_anchor_bindings: Vec::new(),
            preset: PresetKind::default(),
            preset_override: None,
            tls_profile: None,
            quic_tls_profile: None,
            h2_preset: None,
            h2_profile: None,
            dns_timeout_ms: None,
            tcp_connect_timeout_ms: None,
            tls_handshake_timeout_ms: None,
            quic_connect_timeout_ms: None,
            ttfb_timeout_ms: None,
            total_timeout_ms: None,
            read_idle_timeout_ms: None,
            verify: true,
            use_native_certs: true,
            dns_source: None,
            max_outstanding_ops: 4096,
            ca_der_certs: Vec::new(),
            default_headers: Vec::new(),
            http1_title_case_headers: true,
            header_order: Vec::new(),
            h3_header_order: Vec::new(),
            cookie_order: Vec::new(),
            ech_config: None,
            quic_profile_json: None,
            session_resumption: None,
            tls_session_cache_enabled: None,
            tls_session_cache_ttl_ms: None,
            tcp_fingerprint_ja4t: None,
            max_response_body_size: None,
            max_header_count: None,
            max_header_size: None,
            max_headers_total_size: None,
            min_transfer_rate: None,
            transfer_rate_window_ms: None,
            max_connections_per_session: None,
            fallback_h2_to_h1: None,
            fallback_proxy_to_direct: None,
            fallback_retry_on_connection_close: None,
            keylog_file: None,
            randomize_mode: 0,
            randomize_layers: 0,
            #[cfg(feature = "masque")]
            masque: None,
        }
    }
}

pub enum ClientDnsSource {
    Config(lkrequest::DnsConfig),
    Callback(Arc<FfiDnsResolver>),
}

pub struct ClientShared {
    pub client: lkrequest::Client,
    pub outstanding_ops: AtomicUsize,
    pub max_outstanding_ops: usize,
}

impl ClientShared {
    pub fn try_reserve_outstanding(&self) -> bool {
        loop {
            let current = self.outstanding_ops.load(Ordering::Relaxed);
            if current >= self.max_outstanding_ops {
                return false;
            }
            if self
                .outstanding_ops
                .compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
        }
    }

    pub fn release_outstanding(&self) {
        self.outstanding_ops.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct ClientHandle {
    pub shared: Arc<ClientShared>,
    pub fingerprint_json: std::sync::OnceLock<Vec<u8>>,
}

pub struct ClientBuilderHandle {
    pub state: ClientBuilderState,
}

pub struct SessionShared {
    pub session: lkrequest::Session,
    pub client: Arc<ClientShared>,
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub enum CookieJsonCacheKey {
    NameValues(String),
    WithAttrs(String),
    AllWithAttrs,
}

pub struct SessionHandle {
    pub shared: Arc<SessionShared>,
    pub cookie_json_cache: Mutex<HashMap<CookieJsonCacheKey, Box<[u8]>>>,
    pub cookie_value_cache: Mutex<CookieValueCache>,
}

impl SessionHandle {
    pub fn new(shared: Arc<SessionShared>) -> Self {
        Self {
            shared,
            cookie_json_cache: Mutex::new(HashMap::new()),
            cookie_value_cache: Mutex::new(HashMap::new()),
        }
    }
}

pub struct SessionBuilderState {
    pub attempt_limits: lkrequest::AttemptLimits,
    pub client: Arc<ClientShared>,
    pub proxy: Option<String>,
    /// Set by `lk_session_builder_set_proxy_config`; takes precedence over
    /// `proxy` (the URL form cannot express every credential).
    pub proxy_config: Option<lkrequest::proxy::ProxyConfig>,
    pub redirect_policy: lkrequest::RedirectPolicy,
    pub ech_config: Option<Vec<u8>>,
    pub preferred_http_version: SessionHttpVersionPreference,
    pub default_accept_encoding: Option<lkrequest::AcceptEncoding>,
    pub max_connections: Option<usize>,
    pub idle_timeout_ms: Option<u64>,
    pub retry_policy: SessionRetryPolicy,
    pub header_order: Vec<String>,
    pub h3_header_order: Vec<String>,
    pub cookie_order: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionHttpVersionPreference {
    Auto,
    Http1Only,
    Http2Only,
    Http3Only,
    Http3WithFallback,
}

pub enum SessionRetryPolicy {
    None,
    Fixed {
        max_retries: u32,
        interval_ms: u64,
    },
    Exponential {
        max_retries: u32,
        base_delay_ms: u64,
        max_delay_ms: u64,
        jitter: bool,
    },
}

impl SessionBuilderState {
    pub fn new(client: Arc<ClientShared>) -> Self {
        Self {
            attempt_limits: Default::default(),
            client,
            proxy: None,
            proxy_config: None,
            redirect_policy: lkrequest::RedirectPolicy::default(),
            ech_config: None,
            preferred_http_version: SessionHttpVersionPreference::Auto,
            default_accept_encoding: None,
            max_connections: None,
            idle_timeout_ms: None,
            retry_policy: SessionRetryPolicy::None,
            header_order: Vec::new(),
            h3_header_order: Vec::new(),
            cookie_order: Vec::new(),
        }
    }
}

pub struct MultipartHandle {
    pub multipart: lkrequest::multipart::Multipart,
}

pub enum RequestBody {
    None,
    Bytes(Vec<u8>),
    Text(String),
    JsonText(String),
    Form(Vec<(String, String)>),
    Multipart(lkrequest::multipart::Multipart),
}

pub struct RequestConfig {
    pub attempt_limits: lkrequest::AttemptLimits,
    pub observe_attempts: bool,
    pub h2_priority_weight: Option<u8>,
    pub method: http::Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub query: Vec<(String, String)>,
    pub body: RequestBody,
    pub timeout_ms: Option<u64>,
    pub auto_decompress: bool,
    pub cookies: Vec<(String, String)>,
    pub cookie_overrides: Vec<(String, String)>,
    pub basic_auth: Option<(String, Option<String>)>,
    pub bearer_auth: Option<String>,
    pub accept_encoding_header_present: bool,
    pub proxy_override: Option<String>,
    pub version_override: Option<lkrequest::PreferredHttpVersion>,
    pub accept_encoding_override: Option<lkrequest::AcceptEncoding>,
    pub header_order: Vec<String>,
    pub h3_header_order: Vec<String>,
    pub cookie_order: Vec<String>,
}

impl RequestConfig {
    pub fn new(method: http::Method, url: String) -> Self {
        Self {
            attempt_limits: Default::default(),
            observe_attempts: false,
            h2_priority_weight: None,
            method,
            url,
            headers: Vec::new(),
            query: Vec::new(),
            body: RequestBody::None,
            timeout_ms: None,
            auto_decompress: true,
            cookies: Vec::new(),
            cookie_overrides: Vec::new(),
            basic_auth: None,
            bearer_auth: None,
            accept_encoding_header_present: false,
            proxy_override: None,
            version_override: None,
            accept_encoding_override: None,
            header_order: Vec::new(),
            h3_header_order: Vec::new(),
            cookie_order: Vec::new(),
        }
    }
}

pub enum RequestLifecycle {
    Building,
    Consumed,
}

pub struct RequestState {
    pub lifecycle: RequestLifecycle,
    pub config: RequestConfig,
}

pub struct SessionPoolGuardShared {
    pub guard: Mutex<Option<lkrequest::session_pool::SessionGuard>>,
}

impl Drop for SessionPoolGuardShared {
    fn drop(&mut self) {
        let Some(guard) = self.guard.get_mut().take() else {
            return;
        };

        if tokio::runtime::Handle::try_current().is_ok() {
            drop(guard);
            return;
        }

        runtime().block_on(async move {
            drop(guard);
            tokio::task::yield_now().await;
        });
    }
}

pub enum RequestOwner {
    Direct(Arc<SessionShared>),
    Pooled(Arc<SessionPoolGuardShared>),
}

pub struct RequestHandle {
    pub client: Arc<ClientShared>,
    pub owner: RequestOwner,
    pub state: Mutex<RequestState>,
}

pub struct ResponseHandle {
    pub observer: Option<lkrequest::AttemptObserver>,
    pub response: lkrequest::Response,
    pub diagnostics: FfiDiagnostics,
    pub diagnostics_json: std::sync::OnceLock<Vec<u8>>,
    pub cookies: std::sync::OnceLock<Vec<(String, String)>>,
}

pub enum StreamLifecycle {
    Open,
    Eof,
    Failed,
    Closed,
}

pub struct StreamingState {
    pub lifecycle: StreamLifecycle,
    pub response: Option<lkrequest::StreamingResponse>,
    pub last_chunk: Vec<u8>,
    pub last_is_final: bool,
    pub last_error: Option<FfiError>,
    pub active_read_op: bool,
}

pub struct StreamingShared {
    pub state: Mutex<StreamingState>,
}

pub struct StreamingResponseHandle {
    pub observer: Option<lkrequest::AttemptObserver>,
    pub client: Arc<ClientShared>,
    pub shared: Arc<StreamingShared>,
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    pub auto_decompress: bool,
    pub diagnostics: FfiDiagnostics,
    pub diagnostics_json: std::sync::OnceLock<Vec<u8>>,
}

pub struct ErrorHandle {
    pub observer: Option<lkrequest::AttemptObserver>,
    pub error: FfiError,
    pub diagnostics: FfiDiagnostics,
    pub diagnostics_json: std::sync::OnceLock<Vec<u8>>,
}

pub struct StreamChunk {
    pub stream: Arc<StreamingShared>,
    pub data: Vec<u8>,
    pub is_final: bool,
}

pub struct FfiDnsResolver {
    pub resolver: lk_dns_resolver_t,
}

impl FfiDnsResolver {
    pub fn validate(&self) -> Result<(), FfiError> {
        if self.resolver.resolve.is_none() {
            return Err(FfiError::invalid_argument(
                "dns resolver resolve callback is null",
            ));
        }
        Ok(())
    }

    fn parse_socket_addrs_json(&self, bytes: &[u8]) -> io::Result<Vec<SocketAddr>> {
        let values: Vec<String> = serde_json::from_slice(bytes).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("custom DNS resolver returned invalid resolve JSON: {err}"),
            )
        })?;

        let mut addrs = Vec::with_capacity(values.len());
        for value in values {
            let addr: SocketAddr = value.parse().map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("custom DNS resolver returned invalid socket address '{value}': {err}"),
                )
            })?;
            addrs.push(addr);
        }
        Ok(addrs)
    }

    fn parse_https_record_json(
        &self,
        bytes: &[u8],
    ) -> io::Result<Option<lkrequest::dns::HttpsRecord>> {
        serde_json::from_slice(bytes).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("custom DNS resolver returned invalid HTTPS record JSON: {err}"),
            )
        })
    }
}

impl Drop for FfiDnsResolver {
    fn drop(&mut self) {
        if let Some(destroy) = self.resolver.destroy {
            unsafe {
                destroy(self.resolver.context);
            }
        }
    }
}

unsafe impl Send for FfiDnsResolver {}
unsafe impl Sync for FfiDnsResolver {}

#[async_trait::async_trait]
impl lkrequest::DnsResolver for FfiDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let callback = self
            .resolver
            .resolve
            .ok_or_else(|| io::Error::other("custom DNS resolver resolve callback missing"))?;

        let mut json_ptr = std::ptr::null();
        let mut json_len = 0usize;
        let status = unsafe {
            callback(
                self.resolver.context,
                host.as_ptr().cast(),
                host.len(),
                port,
                &mut json_ptr,
                &mut json_len,
            )
        };

        if status != lk_status_t::LK_OK {
            return Err(io::Error::other(format!(
                "custom DNS resolver resolve callback failed for {host}:{port}",
            )));
        }

        if json_ptr.is_null() || json_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("custom DNS resolver returned no addresses for {host}:{port}"),
            ));
        }

        let bytes = unsafe { std::slice::from_raw_parts(json_ptr.cast::<u8>(), json_len) };
        let addrs = self.parse_socket_addrs_json(bytes)?;
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("custom DNS resolver returned no addresses for {host}:{port}"),
            ));
        }
        Ok(addrs)
    }

    async fn lookup_https(&self, host: &str) -> io::Result<Option<lkrequest::dns::HttpsRecord>> {
        let Some(callback) = self.resolver.lookup_https else {
            return Ok(None);
        };

        let mut json_ptr = std::ptr::null();
        let mut json_len = 0usize;
        let status = unsafe {
            callback(
                self.resolver.context,
                host.as_ptr().cast(),
                host.len(),
                &mut json_ptr,
                &mut json_len,
            )
        };

        if status != lk_status_t::LK_OK {
            return Err(io::Error::other(format!(
                "custom DNS resolver HTTPS lookup callback failed for {host}",
            )));
        }

        if json_ptr.is_null() || json_len == 0 {
            return Ok(None);
        }

        let bytes = unsafe { std::slice::from_raw_parts(json_ptr.cast::<u8>(), json_len) };
        self.parse_https_record_json(bytes)
    }
}

pub struct FfiProxyProvider {
    pub provider: lk_proxy_provider_t,
}

impl FfiProxyProvider {
    pub fn validate(&self) -> Result<(), FfiError> {
        if self.provider.next_proxy.is_none() {
            return Err(FfiError::invalid_argument(
                "proxy provider next_proxy callback is null",
            ));
        }
        Ok(())
    }
}

impl Drop for FfiProxyProvider {
    fn drop(&mut self) {
        if let Some(destroy) = self.provider.destroy {
            unsafe {
                destroy(self.provider.context);
            }
        }
    }
}

unsafe impl Send for FfiProxyProvider {}
unsafe impl Sync for FfiProxyProvider {}

impl lkrequest::proxy::ProxyProvider for FfiProxyProvider {
    fn next_proxy(&self) -> Option<lkrequest::proxy::ProxyConfig> {
        let callback = self.provider.next_proxy?;
        let mut url_ptr = std::ptr::null();
        let mut url_len = 0usize;
        let status = unsafe { callback(self.provider.context, &mut url_ptr, &mut url_len) };
        if status != lk_status_t::LK_OK || url_ptr.is_null() {
            return None;
        }

        let bytes = unsafe { std::slice::from_raw_parts(url_ptr.cast::<u8>(), url_len) };
        let url = std::str::from_utf8(bytes).ok()?;
        lkrequest::proxy::ProxyConfig::parse(url).ok()
    }

    fn len(&self) -> usize {
        self.provider
            .len
            .map(|callback| unsafe { callback(self.provider.context) })
            .unwrap_or_default()
    }

    fn is_dynamic(&self) -> bool {
        self.provider
            .is_dynamic
            .map(|callback| unsafe { callback(self.provider.context) })
            .unwrap_or(false)
    }
}

pub struct PoolBuilderState {
    pub proxies: Vec<lkrequest::proxy::ProxyConfig>,
    pub rotation: lkrequest::proxy::RotationStrategy,
    pub bad_proxy_config: lkrequest::session_pool::BadProxyConfig,
    pub health_check: Option<lkrequest::session_pool::HealthCheckConfig>,
    pub provider: Option<FfiProxyProvider>,
    pub proxy_buffer: Option<usize>,
    /// Outer-connection settings for a MASQUE `tunnel_probe`, from
    /// `lk_*_pool_builder_set_masque_tunnel_probe`.
    ///
    /// Kept beside `health_check` rather than folded into it because
    /// `lk_*_pool_builder_set_health_check` replaces that whole config from
    /// `Default`: merging at build time is what makes the two setters
    /// order-independent from C, where there is no builder chain to make the
    /// order obvious.
    #[cfg(feature = "masque")]
    pub masque_probe: Option<lkrequest::proxy::MasqueOuterConfig>,
}

/// Fold a configured MASQUE probe into the health check it belongs to.
///
/// Turning the probe on needs both halves: the flag, and the trust anchors the
/// outer connection is verified against. `HealthCheckConfig` documents why
/// there is no default for the second — probing a privately-fronted proxy
/// against the OS store blacklists a *healthy* proxy — so a C caller that asked
/// for the probe without configuring health checking at all is told, rather
/// than handed a pool that quietly never probes.
#[cfg(feature = "masque")]
pub fn apply_masque_probe(state: &mut PoolBuilderState) -> Result<(), FfiError> {
    let Some(outer) = state.masque_probe.clone() else {
        return Ok(());
    };
    let Some(health_check) = state.health_check.as_mut() else {
        return Err(FfiError::invalid_config(
            "a MASQUE tunnel probe was configured but health checking is off; \
             call set_health_check on this builder as well",
        ));
    };
    health_check.tunnel_probe = true;
    health_check.masque_outer_config = Some(outer);
    Ok(())
}

pub struct ProxyPoolBuilderHandle {
    pub max_proxies: usize,
    pub state: PoolBuilderState,
}

impl Default for ProxyPoolBuilderHandle {
    fn default() -> Self {
        Self {
            max_proxies: 100,
            state: PoolBuilderState::default(),
        }
    }
}

pub struct ProxyPoolHandle {
    pub pool: lkrequest::ProxyPool,
}

pub struct ProxyGuardHandle {
    pub guard: lkrequest::ProxyGuard,
    pub url: Option<Vec<u8>>,
}

pub struct Socks5UdpProbeReportHandle {
    pub report: lkrequest::proxy::Socks5UdpProbeReport,
    pub json: std::sync::OnceLock<Vec<u8>>,
    pub proxy: Vec<u8>,
    pub relay_addr: Option<Vec<u8>>,
    pub error: Option<Vec<u8>>,
}

impl Socks5UdpProbeReportHandle {
    pub fn new(report: lkrequest::proxy::Socks5UdpProbeReport) -> Self {
        Self {
            proxy: report.proxy.as_bytes().to_vec(),
            relay_addr: report.relay_addr.map(|addr| addr.to_string().into_bytes()),
            error: report.error.as_ref().map(|error| error.as_bytes().to_vec()),
            report,
            json: std::sync::OnceLock::new(),
        }
    }
}

pub struct SessionPoolBuilderHandle {
    pub client: Option<Arc<ClientShared>>,
    pub max_sessions: usize,
    pub idle_timeout_ms: u64,
    pub state: PoolBuilderState,
}

impl Default for SessionPoolBuilderHandle {
    fn default() -> Self {
        Self {
            client: None,
            max_sessions: 100,
            idle_timeout_ms: 300_000,
            state: PoolBuilderState::default(),
        }
    }
}

pub struct SessionPoolHandle {
    pub pool: lkrequest::SessionPool,
    pub client: Arc<ClientShared>,
}

pub struct SessionPoolGuardHandle {
    pub shared: Arc<SessionPoolGuardShared>,
    pub client: Arc<ClientShared>,
}

/// Render a proxy back to its URL form.
///
/// Only username/password credentials have a URL form; `ProxyCredential::Http`
/// and `Custom` are carried on the handle, not in the URL, so they render as an
/// anonymous URL. Callers that need the full credential should keep the
/// `lk_proxy_config_t` handle.
pub fn proxy_url_bytes(proxy: &lkrequest::proxy::ProxyConfig) -> Vec<u8> {
    let auth = proxy
        .resolved_credential()
        .as_ref()
        .and_then(|credential| credential.user_pass())
        .map(|(username, password)| format!("{username}:{password}@"))
        .unwrap_or_default();

    match &proxy.scheme {
        lkrequest::proxy::ProxyScheme::Http { host, port } => {
            format!("http://{auth}{host}:{port}").into_bytes()
        }
        lkrequest::proxy::ProxyScheme::Socks5 {
            host,
            port,
            remote_dns,
        } => {
            let scheme = if *remote_dns { "socks5h" } else { "socks5" };
            format!("{scheme}://{auth}{host}:{port}").into_bytes()
        }
        #[cfg(feature = "masque")]
        lkrequest::proxy::ProxyScheme::Masque { host, port } => {
            format!("masque://{auth}{host}:{port}").into_bytes()
        }
    }
}

/// A `ProxyConfig` behind the FFI boundary.
///
/// Exists because credentials other than username/password (`Preshared`,
/// `PrivateToken`, `Bearer`, …) and the choice of authorization header have no
/// URL form; the `lk_proxy_config_*` entry points build one of these and hand
/// it to a Session or ProxyPool.
pub struct ProxyConfigHandle {
    pub config: lkrequest::proxy::ProxyConfig,
    /// Cached rendering for `lk_proxy_config_url`; the C caller borrows it.
    pub url: Vec<u8>,
    /// Cached rendering for `lk_proxy_config_identity`.
    pub identity: Vec<u8>,
}

impl ProxyConfigHandle {
    pub fn new(config: lkrequest::proxy::ProxyConfig) -> Self {
        let url = proxy_url_bytes(&config);
        let identity = config.identity().into_bytes();
        Self {
            config,
            url,
            identity,
        }
    }

    /// Re-render the cached strings after the config changed.
    pub fn refresh(&mut self) {
        self.url = proxy_url_bytes(&self.config);
        self.identity = self.config.identity().into_bytes();
    }
}

/// A [`MasqueOuterConfig`](lkrequest::proxy::MasqueOuterConfig) behind the FFI
/// boundary.
///
/// Built by `lk_masque_config_new`, mutated by the `lk_masque_config_set_*` /
/// `lk_masque_config_add_*` setters and then *copied* into whatever consumes it
/// (a client builder, a pool builder's health check). Consumption copies rather
/// than takes ownership so one handle can front several consumers — the usual
/// shape, since the probe wants the same trust anchors the requests use — and
/// the caller still frees the handle exactly once.
///
/// `MasqueOuterConfig::verify` is deliberately **not** reachable from here; see
/// `lkrequest-ffi/README.md`.
#[cfg(feature = "masque")]
#[derive(Default)]
pub struct MasqueConfigHandle {
    pub config: lkrequest::proxy::MasqueOuterConfig,
}

pub enum OpSuccess {
    Response(ResponseHandle),
    Streaming(StreamingResponseHandle),
    Chunk(StreamChunk),
    ProxyGuard(ProxyGuardHandle),
    SessionPoolGuard(SessionPoolGuardHandle),
    Socks5UdpProbeReport(Socks5UdpProbeReportHandle),
}

pub enum OpResult {
    InProgress,
    CompletedOk(Option<OpSuccess>),
    CompletedErr(Option<ErrorHandle>),
    Cancelled,
    Consumed,
}

pub struct OpState {
    pub result: OpResult,
    pub join: Option<tokio::task::JoinHandle<()>>,
}

impl Default for OpState {
    fn default() -> Self {
        Self {
            result: OpResult::InProgress,
            join: None,
        }
    }
}

pub struct OpShared {
    pub state: Mutex<OpState>,
    pub cv: Condvar,
}

impl Default for OpShared {
    fn default() -> Self {
        Self {
            state: Mutex::new(OpState::default()),
            cv: Condvar::new(),
        }
    }
}

pub struct OpHandle {
    pub observer: Option<lkrequest::AttemptObserver>,
    pub client: Option<Arc<ClientShared>>,
    pub shared: Arc<OpShared>,
    pub counted: bool,
    pub cleanup: Option<Box<dyn Fn() + Send + Sync>>,
}

impl Drop for OpHandle {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock();
        let should_cleanup = matches!(state.result, OpResult::InProgress);
        if let Some(join) = state.join.take() {
            join.abort();
        }
        drop(state);
        if should_cleanup {
            if let Some(cleanup) = self.cleanup.take() {
                cleanup();
            }
        }
        if self.counted {
            if let Some(client) = &self.client {
                client.release_outstanding();
            }
        }
    }
}

impl Default for PoolBuilderState {
    fn default() -> Self {
        Self {
            proxies: Vec::new(),
            rotation: lkrequest::proxy::RotationStrategy::RoundRobin,
            bad_proxy_config: lkrequest::session_pool::BadProxyConfig {
                failure_threshold: 3,
                window: std::time::Duration::from_secs(60),
                cooldown_duration: std::time::Duration::from_secs(300),
                max_cooldowns: 5,
            },
            health_check: None,
            provider: None,
            proxy_buffer: None,
            #[cfg(feature = "masque")]
            masque_probe: None,
        }
    }
}
