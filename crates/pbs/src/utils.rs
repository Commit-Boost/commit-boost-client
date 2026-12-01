use std::{
    future::Future,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use alloy::primitives::utils::{ParseUnits, Unit};
use axum::body::Bytes;
use cb_common::{
    pbs::{RelayClient, error::PbsError},
    types::{BlsPublicKey, Chain},
    utils::timestamp_of_slot_start_millis,
    wire::{
        CONSENSUS_VERSION_HEADER, EncodingType, GLOAS_CONSENSUS_VERSION,
        get_user_agent_with_version, read_chunked_body_with_max,
    },
};
use futures::future::join_all;
use reqwest::{
    Response, StatusCode,
    header::{CONTENT_TYPE, HeaderMap, USER_AGENT},
};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};
use tracing::{Instrument, debug, error, warn};
use url::Url;

use crate::{
    constants::{MAX_SIZE_DEFAULT, TIMEOUT_ERROR_CODE_STR},
    error::PbsClientError,
    metrics::{BEACON_NODE_STATUS, RELAY_LATENCY, RELAY_STATUS_CODE},
};

/// Sends one already-built relay request, recording the per-relay metrics
/// shared by all three ePBS endpoints, and returns the response and its latency
/// so the caller can read/decode the body itself. `tag` is the per-endpoint
/// metric label. Callers build their own `RequestBuilder` because the requests
/// legitimately differ (bid sets a per-call timeout and timing headers).
pub(crate) async fn send_to_relay(
    req: reqwest::RequestBuilder,
    relay: &RelayClient,
    tag: &str,
) -> Result<(reqwest::Response, Duration), PbsError> {
    let start_request = Instant::now();
    let res = match req.send().await {
        Ok(res) => res,
        Err(err) => {
            RELAY_STATUS_CODE.with_label_values(&[TIMEOUT_ERROR_CODE_STR, tag, &relay.id]).inc();
            return Err(err.into());
        }
    };

    let request_latency = start_request.elapsed();
    RELAY_LATENCY.with_label_values(&[tag, &relay.id]).observe(request_latency.as_secs_f64());

    let code = res.status();
    RELAY_STATUS_CODE.with_label_values(&[code.as_str(), tag, &relay.id]).inc();

    Ok((res, request_latency))
}

pub(crate) fn record_beacon_status(code: &str, endpoint: &str) {
    BEACON_NODE_STATUS.with_label_values(&[code, endpoint]).inc();
}

/// Logs and counts a failed ePBS request before it is returned to the beacon
/// node. A 4xx is the caller's fault, not CB's: only a 5xx is an error.
pub(crate) fn record_request_failure(
    err: impl Into<PbsClientError>,
    endpoint: &str,
) -> PbsClientError {
    let err = err.into();
    if err.status_code().is_server_error() {
        error!(%err, "{endpoint} failed");
    } else {
        warn!(%err, "{endpoint} failed");
    }
    record_beacon_status(err.status_code().as_str(), endpoint);
    err
}

/// Fans `sends` out on detached tasks and waits for all of them
pub(crate) async fn join_detached_sends<F>(
    sends: impl IntoIterator<Item = F>,
) -> impl Iterator<Item = Result<(), PbsError>>
where
    F: Future<Output = Result<(), PbsError>> + Send + 'static,
{
    let handles: Vec<_> =
        sends.into_iter().map(|send| tokio::spawn(send.in_current_span())).collect();
    join_all(handles)
        .await
        .into_iter()
        .map(|joined| joined.unwrap_or_else(|err| Err(PbsError::TokioJoinError(err))))
}

pub(crate) fn log_mux_selection(
    maybe_mux_id: Option<&str>,
    relay_count: usize,
    pubkey: &BlsPublicKey,
) {
    match maybe_mux_id {
        Some(mux_id) => {
            debug!(mux_id, relays = relay_count, pubkey = %pubkey, "using mux config")
        }
        None => debug!(relays = relay_count, pubkey = %pubkey, "using default config"),
    }
}

/// POSTs `body` in `encoding` to a builder; 202 is the only success
pub(crate) async fn post_expect_accepted(
    relay: &RelayClient,
    url: Url,
    body: Bytes,
    encoding: EncodingType,
    headers: HeaderMap,
    timeout_ms: u64,
    tag: &str,
) -> Result<(), PbsError> {
    let req = relay
        .client
        .post(url)
        .timeout(Duration::from_millis(timeout_ms))
        .headers(headers)
        .header(CONTENT_TYPE, encoding.content_type_header().clone())
        .body(body);
    let (res, _) = send_to_relay(req, relay, tag).await?;
    if res.status() == StatusCode::ACCEPTED {
        return Ok(());
    }
    Err(relay_response_error(res, "expected 202").await)
}

/// A failed builder response as an error; a body over the cap still reports the
/// status
pub(crate) async fn relay_response_error(res: Response, if_empty: &str) -> PbsError {
    let code = res.status().as_u16();
    let url = res.url().to_string();
    let error_msg = match read_chunked_body_with_max(res, MAX_SIZE_DEFAULT, &url).await {
        Ok(body) if !body.is_empty() => String::from_utf8_lossy(&body).into_owned(),
        Ok(_) => if_empty.to_string(),
        Err(err) => err.to_string(),
    };
    PbsError::RelayResponse { error_msg, code }
}

/// A gwei amount in ETH, for logs
pub(crate) fn format_gwei_as_eth(gwei: u64) -> String {
    ParseUnits::from(gwei).format_units(Unit::GWEI)
}

/// Headers every ePBS relay request carries: the versioned `User-Agent`, and
/// `Eth-Consensus-Version`, which the route has validated as Gloas
pub(crate) fn epbs_base_send_headers(req_headers: &HeaderMap) -> Result<HeaderMap, PbsClientError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        USER_AGENT,
        get_user_agent_with_version(req_headers).map_err(|_| PbsClientError::Internal)?,
    );
    headers.insert(CONSENSUS_VERSION_HEADER, GLOAS_CONSENSUS_VERSION.clone());
    Ok(headers)
}

pub(crate) fn slot_passed(slot: u64, chain: Chain, now_ms: u64) -> bool {
    now_ms >= timestamp_of_slot_start_millis(slot.saturating_add(1), chain)
}

const GAS_LIMIT_ADJUSTMENT_FACTOR: u64 = 1024;
const GAS_LIMIT_MINIMUM: u64 = 5_000;

/// Validates the gas limit against the parent gas limit, according to the
/// execution spec https://github.com/ethereum/execution-specs/blob/98d6ddaaa709a2b7d0cd642f4cfcdadc8c0808e1/src/ethereum/cancun/fork.py#L1118-L1154
pub fn check_gas_limit(gas_limit: u64, parent_gas_limit: u64) -> bool {
    let max_adjustment_delta = parent_gas_limit / GAS_LIMIT_ADJUSTMENT_FACTOR;
    if gas_limit >= parent_gas_limit + max_adjustment_delta {
        return false;
    }

    if gas_limit <= parent_gas_limit - max_adjustment_delta {
        return false;
    }

    if gas_limit < GAS_LIMIT_MINIMUM {
        return false;
    }

    true
}

/// One TLS config for every stream connection. Left to tokio-tungstenite it is
/// rebuilt per connect, which reparses the root store and, worse, gives each
/// connection its own session cache: every slot then pays a full handshake
/// instead of a resumed one. The provider is named explicitly because rustls is
/// built with both `ring` and `aws-lc-rs` here, so the default builder needs a
/// process-wide install to pick one.
pub(crate) fn tls_config() -> &'static Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("aws-lc-rs supports tls 1.2 and 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    })
}
