use std::{sync::Arc, time::Duration};

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
};
use cb_common::{
    pbs::{
        ForkName, GetExecutionPayloadBidParams, GetExecutionPayloadBidResponse,
        HEADER_START_TIME_UNIX_MS, HEADER_TIMEOUT_MS, HEADER_VERSION_KEY, RelayClient,
        SignedBuilderRequestAuth, SignedExecutionPayloadBid, error::PbsError,
    },
    utils::{ms_into_slot, utcnow_ms},
    wire::{
        CONSENSUS_VERSION_HEADER, EncodingType, GLOAS_CONSENSUS_VERSION, OUTBOUND_ACCEPT_SSZ_FIRST,
        decode_versioned_request_body, get_accept_types, get_user_agent,
        parse_response_encoding_and_fork, safe_read_http_response,
    },
};
use futures::future::join_all;
use reqwest::{
    StatusCode,
    header::{ACCEPT, CONTENT_TYPE},
};
use ssz::{Decode, Encode};
use tokio::time::{Instant, sleep};
use tracing::{debug, error, info, warn};
use url::Url;

use super::execution_payload_bid_ws::get_execution_payload_bid_ws;
use crate::{
    PbsStateGuard,
    constants::{
        GET_EXECUTION_PAYLOAD_BID_ENDPOINT_TAG, MAX_SIZE_DEFAULT, MAX_SIZE_GET_HEADER_RESPONSE,
    },
    delegated_auth::{relay_auths, verify_validator_auth},
    error::PbsClientError,
    metrics::{RELAY_EPBS_STREAM_FALLBACK, RELAY_HEADER_VALUE, RELAY_LAST_SLOT},
    state::{BuilderApiState, PbsState},
    utils::{
        epbs_base_send_headers, format_gwei_as_eth, log_mux_selection, record_beacon_status,
        record_request_failure, relay_response_error, send_to_relay,
    },
};

pub async fn handle_get_execution_payload_bid<S: BuilderApiState>(
    State(state): State<PbsStateGuard<S>>,
    req_headers: HeaderMap,
    Path(params): Path<GetExecutionPayloadBidParams>,
    body: Bytes,
) -> Result<impl IntoResponse, PbsClientError> {
    let auth = decode_versioned_request_body::<SignedBuilderRequestAuth>(&req_headers, &body)
        .map_err(|err| record_request_failure(err, GET_EXECUTION_PAYLOAD_BID_ENDPOINT_TAG))?;
    tracing::Span::current().record("slot", params.slot);
    tracing::Span::current().record("parent_hash", tracing::field::debug(params.parent_hash));
    tracing::Span::current().record("parent_root", tracing::field::debug(params.parent_root));
    tracing::Span::current().record("validator", tracing::field::debug(&params.proposer_pubkey));

    let state = state.read().clone();

    let ua = get_user_agent(&req_headers);
    let ms_into_slot = ms_into_slot(params.slot, state.config.chain);

    let response_encoding = get_accept_types(&req_headers)
        .map_err(|err| record_request_failure(err, GET_EXECUTION_PAYLOAD_BID_ENDPOINT_TAG))?
        .primary;

    info!(ua, ms_into_slot, "new request");

    match get_execution_payload_bid(params, auth, req_headers, state).await {
        Ok(Some(bid)) => {
            Ok(encode_bid_response(bid, response_encoding, GET_EXECUTION_PAYLOAD_BID_ENDPOINT_TAG))
        }
        Ok(None) => {
            info!("no bid for slot");
            record_beacon_status("204", GET_EXECUTION_PAYLOAD_BID_ENDPOINT_TAG);
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Err(err) => Err(record_request_failure(err, GET_EXECUTION_PAYLOAD_BID_ENDPOINT_TAG)),
    }
}

/// A relay's bid with the body and encoding it arrived in, so a beacon node
/// that asks for the same encoding gets the relay's bytes unchanged
pub(crate) struct RelayBid {
    pub(super) bid: GetExecutionPayloadBidResponse,
    pub(super) body: Bytes,
    pub(super) encoding: EncodingType,
}

fn encode_bid_response(
    RelayBid { bid, body, encoding }: RelayBid,
    response_encoding: EncodingType,
    endpoint: &str,
) -> Response {
    let message = &bid.data.message;
    info!(
        trustless_bid_eth = format_gwei_as_eth(message.value),
        execution_payment_eth = format_gwei_as_eth(message.execution_payment),
        block_hash = %message.block_hash,
        builder_index = message.builder_index,
        "received header"
    );

    record_beacon_status("200", endpoint);
    let content_type = [(CONTENT_TYPE, response_encoding.content_type_header().clone())];
    let mut res = match response_encoding {
        _ if encoding == response_encoding => (content_type, body).into_response(),
        EncodingType::Ssz => (content_type, bid.data.as_ssz_bytes()).into_response(),
        EncodingType::Json => axum::Json(bid).into_response(),
    };
    res.headers_mut().insert(CONSENSUS_VERSION_HEADER, GLOAS_CONSENSUS_VERSION.clone());
    res
}

/// Implements https://ethereum.github.io/builder-specs/?urls.primaryName=dev#/Builder/getExecutionPayloadBid
/// Asks every relay, each with its delegated auth, and returns the bid worth
/// the most to the proposer, else 204
pub async fn get_execution_payload_bid<S: BuilderApiState>(
    params: GetExecutionPayloadBidParams,
    auth: SignedBuilderRequestAuth,
    req_headers: HeaderMap,
    state: PbsState<S>,
) -> Result<Option<RelayBid>, PbsClientError> {
    let delegate = &state.config.delegate_key;
    let chain = state.config.chain;
    let (pbs_config, relays, maybe_mux_id) = state.mux_config_and_relays(&params.proposer_pubkey);

    log_mux_selection(maybe_mux_id, relays.len(), &params.proposer_pubkey);

    if req_headers.contains_key(HEADER_VERSION_KEY) {
        return Err(PbsClientError::FromCommitBoost);
    }

    if auth.message.slot.as_u64() != params.slot {
        warn!(auth_slot = %auth.message.slot, path_slot = params.slot, "auth slot mismatch");
        return Err(PbsClientError::AuthSlotMismatch);
    }

    // The beacon node's deadline, not timeout_get_header_ms, bounds the request
    let slot_ms = chain.slot_time_sec().saturating_mul(1000);
    let budget_ms = request_budget_ms(&req_headers, utcnow_ms(), slot_ms)?;
    let ms_into_slot = ms_into_slot(params.slot, chain);
    let max_timeout_ms = budget_ms.saturating_sub(pbs_config.proposer_deadline_buffer_ms);
    debug!(
        budget_ms,
        buffer_ms = pbs_config.proposer_deadline_buffer_ms,
        ms_into_slot,
        max_timeout_ms,
        "ePBS bid request budget"
    );

    // Past the beacon node's deadline
    if max_timeout_ms == 0 {
        warn!(budget_ms, ms_into_slot, "no time left to solicit a bid");
        return Ok(None);
    }

    verify_validator_auth(chain, delegate, &params.proposer_pubkey, &auth)?;

    let mut base_headers = epbs_base_send_headers(&req_headers)?;
    // SSZ is smaller and reaches a beacon node that asks for SSZ unchanged
    base_headers.insert(ACCEPT, OUTBOUND_ACCEPT_SSZ_FIRST.clone());

    let auths = relay_auths(chain, delegate, relays, &auth);
    let cap = state.caps.get(&params.proposer_pubkey, params.slot);
    let bids = auths.into_iter().map(|(relay, delegated)| {
        bid_from_relay(
            params.clone(),
            Bytes::from(delegated.as_ssz_bytes()),
            relay.clone(),
            base_headers.clone(),
            ms_into_slot,
            max_timeout_ms,
        )
    });
    // In-task, so a beacon node that hangs up drops every relay request
    let bids = join_all(bids).await;

    let received = bids.iter().flatten().count();
    let best = bids
        .into_iter()
        .flatten()
        .filter(|(relay_id, bid)| bid_is_for(relay_id, bid, &params))
        .max_by_key(|(_, bid)| proposer_value(bid, cap));
    if let Some((relay_id, bid)) = &best {
        info!(
            relay_id = relay_id.as_str(),
            value_eth = format_gwei_as_eth(bid.bid.data.message.value),
            execution_payment_eth = format_gwei_as_eth(bid.bid.data.message.execution_payment),
            max_execution_payment_eth = cap.map(format_gwei_as_eth),
            builder_index = bid.bid.data.message.builder_index,
            received,
            "auction winner"
        );
    }
    Ok(best.map(|(_, bid)| bid))
}

/// What the bid is worth to the proposer: its value plus its execution payment
/// up to the proposer's `max_execution_payment`, as the beacon node counts it
/// (builder-specs). If no preferences arrived for the slot, as after a restart,
/// the whole payment counts.
fn proposer_value(bid: &RelayBid, cap: Option<u64>) -> u64 {
    let message = &bid.bid.data.message;
    message.value.saturating_add(message.execution_payment.min(cap.unwrap_or(u64::MAX)))
}

fn bid_is_for(relay_id: &str, bid: &RelayBid, params: &GetExecutionPayloadBidParams) -> bool {
    if is_for(bid, params) {
        return true;
    }
    let bid_slot = bid.bid.data.message.slot;
    warn!(relay_id, %bid_slot, "bid is for another slot or parent, dropped");
    false
}

/// Whether the bid is for the requested slot and both parents
pub(super) fn is_for(bid: &RelayBid, params: &GetExecutionPayloadBidParams) -> bool {
    let message = &bid.bid.data.message;
    message.slot.as_u64() == params.slot &&
        message.parent_block_hash.into_root() == params.parent_hash &&
        message.parent_block_root == params.parent_root
}

/// One relay's bid, over its stream or HTTP. A relay that errors or times out,
/// its own 400 or 401 included, is left out of the auction.
async fn bid_from_relay(
    params: GetExecutionPayloadBidParams,
    body: Bytes,
    relay: RelayClient,
    send_headers: HeaderMap,
    ms_into_slot: u64,
    max_timeout_ms: u64,
) -> Option<(Arc<String>, RelayBid)> {
    let slot = params.slot;
    let relay_id = relay.id.clone();
    let stream_url = relay.get_execution_payload_bid_stream_url(
        params.slot,
        &params.parent_hash,
        &params.parent_root,
        &params.proposer_pubkey,
    );
    let res = match stream_url {
        Some(url) => {
            stream_execution_payload_bid(
                params,
                body,
                relay,
                send_headers,
                url,
                ms_into_slot,
                max_timeout_ms,
            )
            .await
        }
        None => {
            send_timed_execution_payload_bid(
                params,
                body,
                relay,
                send_headers,
                ms_into_slot,
                max_timeout_ms,
            )
            .await
        }
    };
    match res {
        Ok(Some(relay_bid)) => {
            RELAY_LAST_SLOT.with_label_values(&[relay_id.as_str()]).set(slot as i64);
            // The bid's value is already gwei, the gauge's unit, so it is set unscaled
            RELAY_HEADER_VALUE
                .with_label_values(&[relay_id.as_str()])
                .set(i64::try_from(relay_bid.bid.data.message.value).unwrap_or_default());
            Some((relay_id, relay_bid))
        }
        Ok(None) => None,
        Err(err) if err.is_timeout() => {
            error!(err = "Timed Out", %relay_id, timeout_ms = max_timeout_ms);
            None
        }
        Err(err) if err.relay_status_code().is_some() => {
            warn!(%relay_id, %err, "relay did not return a bid");
            None
        }
        Err(err) => {
            error!(?err, %relay_id);
            None
        }
    }
}

/// The bid over the relay's stream. As on get_header, a stream that fails to
/// connect, a handshake answered with anything but the upgrade included, is
/// retried over HTTP with the time left; any other failure is no bid.
async fn stream_execution_payload_bid(
    params: GetExecutionPayloadBidParams,
    body: Bytes,
    relay: RelayClient,
    send_headers: HeaderMap,
    url: Url,
    ms_into_slot: u64,
    timeout_ms: u64,
) -> Result<Option<RelayBid>, PbsError> {
    let started = Instant::now();
    let res =
        get_execution_payload_bid_ws(&params, &body, &relay, &send_headers, url, timeout_ms).await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let timeout_left_ms = timeout_ms.saturating_sub(elapsed_ms);
    match res {
        Err(err @ PbsError::WebSocketConnect(_)) if timeout_left_ms > 0 => {
            RELAY_EPBS_STREAM_FALLBACK.with_label_values(&[relay.id.as_str()]).inc();
            warn!(
                relay_id = relay.id.as_ref(),
                %err,
                timeout_left_ms,
                "stream failed, falling back to http"
            );
            send_timed_execution_payload_bid(
                params,
                body,
                relay,
                send_headers,
                ms_into_slot + elapsed_ms,
                timeout_left_ms,
            )
            .await
        }
        Err(err) => {
            warn!(relay_id = relay.id.as_ref(), %err, "stream failed");
            Ok(None)
        }
        res => res,
    }
}

/// Milliseconds left until `Date-Milliseconds + X-Timeout-Ms`, but no more than
/// `X-Timeout-Ms` from now (a proposer clock running ahead) or one slot (the
/// header has no upper bound). 0 once the deadline has passed.
fn request_budget_ms(
    req_headers: &HeaderMap,
    now_ms: u64,
    slot_ms: u64,
) -> Result<u64, PbsClientError> {
    fn header_u64(req_headers: &HeaderMap, name: &str) -> Result<u64, PbsClientError> {
        req_headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or(PbsClientError::MissingTimingHeader)
    }

    let sent_at_ms = header_u64(req_headers, HEADER_START_TIME_UNIX_MS)?;
    let timeout_ms = header_u64(req_headers, HEADER_TIMEOUT_MS)?;

    let until_deadline = sent_at_ms.saturating_add(timeout_ms).saturating_sub(now_ms);
    Ok(until_deadline.min(timeout_ms).min(slot_ms))
}

/// The bid over HTTP, with the relay's timing games as on get_header: the first
/// request waits for `target_first_request_ms` into the slot, and with
/// `frequency_get_header_ms` another follows each period while time is left.
/// The latest request that returned a bid is the relay's bid.
async fn send_timed_execution_payload_bid(
    params: GetExecutionPayloadBidParams,
    body: Bytes,
    relay: RelayClient,
    headers: HeaderMap,
    ms_into_slot: u64,
    mut timeout_ms: u64,
) -> Result<Option<RelayBid>, PbsError> {
    if !relay.config.enable_timing_games {
        return send_get_execution_payload_bid(params, body, relay, headers, timeout_ms).await;
    }
    if let Some(target_ms) = relay.config.target_first_request_ms {
        let delay_ms = target_ms.saturating_sub(ms_into_slot);
        if delay_ms > 0 && delay_ms < timeout_ms {
            debug!(
                relay_id = relay.id.as_ref(),
                target_ms, ms_into_slot, "TG: waiting to send first bid request"
            );
            timeout_ms -= delay_ms;
            sleep(Duration::from_millis(delay_ms)).await;
        } else {
            debug!(
                relay_id = relay.id.as_ref(),
                target_ms, ms_into_slot, timeout_ms, "TG: sending first bid request now"
            );
        }
    }
    let Some(frequency_ms) = relay.config.frequency_get_header_ms.filter(|ms| *ms > 0) else {
        return send_get_execution_payload_bid(params, body, relay, headers, timeout_ms).await;
    };

    debug!(
        relay_id = relay.id.as_ref(),
        frequency_ms, timeout_ms, "TG: sending multiple bid requests"
    );
    let requests = (0..)
        .map(|n| n * frequency_ms)
        .take_while(|offset_ms| *offset_ms < timeout_ms)
        .map(|offset_ms| {
            let (params, body, relay, headers) =
                (params.clone(), body.clone(), relay.clone(), headers.clone());
            async move {
                sleep(Duration::from_millis(offset_ms)).await;
                let res = send_get_execution_payload_bid(
                    params,
                    body,
                    relay.clone(),
                    headers,
                    timeout_ms - offset_ms,
                )
                .await;
                if let Err(err) = &res &&
                    !err.is_timeout()
                {
                    error!(relay_id = relay.id.as_ref(), %err, "TG: error sending bid request");
                }
                res
            }
        });
    let mut results = join_all(requests).await;
    let requests = results.len();
    // The latest bid for this slot and parent, as a later invalid one does not
    // replace it
    let Some(latest) = results
        .iter()
        .rposition(|res| matches!(res, Ok(Some(bid)) if bid_is_for(&relay.id, bid, &params)))
    else {
        warn!(relay_id = relay.id.as_ref(), requests, "TG: no bid received");
        return Ok(None);
    };
    let n_bids = results.iter().filter(|res| matches!(res, Ok(Some(_)))).count();
    debug!(relay_id = relay.id.as_ref(), n_bids, "TG: received bids from relay");
    results.swap_remove(latest)
}

/// Sends the bid request to the relay with whatever remains of the proposer's
/// deadline.
async fn send_get_execution_payload_bid(
    params: GetExecutionPayloadBidParams,
    body: Bytes,
    relay: RelayClient,
    mut headers: HeaderMap,
    timeout_ms: u64,
) -> Result<Option<RelayBid>, PbsError> {
    let url = relay.get_execution_payload_bid_url(
        params.slot,
        &params.parent_hash,
        &params.parent_root,
        &params.proposer_pubkey,
    )?;

    headers.insert(HEADER_START_TIME_UNIX_MS, HeaderValue::from(utcnow_ms()));

    // The timeout header indicating how long a relay has to respond
    headers.insert(HEADER_TIMEOUT_MS, HeaderValue::from(timeout_ms));

    let request = relay
        .client
        .post(url)
        .timeout(Duration::from_millis(timeout_ms))
        .headers(headers)
        .header(CONTENT_TYPE, EncodingType::Ssz.content_type_header().clone())
        .body(body);
    let (res, request_latency) =
        send_to_relay(request, &relay, GET_EXECUTION_PAYLOAD_BID_ENDPOINT_TAG).await?;
    let code = res.status();
    if !code.is_success() {
        return Err(relay_response_error(res, "expected 200 or 204").await);
    }

    let (content_type, fork) = parse_response_encoding_and_fork(res.headers(), code.as_u16())?;
    let response_bytes = safe_read_http_response(res, MAX_SIZE_GET_HEADER_RESPONSE).await?;
    if code == StatusCode::NO_CONTENT {
        debug!(
            relay_id = relay.id.as_ref(),
            ?code,
            latency = ?request_latency,
            response = ?response_bytes,
            "no bid from relay"
        );
        return Ok(None);
    }

    let bid = match content_type {
        EncodingType::Json => {
            serde_json::from_slice(&response_bytes).map_err(|err| PbsError::JsonDecode {
                err,
                raw: String::from_utf8_lossy(
                    &response_bytes[..response_bytes.len().min(MAX_SIZE_DEFAULT)],
                )
                .into_owned(),
            })?
        }
        EncodingType::Ssz => {
            // SSZ requires the fork from Eth-Consensus-Version; its absence is a
            // relay protocol violation.
            let fork = fork.ok_or_else(|| PbsError::RelayResponse {
                error_msg: "relay did not provide consensus version header for ssz payload"
                    .to_string(),
                code: code.as_u16(),
            })?;
            decode_ssz_bid(&response_bytes, fork)?
        }
    };

    let message = &bid.data.message;
    info!(
        relay_id = relay.id.as_ref(),
        bid_size_bytes = response_bytes.len(),
        latency = ?request_latency,
        value_eth = format_gwei_as_eth(message.value),
        execution_payment_eth = format_gwei_as_eth(message.execution_payment),
        block_hash = %message.block_hash,
        builder_index = message.builder_index,
        content_type = ?content_type,
        "received new bid"
    );

    Ok(Some(RelayBid { bid, body: response_bytes.into(), encoding: content_type }))
}

pub(super) fn decode_ssz_bid(
    bytes: &[u8],
    fork: ForkName,
) -> Result<GetExecutionPayloadBidResponse, PbsError> {
    let data = SignedExecutionPayloadBid::from_ssz_bytes(bytes).map_err(|err| {
        PbsError::SSZDecode { err: format!("error decoding relay payload: {err:?}"), fork }
    })?;
    Ok(GetExecutionPayloadBidResponse { version: fork, data, metadata: Default::default() })
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, Ordering},
        },
    };

    use alloy::primitives::B256;
    use axum::http::Method;
    use base64::{Engine, prelude::BASE64_STANDARD};
    use cb_common::{
        config::{PbsModuleConfig, RelayConfig},
        pbs::{
            BuilderRequestAuth, DelegateKey, ExecutionPayloadBid, HEADER_REQUEST_AUTH,
            PROPOSER_DEADLINE_BUFFER_MS,
        },
        signature::sign_builder_request_auth,
        types::{BlsSecretKey, BlsSignature, Chain},
    };
    use futures::SinkExt;
    use lh_types::Slot;
    use prometheus::TextEncoder;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    use super::*;
    use crate::{
        constants::{
            GET_EXECUTION_PAYLOAD_BID_STREAM_ENDPOINT_TAG, TIMEOUT_ERROR_STATUS,
            TRANSPORT_ERROR_STATUS,
        },
        metrics::{
            PBS_METRICS_REGISTRY, RELAY_EPBS_STREAM_CONNECT_LATENCY,
            RELAY_EPBS_STREAM_INVALID_FRAMES, RELAY_EPBS_STREAM_UPDATES, RELAY_LATENCY,
            RELAY_STATUS_CODE,
        },
    };

    #[test]
    fn test_request_budget_ms() {
        let headers = |sent: u64, timeout: u64| {
            let mut h = HeaderMap::new();
            h.insert(HEADER_START_TIME_UNIX_MS, HeaderValue::from(sent));
            h.insert(HEADER_TIMEOUT_MS, HeaderValue::from(timeout));
            h
        };
        let now = 1_000_000;
        const SLOT_MS: u64 = 12_000;

        // Transit delay eats the budget: the deadline is absolute
        assert_eq!(request_budget_ms(&headers(now, 1000), now, SLOT_MS).unwrap(), 1000);
        assert_eq!(request_budget_ms(&headers(now - 400, 1000), now, SLOT_MS).unwrap(), 600);

        // A deadline already in the past, or a zero timeout, leaves nothing
        assert_eq!(request_budget_ms(&headers(now - 5000, 1000), now, SLOT_MS).unwrap(), 0);
        assert_eq!(request_budget_ms(&headers(now, 0), now, SLOT_MS).unwrap(), 0);

        // A proposer clock running ahead cannot grant more than it advertised
        assert_eq!(request_budget_ms(&headers(now + 10_000, 1000), now, SLOT_MS).unwrap(), 1000);

        // Nor more than one slot
        assert_eq!(request_budget_ms(&headers(now, 60_000), now, SLOT_MS).unwrap(), SLOT_MS);

        // Both headers are required and must parse
        let now_str = now.to_string();
        for h in [
            vec![],
            vec![(HEADER_START_TIME_UNIX_MS, now_str.as_str())],
            vec![(HEADER_TIMEOUT_MS, "1000")],
            vec![(HEADER_START_TIME_UNIX_MS, "soon"), (HEADER_TIMEOUT_MS, "1000")],
        ] {
            let h = h
                .into_iter()
                .map(|(name, value)| (name.parse().unwrap(), HeaderValue::from_str(value).unwrap()))
                .collect();
            assert!(matches!(
                request_budget_ms(&h, now, SLOT_MS),
                Err(PbsClientError::MissingTimingHeader)
            ));
        }
    }

    // A relay's bid for another slot or parent is dropped
    #[test]
    fn test_bid_is_for_the_slot_and_both_parents() {
        let params = |slot, parent_hash, parent_root| GetExecutionPayloadBidParams {
            slot,
            parent_hash,
            parent_root,
            proposer_pubkey: BlsSecretKey::random().public_key(),
        };
        let other = B256::repeat_byte(1);
        // relay_bid is for slot 1 with zero parents
        for (params, is_for) in [
            (params(1, B256::ZERO, B256::ZERO), true),
            (params(2, B256::ZERO, B256::ZERO), false),
            (params(1, other, B256::ZERO), false),
            (params(1, B256::ZERO, other), false),
        ] {
            assert_eq!(bid_is_for("relay", &relay_bid(1, 0), &params), is_for, "{params:?}");
        }
    }

    #[test]
    fn test_proposer_value() {
        for (value, payment, cap, worth) in [
            (10, 25, None, 35),
            (10, 25, Some(30), 35),
            (10, 25, Some(15), 25),
            (10, 25, Some(0), 10),
            (u64::MAX, 1, None, u64::MAX),
        ] {
            let bid = relay_bid(value, payment);
            assert_eq!(proposer_value(&bid, cap), worth, "{value} + {payment} capped at {cap:?}");
        }
    }

    fn relay_bid(value: u64, execution_payment: u64) -> RelayBid {
        let data = SignedExecutionPayloadBid {
            message: ExecutionPayloadBid {
                slot: Slot::new(1),
                value,
                execution_payment,
                ..Default::default()
            },
            signature: BlsSignature::empty(),
        };
        let bid = GetExecutionPayloadBidResponse {
            version: ForkName::Gloas,
            data,
            metadata: Default::default(),
        };
        RelayBid { bid, body: Bytes::new(), encoding: EncodingType::Ssz }
    }

    /// Counts the relay's HTTP bid requests, told apart from a stream
    /// handshake by their method
    async fn count_post(socket: &TcpStream, posts: &AtomicU64) {
        let mut head = [0u8; 4];
        if socket.peek(&mut head).await.is_ok_and(|n| head[..n].starts_with(b"POST")) {
            posts.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A relay that answers every request, the stream handshake included, with
    /// `status` and no body
    async fn start_status_relay(status: StatusCode) -> (SocketAddr, Arc<AtomicU64>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let posts = Arc::new(AtomicU64::new(0));
        let counted = posts.clone();
        let relay = axum::Router::new().fallback(move |method: Method| async move {
            if method == Method::POST {
                counted.fetch_add(1, Ordering::Relaxed);
            }
            status
        });
        tokio::spawn(async move { axum::serve(listener, relay).await });
        (addr, posts)
    }

    /// A relay whose stream sends `messages`, `gap` apart, then closes, or with
    /// `close` false drops the connection with no close frame. Its HTTP request
    /// fails.
    async fn start_stream_relay(
        messages: Vec<Message>,
        gap: Duration,
        close: bool,
    ) -> (SocketAddr, Arc<AtomicU64>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let posts = Arc::new(AtomicU64::new(0));
        let counted = posts.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let messages = messages.clone();
                let counted = counted.clone();
                tokio::spawn(async move {
                    count_post(&socket, &counted).await;
                    let Ok(mut stream) = accept_async(socket).await else { return };
                    for message in messages {
                        let _ = stream.send(message).await;
                        tokio::time::sleep(gap).await;
                    }
                    if close {
                        let _ = stream.close(None).await;
                    }
                });
            }
        });
        (addr, posts)
    }

    /// A relay that accepts the connection and never answers
    async fn start_silent_relay() -> (SocketAddr, Arc<AtomicU64>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let posts = Arc::new(AtomicU64::new(0));
        let counted = posts.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let counted = counted.clone();
                tokio::spawn(async move {
                    count_post(&socket, &counted).await;
                    std::future::pending::<()>().await;
                });
            }
        });
        (addr, posts)
    }

    /// A relay that refuses the stream handshake after `delay` and answers the
    /// HTTP request with a `(40, 2)` bid. Returns each request's arrival,
    /// `X-Timeout-Ms` and auth as ssz, the handshake's first.
    async fn start_refusing_relay(
        delay: Duration,
    ) -> (SocketAddr, Arc<Mutex<Vec<(Instant, u64, Option<Vec<u8>>)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let relay =
            axum::Router::new().fallback(move |method: Method, headers: HeaderMap, body: Bytes| {
                let recorded = recorded.clone();
                async move {
                    let sent = headers.get(HEADER_TIMEOUT_MS).and_then(|v| v.to_str().ok());
                    let timeout_ms = sent.and_then(|v| v.parse().ok()).unwrap();
                    let auth = match method {
                        Method::POST => Some(body.to_vec()),
                        _ => headers
                            .get(HEADER_REQUEST_AUTH)
                            .and_then(|auth| BASE64_STANDARD.decode(auth.as_bytes()).ok()),
                    };
                    recorded.lock().unwrap().push((Instant::now(), timeout_ms, auth));
                    if method != Method::POST {
                        tokio::time::sleep(delay).await;
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    let mut res = relay_bid(40, 2).bid.data.as_ssz_bytes().into_response();
                    let headers = res.headers_mut();
                    headers.insert(CONTENT_TYPE, EncodingType::Ssz.content_type_header().clone());
                    headers.insert(CONSENSUS_VERSION_HEADER, GLOAS_CONSENSUS_VERSION.clone());
                    res
                }
            });
        tokio::spawn(async move { axum::serve(listener, relay).await });
        (addr, requests)
    }

    /// An HTTP relay that answers its nth bid request with a bid `bids[n]`, as
    /// (slot, value), or 204 for `None` and past the end. Returns each
    /// request's arrival and `X-Timeout-Ms`.
    async fn start_sequence_relay(
        bids: Vec<Option<(u64, u64)>>,
    ) -> (SocketAddr, Arc<Mutex<Vec<(Instant, u64)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let relay = axum::Router::new().fallback(move |headers: HeaderMap| {
            let (recorded, bids) = (recorded.clone(), bids.clone());
            async move {
                let sent = headers.get(HEADER_TIMEOUT_MS).and_then(|v| v.to_str().ok());
                let timeout_ms = sent.and_then(|v| v.parse().ok()).unwrap();
                let n = {
                    let mut recorded = recorded.lock().unwrap();
                    recorded.push((Instant::now(), timeout_ms));
                    recorded.len() - 1
                };
                let Some(Some((slot, value))) = bids.get(n) else {
                    return StatusCode::NO_CONTENT.into_response();
                };
                let mut data = relay_bid(*value, 0).bid.data;
                data.message.slot = Slot::new(*slot);
                let mut res = data.as_ssz_bytes().into_response();
                let headers = res.headers_mut();
                headers.insert(CONTENT_TYPE, EncodingType::Ssz.content_type_header().clone());
                headers.insert(CONSENSUS_VERSION_HEADER, GLOAS_CONSENSUS_VERSION.clone());
                res
            }
        });
        tokio::spawn(async move { axum::serve(listener, relay).await });
        (addr, requests)
    }

    /// A slot that starts after this test ends, so it is 0 ms into the slot
    fn upcoming_slot() -> u64 {
        let chain = Chain::Hoodi;
        (utcnow_ms() / 1000 - chain.genesis_time_sec()) / chain.slot_time_sec() + 2
    }

    /// How far a request's deadline may drift: the auth checks and signing
    /// before it is sent, and its trip to the relay, take from the time left
    const DEADLINE_SLACK: Duration = Duration::from_millis(200);

    /// How far a request's deadline, its arrival plus its `X-Timeout-Ms`, is
    /// from `deadline`
    fn deadline_drift(at: Instant, timeout_ms: u64, deadline: Instant) -> Duration {
        let named = at + Duration::from_millis(timeout_ms);
        named.max(deadline) - named.min(deadline)
    }

    // With repeated requests a relay's bid is the latest request that returned
    // one for the slot, not its highest, and each request has the time left
    // when it is sent
    #[tokio::test]
    async fn test_epbs_timing_games_latest_bid_per_relay() {
        let bids = vec![Some((1, 5)), Some((1, 9)), Some((1, 7)), Some((2, 8)), None];
        let (relay, requests) = start_sequence_relay(bids).await;
        let timing =
            serde_json::json!({ "enable_timing_games": true, "frequency_get_header_ms": 100 });
        let budget_ms = 450 + PROPOSER_DEADLINE_BUFFER_MS;
        let (_, bid, _) = bid_from(relay, timing, 1, budget_ms).await;
        assert_eq!(bid.expect("a bid").bid.data.message.value, 7);

        let requests = requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 5, "one request per 100 ms of the 450 ms left");
        for pair in requests.windows(2) {
            assert_eq!(pair[0].1 - pair[1].1, 100, "{requests:?}");
        }
        assert!(requests[4].0 - requests[0].0 >= Duration::from_millis(350), "{requests:?}");
    }

    // The first request waits for target_first_request_ms into the slot, with
    // that much less time, unless timing games are off
    #[tokio::test]
    async fn test_epbs_first_request_target() {
        let slot = upcoming_slot();
        let target =
            serde_json::json!({ "enable_timing_games": true, "target_first_request_ms": 600 });
        let target_off = serde_json::json!({ "target_first_request_ms": 600 });
        let target_past_deadline =
            serde_json::json!({ "enable_timing_games": true, "target_first_request_ms": 5000 });
        let budget_ms = 1000 - PROPOSER_DEADLINE_BUFFER_MS;
        // (relay, earliest request)
        for (row, (relay, earliest)) in
            [(target, 600), (target_off, 0), (target_past_deadline, 0)].into_iter().enumerate()
        {
            let (addr, requests) = start_sequence_relay(vec![Some((slot, 3))]).await;
            let (_, bid, started) = bid_from(addr, relay, slot, 1000).await;
            let requests = requests.lock().unwrap().clone();
            assert!(bid.is_some(), "row {row}");
            let [(at, timeout_ms)] = requests[..] else { panic!("row {row}: {requests:?}") };
            let waited = (at - started).as_millis() as u64;
            assert!((earliest..earliest + 500).contains(&waited), "row {row}: {waited} ms");
            let deadline = started + Duration::from_millis(budget_ms);
            let drift = deadline_drift(at, timeout_ms, deadline);
            assert!(drift < DEADLINE_SLACK, "row {row}: {drift:?}");
        }

        // Into the current slot, the target counts from the slot's start, so
        // the request goes 300 ms after the target is set, however long the
        // setup before the bid request takes
        let current = upcoming_slot() - 2;
        let target_ms = ms_into_slot(current, Chain::Hoodi) + 300;
        let target_at = Instant::now() + Duration::from_millis(300);
        let relay = serde_json::json!({ "enable_timing_games": true, "target_first_request_ms": target_ms });
        let (addr, requests) = start_sequence_relay(vec![Some((current, 3))]).await;
        let (_, bid, started) = bid_from(addr, relay, current, 1000).await;
        assert!(bid.is_some());
        let [(at, timeout_ms)] = requests.lock().unwrap()[..] else { panic!("one request") };
        // ms_into_slot counts whole milliseconds, so the request can go a little early
        assert!(at + Duration::from_millis(50) >= target_at, "{:?} early", target_at - at);
        assert!(at < target_at + Duration::from_millis(500), "{:?} late", at - target_at);
        let drift = deadline_drift(at, timeout_ms, started + Duration::from_millis(budget_ms));
        assert!(drift < DEADLINE_SLACK, "{drift:?}");
    }

    // A refused handshake's HTTP fallback waits for the target less the time
    // the handshake took, from the time the handshake left
    #[tokio::test]
    async fn test_epbs_stream_fallback_counts_the_handshake_toward_the_target() {
        let (relay, requests) = start_refusing_relay(Duration::from_millis(600)).await;
        let stream = serde_json::json!({
            "get_header": "stream",
            "enable_timing_games": true,
            "target_first_request_ms": 800,
        });
        let (_, _, started) = bid_from(relay, stream, upcoming_slot(), 2000).await;
        let requests = requests.lock().unwrap().clone();
        let [_, (at, timeout_ms, _)] = requests[..] else { panic!("{requests:?}") };
        let waited = (at - started).as_millis() as u64;
        assert!((800..1300).contains(&waited), "{waited} ms");
        // The handshake and the wait come out of the 2000 ms less the buffer
        let deadline = started + Duration::from_millis(2000 - PROPOSER_DEADLINE_BUFFER_MS);
        let drift = deadline_drift(at, timeout_ms, deadline);
        assert!(drift < DEADLINE_SLACK, "{drift:?}");
    }

    fn bid_frame(value: u64, execution_payment: u64) -> Message {
        let data = relay_bid(value, execution_payment).bid.data;
        // Message type bid, fork gloas
        let mut frame = vec![0x01, 7];
        frame.extend(data.as_ssz_bytes());
        Message::Binary(frame.into())
    }

    /// An ePBS bid request for slot 1 addressed to one stream relay at `addr`,
    /// with `budget_ms` until the beacon node's deadline. Returns the relay's
    /// id, which labels its metrics, and the bid.
    async fn bid_from_stream_relay(addr: SocketAddr, budget_ms: u64) -> (String, Option<RelayBid>) {
        let stream = serde_json::json!({ "get_header": "stream" });
        let (relay_id, bid, _) = bid_from(addr, stream, 1, budget_ms).await;
        (relay_id, bid)
    }

    /// A bid request for `slot` addressed to one relay at `addr`, configured
    /// with `relay` on top of its URL and the default PBS config. Returns
    /// the relay's id, the bid, and when the request was sent, which its
    /// deadline counts from.
    async fn bid_from(
        addr: SocketAddr,
        relay: serde_json::Value,
        slot: u64,
        budget_ms: u64,
    ) -> (String, Option<RelayBid>, Instant) {
        let proposer = BlsSecretKey::random();
        let pubkey = proposer.public_key();
        let delegate = DelegateKey::new(BlsSecretKey::random());
        let relay_id = format!("epbs_relay_{}", addr.port());
        let mut config =
            serde_json::json!({ "id": relay_id, "url": format!("http://{pubkey}@{addr}") });
        config.as_object_mut().unwrap().extend(relay.as_object().unwrap().clone());
        let relay =
            RelayClient::new(serde_json::from_value::<RelayConfig>(config).unwrap()).unwrap();
        let state = PbsState::new(
            PbsModuleConfig {
                chain: Chain::Hoodi,
                endpoint: addr,
                pbs_config: Arc::new(serde_json::from_value(serde_json::json!({})).unwrap()),
                relays: vec![relay.clone()],
                all_relays: vec![relay],
                signer_client: None,
                registry_muxes: None,
                mux_lookup: None,
                delegate_key: delegate.clone(),
            },
            Default::default(),
        );
        let params = GetExecutionPayloadBidParams {
            slot,
            parent_hash: B256::ZERO,
            parent_root: B256::ZERO,
            proposer_pubkey: pubkey,
        };
        let auth = sign_builder_request_auth(Chain::Hoodi, &proposer, BuilderRequestAuth {
            data: delegate.pubkey().serialize().to_vec().try_into().unwrap(),
            slot: Slot::new(slot),
        });
        let mut req_headers = HeaderMap::new();
        let sent = Instant::now();
        req_headers.insert(HEADER_START_TIME_UNIX_MS, HeaderValue::from(utcnow_ms()));
        req_headers.insert(HEADER_TIMEOUT_MS, HeaderValue::from(budget_ms));

        let bid = get_execution_payload_bid(params, auth, req_headers, state).await.unwrap();
        (relay_id, bid, sent)
    }

    const STREAM: &str = GET_EXECUTION_PAYLOAD_BID_STREAM_ENDPOINT_TAG;
    const ZERO: Duration = Duration::ZERO;

    fn status_count(status: StatusCode, relay_id: &str) -> u64 {
        RELAY_STATUS_CODE.with_label_values(&[status.as_str(), STREAM, relay_id]).get()
    }

    fn fallbacks(relay_id: &str) -> u64 {
        RELAY_EPBS_STREAM_FALLBACK.with_label_values(&[relay_id]).get()
    }

    // Only a refused handshake falls back to HTTP, a 2xx in place of the
    // upgrade included: one that runs out the window, a stream that breaks
    // before a bid that decodes, and a frame over the size cap are no bid, with
    // no HTTP request. Only a completed handshake observes the handshake
    // latency and the updates per stream.
    #[tokio::test]
    async fn test_epbs_stream_failures_by_status() {
        let oversized = Message::Binary(vec![0; MAX_SIZE_GET_HEADER_RESPONSE + 1].into());
        let bad_bid = Message::Binary(vec![0x01, 7, 1, 2, 3].into());
        for ((relay, posts), status, fell_back, connected) in [
            (start_status_relay(StatusCode::NO_CONTENT).await, TRANSPORT_ERROR_STATUS, 1, 0),
            (start_status_relay(StatusCode::NOT_FOUND).await, StatusCode::NOT_FOUND, 1, 0),
            (start_status_relay(StatusCode::OK).await, TRANSPORT_ERROR_STATUS, 1, 0),
            (start_silent_relay().await, TIMEOUT_ERROR_STATUS, 0, 0),
            (start_stream_relay(vec![], ZERO, false).await, TRANSPORT_ERROR_STATUS, 0, 1),
            (start_stream_relay(vec![bad_bid], ZERO, false).await, TRANSPORT_ERROR_STATUS, 0, 1),
            (start_stream_relay(vec![oversized], ZERO, true).await, TRANSPORT_ERROR_STATUS, 0, 1),
        ] {
            let (relay_id, bid) =
                tokio::time::timeout(Duration::from_secs(5), bid_from_stream_relay(relay, 300))
                    .await
                    .expect("the deadline ends every stream");
            assert!(bid.is_none(), "{status}");
            assert_eq!(status_count(status, &relay_id), 1, "{status}");
            assert_eq!(fallbacks(&relay_id), fell_back, "{status}");
            assert_eq!(posts.load(Ordering::Relaxed), fell_back, "{status}");
            let relay = [relay_id.as_str()];
            let handshakes = RELAY_EPBS_STREAM_CONNECT_LATENCY.with_label_values(&relay);
            assert_eq!(handshakes.get_sample_count(), connected, "{status}");
            let windows = RELAY_EPBS_STREAM_UPDATES.with_label_values(&relay);
            assert_eq!(windows.get_sample_count(), connected, "{status}");
        }
    }

    // The HTTP request a refused handshake falls back to has the time the
    // handshake left and the same auth, and its bid is served
    #[tokio::test]
    async fn test_epbs_stream_refused_handshake_falls_back_with_the_time_left() {
        let (relay, requests) = start_refusing_relay(Duration::from_millis(200)).await;
        let (relay_id, bid) = bid_from_stream_relay(relay, 1_000).await;
        let bid = bid.expect("the HTTP bid").bid;
        assert_eq!((bid.data.message.value, bid.data.message.execution_payment), (40, 2));
        assert_eq!(status_count(StatusCode::NOT_FOUND, &relay_id), 1);
        assert_eq!(fallbacks(&relay_id), 1);

        let requests = requests.lock().unwrap().clone();
        let [handshake, fallback] = &requests[..] else { panic!("two requests") };
        assert!(handshake.2.is_some());
        assert_eq!(fallback.2, handshake.2);

        // 1000 ms less the default buffer and the 200 ms handshake
        assert!((1..=800 - PROPOSER_DEADLINE_BUFFER_MS).contains(&fallback.1), "{}", fallback.1);

        // Both requests name the same deadline: the fallback's time left is
        // the handshake's, less the time the handshake took
        let deadline =
            |(at, timeout_ms, _): &(Instant, u64, _)| *at + Duration::from_millis(*timeout_ms);
        let (handshake, fallback) = (deadline(handshake), deadline(fallback));
        let drift = fallback.max(handshake) - fallback.min(handshake);
        assert!(drift < Duration::from_millis(100), "{drift:?}");
    }

    // A stream that breaks after a bid serves it; a frame for another fork is
    // invalid and leaves the bid before it served; a window of undecodable bids
    // ends with an empty result on a working stream. Each invalid frame counts,
    // only a bid counts as an update, and all of these stay on the stream.
    #[tokio::test]
    async fn test_epbs_stream_invalid_frames_and_breaks() {
        let undecodable = Message::Binary(vec![0x01, 7, 1, 2, 3].into());
        let mut fulu = bid_frame(90, 0).into_data().to_vec();
        fulu[1] = 6;
        let fulu = Message::Binary(fulu.into());
        // (frames, closed cleanly, bid served, status, invalid frames)
        for (row, (messages, close, served, status, invalid)) in [
            (vec![bid_frame(9, 1)], false, Some((9, 1)), StatusCode::OK, 0),
            (vec![bid_frame(9, 1), fulu], true, Some((9, 1)), StatusCode::OK, 1),
            (vec![bid_frame(9, 1), undecodable.clone()], true, Some((9, 1)), StatusCode::OK, 1),
            (vec![undecodable.clone()], true, None, StatusCode::NO_CONTENT, 1),
            (vec![undecodable; 3], true, None, StatusCode::NO_CONTENT, 3),
        ]
        .into_iter()
        .enumerate()
        {
            let (relay, posts) = start_stream_relay(messages, ZERO, close).await;
            let (relay_id, bid) = bid_from_stream_relay(relay, 1_000).await;
            let bid = bid.map(|bid| (bid.bid.version, bid.bid.data.message));
            let bid = bid.map(|(fork, bid)| (fork, (bid.value, bid.execution_payment)));
            assert_eq!(bid, served.map(|served| (ForkName::Gloas, served)), "row {row}");
            assert_eq!(status_count(status, &relay_id), 1, "row {row}");
            assert_eq!((fallbacks(&relay_id), posts.load(Ordering::Relaxed)), (0, 0), "row {row}");
            let relay = [relay_id.as_str()];
            let invalid_frames = RELAY_EPBS_STREAM_INVALID_FRAMES.with_label_values(&relay).get();
            assert_eq!(invalid_frames, invalid, "row {row}");
            let updates = RELAY_EPBS_STREAM_UPDATES.with_label_values(&relay).get_sample_sum();
            assert_eq!(updates, if served.is_some() { 1.0 } else { 0.0 }, "row {row}");
            // Time to first bid is observed only when there was a bid
            let latency = RELAY_LATENCY.with_label_values(&[STREAM, relay_id.as_str()]);
            assert_eq!(latency.get_sample_count(), u64::from(served.is_some()), "row {row}");
        }
    }

    // Messages other than bids do not end the stream, and the latest bid is
    // served, not the highest. It keeps the frame's fork and sets the relay's
    // gauges: its value without the execution payment, and the slot. The
    // latency series times the first bid, and the bid comes over the stream
    // alone.
    #[tokio::test]
    async fn test_epbs_stream_bid_after_other_messages_is_served_and_recorded() {
        let messages = vec![
            bid_frame(80, 0),
            Message::Text("hello".into()),
            Message::Ping(vec![1].into()),
            bid_frame(77, 5),
        ];
        let (relay, posts) = start_stream_relay(messages, Duration::from_millis(150), true).await;
        let start = Instant::now();
        let (relay_id, bid) = bid_from_stream_relay(relay, 2_000).await;
        // The relay closes 600 ms in, long before the 1950 ms deadline
        assert!(start.elapsed() < Duration::from_millis(1_500), "{:?}", start.elapsed());
        let bid = bid.expect("the stream's bid").bid;
        assert_eq!(bid.version, ForkName::Gloas);
        let bid = &bid.data.message;
        assert_eq!((bid.value, bid.execution_payment), (77, 5));
        assert_eq!(posts.load(Ordering::Relaxed), 0);

        assert_eq!(status_count(StatusCode::OK, &relay_id), 1);
        assert_eq!(RELAY_HEADER_VALUE.with_label_values(&[&relay_id]).get(), 77);
        assert_eq!(RELAY_LAST_SLOT.with_label_values(&[&relay_id]).get(), 1);
        let relay = [relay_id.as_str()];
        assert_eq!(RELAY_EPBS_STREAM_UPDATES.with_label_values(&relay).get_sample_sum(), 2.0);
        assert_eq!(
            RELAY_EPBS_STREAM_CONNECT_LATENCY.with_label_values(&relay).get_sample_count(),
            1
        );
        // The last bid arrives 450 ms in
        let latency = RELAY_LATENCY.with_label_values(&[STREAM, relay_id.as_str()]);
        assert_eq!(latency.get_sample_count(), 1);
        assert!(latency.get_sample_sum() < 0.3, "{}", latency.get_sample_sum());

        // No frame was invalid, so that series is absent rather than zero
        let scrape = TextEncoder::new().encode_to_string(&PBS_METRICS_REGISTRY.gather()).unwrap();
        let invalid = format!(r#"relay_epbs_stream_invalid_frames_total{{relay_id="{relay_id}"}}"#);
        assert!(!scrape.contains(&invalid), "{invalid}");
    }

    // A later bid for another parent leaves the earlier bid for this one as
    // the relay's bid, as over HTTP
    #[tokio::test]
    async fn test_epbs_stream_keeps_the_latest_bid_for_the_parent() {
        let mut other_parent = relay_bid(90, 0).bid.data;
        other_parent.message.parent_block_root = B256::repeat_byte(1);
        let mut frame = vec![0x01, 7];
        frame.extend(other_parent.as_ssz_bytes());
        let messages = vec![bid_frame(80, 0), Message::Binary(frame.into())];
        let (relay, _) = start_stream_relay(messages, ZERO, true).await;
        let (_, bid) = bid_from_stream_relay(relay, 1_000).await;
        assert_eq!(bid.expect("the bid for this parent").bid.data.message.value, 80);
    }

    // Dashboards and the docs select the stream series by name
    #[tokio::test]
    async fn test_epbs_stream_series_are_labeled_by_name() {
        let messages = vec![Message::Binary(vec![0x01, 7, 1].into()), bid_frame(1, 0)];
        let (relay_id, _) =
            bid_from_stream_relay(start_stream_relay(messages, ZERO, true).await.0, 1_000).await;
        let (failed_id, _) =
            bid_from_stream_relay(start_status_relay(StatusCode::NOT_FOUND).await.0, 300).await;

        let scrape = TextEncoder::new().encode_to_string(&PBS_METRICS_REGISTRY.gather()).unwrap();
        for (series, relay_id) in [
            ("relay_epbs_stream_connect_latency_count", &relay_id),
            ("relay_epbs_stream_updates_sum", &relay_id),
            ("relay_epbs_stream_invalid_frames_total", &relay_id),
            ("relay_epbs_stream_fallback_total", &failed_id),
        ] {
            let series = format!(r#"{series}{{relay_id="{relay_id}"}}"#);
            assert!(scrape.contains(&series), "{series}");
        }
    }
}
