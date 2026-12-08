//! The ePBS bid over a websocket, for relays configured with
//! `get_header = "stream"`. The stream URL is derived from the relay's own
//! `url`. One connection per bid request, dropped when the request returns.
//!
//! The request is the handshake itself: slot / parent_hash / parent_root /
//! pubkey in the path, deadline, timestamp and request auth in headers, same
//! data the HTTP request carries. The relay replies with one binary frame per
//! bid update:
//!
//! ```text
//! u8  message type
//! u8  fork
//! ..  SSZ SignedExecutionPayloadBid
//! ```

use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, Request, header::USER_AGENT};
use base64::{Engine, prelude::BASE64_STANDARD};
use cb_common::{
    pbs::{
        ForkName, GetExecutionPayloadBidParams, HEADER_REQUEST_AUTH, HEADER_START_TIME_UNIX_MS,
        HEADER_TIMEOUT_MS, RelayClient, error::PbsError,
    },
    utils::utcnow_ms,
    wire::{CONSENSUS_VERSION_HEADER, EncodingType, GLOAS_CONSENSUS_VERSION},
};
use futures::StreamExt;
use reqwest::StatusCode;
use tokio::time::{Instant, sleep_until, timeout_at};
use tokio_tungstenite::{
    Connector, connect_async_tls_with_config,
    tungstenite::{Bytes, Message, client::IntoClientRequest, protocol::WebSocketConfig},
};
use tracing::{debug, warn};
use url::Url;

use super::execution_payload_bid::{RelayBid, decode_ssz_bid, is_for};
use crate::{
    constants::{
        GET_EXECUTION_PAYLOAD_BID_STREAM_ENDPOINT_TAG, MAX_SIZE_GET_HEADER_RESPONSE,
        TIMEOUT_ERROR_STATUS, TRANSPORT_ERROR_STATUS,
    },
    metrics::{
        RELAY_EPBS_STREAM_CONNECT_LATENCY, RELAY_EPBS_STREAM_INVALID_FRAMES,
        RELAY_EPBS_STREAM_UPDATES, RELAY_LATENCY, RELAY_STATUS_CODE,
    },
    mev_boost::get_header_ws::{FRAME_PREFIX_LEN, MSG_BID, connect_failed, fork_from_wire},
    utils::{format_gwei_as_eth, tls_config},
};

type StreamOutcome = (StatusCode, Result<Option<RelayBid>, PbsError>);

/// Open a stream to the relay and return its latest bid for the slot and
/// parent at the deadline
pub(super) async fn get_execution_payload_bid_ws(
    params: &GetExecutionPayloadBidParams,
    auth_ssz: &[u8],
    relay: &RelayClient,
    send_headers: &HeaderMap,
    url: Url,
    timeout_ms: u64,
) -> Result<Option<RelayBid>, PbsError> {
    let (status, res) = stream_bid(params, auth_ssz, relay, send_headers, url, timeout_ms).await;
    let endpoint = GET_EXECUTION_PAYLOAD_BID_STREAM_ENDPOINT_TAG;
    RELAY_STATUS_CODE.with_label_values(&[status.as_str(), endpoint, &relay.id]).inc();
    res
}

async fn stream_bid(
    params: &GetExecutionPayloadBidParams,
    auth_ssz: &[u8],
    relay: &RelayClient,
    send_headers: &HeaderMap,
    url: Url,
    timeout_ms: u64,
) -> StreamOutcome {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let request = match build_handshake_request(auth_ssz, relay, send_headers, &url, timeout_ms) {
        Ok(request) => request,
        Err(err) => return (TRANSPORT_ERROR_STATUS, Err(err)),
    };

    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_SIZE_GET_HEADER_RESPONSE))
        .max_frame_size(Some(MAX_SIZE_GET_HEADER_RESPONSE));

    let start_request = Instant::now();
    let connect = connect_async_tls_with_config(
        request,
        Some(config),
        true,
        Some(Connector::Rustls(tls_config().clone())),
    );
    let (mut stream, _) = match timeout_at(deadline, connect).await {
        Ok(Ok(connected)) => connected,
        Ok(Err(err)) => return connect_failed(&err),
        Err(_) => {
            return (TIMEOUT_ERROR_STATUS, Err(PbsError::WebSocketTimeout));
        }
    };
    let connect_latency = start_request.elapsed();
    RELAY_EPBS_STREAM_CONNECT_LATENCY
        .with_label_values(&[relay.id.as_str()])
        .observe(connect_latency.as_secs_f64());
    debug!(relay_id = relay.id.as_ref(), ?connect_latency, "ws connected");

    let timer = sleep_until(deadline);
    tokio::pin!(timer);

    let mut latest: Option<RelayBid> = None;
    let mut first_bid_latency: Option<Duration> = None;
    let mut updates = 0usize;
    let mut invalid_frames = 0usize;
    let mut off_target = 0usize;
    let mut stream_error = None;

    loop {
        let message = tokio::select! {
            biased;
            _ = &mut timer => break,
            message = stream.next() => message,
        };

        let message = match message {
            Some(Ok(message)) => message,
            Some(Err(err)) => {
                warn!(relay_id = relay.id.as_ref(), %err, "ws stream error");
                stream_error = Some(PbsError::WebSocket(format!("stream error: {err}")));
                break;
            }
            None => break,
        };

        let payload = match message {
            Message::Binary(payload) => payload,
            Message::Close(_) => break,
            _ => continue,
        };

        match parse_frame(payload).and_then(decode_bid) {
            Ok(bid) if is_for(&bid, params) => {
                updates += 1;
                if first_bid_latency.is_none() {
                    first_bid_latency = Some(start_request.elapsed());
                }
                latest = Some(bid);
            }
            // Leaves the latest bid for this slot and parent in place
            Ok(bid) => {
                off_target += 1;
                if off_target == 1 {
                    let bid_slot = bid.bid.data.message.slot;
                    warn!(
                        relay_id = relay.id.as_ref(),
                        %bid_slot,
                        "ws bid is for another slot or parent, skipping"
                    );
                }
            }
            Err(err) => {
                invalid_frames += 1;
                if invalid_frames == 1 {
                    warn!(relay_id = relay.id.as_ref(), %err, "invalid ws frame, skipping");
                }
            }
        }
    }

    drop(stream);

    RELAY_EPBS_STREAM_UPDATES.with_label_values(&[relay.id.as_str()]).observe(updates as f64);
    if invalid_frames > 0 {
        RELAY_EPBS_STREAM_INVALID_FRAMES
            .with_label_values(&[relay.id.as_str()])
            .inc_by(invalid_frames as u64);
    }

    let Some(bid) = latest else {
        if let Some(err) = stream_error {
            return (TRANSPORT_ERROR_STATUS, Err(err));
        }

        debug!(
            relay_id = relay.id.as_ref(),
            ?connect_latency,
            invalid_frames,
            off_target,
            "no bid"
        );
        return (StatusCode::NO_CONTENT, Ok(None));
    };

    if let Some(first_bid_latency) = first_bid_latency {
        RELAY_LATENCY
            .with_label_values(&[GET_EXECUTION_PAYLOAD_BID_STREAM_ENDPOINT_TAG, &relay.id])
            .observe(first_bid_latency.as_secs_f64());
    }

    debug!(
        relay_id = relay.id.as_ref(),
        ?connect_latency,
        ?first_bid_latency,
        updates,
        invalid_frames,
        off_target,
        value_eth = format_gwei_as_eth(bid.bid.data.message.value),
        execution_payment_eth = format_gwei_as_eth(bid.bid.data.message.execution_payment),
        block_hash = %bid.bid.data.message.block_hash,
        builder_index = bid.bid.data.message.builder_index,
        "received new bid from ws stream"
    );

    (StatusCode::OK, Ok(Some(bid)))
}

fn decode_bid(body: Bytes) -> Result<RelayBid, PbsError> {
    let bid = decode_ssz_bid(&body, ForkName::Gloas)?;
    Ok(RelayBid { bid, body, encoding: EncodingType::Ssz })
}

fn build_handshake_request(
    auth_ssz: &[u8],
    relay: &RelayClient,
    send_headers: &HeaderMap,
    url: &Url,
    timeout_ms: u64,
) -> Result<Request<()>, PbsError> {
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|err| PbsError::WebSocketConnect(format!("invalid ws url: {err}")))?;

    let headers = request.headers_mut();
    if let Some(user_agent) = send_headers.get(USER_AGENT) {
        headers.insert(USER_AGENT, user_agent.clone());
    }

    for (key, value) in relay.stream_headers() {
        headers.insert(key, value.clone());
    }

    headers.insert(CONSENSUS_VERSION_HEADER, GLOAS_CONSENSUS_VERSION.clone());
    let mut request_auth = HeaderValue::try_from(BASE64_STANDARD.encode(auth_ssz))
        .expect("base64 is always a valid header value");
    request_auth.set_sensitive(true);
    headers.insert(HEADER_REQUEST_AUTH, request_auth);

    headers.insert(HEADER_START_TIME_UNIX_MS, HeaderValue::from(utcnow_ms()));
    headers.insert(HEADER_TIMEOUT_MS, HeaderValue::from(timeout_ms));

    Ok(request)
}

/// The bid in a frame, which must be a bid for Gloas
fn parse_frame(payload: Bytes) -> Result<Bytes, PbsError> {
    let &[msg_type, fork] = payload
        .first_chunk::<FRAME_PREFIX_LEN>()
        .ok_or_else(|| PbsError::WebSocket(format!("frame too short: {} bytes", payload.len())))?;

    if msg_type != MSG_BID {
        return Err(PbsError::WebSocket(format!("unknown message type: {msg_type}")));
    }
    if fork_from_wire(fork) != Some(ForkName::Gloas) {
        return Err(PbsError::WebSocket(format!("bid for fork {fork}, expected gloas")));
    }

    Ok(payload.slice(FRAME_PREFIX_LEN..))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gloas on the wire
    const FORK_GLOAS: u8 = 7;

    fn bid_frame(fork_byte: u8, bid: &[u8]) -> Bytes {
        let mut frame = vec![MSG_BID, fork_byte];
        frame.extend_from_slice(bid);
        Bytes::from(frame)
    }

    #[test]
    fn test_parse_frame() {
        assert!(matches!(
            parse_frame(bid_frame(FORK_GLOAS, &[1, 2, 3])),
            Ok(bid) if bid.as_ref() == [1, 2, 3]
        ));
        // Empty bid payload is well-formed at this layer, SSZ decoding rejects it
        assert!(parse_frame(bid_frame(FORK_GLOAS, &[])).is_ok());

        for bad in [
            // Truncated prefix
            Bytes::from_static(&[]),
            Bytes::from_static(&[MSG_BID]),
            // Another fork, or an unknown one
            bid_frame(FORK_GLOAS - 1, &[1]),
            bid_frame(0xff, &[1]),
            // Unknown message type
            Bytes::from_static(&[0xff, FORK_GLOAS]),
        ] {
            assert!(matches!(parse_frame(bad), Err(PbsError::WebSocket(_))));
        }
    }

    // The auth carries the proposer's signature, so its header is sensitive and
    // stays out of debug output
    #[test]
    fn test_handshake_request_auth_is_sensitive() {
        let pubkey = "0x8b5602ce59fb113eec6a6d917909b45e10560e69a4caa384d9006ab4fa1616c4883f89b4c731fcc932fac1b3b8bf82d6";
        let url = format!("http://{pubkey}@relay.example.com");
        let config = serde_json::from_value(serde_json::json!({ "url": url })).unwrap();
        let relay = RelayClient::new(config).unwrap();
        let url = Url::parse("ws://relay.example.com/stream").unwrap();
        let request = build_handshake_request(&[1, 2, 3], &relay, &HeaderMap::new(), &url, 1_000)
            .expect("a handshake request");
        let auth = request.headers().get(HEADER_REQUEST_AUTH).expect("the auth header");
        assert!(auth.is_sensitive());
    }
}
