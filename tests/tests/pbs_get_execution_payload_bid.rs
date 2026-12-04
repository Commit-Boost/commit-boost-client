use alloy::primitives::{B256, U256};
use cb_common::{
    pbs::{
        GetExecutionPayloadBidResponse, HEADER_START_TIME_UNIX_MS, HEADER_TIMEOUT_MS, RelayClient,
        SignedExecutionPayloadBid,
    },
    signer::random_secret,
    types::Chain,
    utils::utcnow_ms,
    wire::{CONSENSUS_VERSION_HEADER, EncodingType},
};
use cb_pbs::GET_EXECUTION_PAYLOAD_BID_ENDPOINT_TAG;
use cb_tests::{
    mock_relay::MockRelayState,
    mock_validator::{DEFAULT_TEST_TIMEOUT_MS, MockValidator},
    utils::{
        RELAY_API_KEY, TEST_AUTH_DATA, TEST_PROPOSER_PUBKEY, auth_with, delegated_auth,
        future_slot, generate_mock_relay, setup_mux_relays, setup_relay, setup_relays, signed_auth,
        test_delegate, test_proposer,
    },
};
use eyre::Result;
use reqwest::{StatusCode, header::CONTENT_TYPE};
use ssz::{Decode, Encode};
use tracing::info;

const TEST_SLOT: u64 = 100;

async fn bid_value(res: reqwest::Response) -> Result<(u64, u64)> {
    assert_eq!(res.status(), StatusCode::OK);
    let bid = serde_json::from_slice::<GetExecutionPayloadBidResponse>(&res.bytes().await?)?;
    Ok((bid.data.message.value, bid.data.message.execution_payment))
}

/// The literal spec URL of the bid endpoint for `TEST_SLOT`, for the tests that
/// build their request by hand (missing headers, raw bodies).
fn bid_url(mock_validator: &MockValidator) -> String {
    format!(
        "{}eth/v1/builder/execution_payload_bid/{}/{}/{}/{}",
        mock_validator.comm_boost.config.entry.url,
        TEST_SLOT,
        B256::ZERO,
        B256::ZERO,
        TEST_PROPOSER_PUBKEY,
    )
}

/// An SSZ bid request to the literal spec URL, sent `sent_ms_ago` ago with the
/// beacon node's `Eth-Consensus-Version` spelled `version`
async fn raw_bid(
    mock_validator: &MockValidator,
    sent_ms_ago: u64,
    timeout_ms: u64,
    version: &str,
) -> Result<reqwest::Response> {
    Ok(mock_validator
        .comm_boost
        .client
        .post(bid_url(mock_validator))
        .header(HEADER_START_TIME_UNIX_MS, utcnow_ms() - sent_ms_ago)
        .header(HEADER_TIMEOUT_MS, timeout_ms)
        .header(CONSENSUS_VERSION_HEADER, version)
        .header(CONTENT_TYPE, EncodingType::Ssz.content_type_header().clone())
        .body(signed_auth(TEST_SLOT).as_ssz_bytes())
        .send()
        .await?)
}

/// The relay is asked with its delegated auth, and its bid is returned as JSON
/// with the 200's required Eth-Consensus-Version.
#[tokio::test]
async fn test_get_execution_payload_bid() -> Result<()> {
    let (mock_validator, mock_state) =
        setup_relay(Chain::Hoodi, |_| {}, generate_mock_relay).await?;

    info!("Sending get execution payload bid");
    let auth = signed_auth(TEST_SLOT);
    let res = mock_validator.do_get_json_bid(&auth).await?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(mock_state.received_execution_payload_bid(), 1);
    assert_eq!(mock_state.received_auth(), Some(delegated_auth(TEST_AUTH_DATA, &auth)));
    assert_eq!(
        mock_state.api_key_seen(GET_EXECUTION_PAYLOAD_BID_ENDPOINT_TAG).as_deref(),
        Some(RELAY_API_KEY)
    );

    let version_header =
        res.headers().get("eth-consensus-version").and_then(|v| v.to_str().ok()).map(str::to_owned);
    assert_eq!(
        version_header.as_deref(),
        Some("gloas"),
        "200 response must set Eth-Consensus-Version: gloas"
    );

    let res = serde_json::from_slice::<GetExecutionPayloadBidResponse>(&res.bytes().await?)?;
    assert_eq!(res.version.to_string(), "gloas");
    assert_ne!(res.data.message.block_hash.0, B256::ZERO);
    assert_eq!(res.data.message.value, 10);
    Ok(())
}

/// `min_bid_eth` does NOT floor ePBS bids: the BN enforces the per-key
/// min_bid on this path (beacon-APIs #630), so a bid below the global CB
/// minimum still passes through
#[tokio::test]
async fn test_get_execution_payload_bid_below_min_bid_passes() -> Result<()> {
    // Default mock bid: trustless 10 gwei, no execution payment; CB floor 20 gwei
    let (mock_validator, mock_state) = setup_relay(
        Chain::Hoodi,
        |cfg| cfg.min_bid_wei = U256::from(20_000_000_000u64),
        generate_mock_relay,
    )
    .await?;

    let res = mock_validator.do_get_json_bid(&signed_auth(TEST_SLOT)).await?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(mock_state.received_execution_payload_bid(), 1);
    Ok(())
}

/// Every relay is asked, and the bid worth the most to the proposer is
/// returned: its value plus its execution payment, counted only up to the cap
/// in the proposer's preferences, even when every relay refused them
#[tokio::test]
async fn test_get_execution_payload_bid_asks_every_relay_and_returns_the_best() -> Result<()> {
    let chain = Chain::Hoodi;
    let auth = signed_auth(future_slot(chain));
    let (mock_validator, states) = setup_relays(chain, vec![
        MockRelayState::new(chain, random_secret()).with_trustless_bid_gwei(20),
        MockRelayState::new(chain, random_secret()).with_trustless_bid_gwei(30),
        MockRelayState::new(chain, random_secret())
            .with_trustless_bid_gwei(10)
            .with_execution_payment_gwei(25),
    ])
    .await?;

    let res = mock_validator.do_get_json_bid(&auth).await?;
    assert_eq!(bid_value(res).await?, (10, 25));

    for state in &states {
        state.set_response_override(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let res = mock_validator.do_submit_builder_preferences(None, &auth, 15).await?;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    for state in &states {
        state.clear_response_override();
    }
    // 10 + min(25, 15) is below 30
    let res = mock_validator.do_get_json_bid(&auth).await?;
    assert_eq!(bid_value(res).await?, (30, 0));
    for state in &states {
        assert_eq!(state.received_execution_payload_bid(), 2);
        assert_eq!(state.received_delegated_auth_data(), Some(TEST_AUTH_DATA.to_vec()));
    }
    Ok(())
}

/// The beacon node's auth must be for the slot in the path, name the delegate
/// pubkey and be the proposer's
#[tokio::test]
async fn test_get_execution_payload_bid_refuses_another_auth() -> Result<()> {
    let (mock_validator, mock_state) =
        setup_relay(Chain::Hoodi, |_| {}, generate_mock_relay).await?;
    let delegate = test_delegate().pubkey().serialize();

    // (auth, status, message)
    let cases = [
        (
            signed_auth(TEST_SLOT + 1),
            StatusCode::BAD_REQUEST,
            "Invalid SignedBuilderRequestAuth: auth.message.slot does not match the proposal slot in the request path",
        ),
        (
            auth_with(&test_proposer(), TEST_AUTH_DATA, TEST_SLOT),
            StatusCode::BAD_REQUEST,
            "Invalid SignedBuilderRequestAuth: auth.message.data is not this Commit-Boost's delegate pubkey",
        ),
        (
            auth_with(&random_secret(), &delegate, TEST_SLOT),
            StatusCode::UNAUTHORIZED,
            "Invalid SignedBuilderRequestAuth: signature verification failed",
        ),
    ];
    for (auth, status, message) in cases {
        let res = mock_validator
            .do_get_execution_payload_bid(
                TEST_SLOT,
                B256::ZERO,
                None,
                &auth,
                vec![EncodingType::Json],
                DEFAULT_TEST_TIMEOUT_MS,
            )
            .await?;
        assert_eq!(res.status(), status, "{message}");
        let body: serde_json::Value = serde_json::from_slice(&res.bytes().await?)?;
        assert_eq!(body["code"], status.as_u16(), "{message}");
        assert_eq!(body["message"], message);
    }
    assert_eq!(mock_state.received_execution_payload_bid(), 0, "refused before any relay");
    Ok(())
}

/// A request from another Commit-Boost is refused up front, with an error that
/// names the cause
#[tokio::test]
async fn test_get_execution_payload_bid_refuses_a_commit_boost() -> Result<()> {
    let (mut mock_validator, mock_state) =
        setup_relay(Chain::Hoodi, |_| {}, generate_mock_relay).await?;
    // RelayClient::new's client sends the Commit-Boost version header
    mock_validator.comm_boost =
        RelayClient::new(mock_validator.comm_boost.config.as_ref().clone())?;

    let res = mock_validator.do_get_json_bid(&signed_auth(TEST_SLOT)).await?;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = serde_json::from_slice(&res.bytes().await?)?;
    assert_eq!(
        body["message"],
        "Invalid request: X-CommitBoost-Version is set, so it came from another Commit-Boost"
    );
    assert_eq!(mock_state.received_execution_payload_bid(), 0);
    Ok(())
}

/// A key in a `[[mux]]` asks that mux's relays, and a key outside it the
/// `[[relays]]`
#[tokio::test]
async fn test_get_execution_payload_bid_mux_asks_the_mux_relays() -> Result<()> {
    let relays = setup_mux_relays(Chain::Hoodi).await?;
    let delegate = test_delegate().pubkey().serialize();
    let bid = async |key: Option<cb_common::types::BlsPublicKey>, auth| {
        relays
            .validator
            .do_get_execution_payload_bid(
                TEST_SLOT,
                B256::ZERO,
                key,
                &auth,
                vec![EncodingType::Json],
                DEFAULT_TEST_TIMEOUT_MS,
            )
            .await
    };

    let muxed_auth = auth_with(&relays.muxed_secret, &delegate, TEST_SLOT);
    assert_eq!(bid(Some(relays.muxed_key.clone()), muxed_auth).await?.status(), StatusCode::OK);
    assert_eq!(relays.mux_state.received_execution_payload_bid(), 1);
    assert_eq!(relays.default_state.received_execution_payload_bid(), 0);

    assert_eq!(bid(None, signed_auth(TEST_SLOT)).await?.status(), StatusCode::OK);
    assert_eq!(relays.mux_state.received_execution_payload_bid(), 1);
    assert_eq!(relays.default_state.received_execution_payload_bid(), 1);
    Ok(())
}

/// Requests refused before any relay is contacted, one row per status: a
/// missing required header, an unsupported media type and an unacceptable
/// Accept.
#[tokio::test]
async fn test_get_execution_payload_bid_rejected_before_relays() -> Result<()> {
    let (mock_validator, mock_state) =
        setup_relay(Chain::Hoodi, |_| {}, generate_mock_relay).await?;
    // Unlabeled, so JSON (builder-specs)
    let body = serde_json::to_vec(&signed_auth(TEST_SLOT))?;

    // (headers dropped, header added, expected status, message excerpt)
    let cases = [
        (
            vec![CONSENSUS_VERSION_HEADER],
            None,
            StatusCode::BAD_REQUEST,
            "missing consensus version",
        ),
        (
            vec![HEADER_START_TIME_UNIX_MS, HEADER_TIMEOUT_MS],
            None,
            StatusCode::BAD_REQUEST,
            "Invalid request: Date-Milliseconds and X-Timeout-Ms headers are required",
        ),
        (vec![], Some(("content-type", "text/plain")), StatusCode::UNSUPPORTED_MEDIA_TYPE, ""),
        (vec![], Some(("accept", "application/xml")), StatusCode::NOT_ACCEPTABLE, ""),
    ];
    for (dropped, added, status, message) in cases {
        let mut headers = vec![
            (CONSENSUS_VERSION_HEADER, "gloas".to_string()),
            (HEADER_START_TIME_UNIX_MS, utcnow_ms().to_string()),
            (HEADER_TIMEOUT_MS, "60000".to_string()),
        ];
        headers.retain(|(name, _)| !dropped.contains(name));
        if let Some((name, value)) = added {
            headers.push((name, value.to_string()));
        }

        let mut req =
            mock_validator.comm_boost.client.post(bid_url(&mock_validator)).body(body.clone());
        for (name, value) in &headers {
            req = req.header(*name, value);
        }
        let res = req.send().await?;
        assert_eq!(res.status(), status, "headers: {headers:?}");
        let json: serde_json::Value = serde_json::from_slice(&res.bytes().await?)?;
        assert_eq!(json["code"], status.as_u16(), "{json}");
        assert!(json["message"].as_str().unwrap_or_default().contains(message), "{json}");
    }
    assert_eq!(mock_state.received_execution_payload_bid(), 0, "rejected before any relay");
    Ok(())
}

/// A deadline that has already passed means there is no time to serve the
/// request: CB returns 204 rather than calling a relay it cannot beat
#[tokio::test]
async fn test_get_execution_payload_bid_expired_deadline_204() -> Result<()> {
    let (mock_validator, mock_state) =
        setup_relay(Chain::Hoodi, |_| {}, generate_mock_relay).await?;
    let res = raw_bid(&mock_validator, 5_000, 1_000, "gloas").await?;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(mock_state.received_execution_payload_bid(), 0, "no relay call past the deadline");
    Ok(())
}

/// The literal spec URL is served. The beacon node's `Eth-Consensus-Version`
/// parses in any case, and CB sends the spec's lowercase name on to the relay
/// and back in the 200
#[tokio::test]
async fn test_get_execution_payload_bid_sends_the_spec_consensus_version() -> Result<()> {
    let (mock_validator, mock_state) =
        setup_relay(Chain::Hoodi, |_| {}, generate_mock_relay).await?;
    let res = raw_bid(&mock_validator, 0, 60_000, "GLOAS").await?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(mock_state.received_execution_payload_bid(), 1);
    let echoed = res.headers().get(CONSENSUS_VERSION_HEADER).and_then(|v| v.to_str().ok());
    assert_eq!(echoed, Some("gloas"));
    assert_eq!(mock_state.received_bid_consensus_version().as_deref(), Some("gloas"));
    Ok(())
}

/// The response encoding follows the caller's Accept and defaults to JSON when
/// none is sent (builder-specs), and the 200 carries Eth-Consensus-Version
/// either way. Default relays answer in SSZ, which Commit-Boost asks for first;
/// the JSON-only relays cover the relay's JSON passed through and converted to
/// SSZ. A response in the relay's own encoding is its body unchanged.
#[tokio::test]
async fn test_get_execution_payload_bid_response_encoding() -> Result<()> {
    let chain = Chain::Hoodi;
    // (Accept, relay, response encoding, the relay's body unchanged)
    let cases = [
        (vec![], MockRelayState::new(chain, random_secret()), EncodingType::Json, false),
        (
            vec![EncodingType::Ssz],
            MockRelayState::new(chain, random_secret()),
            EncodingType::Ssz,
            true,
        ),
        (
            vec![EncodingType::Json],
            MockRelayState::new(chain, random_secret()).with_json_only_response(),
            EncodingType::Json,
            true,
        ),
        (
            vec![EncodingType::Ssz],
            MockRelayState::new(chain, random_secret()).with_json_only_response(),
            EncodingType::Ssz,
            false,
        ),
    ];
    for (accept, relay, expected, passthrough) in cases {
        let (mock_validator, states) = setup_relays(chain, vec![relay]).await?;
        let auth = signed_auth(TEST_SLOT);
        let res = mock_validator
            .do_get_execution_payload_bid(
                TEST_SLOT,
                B256::ZERO,
                None,
                &auth,
                accept,
                DEFAULT_TEST_TIMEOUT_MS,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::OK, "{expected}");

        let header =
            |name| res.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
        assert_eq!(header(CONTENT_TYPE.as_str()), Some(expected.to_string()));
        assert_eq!(header(CONSENSUS_VERSION_HEADER).as_deref(), Some("gloas"), "{expected}");

        let body = res.bytes().await?;
        assert_eq!(states[0].served_bid() == Some(body.clone()), passthrough, "{expected}");
        let (slot, block_hash) = match expected {
            EncodingType::Ssz => {
                let bid = SignedExecutionPayloadBid::from_ssz_bytes(&body)
                    .expect("body must SSZ-decode to a SignedExecutionPayloadBid");
                (bid.message.slot.as_u64(), bid.message.block_hash.0)
            }
            EncodingType::Json => {
                let bid = serde_json::from_slice::<GetExecutionPayloadBidResponse>(&body)?;
                (bid.data.message.slot.as_u64(), bid.data.message.block_hash.0)
            }
        };
        assert_eq!(slot, TEST_SLOT, "{expected}");
        assert_ne!(block_hash, B256::ZERO, "{expected}");
    }
    Ok(())
}

/// A beacon node that asks for the relay's encoding gets the relay's body byte
/// for byte; a re-encode would drop the pretty-printing
#[tokio::test]
async fn test_get_execution_payload_bid_json_passthrough() -> Result<()> {
    let chain = Chain::Hoodi;
    let relay = MockRelayState::new(chain, random_secret())
        .with_json_only_response()
        .with_pretty_json_bid();
    let (mock_validator, states) = setup_relays(chain, vec![relay]).await?;

    let res = mock_validator.do_get_json_bid(&signed_auth(TEST_SLOT)).await?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(Some(res.bytes().await?), states[0].served_bid());
    Ok(())
}

/// An SSZ bid without `Eth-Consensus-Version` cannot be forwarded, since CB's
/// 200 must name the fork: that relay contributes no bid, so the request is a
/// 204. The relay is still contacted, so the 204 proves the drop.
#[tokio::test]
async fn test_get_execution_payload_bid_unversioned_ssz_bid_dropped() -> Result<()> {
    let relay = MockRelayState::new(Chain::Hoodi, random_secret())
        .with_ssz_only_response()
        .with_epbs_omit_consensus_version();
    let (mock_validator, states) = setup_relays(Chain::Hoodi, vec![relay]).await?;
    let res = mock_validator.do_get_json_bid(&signed_auth(TEST_SLOT)).await?;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(states[0].received_execution_payload_bid(), 1);
    Ok(())
}

/// A relay error, the builder's own 400 and 401 included, such as from a relay
/// that refuses delegated auths, leaves that relay out of the auction: one
/// relay's refusal is its own answer, and the other relay's bid is returned
#[tokio::test]
async fn test_get_execution_payload_bid_relay_status() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, states) = setup_relays(chain, vec![
        MockRelayState::new(chain, random_secret()).with_trustless_bid_gwei(50),
        MockRelayState::new(chain, random_secret()).with_trustless_bid_gwei(20),
    ])
    .await?;

    for builder in
        [StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED]
    {
        states[0].set_response_override(builder);
        let res = mock_validator.do_get_json_bid(&signed_auth(TEST_SLOT)).await?;
        assert_eq!(bid_value(res).await?, (20, 0), "builder answered {builder}");
    }
    assert_eq!(states[0].received_execution_payload_bid(), 3);
    Ok(())
}

/// A relay slower than the proposer's `X-Timeout-Ms` is dropped, so the request
/// degrades to 204 rather than waiting the relay out.
#[tokio::test]
async fn test_get_execution_payload_bid_slow_relay_times_out_204() -> Result<()> {
    const DELAY_MS: u64 = 600;
    const BUDGET_MS: u64 = 200;

    let chain = Chain::Hoodi;
    let (mock_validator, states) = setup_relays(chain, vec![
        MockRelayState::new(chain, random_secret()).with_bid_delay_ms(DELAY_MS),
    ])
    .await?;

    let auth = signed_auth(TEST_SLOT);
    let res = mock_validator
        .do_get_execution_payload_bid(
            TEST_SLOT,
            B256::ZERO,
            None,
            &auth,
            vec![EncodingType::Json],
            BUDGET_MS,
        )
        .await?;
    assert_eq!(
        res.status(),
        StatusCode::NO_CONTENT,
        "a relay slower than the deadline is dropped, not awaited"
    );
    assert_eq!(states[0].received_execution_payload_bid(), 1, "the relay was still contacted");
    Ok(())
}

/// The relay gets CB's own timing headers, not the beacon node's: an
/// `X-Timeout-Ms` of five slots is clamped to one 12 s slot, less the 100 ms
/// buffer. The mock relay 400s a request missing either header, so the 200
/// also proves `Date-Milliseconds` arrived.
#[tokio::test]
async fn test_get_execution_payload_bid_relay_timing_headers() -> Result<()> {
    let (mock_validator, mock_state) =
        setup_relay(Chain::Hoodi, |cfg| cfg.proposer_deadline_buffer_ms = 100, generate_mock_relay)
            .await?;

    let res = mock_validator.do_get_json_bid(&signed_auth(TEST_SLOT)).await?;
    assert_eq!(res.status(), StatusCode::OK);
    let timeout_ms = mock_state.received_bid_timeout_ms().expect("relay saw X-Timeout-Ms");
    assert!(0 < timeout_ms && timeout_ms <= 11_900, "relay saw X-Timeout-Ms {timeout_ms}");
    Ok(())
}
