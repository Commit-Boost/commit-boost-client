use std::time::Duration;

use alloy::primitives::B256;
use base64::{Engine, prelude::BASE64_STANDARD};
use cb_common::{
    pbs::{GetExecutionPayloadBidResponse, RelayClient},
    signer::random_secret,
    types::Chain,
    wire::EncodingType,
};
use cb_tests::{
    mock_ws_relay::{MockWsRelayState, start_mock_dual_relay},
    utils::{RELAY_API_KEY, delegated_auth, setup_pbs, signed_auth},
};
use eyre::Result;
use reqwest::StatusCode;
use ssz::Encode;
use tokio::time::Instant;

const TEST_SLOT: u64 = 255;
const PARENT_ROOT: B256 = B256::repeat_byte(1);
const BUDGET_MS: u64 = 1_000;

/// The handshake carries the relay's delegated auth as padded standard base64
/// of its SSZ, the fork and a timeout that leaves the buffer; the bid lands
/// within the budget, in the JSON asked for.
#[tokio::test]
async fn test_get_execution_payload_bid_ws_handshake_and_deadline() -> Result<()> {
    const BUFFER_MS: u64 = 200;
    // A 9-byte hostname makes the SSZ a length the base64 has to pad
    const AUTH_DATA: &str = "127.0.0.1";
    let (ws_state, relay) = start_mock_dual_relay(
        MockWsRelayState::new(Chain::Hoodi, random_secret())
            .with_epbs_bids(vec![(20, 0)])
            .hold_open(),
    )
    .await?;
    let mut config = relay.config.as_ref().clone();
    config.entry.url.set_host(Some(AUTH_DATA))?;
    let relay = RelayClient::new(config)?;
    let validator = setup_pbs(Chain::Hoodi, vec![relay], |pbs_config| {
        pbs_config.proposer_deadline_buffer_ms = BUFFER_MS
    })
    .await?;

    let start = Instant::now();
    let sent_at = cb_common::utils::utcnow_ms();
    let res = validator
        .do_get_execution_payload_bid(
            TEST_SLOT,
            PARENT_ROOT,
            None,
            &signed_auth(TEST_SLOT),
            vec![EncodingType::Json],
            BUDGET_MS,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(start.elapsed() < Duration::from_millis(BUDGET_MS), "{:?}", start.elapsed());
    let bid = serde_json::from_slice::<GetExecutionPayloadBidResponse>(&res.bytes().await?)?;
    assert_eq!((bid.data.message.value, bid.data.message.execution_payment), (20, 0));

    let request = ws_state.last_request().expect("a handshake");
    let delegated = delegated_auth(AUTH_DATA.as_bytes(), &signed_auth(TEST_SLOT));
    // These keys put a '/' in the base64, which the URL-safe alphabet would
    // write as '_'
    let expected_auth = BASE64_STANDARD.encode(delegated.as_ssz_bytes());
    assert!(expected_auth.ends_with('=') && expected_auth.contains('/'));
    assert_eq!(request.request_auth, Some(expected_auth));

    assert_eq!(request.slot, TEST_SLOT);
    assert_eq!(request.parent_root, Some(PARENT_ROOT));
    assert_eq!(request.consensus_version.as_deref(), Some("gloas"));
    let relay_timeout_ms = request.timeout_ms.expect("missing timeout header");
    assert!(
        (BUDGET_MS - BUFFER_MS - 100..=BUDGET_MS - BUFFER_MS).contains(&relay_timeout_ms),
        "timeout header {relay_timeout_ms}ms"
    );
    let start_time_ms = request.start_time_ms.expect("missing start time header");
    assert!((sent_at..sent_at + BUDGET_MS).contains(&start_time_ms), "{start_time_ms}");
    assert_eq!(request.api_key.as_deref(), Some(RELAY_API_KEY));
    assert!(request.user_agent.is_some_and(|ua| ua.contains("commit-boost")));
    Ok(())
}
