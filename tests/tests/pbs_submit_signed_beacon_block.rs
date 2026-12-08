use cb_common::{
    pbs::SignedBeaconBlock,
    signer::random_secret,
    types::Chain,
    utils::TestRandomSeed,
    wire::{CONSENSUS_VERSION_HEADER, EncodingType},
};
use cb_tests::{
    mock_relay::MockRelayState,
    utils::{generate_mock_relay, setup_mux_relays, setup_relay, setup_relays},
};
use eyre::Result;
use lh_types::{MainnetEthSpec, SignedBeaconBlockGloas, Slot};
use reqwest::{StatusCode, header::CONTENT_TYPE};
use ssz::Encode;

const TEST_SLOT: u64 = 100;

/// A Gloas `SignedBeaconBlock` at `slot`, otherwise random.
fn gloas_block(slot: u64) -> SignedBeaconBlock {
    let mut block = SignedBeaconBlockGloas::<MainnetEthSpec>::test_random();
    block.message.slot = Slot::new(slot);
    SignedBeaconBlock::Gloas(block)
}

/// The endpoint is stateless: a block sent to the literal spec route
/// `POST /eth/v1/builder/beacon_blocks` is broadcast to every configured
/// builder, and each decodes it, by the forwarded fork header, back to the
/// same slot. Every builder rejecting it is still a 202: the beacon node
/// gossips the block anyway, so a builder's answer is not a failure.
#[tokio::test]
async fn test_submit_signed_beacon_block_broadcasts_to_all_relays() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, states) = setup_relays(chain, vec![
        MockRelayState::new(chain, random_secret()),
        MockRelayState::new(chain, random_secret()),
    ])
    .await?;

    let block = gloas_block(TEST_SLOT);
    let url = format!("{}eth/v1/builder/beacon_blocks", mock_validator.comm_boost.config.entry.url);
    for (sent, builder) in [(1, StatusCode::ACCEPTED), (2, StatusCode::INTERNAL_SERVER_ERROR)] {
        for state in &states {
            state.set_response_override(builder);
        }
        let res = mock_validator
            .comm_boost
            .client
            .post(&url)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONSENSUS_VERSION_HEADER, "gloas")
            .body(block.as_ssz_bytes())
            .send()
            .await?;
        assert_eq!(res.status(), StatusCode::ACCEPTED, "builders answered {builder}");
        for state in &states {
            assert_eq!(state.received_signed_beacon_block(), sent, "every builder is asked");
        }
        if sent == 1 {
            for state in &states {
                assert_eq!(state.received_block_slot(), Some(TEST_SLOT));
            }
        }
    }
    Ok(())
}

/// A relay listed only in a `[[mux]]` gets the block too
#[tokio::test]
async fn test_submit_signed_beacon_block_reaches_mux_relays() -> Result<()> {
    let relays = setup_mux_relays(Chain::Hoodi).await?;
    let block = gloas_block(TEST_SLOT);
    let res = relays.validator.do_submit_signed_beacon_block(&block, EncodingType::Ssz).await?;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    assert_eq!(relays.default_state.received_signed_beacon_block(), 1);
    assert_eq!(relays.mux_state.received_signed_beacon_block(), 1);
    Ok(())
}

/// The block reaches the builder undecoded, in the encoding it arrived in:
/// JSON, the builder-specs default when unlabelled, or SSZ
#[tokio::test]
async fn test_submit_signed_beacon_block_forwards_its_encoding() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, state) = setup_relay(chain, |_| {}, generate_mock_relay).await?;
    let block = gloas_block(TEST_SLOT);
    let (json_body, ssz_body) = (serde_json::to_vec(&block)?, block.as_ssz_bytes());
    let url = mock_validator.comm_boost.submit_signed_beacon_block_url()?;

    // (Content-Type sent, body, Content-Type the builder gets)
    let cases = [
        // Neighbours differ, so each case's own assertions can fail
        (None, &json_body, "application/json"),
        (Some("application/octet-stream"), &ssz_body, "application/octet-stream"),
        (Some("application/json"), &json_body, "application/json"),
    ];
    for (sent, body, forwarded) in cases {
        let mut req = mock_validator.comm_boost.client.post(url.clone());
        if let Some(content_type) = sent {
            req = req.header(CONTENT_TYPE, content_type);
        }
        let res = req.header(CONSENSUS_VERSION_HEADER, "gloas").body(body.clone()).send().await?;
        assert_eq!(res.status(), StatusCode::ACCEPTED, "{sent:?}");
        let (content_type, received) = state.received_block_request().expect("forwarded");
        assert_eq!(content_type.as_deref(), Some(forwarded), "{sent:?}");
        assert_eq!(&received, body, "{sent:?}: forwarded byte for byte");
    }
    assert_eq!(state.received_signed_beacon_block(), 3);
    Ok(())
}

/// Requests refused before anything is broadcast, each with an ErrorMessage
/// body. `Eth-Consensus-Version` is required (builder-specs #165) and checked
/// first, a missing body is named as such, and a type other than JSON or SSZ
/// is a 415.
#[tokio::test]
async fn test_submit_signed_beacon_block_rejected_before_broadcast() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, state) = setup_relay(chain, |_| {}, generate_mock_relay).await?;
    let block = gloas_block(TEST_SLOT);
    let (json_body, ssz_body) = (serde_json::to_vec(&block)?, block.as_ssz_bytes());
    let url = mock_validator.comm_boost.submit_signed_beacon_block_url()?;

    // (Content-Type, Eth-Consensus-Version, body, expected status, message excerpt)
    let cases = [
        (
            Some("application/json"),
            None,
            json_body.clone(),
            StatusCode::BAD_REQUEST,
            "missing consensus version",
        ),
        (None, Some("gloas"), vec![], StatusCode::BAD_REQUEST, "missing request body"),
        (Some("text/plain"), Some("gloas"), ssz_body, StatusCode::UNSUPPORTED_MEDIA_TYPE, ""),
    ];
    for (content_type, version, body, status, message) in cases {
        let mut req = mock_validator.comm_boost.client.post(url.clone());
        if let Some(content_type) = content_type {
            req = req.header(CONTENT_TYPE, content_type);
        }
        if let Some(version) = version {
            req = req.header(CONSENSUS_VERSION_HEADER, version);
        }
        let res = req.body(body).send().await?;
        assert_eq!(res.status(), status, "{content_type:?}, {version:?}");
        let json: serde_json::Value = serde_json::from_slice(&res.bytes().await?)?;
        assert_eq!(json["code"], status.as_u16(), "{json}");
        assert!(json["message"].as_str().unwrap_or_default().contains(message), "{json}");
    }
    assert_eq!(state.received_signed_beacon_block(), 0, "nothing is broadcast");
    Ok(())
}
