use alloy::hex;
use cb_common::{
    pbs::{
        BuilderPreferences, BuilderPreferencesRequest, GetExecutionPayloadBidResponse, RelayClient,
    },
    signer::random_secret,
    types::Chain,
    utils::utcnow_ms,
    wire::{CONSENSUS_VERSION_HEADER, EncodingType},
};
use cb_tests::{
    mock_relay::MockRelayState,
    utils::{
        TEST_AUTH_DATA, auth_with, delegated_auth, future_slot, generate_mock_relay,
        setup_mux_relays, setup_pbs, setup_relay, setup_relays, signed_auth, spawn_mock_relay,
        test_delegate, test_proposer,
    },
};
use eyre::Result;
use reqwest::{StatusCode, header::CONTENT_TYPE};

const TEST_MAX_EXECUTION_PAYMENT: u64 = 1_000_000_000;

/// A slot that has already ended. Saturating: a chain whose genesis is under 10
/// slots old would otherwise underflow rather than yield slot 0.
fn past_slot(chain: Chain) -> u64 {
    let now_sec = utcnow_ms() / 1_000;
    ((now_sec.saturating_sub(chain.genesis_time_sec())) / chain.slot_time_sec()).saturating_sub(10)
}

/// The happy path: an SSZ submission reaches the builder as a 202, with the
/// preferences unchanged and the relay's delegated auth
#[tokio::test]
async fn test_submit_builder_preferences() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, mock_state) = setup_relay(chain, |_| {}, generate_mock_relay).await?;

    let auth = signed_auth(future_slot(chain));
    let res = mock_validator
        .do_submit_builder_preferences(None, &auth, TEST_MAX_EXECUTION_PAYMENT)
        .await?;

    assert_eq!(res.status(), StatusCode::ACCEPTED);
    assert_eq!(mock_state.received_builder_preferences(), 1);
    assert_eq!(mock_state.received_max_execution_payment(), Some(TEST_MAX_EXECUTION_PAYMENT));

    // The builder rebuilds what the proposer signed from the delegated auth
    let forwarded = mock_state.received_preferences_auth().expect("auth forwarded");
    assert_eq!(forwarded, delegated_auth(TEST_AUTH_DATA, &auth));

    // A builder files preferences per proposer, so the wrong path segment would
    // store them against the wrong validator
    assert_eq!(
        mock_state.received_preferences_pubkey(),
        Some(test_proposer().public_key()),
        "preferences must be filed under the proposer from the request path"
    );
    Ok(())
}

/// The JSON wire form is the spec's, not merely whatever our own Serialize
/// produces: Gwei and slot are quoted strings and `data` is hex. Built from a
/// literal so that dropping the serde attributes fails here instead of
/// round-tripping through the same impl the assertion uses. Quotes on the Gwei
/// are optional on decode by ecosystem convention, so the unquoted number is
/// accepted too.
#[tokio::test]
async fn test_submit_builder_preferences_json_wire_form() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, mock_state) = setup_relay(chain, |_| {}, generate_mock_relay).await?;
    let url =
        mock_validator.comm_boost.submit_builder_preferences_url(&test_proposer().public_key())?;

    // A slot each, since only the first preferences for a slot are forwarded
    for (slot, max_execution_payment) in [
        (future_slot(chain), serde_json::json!(TEST_MAX_EXECUTION_PAYMENT.to_string())),
        (future_slot(chain) + 1, serde_json::json!(TEST_MAX_EXECUTION_PAYMENT)),
    ] {
        let auth = signed_auth(slot);
        let body = serde_json::json!({
            "preferences": { "max_execution_payment": max_execution_payment },
            "auth": {
                "message": {
                    "data": hex::encode_prefixed(test_delegate().pubkey().serialize()),
                    "slot": slot.to_string(),
                },
                "signature": auth.signature.to_string(),
            }
        });
        let res = mock_validator
            .comm_boost
            .client
            .post(url.clone())
            .header(CONTENT_TYPE, EncodingType::Json.content_type_header().clone())
            .header(CONSENSUS_VERSION_HEADER, "gloas")
            .body(serde_json::to_vec(&body)?)
            .send()
            .await?;

        assert_eq!(res.status(), StatusCode::ACCEPTED, "{body}");
        assert_eq!(mock_state.received_max_execution_payment(), Some(TEST_MAX_EXECUTION_PAYMENT));
        let forwarded = mock_state.received_preferences_auth().expect("auth forwarded");
        assert_eq!(forwarded, delegated_auth(TEST_AUTH_DATA, &auth));
    }
    Ok(())
}

/// Requests refused before any builder is asked, with an ErrorMessage body:
/// `Eth-Consensus-Version` is required for JSON and SSZ alike (builder-specs
/// #165), and an unsupported media type is a 415, distinct from the 400 of a
/// malformed body. The per-rule detail (both encodings, the JSON default, an
/// empty body) is pinned once in the wire.rs decoder test.
#[tokio::test]
async fn test_submit_builder_preferences_rejected_before_builders() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, mock_state) = setup_relay(chain, |_| {}, generate_mock_relay).await?;
    let request = BuilderPreferencesRequest {
        auth: signed_auth(future_slot(chain)),
        preferences: BuilderPreferences { max_execution_payment: TEST_MAX_EXECUTION_PAYMENT },
    };
    let url =
        mock_validator.comm_boost.submit_builder_preferences_url(&test_proposer().public_key())?;

    // (Content-Type, Eth-Consensus-Version, body, expected status, message excerpt)
    let cases = [
        (
            "application/json",
            None,
            serde_json::to_vec(&request)?,
            StatusCode::BAD_REQUEST,
            "missing consensus version",
        ),
        ("text/plain", Some("gloas"), b"nonsense".to_vec(), StatusCode::UNSUPPORTED_MEDIA_TYPE, ""),
    ];
    for (content_type, version, body, status, message) in cases {
        let mut req =
            mock_validator.comm_boost.client.post(url.clone()).header(CONTENT_TYPE, content_type);
        if let Some(version) = version {
            req = req.header(CONSENSUS_VERSION_HEADER, version);
        }
        let res = req.body(body).send().await?;
        assert_eq!(res.status(), status, "{content_type}");
        let json: serde_json::Value = serde_json::from_slice(&res.bytes().await?)?;
        assert_eq!(json["code"], status.as_u16(), "{json}");
        assert!(json["message"].as_str().unwrap_or_default().contains(message), "{json}");
    }
    assert_eq!(mock_state.received_builder_preferences(), 0, "rejected before any builder");
    Ok(())
}

/// An auth naming another key than the delegate pubkey, or signed by someone
/// other than the proposer, is refused before any builder is asked or a cap is
/// kept. Bids are then ranked by their whole execution payment, so only the
/// proposer's auth can change which bid wins
#[tokio::test]
async fn test_submit_builder_preferences_refuses_another_auth() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, states) = setup_relays(chain, vec![
        MockRelayState::new(chain, random_secret()).with_trustless_bid_gwei(30),
        MockRelayState::new(chain, random_secret())
            .with_trustless_bid_gwei(10)
            .with_execution_payment_gwei(25),
    ])
    .await?;
    let slot = future_slot(chain);
    let delegate = test_delegate().pubkey().serialize();

    // (auth, status, message)
    let cases = [
        (
            auth_with(&test_proposer(), TEST_AUTH_DATA, slot),
            StatusCode::BAD_REQUEST,
            "Invalid SignedBuilderRequestAuth: auth.message.data is not this Commit-Boost's delegate pubkey",
        ),
        (
            auth_with(&random_secret(), &delegate, slot),
            StatusCode::UNAUTHORIZED,
            "Invalid SignedBuilderRequestAuth: signature verification failed",
        ),
    ];
    for (auth, status, message) in cases {
        let res = mock_validator.do_submit_builder_preferences(None, &auth, 15).await?;
        assert_eq!(res.status(), status, "{message}");
        let body: serde_json::Value = serde_json::from_slice(&res.bytes().await?)?;
        assert_eq!(body["message"], message);
    }
    for state in &states {
        assert_eq!(state.received_builder_preferences(), 0, "no relay receives anything");
    }

    // 10 + 25 is above 30, uncapped
    let res = mock_validator.do_get_json_bid(&signed_auth(slot)).await?;
    assert_eq!(res.status(), StatusCode::OK);
    let bid = serde_json::from_slice::<GetExecutionPayloadBidResponse>(&res.bytes().await?)?;
    assert_eq!((bid.data.message.value, bid.data.message.execution_payment), (10, 25));
    Ok(())
}

/// Preferences for a slot up to two epochs ahead are kept and forwarded. For a
/// slot further ahead they get a 202 and are dropped, so bids rank by the whole
/// execution payment.
#[tokio::test]
async fn test_submit_builder_preferences_up_to_two_epochs_ahead() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, states) = setup_relays(chain, vec![
        MockRelayState::new(chain, random_secret()).with_trustless_bid_gwei(30),
        MockRelayState::new(chain, random_secret())
            .with_trustless_bid_gwei(10)
            .with_execution_payment_gwei(25),
    ])
    .await?;
    let next = future_slot(chain);
    // (slot, the bid returned after preferences with a cap of 15): 10 + min(25,
    // 15) is below 30, and the uncapped 10 + 25 is above it
    for (slot, returned) in [(next + 60, (30, 0)), (next + 100, (10, 25))] {
        let auth = signed_auth(slot);
        let res = mock_validator.do_submit_builder_preferences(None, &auth, 15).await?;
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let res = mock_validator.do_get_json_bid(&auth).await?;
        assert_eq!(res.status(), StatusCode::OK);
        let bid = serde_json::from_slice::<GetExecutionPayloadBidResponse>(&res.bytes().await?)?;
        let message = bid.data.message;
        assert_eq!((message.value, message.execution_payment), returned, "slot {slot}");
    }
    for state in &states {
        assert_eq!(state.received_builder_preferences(), 1);
    }
    Ok(())
}

/// The first preferences for a slot win: the cap isn't signed, so later ones
/// with the same auth, resent or replayed, get a 202 and are dropped
#[tokio::test]
async fn test_submit_builder_preferences_keeps_the_first() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, states) = setup_relays(chain, vec![
        MockRelayState::new(chain, random_secret()).with_trustless_bid_gwei(30),
        MockRelayState::new(chain, random_secret())
            .with_trustless_bid_gwei(10)
            .with_execution_payment_gwei(25),
    ])
    .await?;
    let auth = signed_auth(future_slot(chain));
    for cap in [15, 40] {
        let res = mock_validator.do_submit_builder_preferences(None, &auth, cap).await?;
        assert_eq!(res.status(), StatusCode::ACCEPTED);
    }
    // 10 + min(25, 15) is below 30, and 10 + min(25, 40) would be above it
    let res = mock_validator.do_get_json_bid(&auth).await?;
    let bid = serde_json::from_slice::<GetExecutionPayloadBidResponse>(&res.bytes().await?)?;
    assert_eq!((bid.data.message.value, bid.data.message.execution_payment), (30, 0));
    for state in &states {
        assert_eq!(state.received_builder_preferences(), 1);
    }
    Ok(())
}

/// Preferences for a passed slot get a 202 and are dropped, since some beacon
/// nodes resend the whole batch on an error
#[tokio::test]
async fn test_submit_builder_preferences_passed_slot_is_not_forwarded() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, mock_state) = setup_relay(chain, |_| {}, generate_mock_relay).await?;

    let res = mock_validator
        .do_submit_builder_preferences(
            None,
            &signed_auth(past_slot(chain)),
            TEST_MAX_EXECUTION_PAYMENT,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    assert_eq!(mock_state.received_builder_preferences(), 0);
    Ok(())
}

/// A request from another Commit-Boost is refused up front, with an error that
/// names the cause
#[tokio::test]
async fn test_submit_builder_preferences_refuses_a_commit_boost() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mut mock_validator, mock_state) = setup_relay(chain, |_| {}, generate_mock_relay).await?;
    // RelayClient::new's client sends the Commit-Boost version header
    mock_validator.comm_boost =
        RelayClient::new(mock_validator.comm_boost.config.as_ref().clone())?;

    let res = mock_validator
        .do_submit_builder_preferences(
            None,
            &signed_auth(future_slot(chain)),
            TEST_MAX_EXECUTION_PAYMENT,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = serde_json::from_slice(&res.bytes().await?)?;
    assert_eq!(
        body["message"],
        "Invalid request: X-CommitBoost-Version is set, so it came from another Commit-Boost"
    );
    assert_eq!(mock_state.received_builder_preferences(), 0);
    Ok(())
}

/// Once the proposer's auth verifies the answer is 202, whatever the builder
/// answers: a beacon node that gets an error resends the whole batch
#[tokio::test]
async fn test_submit_builder_preferences_builder_status() -> Result<()> {
    let chain = Chain::Hoodi;
    let (mock_validator, mock_state) = setup_relay(chain, |_| {}, generate_mock_relay).await?;
    let builder_answers = [
        StatusCode::OK,
        StatusCode::BAD_REQUEST,
        StatusCode::UNAUTHORIZED,
        StatusCode::SERVICE_UNAVAILABLE,
    ];
    // A slot each, since only the first preferences for a slot are forwarded
    for (slot, builder) in (future_slot(chain)..).zip(builder_answers) {
        mock_state.set_response_override(builder);
        let res = mock_validator
            .do_submit_builder_preferences(None, &signed_auth(slot), TEST_MAX_EXECUTION_PAYMENT)
            .await?;
        assert_eq!(res.status(), StatusCode::ACCEPTED, "builder answered {builder}");
    }
    assert_eq!(mock_state.received_builder_preferences(), 4, "the builder is asked every time");
    Ok(())
}

/// A key in a `[[mux]]` sends preferences to that mux's relays, and a key
/// outside it to the `[[relays]]`
#[tokio::test]
async fn test_submit_builder_preferences_mux_key_reaches_the_mux_relays() -> Result<()> {
    let chain = Chain::Hoodi;
    let relays = setup_mux_relays(chain).await?;
    let slot = future_slot(chain);
    let delegate = test_delegate().pubkey().serialize();

    let auth = auth_with(&relays.muxed_secret, &delegate, slot);
    let res = relays
        .validator
        .do_submit_builder_preferences(Some(relays.muxed_key.clone()), &auth, 0)
        .await?;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    assert_eq!(relays.mux_state.received_builder_preferences(), 1);
    assert_eq!(relays.default_state.received_builder_preferences(), 0);

    let res = relays.validator.do_submit_builder_preferences(None, &signed_auth(slot), 0).await?;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    assert_eq!(relays.mux_state.received_builder_preferences(), 1);
    assert_eq!(relays.default_state.received_builder_preferences(), 1);
    Ok(())
}

/// Every relay gets the preferences, and then the bid request, with a
/// delegated auth naming its own auth data, its hostname.
#[tokio::test]
async fn test_submit_builder_preferences_every_relay_gets_its_own_auth() -> Result<()> {
    let chain = Chain::Hoodi;
    let mut relays = Vec::new();
    let mut states = Vec::new();
    for expected in ["0.0.0.0", "127.0.0.1"] {
        let (state, port) = spawn_mock_relay(
            MockRelayState::new(chain, random_secret())
                .with_expected_auth_data(expected.as_bytes()),
        )
        .await?;
        let mut config =
            generate_mock_relay(port, state.signer.public_key())?.config.as_ref().clone();
        config.entry.url.set_host(Some(expected))?;
        relays.push(RelayClient::new(config)?);
        states.push((state, expected));
    }
    let mock_validator = setup_pbs(chain, relays, |_| {}).await?;

    let slot = future_slot(chain);
    let res = mock_validator.do_submit_builder_preferences(None, &signed_auth(slot), 1_000).await?;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    for (state, name) in &states {
        assert_eq!(state.received_delegated_auth_data(), Some(name.as_bytes().to_vec()), "{name}");
        assert_eq!(state.received_builder_preferences(), 1, "{name}");
    }

    let res = mock_validator.do_get_json_bid(&signed_auth(slot)).await?;
    assert_eq!(res.status(), StatusCode::OK);
    for (state, name) in &states {
        assert!(state.received_auth_data().is_some(), "{name} accepted the bid request");
    }
    Ok(())
}
