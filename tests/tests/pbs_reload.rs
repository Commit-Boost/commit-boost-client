use std::path::{Path, PathBuf};

use alloy::hex;
use cb_common::{
    config::{CONFIG_ENV, CommitBoostConfig, LogsSettings, PbsConfig, StaticPbsConfig},
    pbs::{GetExecutionPayloadBidResponse, RELOAD_PATH, RelayClient},
    signer::random_secret,
    types::{BlsSecretKey, Chain},
};
use cb_tests::{
    mock_relay::MockRelayState,
    utils::{
        auth_with, delegate_key_file_config, future_slot, generate_mock_relay, get_pbs_config,
        setup_pbs, signed_auth, spawn_mock_relay, test_proposer,
    },
};
use eyre::Result;
use reqwest::StatusCode;

const NEW_KEY: [u8; 32] = [0x33; 32];

/// Writes the config a reload reads: `relays`, with the delegate secret
/// `NEW_KEY`
fn write_config(dir: &Path, pbs_port: u16, relays: &[RelayClient]) -> Result<PathBuf> {
    let key_path = dir.join("delegate.json");
    std::fs::write(&key_path, format!("[\"{}\"]", hex::encode(NEW_KEY)))?;
    let pubkey = BlsSecretKey::deserialize(&NEW_KEY).unwrap().public_key();
    let pbs_config = PbsConfig {
        timeout_get_header_ms: 10_000,
        timeout_get_payload_ms: 10_000,
        timeout_register_validator_ms: 10_000,
        late_in_slot_time_ms: 20_000,
        register_validator_retry_limit: 1,
        delegate_key: Some(delegate_key_file_config(pubkey, key_path)),
        ..get_pbs_config(pbs_port)
    };
    let relay_config = |relay: &RelayClient| {
        let mut config = relay.config.as_ref().clone();
        config.id = Some(relay.id.to_string());
        config.headers = None;
        config.entry.url.set_username(&config.entry.pubkey.to_string()).unwrap();
        config
    };
    let config = CommitBoostConfig {
        chain: Chain::Hoodi,
        relays: relays.iter().map(relay_config).collect(),
        pbs: StaticPbsConfig {
            docker_image: "cb-fake-repo/cb-fake-image:latest".to_string(),
            pbs_config,
            with_signer: false,
        },
        muxes: None,
        modules: None,
        signer: None,
        metrics: None,
        logs: LogsSettings::default(),
    };
    let path = dir.join("cb-config.toml");
    std::fs::write(&path, toml::to_string_pretty(&config)?)?;
    Ok(path)
}

/// A reload picks up a new delegate key: an auth naming the old key is
/// refused, and one naming the new key reaches the relays with their auths
/// signed by the new key. The cap from preferences sent before the reload
/// still applies after it.
#[tokio::test]
async fn test_reload_rotates_the_delegate_key_and_keeps_caps() -> Result<()> {
    let chain = Chain::Hoodi;
    let mut states = Vec::new();
    let mut relays = Vec::new();
    for state in [
        MockRelayState::new(chain, random_secret()).with_trustless_bid_gwei(30),
        MockRelayState::new(chain, random_secret())
            .with_trustless_bid_gwei(10)
            .with_execution_payment_gwei(25),
    ] {
        let (state, port) = spawn_mock_relay(state).await?;
        relays.push(generate_mock_relay(port, state.signer.public_key())?);
        states.push(state);
    }
    let mock_validator = setup_pbs(chain, relays.clone(), |_| {}).await?;
    let pbs_port = mock_validator.comm_boost.config.entry.url.port().unwrap();
    let slot = future_slot(chain);
    let res = mock_validator.do_submit_builder_preferences(None, &signed_auth(slot), 15).await?;
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    let dir = tempfile::tempdir()?;
    // The only test in this binary, so no other test reads the environment
    let config = write_config(dir.path(), pbs_port, &relays)?;
    unsafe { std::env::set_var(CONFIG_ENV, &config) };
    let url = format!("http://0.0.0.0:{pbs_port}{RELOAD_PATH}");
    assert_eq!(reqwest::Client::new().post(url).send().await?.status(), StatusCode::OK);

    let res = mock_validator.do_get_json_bid(&signed_auth(slot)).await?;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let new_delegate = BlsSecretKey::deserialize(&NEW_KEY).unwrap().public_key().serialize();
    let res =
        mock_validator.do_get_json_bid(&auth_with(&test_proposer(), &new_delegate, slot)).await?;
    assert_eq!(res.status(), StatusCode::OK);
    for state in &states {
        assert_eq!(state.received_delegate().map(|key| key.serialize()), Some(new_delegate));
    }
    // 10 + min(25, 15) is below 30
    let bid = serde_json::from_slice::<GetExecutionPayloadBidResponse>(&res.bytes().await?)?;
    assert_eq!((bid.data.message.value, bid.data.message.execution_payment), (30, 0));
    Ok(())
}
