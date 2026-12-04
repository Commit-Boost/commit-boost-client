use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Once},
    time::Duration,
};

use alloy::primitives::{B256, U256};
use cb_common::{
    config::{
        COMMIT_BOOST_IMAGE_DEFAULT, CommitBoostConfig, DelegateKeyConfig, GetHeaderTransport,
        HeaderSource, LogsSettings, ModuleKind, ModuleSigningConfig, PbsConfig, PbsModuleConfig,
        RelayConfig, ReverseProxyHeaderSetup, RuntimeMuxConfig, SIGNER_JWT_AUTH_FAIL_LIMIT_DEFAULT,
        SIGNER_JWT_AUTH_FAIL_TIMEOUT_SECONDS_DEFAULT, SIGNER_PORT_DEFAULT, SignerConfig,
        SignerType, StartSignerConfig, StaticModuleConfig, StaticPbsConfig, TlsMode,
    },
    pbs::{BuilderRequestAuth, DelegateKey, RelayClient, RelayEntry, SignedBuilderRequestAuth},
    signature::sign_builder_request_auth,
    signer::{SignerLoader, random_secret},
    types::{BlsPublicKey, BlsSecretKey, Chain, ModuleId},
    utils::{bls_pubkey_from_hex, default_host, utcnow_ms},
};
use cb_pbs::{DefaultBuilderApi, PbsService, PbsState};
use eyre::Result;
use lh_types::Slot;
use rcgen::generate_simple_self_signed;
use reqwest::StatusCode;
use url::Url;

use crate::{
    mock_relay::{MockRelayState, start_mock_relay_service_with_listener},
    mock_validator::MockValidator,
};

pub const HEADER_API_KEY: &str = "x-api-key";
pub const API_KEY: &str = "123e4567-e89b-12d3-a456-426614174000";
/// Distinct from [`API_KEY`], which `MockValidator` also sends to PBS: a relay
/// that sees this one can only have got it from its own config.
pub const RELAY_API_KEY: &str = "f81d4fae-7dec-11d0-a765-00a0c91e6bf6";
/// The mock relays' hostname, so their default auth data
pub const TEST_AUTH_DATA: &[u8] = b"0.0.0.0";
/// The proposer the mock validator's ePBS requests are filed under, and its key
pub const TEST_PROPOSER_PUBKEY: &str = "0x97248533cef0908a5ebe52c3b487471301bf6369010e6167f63dd74feddac2dfb5336a59a331d38eb0e454d6f6fcb1a4";
const TEST_PROPOSER_SECRET: [u8; 32] = [0x11; 32];
/// The delegate key every test PBS signs relay auths with
const TEST_DELEGATE_SECRET: [u8; 32] = [0x22; 32];

pub fn test_proposer() -> BlsSecretKey {
    BlsSecretKey::deserialize(&TEST_PROPOSER_SECRET).unwrap()
}

pub fn test_delegate() -> DelegateKey {
    DelegateKey::new(BlsSecretKey::deserialize(&TEST_DELEGATE_SECRET).unwrap())
}

/// `[pbs.delegate_key]` for `test_delegate`, from its keystore in
/// `data/delegate`
pub fn test_delegate_key_config() -> DelegateKeyConfig {
    delegate_keystore_config(test_delegate().pubkey().clone(), "keystore.json")
}

/// `[pbs.delegate_key]` for `pubkey`, from the keystore `name` in
/// `data/delegate`, whose keystores all share its `password.txt`
pub fn delegate_keystore_config(pubkey: BlsPublicKey, name: &str) -> DelegateKeyConfig {
    let dir = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/data/delegate"));
    DelegateKeyConfig {
        pubkey: Some(pubkey),
        keystore: Some(dir.join(name)),
        password: Some(dir.join("password.txt")),
    }
}

pub fn get_local_address(port: u16) -> String {
    format!("http://0.0.0.0:{port}")
}

/// Bind to port 0 and let the OS assign an unused ephemeral port.
pub async fn get_free_listener() -> tokio::net::TcpListener {
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()
}

static SYNC_SETUP: Once = Once::new();
pub fn setup_test_env() {
    SYNC_SETUP.call_once(|| {
        tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).init();
    });
}

fn mock_relay_config(port: u16, pubkey: BlsPublicKey) -> Result<RelayConfig> {
    Ok(RelayConfig {
        entry: RelayEntry {
            id: format!("mock_{port}"),
            pubkey,
            url: get_local_address(port).parse()?,
        },
        id: None,
        headers: Some(HashMap::from([(
            HEADER_API_KEY.into(),
            HeaderSource::Literal(RELAY_API_KEY.into()),
        )])),
        get_params: None,
        get_header: GetHeaderTransport::Http,
        enable_timing_games: false,
        target_first_request_ms: None,
        frequency_get_header_ms: None,
        validator_registration_batch_size: None,
    })
}

pub fn generate_mock_relay(port: u16, pubkey: BlsPublicKey) -> Result<RelayClient> {
    RelayClient::new(mock_relay_config(port, pubkey)?)
}

pub fn generate_mock_relay_with_batch_size(
    port: u16,
    pubkey: BlsPublicKey,
    batch_size: usize,
) -> Result<RelayClient> {
    let mut config = mock_relay_config(port, pubkey)?;
    config.validator_registration_batch_size = Some(batch_size);
    RelayClient::new(config)
}

/// A relay whose api key is read from `path` instead of written in the config
pub fn generate_mock_relay_with_api_key_file(
    port: u16,
    pubkey: BlsPublicKey,
    path: &Path,
) -> Result<RelayClient> {
    let mut config = mock_relay_config(port, pubkey)?;
    config.headers = Some(HashMap::from([(HEADER_API_KEY.into(), HeaderSource::File {
        file: path.to_path_buf(),
    })]));
    RelayClient::new(config)
}

pub fn generate_mock_stream_relay(port: u16, pubkey: BlsPublicKey) -> Result<RelayClient> {
    let mut config = mock_relay_config(port, pubkey)?;
    config.get_header = GetHeaderTransport::Stream;
    RelayClient::new(config)
}

pub fn generate_mock_stream_relay_with_timing_games(
    port: u16,
    pubkey: BlsPublicKey,
    target_first_request_ms: u64,
    frequency_get_header_ms: u64,
) -> Result<RelayClient> {
    let mut config = mock_relay_config(port, pubkey)?;
    config.get_header = GetHeaderTransport::Stream;
    config.enable_timing_games = true;
    config.target_first_request_ms = Some(target_first_request_ms);
    config.frequency_get_header_ms = Some(frequency_get_header_ms);
    RelayClient::new(config)
}

pub fn get_pbs_config(port: u16) -> PbsConfig {
    PbsConfig {
        host: Ipv4Addr::UNSPECIFIED,
        port,
        wait_all_registrations: true,
        relay_check: true,
        timeout_get_header_ms: u64::MAX,
        timeout_get_payload_ms: u64::MAX,
        timeout_register_validator_ms: u64::MAX,
        skip_sigverify: false,
        min_bid_wei: U256::ZERO,
        late_in_slot_time_ms: u64::MAX,
        proposer_deadline_buffer_ms: 50,
        delegate_key: Some(test_delegate_key_config()),
        extra_validation_enabled: false,

        ssv_node_api_url: Url::parse("http://localhost:0").unwrap(),
        ssv_public_api_url: Url::parse("http://localhost:0").unwrap(),
        rpc_url: None,
        http_timeout_seconds: 10,
        register_validator_retry_limit: u32::MAX,
        validator_registration_batch_size: None,
        mux_registry_refresh_interval_seconds: 5,
    }
}

pub fn get_pbs_static_config(pbs_config: PbsConfig) -> StaticPbsConfig {
    StaticPbsConfig { docker_image: String::from(""), pbs_config, with_signer: true }
}

pub fn get_commit_boost_config(pbs_static_config: StaticPbsConfig) -> CommitBoostConfig {
    CommitBoostConfig {
        chain: Chain::Hoodi,
        relays: vec![],
        pbs: pbs_static_config,
        muxes: None,
        modules: Some(vec![]),
        signer: None,
        metrics: None,
        logs: LogsSettings::default(),
    }
}

pub fn to_pbs_config(
    chain: Chain,
    pbs_config: PbsConfig,
    relays: Vec<RelayClient>,
) -> PbsModuleConfig {
    PbsModuleConfig {
        chain,
        endpoint: SocketAddr::new(pbs_config.host.into(), pbs_config.port),
        pbs_config: Arc::new(pbs_config),
        signer_client: None,
        all_relays: relays.clone(),
        relays,
        registry_muxes: None,
        mux_lookup: None,
        delegate_key: test_delegate(),
    }
}

pub fn get_signer_config(loader: SignerLoader, tls: bool) -> SignerConfig {
    SignerConfig {
        host: default_host(),
        port: SIGNER_PORT_DEFAULT,
        docker_image: COMMIT_BOOST_IMAGE_DEFAULT.to_string(),
        jwt_auth_fail_limit: SIGNER_JWT_AUTH_FAIL_LIMIT_DEFAULT,
        jwt_auth_fail_timeout_seconds: SIGNER_JWT_AUTH_FAIL_TIMEOUT_SECONDS_DEFAULT,
        inner: SignerType::Local { loader, store: None },
        tls_mode: if tls { TlsMode::Certificate(PathBuf::new()) } else { TlsMode::Insecure },
        reverse_proxy: ReverseProxyHeaderSetup::None,
    }
}

pub fn get_start_signer_config(
    signer_config: SignerConfig,
    chain: Chain,
    mod_signing_configs: &HashMap<ModuleId, ModuleSigningConfig>,
    admin_secret: String,
) -> StartSignerConfig {
    let tls_certificates = match signer_config.tls_mode {
        TlsMode::Insecure => None,
        TlsMode::Certificate(_) => Some(
            generate_simple_self_signed(vec![signer_config.host.to_string()])
                .map(|x| {
                    (
                        x.cert.pem().as_bytes().to_vec(),
                        x.key_pair.serialize_pem().as_bytes().to_vec(),
                    )
                })
                .expect("Failed to generate TLS certificate"),
        ),
    };

    match signer_config.inner {
        SignerType::Local { loader, .. } => StartSignerConfig {
            chain,
            loader: Some(loader),
            store: None,
            endpoint: SocketAddr::new(signer_config.host.into(), signer_config.port),
            mod_signing_configs: mod_signing_configs.clone(),
            admin_secret,
            jwt_auth_fail_limit: signer_config.jwt_auth_fail_limit,
            jwt_auth_fail_timeout_seconds: signer_config.jwt_auth_fail_timeout_seconds,
            dirk: None,
            tls_certificates,
            reverse_proxy: ReverseProxyHeaderSetup::None,
        },
        _ => panic!("Only local signers are supported in tests"),
    }
}

pub fn create_module_config(id: ModuleId, signing_id: B256) -> StaticModuleConfig {
    StaticModuleConfig {
        id,
        signing_id,
        docker_image: String::from(""),
        env: None,
        env_file: None,
        kind: ModuleKind::Commit,
    }
}

pub fn bls_pubkey_from_hex_unchecked(hex: &str) -> BlsPublicKey {
    bls_pubkey_from_hex(hex).unwrap()
}

/// A request auth for `slot` carrying `data`, signed by `proposer`
pub fn auth_with(proposer: &BlsSecretKey, data: &[u8], slot: u64) -> SignedBuilderRequestAuth {
    let message = BuilderRequestAuth {
        data: ssz_types::VariableList::new(data.to_vec()).expect("data fits in MaxBuilderAuthData"),
        slot: Slot::new(slot),
    };
    sign_builder_request_auth(Chain::Hoodi, proposer, message)
}

/// The beacon node's request auth for `slot`: the test proposer's, naming the
/// test delegate key
pub fn signed_auth(slot: u64) -> SignedBuilderRequestAuth {
    auth_with(&test_proposer(), &test_delegate().pubkey().serialize(), slot)
}

/// The auth Commit-Boost sends a relay whose auth data is `auth_data`: it
/// carries the beacon node's `auth`, signed with the test delegate key for its
/// slot. Built from the wire format, not with `DelegateKey::delegate`.
pub fn delegated_auth(
    auth_data: &[u8],
    auth: &SignedBuilderRequestAuth,
) -> SignedBuilderRequestAuth {
    let params = format!("?delegate={}&signature={}", test_delegate().pubkey(), auth.signature);
    let delegate = BlsSecretKey::deserialize(&TEST_DELEGATE_SECRET).unwrap();
    auth_with(&delegate, &[auth_data, params.as_bytes()].concat(), auth.message.slot.as_u64())
}

/// A slot a little ahead of `chain`'s clock, so preferences for it are not
/// for a passed slot
pub fn future_slot(chain: Chain) -> u64 {
    let now_sec = utcnow_ms() / 1_000;
    now_sec.saturating_sub(chain.genesis_time_sec()) / chain.slot_time_sec() + 2
}

/// Starts a mock relay on a free port, returning its state and port: the
/// building block of every PBS boot below.
pub async fn spawn_mock_relay(state: MockRelayState) -> Result<(Arc<MockRelayState>, u16)> {
    let listener = get_free_listener().await;
    let port = listener.local_addr()?.port();
    let state = Arc::new(state);
    tokio::spawn(start_mock_relay_service_with_listener(state.clone(), listener));
    Ok((state, port))
}

/// Boot PBS in front of already-spawned mock relays, letting the test shape
/// the PBS config first. Readiness is awaited: relay_check makes a 200 on
/// /status mean the whole chain is up.
pub async fn setup_pbs(
    chain: Chain,
    relays: Vec<RelayClient>,
    tweak: impl FnOnce(&mut PbsConfig),
) -> Result<MockValidator> {
    setup_test_env();
    let pbs_listener = get_free_listener().await;
    let pbs_port = pbs_listener.local_addr()?.port();

    let mut pbs_config = get_pbs_config(pbs_port);
    tweak(&mut pbs_config);
    let state = PbsState::new(to_pbs_config(chain, pbs_config, relays), PathBuf::new());
    tokio::spawn(PbsService::run_with_listener::<(), DefaultBuilderApi>(state, pbs_listener));

    let mock_validator = MockValidator::new(pbs_port)?;
    wait_for_ready(&mock_validator).await?;
    Ok(mock_validator)
}

/// Boot PBS in front of one default-state mock relay, letting the test shape
/// the PBS config and the relay entry.
pub async fn setup_relay(
    chain: Chain,
    tweak: impl FnOnce(&mut PbsConfig),
    make_relay: impl FnOnce(u16, BlsPublicKey) -> Result<RelayClient>,
) -> Result<(MockValidator, Arc<MockRelayState>)> {
    let (state, port) = spawn_mock_relay(MockRelayState::new(chain, random_secret())).await?;
    let relay = make_relay(port, state.signer.public_key())?;
    Ok((setup_pbs(chain, vec![relay], tweak).await?, state))
}

/// Boot PBS in front of several default-entry mock relays, one per state, so
/// per-relay knobs and counters stay independent. Returns the relay states in
/// configuration order.
pub async fn setup_relays(
    chain: Chain,
    states: Vec<MockRelayState>,
) -> Result<(MockValidator, Vec<Arc<MockRelayState>>)> {
    let mut relays = Vec::with_capacity(states.len());
    let mut arc_states = Vec::with_capacity(states.len());
    for state in states {
        let (state, port) = spawn_mock_relay(state).await?;
        relays.push(generate_mock_relay(port, state.signer.public_key())?);
        arc_states.push(state);
    }
    Ok((setup_pbs(chain, relays, |_| {}).await?, arc_states))
}

/// A PBS with a `[[relays]]` relay and a relay only in the `[[mux]]` of
/// `muxed_key`, both on host 0.0.0.0
pub struct MuxedRelays {
    pub validator: MockValidator,
    pub muxed_secret: BlsSecretKey,
    pub muxed_key: BlsPublicKey,
    pub default_state: Arc<MockRelayState>,
    pub mux_state: Arc<MockRelayState>,
}

pub async fn setup_mux_relays(chain: Chain) -> Result<MuxedRelays> {
    let (default_state, default_port) =
        spawn_mock_relay(MockRelayState::new(chain, random_secret())).await?;
    let (mux_state, mux_port) =
        spawn_mock_relay(MockRelayState::new(chain, random_secret())).await?;
    let default_relay = generate_mock_relay(default_port, default_state.signer.public_key())?;
    let mux_relay = generate_mock_relay(mux_port, mux_state.signer.public_key())?;

    let pbs_listener = get_free_listener().await;
    let pbs_port = pbs_listener.local_addr()?.port();
    let mut config = to_pbs_config(chain, get_pbs_config(pbs_port), vec![default_relay.clone()]);
    config.all_relays = vec![mux_relay.clone(), default_relay];
    let muxed_secret = random_secret();
    let muxed_key = muxed_secret.public_key();
    config.mux_lookup = Some(HashMap::from([(muxed_key.clone(), RuntimeMuxConfig {
        id: "test".to_string(),
        config: config.pbs_config.clone(),
        relays: vec![mux_relay],
    })]));
    let state = PbsState::new(config, PathBuf::new());
    tokio::spawn(PbsService::run_with_listener::<(), DefaultBuilderApi>(state, pbs_listener));
    let validator = MockValidator::new(pbs_port)?;
    wait_for_ready(&validator).await?;
    Ok(MuxedRelays { validator, muxed_secret, muxed_key, default_state, mux_state })
}

/// Poll /status until PBS and its relays are up. relay_check makes a 200 mean
/// the whole chain is ready; the fixed 100ms sleep used elsewhere flakes under
/// parallel suite load.
pub async fn wait_for_ready(mock_validator: &MockValidator) -> Result<()> {
    for _ in 0..100 {
        if let Ok(res) = mock_validator.do_get_status().await &&
            res.status() == StatusCode::OK
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    eyre::bail!("PBS/relays did not become ready within 2s")
}
