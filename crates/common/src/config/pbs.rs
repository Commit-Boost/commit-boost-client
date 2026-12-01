//! Configuration for the PBS module

use std::{
    collections::HashMap,
    fmt,
    fs::File,
    io::Read,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

use alloy::{
    primitives::{U256, utils::format_ether},
    providers::{Provider, ProviderBuilder},
};
use docker_image::DockerImage;
use eyre::{Context, Result, bail, ensure, eyre};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tracing::{info, warn};
use url::Url;

use super::{
    CommitBoostConfig, HTTP_TIMEOUT_SECONDS_DEFAULT, PBS_ENDPOINT_ENV, RELAY_HEADER_FILE_MAX_BYTES,
    RuntimeMuxConfig, load_optional_env_var,
};
use crate::{
    commit::client::SignerClient,
    config::{
        COMMIT_BOOST_IMAGE_DEFAULT, CONFIG_ENV, MODULE_JWT_ENV, MuxKeysLoader, PBS_SERVICE_NAME,
        PbsMuxes, SIGNER_TLS_CERTIFICATE_NAME, SIGNER_TLS_CERTIFICATES_PATH_ENV, SIGNER_URL_ENV,
        SignerConfig, TlsMode, load_env_var, load_file_from_env,
    },
    pbs::{
        DEFAULT_PBS_PORT, DEFAULT_REGISTRY_REFRESH_SECONDS, DefaultTimeout, DelegateKey,
        LATE_IN_SLOT_TIME_MS, PROPOSER_DEADLINE_BUFFER_MS, REGISTER_VALIDATOR_RETRY_LIMIT,
        RelayClient, RelayEntry,
    },
    signer::{BlsSigner, SignerLoader},
    types::{BlsPublicKey, Chain, Jwt, ModuleId},
    utils::{
        WEI_PER_ETH, as_eth_str, default_bool, default_host, default_u16, default_u32, default_u64,
        default_u256,
    },
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GetHeaderTransport {
    #[default]
    Http,
    Stream,
}

/// A custom relay header value: a literal, or a secret read from a file or an
/// environment variable when the relay client is built (at startup and on every
/// reload), so an API key never has to sit in plaintext in the config file.
///
/// ```toml
/// headers = { X-Api-Key = "literal" }
/// headers = { X-Api-Key = { file = "/run/secrets/relay-key" } }
/// headers = { X-Api-Key = { env = "RELAY_KEY" } }
/// ```
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum HeaderSource {
    Literal(String),
    File { file: PathBuf },
    Env { env: String },
}

impl HeaderSource {
    /// The header value to send. A file or env value has its trailing
    /// whitespace dropped (secret stores write a newline) and must be
    /// non-empty; a literal is sent as written.
    pub fn resolve(&self) -> Result<String> {
        let value = match self {
            Self::Literal(value) => return Ok(value.clone()),
            Self::File { file } => read_secret_file(file)?,
            Self::Env { env } => load_env_var(env)?,
        };
        let value = value.trim_end().to_string();
        ensure!(!value.is_empty(), "header value from {self:?} is empty");
        Ok(value)
    }

    pub(crate) fn as_file(&self) -> Option<&Path> {
        match self {
            Self::File { file } => Some(file),
            _ => None,
        }
    }

    pub(crate) fn as_env(&self) -> Option<&str> {
        match self {
            Self::Env { env } => Some(env),
            _ => None,
        }
    }
}

// A literal is often the secret itself, so Debug never prints it
impl fmt::Debug for HeaderSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Literal(_) => f.write_str("Literal(<redacted>)"),
            Self::File { file } => write!(f, "File({file:?})"),
            Self::Env { env } => write!(f, "Env({env})"),
        }
    }
}

fn read_secret_file(file: &Path) -> Result<String> {
    let mut value = String::new();
    File::open(file)
        .and_then(|f| f.take(RELAY_HEADER_FILE_MAX_BYTES + 1).read_to_string(&mut value))
        .wrap_err_with(|| format!("unable to read header file {file:?}"))?;
    ensure!(
        value.len() as u64 <= RELAY_HEADER_FILE_MAX_BYTES,
        "header file {file:?} is larger than {RELAY_HEADER_FILE_MAX_BYTES} bytes"
    );
    Ok(value)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    /// Relay ID, if missing will default to the URL hostname from the entry
    pub id: Option<String>,
    /// Relay in the form of scheme://pubkey@host
    #[serde(rename = "url")]
    pub entry: RelayEntry,
    /// Optional headers to send with each request
    pub headers: Option<HashMap<String, HeaderSource>>,
    /// Optional GET parameters to add to each request
    pub get_params: Option<HashMap<String, String>>,
    /// How to fetch headers from this relay
    #[serde(default)]
    pub get_header: GetHeaderTransport,
    /// Whether to enable timing games
    #[serde(default = "default_bool::<false>")]
    pub enable_timing_games: bool,
    /// Target time in slot when to send the first header request
    pub target_first_request_ms: Option<u64>,
    /// Frequency in ms to send get_header requests
    pub frequency_get_header_ms: Option<u64>,
    /// Maximum number of validators to send to relays in one registration
    /// request
    #[serde(deserialize_with = "empty_string_as_none", default)]
    pub validator_registration_batch_size: Option<usize>,
}

fn empty_string_as_none<'de, D>(deserializer: D) -> Result<Option<usize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Helper {
        Str(String),
        Number(usize),
    }

    match Helper::deserialize(deserializer)? {
        Helper::Str(str) if str.is_empty() => Ok(None),
        Helper::Str(str) => Ok(Some(str.parse().map_err(|_| {
            serde::de::Error::custom("Expected empty string or number".to_string())
        })?)),
        Helper::Number(number) => Ok(Some(number)),
    }
}

impl RelayConfig {
    pub fn id(&self) -> &str {
        self.id.as_deref().unwrap_or(self.entry.id.as_str())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PbsConfig {
    /// Host to receive BuilderAPI calls from beacon node
    #[serde(default = "default_host")]
    pub host: Ipv4Addr,
    /// Port to receive BuilderAPI calls from beacon node
    #[serde(default = "default_u16::<DEFAULT_PBS_PORT>")]
    pub port: u16,
    /// Whether to forward `get_status` to relays or skip it
    #[serde(default = "default_bool::<true>")]
    pub relay_check: bool,
    /// Whether to wait  for all registrations to complete before returning
    #[serde(default = "default_bool::<true>")]
    pub wait_all_registrations: bool,
    /// Timeout for get_header request in milliseconds
    #[serde(default = "default_u64::<{ DefaultTimeout::GET_HEADER_MS }>")]
    pub timeout_get_header_ms: u64,
    /// Timeout for get_payload request in milliseconds
    #[serde(default = "default_u64::<{ DefaultTimeout::GET_PAYLOAD_MS }>")]
    pub timeout_get_payload_ms: u64,
    /// Timeout for register_validator request in milliseconds
    #[serde(default = "default_u64::<{ DefaultTimeout::REGISTER_VALIDATOR_MS }>")]
    pub timeout_register_validator_ms: u64,
    /// Whether to skip the relay signature verification
    #[serde(default = "default_bool::<false>")]
    pub skip_sigverify: bool,
    /// Minimum bid that will be accepted from get_header
    #[serde(rename = "min_bid_eth", with = "as_eth_str", default = "default_u256")]
    pub min_bid_wei: U256,
    /// How late in the slot we consider to be "late" (legacy get_header path)
    #[serde(default = "default_u64::<LATE_IN_SLOT_TIME_MS>")]
    pub late_in_slot_time_ms: u64,
    /// ePBS bid path only: ms reserved before the proposer's declared deadline
    /// (Date-Milliseconds + X-Timeout-Ms) for the winning bid's return trip. CB
    /// asks the builder for `deadline - this`.
    #[serde(default = "default_u64::<PROPOSER_DEADLINE_BUFFER_MS>")]
    pub proposer_deadline_buffer_ms: u64,
    /// ePBS only: the key that signs the per-relay request auths. The
    /// validator client's `auth_data` for Commit-Boost is its pubkey.
    pub delegate_key: Option<DelegateKeyConfig>,
    /// Enable extra validation of get_header responses
    #[serde(default = "default_bool::<false>")]
    pub extra_validation_enabled: bool,
    /// Execution Layer RPC url to use for extra validation
    pub rpc_url: Option<Url>,
    /// URL for the user's own SSV node API endpoint
    #[serde(default = "default_ssv_node_api_url")]
    pub ssv_node_api_url: Url,
    /// URL for the public SSV network API server
    #[serde(default = "default_public_ssv_api_url")]
    pub ssv_public_api_url: Url,
    /// Timeout for HTTP requests in seconds
    #[serde(default = "default_u64::<HTTP_TIMEOUT_SECONDS_DEFAULT>")]
    pub http_timeout_seconds: u64,
    /// Maximum number of retries for validator registration request per relay
    #[serde(default = "default_u32::<REGISTER_VALIDATOR_RETRY_LIMIT>")]
    pub register_validator_retry_limit: u32,
    /// Maximum number of validators to send to relays in a single registration
    /// request
    #[serde(deserialize_with = "empty_string_as_none", default)]
    pub validator_registration_batch_size: Option<usize>,
    /// For any Registry-based Mux configurations that have dynamic pubkey
    /// refreshing enabled, this is how often to refresh the list of pubkeys
    /// from the registry, in seconds
    #[serde(default = "default_u64::<{ DEFAULT_REGISTRY_REFRESH_SECONDS }>")]
    pub mux_registry_refresh_interval_seconds: u64,
}

impl PbsConfig {
    /// Validate PBS config parameters
    pub async fn validate(&self, chain: Chain) -> Result<()> {
        // timeouts must be positive
        ensure!(self.timeout_get_header_ms > 0, "timeout_get_header_ms must be greater than 0");
        ensure!(self.timeout_get_payload_ms > 0, "timeout_get_payload_ms must be greater than 0");
        ensure!(
            self.timeout_register_validator_ms > 0,
            "timeout_register_validator_ms must be greater than 0"
        );
        ensure!(self.late_in_slot_time_ms > 0, "late_in_slot_time_ms must be greater than 0");
        let Some(delegate_key) = &self.delegate_key else { bail!(NO_DELEGATE_KEY) };
        delegate_key.pubkey_and_loader()?;

        // 0 leaves the bid no time to get back to the beacon node, and a slot or
        // more leaves the builder none, as the proposer's deadline is clamped to a slot
        let slot_time_ms = chain.slot_time_sec().saturating_mul(1000);
        ensure!(
            (1..slot_time_ms).contains(&self.proposer_deadline_buffer_ms),
            "proposer_deadline_buffer_ms must be greater than 0 and less than one slot ({slot_time_ms} ms)"
        );

        ensure!(
            self.timeout_get_header_ms < self.late_in_slot_time_ms,
            "timeout_get_header_ms must be less than late_in_slot_time_ms"
        );
        ensure!(
            self.register_validator_retry_limit > 0,
            "register_validator_retry_limit must be greater than 0"
        );

        ensure!(
            self.min_bid_wei < U256::from(WEI_PER_ETH),
            format!("min bid is too high: {} ETH", format_ether(self.min_bid_wei))
        );

        if self.extra_validation_enabled {
            ensure!(
                self.rpc_url.is_some(),
                "rpc_url is required if extra_validation_enabled is true"
            );
        }

        if let Some(rpc_url) = &self.rpc_url {
            let provider = ProviderBuilder::new().connect_http(rpc_url.clone());
            let chain_id = provider.get_chain_id().await?;
            let chain_id_big = U256::from(chain_id);
            ensure!(
                chain_id_big == chain.id(),
                "Rpc url is for the wrong chain, expected: {} ({:?}) got {}",
                chain.id(),
                chain,
                chain_id_big
            );
        }

        ensure!(
            self.mux_registry_refresh_interval_seconds > 0,
            "registry mux refreshing interval must be greater than 0"
        );

        Ok(())
    }
}

/// `[pbs.delegate_key]`: the delegate key's pubkey, and a loader that reads
/// it as the signer module does
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateKeyConfig {
    /// Both optional only to name the section in the error when one is missing
    pub pubkey: Option<BlsPublicKey>,
    pub loader: Option<SignerLoader>,
}

impl DelegateKeyConfig {
    pub fn pubkey_and_loader(&self) -> Result<(&BlsPublicKey, &SignerLoader)> {
        let Some(pubkey) = &self.pubkey else {
            bail!("[pbs.delegate_key] has no pubkey: set it to the delegate key's public key")
        };
        let Some(loader) = &self.loader else {
            bail!("[pbs.delegate_key] has no loader: set it to read the delegate key's keystore")
        };
        Ok((pubkey, loader))
    }
}

/// Static pbs config from config file
#[derive(Debug, Deserialize, Serialize)]
pub struct StaticPbsConfig {
    /// Docker image of the module
    #[serde(default = "default_pbs")]
    pub docker_image: String,
    /// Config of pbs module
    #[serde(flatten)]
    pub pbs_config: PbsConfig,
    /// Whether to enable the signer client
    #[serde(default = "default_bool::<false>")]
    pub with_signer: bool,
}

impl StaticPbsConfig {
    /// Validate static pbs config
    pub async fn validate(&self, chain: Chain) -> Result<()> {
        // The Docker tag must parse
        ensure!(!self.docker_image.is_empty(), "Docker image is empty");
        ensure!(
            DockerImage::parse(&self.docker_image).is_ok(),
            format!("Invalid Docker image: {}", self.docker_image)
        );

        // Validate the inner pbs config
        self.pbs_config.validate(chain).await
    }
}

/// Runtime config for the pbs module
#[derive(Debug, Clone)]
pub struct PbsModuleConfig {
    /// Chain spec
    pub chain: Chain,
    /// Endpoint to receive BuilderAPI calls from beacon node
    pub endpoint: SocketAddr,
    /// Pbs default config
    pub pbs_config: Arc<PbsConfig>,
    /// List of default relays
    pub relays: Vec<RelayClient>,
    /// List of all default relays plus additional relays from muxes (based on
    /// URL) DO NOT use this for get_header calls, use `relays` or `mux_lookup`
    /// instead
    pub all_relays: Vec<RelayClient>,
    /// Signer client to call Signer API
    pub signer_client: Option<SignerClient>,
    /// List of raw mux details configured, if any
    pub registry_muxes: Option<HashMap<MuxKeysLoader, RuntimeMuxConfig>>,
    /// Lookup of pubkey to mux config
    pub mux_lookup: Option<HashMap<BlsPublicKey, RuntimeMuxConfig>>,
    /// ePBS: signs the per-relay request auths
    pub delegate_key: DelegateKey,
}

const NO_DELEGATE_KEY: &str =
    "delegate key not found: set [pbs.delegate_key] to its pubkey and a loader";

async fn load_delegate(pbs_config: &PbsConfig) -> Result<DelegateKey> {
    let Some(config) = &pbs_config.delegate_key else { bail!(NO_DELEGATE_KEY) };
    let (pubkey, loader) = config.pubkey_and_loader()?;
    let (pubkey, loader) = (pubkey.clone(), loader.clone());
    // Decrypting keystores is slow
    let key = tokio::task::spawn_blocking(move || load_delegate_key(loader, pubkey)).await??;
    info!(pubkey = %key.pubkey(), "loaded the ePBS delegate key, the validator client's auth_data for Commit-Boost");
    Ok(key)
}

/// The key `loader` loads whose pubkey is `pubkey`; the others are dropped
fn load_delegate_key(loader: SignerLoader, pubkey: BlsPublicKey) -> Result<DelegateKey> {
    let paths = match &loader {
        SignerLoader::File { key_path } => key_path.display().to_string(),
        SignerLoader::ValidatorsDir { keys_path, secrets_path, .. } => {
            format!("{} and {}", keys_path.display(), secrets_path.display())
        }
    };
    // The loader's own errors can omit the path, such as a bare permission denied
    let signers = loader.load_from_paths().wrap_err_with(|| {
        format!(
            "[pbs.delegate_key] loader can't read {paths}: the user Commit-Boost runs as, 10001 \
             in its image, must be able to read them"
        )
    })?;
    let loaded = signers.len();
    let BlsSigner::Local(secret) =
        signers.into_iter().find(|signer| signer.pubkey() == pubkey).ok_or_else(|| {
            eyre!("[pbs.delegate_key] pubkey {pubkey} is not among the {loaded} keys its loader loaded")
        })?;
    if loaded > 1 {
        warn!(
            loaded,
            %pubkey,
            "the delegate key's loader loaded more than one key: its directory should hold only \
             the delegate key"
        );
    }
    Ok(DelegateKey::new(secret))
}

fn default_pbs() -> String {
    COMMIT_BOOST_IMAGE_DEFAULT.to_string()
}

/// Loads the default pbs config, i.e. with no signer client or custom data
pub async fn load_pbs_config(config_path: Option<PathBuf>) -> Result<(PbsModuleConfig, PathBuf)> {
    let (config, config_path) = match config_path {
        Some(path) => (CommitBoostConfig::from_file(&path)?, path),
        None => CommitBoostConfig::from_env_path()?,
    };
    config.validate().await?;

    // Make sure relays isn't empty - since the config is still technically valid if
    // there are no relays for things like Docker compose generation, this check
    // isn't in validate().
    ensure!(
        !config.relays.is_empty(),
        "At least one relay must be configured to run the PBS service"
    );

    // use endpoint from env if set, otherwise use default host and port
    let endpoint = if let Some(endpoint) = load_optional_env_var(PBS_ENDPOINT_ENV) {
        endpoint.parse()?
    } else {
        SocketAddr::from((config.pbs.pbs_config.host, config.pbs.pbs_config.port))
    };

    // Get the list of relays from the default config
    let relay_clients =
        config.relays.into_iter().map(RelayClient::new).collect::<Result<Vec<_>>>()?;
    let mut all_relays = HashMap::with_capacity(relay_clients.len());

    // Validate the muxes and build the lookup tables
    let (mux_lookup, registry_muxes) = match config.muxes {
        Some(muxes) => {
            let (mux_lookup, registry_muxes) =
                muxes.validate_and_fill(config.chain, &config.pbs.pbs_config).await?;
            (Some(mux_lookup), Some(registry_muxes))
        }
        None => (None, None),
    };

    // Build the list of all relays, starting with muxes
    if let Some(muxes) = &mux_lookup {
        for (_, mux) in muxes.iter() {
            for relay in mux.relays.iter() {
                all_relays.insert(&relay.config.entry.url, relay.clone());
            }
        }
    }

    // insert default relays after to make sure we keep these as defaults,
    // this means we override timing games which is ok since this won't be used for
    // get_header we also override headers if the same relays has two
    // definitions (in muxes and default)
    for relay in relay_clients.iter() {
        all_relays.insert(&relay.config.entry.url, relay.clone());
    }

    let all_relays = all_relays.into_values().collect();

    let delegate_key = load_delegate(&config.pbs.pbs_config).await?;

    Ok((
        PbsModuleConfig {
            chain: config.chain,
            endpoint,
            pbs_config: Arc::new(config.pbs.pbs_config),
            relays: relay_clients,
            all_relays,
            signer_client: None,
            registry_muxes,
            mux_lookup,
            delegate_key,
        },
        config_path,
    ))
}

/// Loads a custom pbs config, i.e. with signer client and/or custom data
pub async fn load_pbs_custom_config<T: DeserializeOwned>() -> Result<(PbsModuleConfig, T)> {
    #[derive(Debug, Deserialize)]
    struct CustomPbsConfig<U> {
        #[serde(flatten)]
        static_config: StaticPbsConfig,
        #[serde(flatten)]
        extra: U,
    }

    #[derive(Deserialize, Debug)]
    struct StubConfig<U> {
        chain: Chain,
        relays: Vec<RelayConfig>,
        pbs: CustomPbsConfig<U>,
        signer: Option<SignerConfig>,
        muxes: Option<PbsMuxes>,
    }

    // load module config including the extra data (if any)
    let (cb_config, _): (StubConfig<T>, _) = load_file_from_env(CONFIG_ENV)?;
    cb_config.pbs.static_config.validate(cb_config.chain).await?;

    // use endpoint from env if set, otherwise use default host and port
    let endpoint = if let Some(endpoint) = load_optional_env_var(PBS_ENDPOINT_ENV) {
        endpoint.parse()?
    } else {
        SocketAddr::from((
            cb_config.pbs.static_config.pbs_config.host,
            cb_config.pbs.static_config.pbs_config.port,
        ))
    };

    // Get the list of relays from the default config
    let relay_clients =
        cb_config.relays.into_iter().map(RelayClient::new).collect::<Result<Vec<_>>>()?;
    let mut all_relays = HashMap::with_capacity(relay_clients.len());

    // Validate the muxes and build the lookup tables
    let (mux_lookup, registry_muxes) = match cb_config.muxes {
        Some(muxes) => {
            let (mux_lookup, registry_muxes) = muxes
                .validate_and_fill(cb_config.chain, &cb_config.pbs.static_config.pbs_config)
                .await?;
            (Some(mux_lookup), Some(registry_muxes))
        }
        None => (None, None),
    };

    // Build the list of all relays, starting with muxes
    if let Some(muxes) = &mux_lookup {
        for (_, mux) in muxes.iter() {
            for relay in mux.relays.iter() {
                all_relays.insert(&relay.config.entry.url, relay.clone());
            }
        }
    }

    // insert default relays after to make sure we keep these as defaults,
    // this also means we override timing games which is ok since this won't be used
    // for get header we also override headers if the same relays has two
    // definitions (in muxes and default)
    for relay in relay_clients.iter() {
        all_relays.insert(&relay.config.entry.url, relay.clone());
    }

    let all_relays = all_relays.into_values().collect();

    let signer_client = if cb_config.pbs.static_config.with_signer {
        // if custom pbs requires a signer client, load jwt
        let module_jwt = Jwt(load_env_var(MODULE_JWT_ENV)?);
        let signer_server_url = load_env_var(SIGNER_URL_ENV)?.parse()?;
        let certs_path = match cb_config
            .signer
            .ok_or_else(|| eyre::eyre!("with_signer = true but no [signer] section in config"))?
            .tls_mode
        {
            TlsMode::Insecure => None,
            TlsMode::Certificate(path) => Some(
                load_env_var(SIGNER_TLS_CERTIFICATES_PATH_ENV)
                    .map(PathBuf::from)
                    .unwrap_or(path)
                    .join(SIGNER_TLS_CERTIFICATE_NAME),
            ),
        };
        Some(SignerClient::new(
            signer_server_url,
            certs_path,
            module_jwt,
            ModuleId(PBS_SERVICE_NAME.to_string()),
        )?)
    } else {
        None
    };

    let delegate_key = load_delegate(&cb_config.pbs.static_config.pbs_config).await?;

    Ok((
        PbsModuleConfig {
            chain: cb_config.chain,
            endpoint,
            pbs_config: Arc::new(cb_config.pbs.static_config.pbs_config),
            relays: relay_clients,
            all_relays,
            signer_client,
            registry_muxes,
            mux_lookup,
            delegate_key,
        },
        cb_config.pbs.extra,
    ))
}

/// Default URL for the user's SSV node API endpoint (/v1/validators).
fn default_ssv_node_api_url() -> Url {
    Url::parse("http://localhost:16000/v1/").expect("default URL is valid")
}

/// Default URL for the public SSV network API.
fn default_public_ssv_api_url() -> Url {
    Url::parse("https://api.ssv.network/api/v4/").expect("default URL is valid")
}

#[cfg(test)]
mod tests {
    use std::{io::Write, time::Duration};

    use super::*;
    use crate::{
        config::{
            SIGNER_DIR_KEYS_ENV, SIGNER_DIR_SECRETS_ENV, SIGNER_KEYS_ENV,
            test_env::{RELAY_URL, with_env},
        },
        signer::ValidatorKeysFormat,
        types::BlsSecretKey,
    };

    const DELEGATE_KEY: &str = "[pbs.delegate_key]\n\
         pubkey = \"0xb3a22e4a673ac7a153ab5b3c17a4dbef55f7e47210b20c0cbb0e66df5b36bb49ef808577610b034172e955d2312a61b9\"\n";
    const LOADER: &str = "loader = { key_path = \"/delegate.json\" }\n";

    fn config_with(buffer: u64, delegate_key: &str) -> String {
        format!(
            "chain = \"Holesky\"\n[pbs]\nproposer_deadline_buffer_ms = {buffer}\n\
             {delegate_key}[[relays]]\nurl = \"{RELAY_URL}\"\n"
        )
    }

    fn config_with_buffer(buffer: u64) -> String {
        config_with(buffer, &format!("{DELEGATE_KEY}{LOADER}"))
    }

    /// The section, its pubkey and its loader
    #[tokio::test]
    async fn test_delegate_key_source() {
        for (delegate_key, expected) in [
            (String::new(), Some("delegate key not found: set [pbs.delegate_key]")),
            (format!("[pbs.delegate_key]\n{LOADER}"), Some("[pbs.delegate_key] has no pubkey")),
            (DELEGATE_KEY.to_string(), Some("[pbs.delegate_key] has no loader")),
            (format!("{DELEGATE_KEY}{LOADER}"), None),
        ] {
            let config: CommitBoostConfig =
                toml::from_str(&config_with(20, &delegate_key)).unwrap();
            let res = config.validate().await;
            match expected {
                Some(expected) => {
                    let err = res.expect_err(&delegate_key);
                    assert!(err.to_string().contains(expected), "{delegate_key}: {err}");
                }
                None => res.unwrap(),
            }
        }
    }

    /// A `[pbs]` key written after the section, which TOML reads into it, is
    /// refused at load, naming the section's fields
    #[test]
    fn test_delegate_key_refuses_unknown_fields() {
        let delegate_key = format!("{DELEGATE_KEY}{LOADER}timeout_get_header_ms = 500\n");
        let Err(err) = toml::from_str::<CommitBoostConfig>(&config_with(20, &delegate_key)) else {
            panic!("loaded {delegate_key}")
        };
        let expected = "unknown field `timeout_get_header_ms`, expected `pubkey` or `loader`";
        assert!(err.to_string().contains(expected), "{err}");
    }

    fn keystores(dir: &str) -> PathBuf {
        PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/data/keystores")).join(dir)
    }

    /// Each of the two keys the loader loads, picked by its pubkey
    #[tokio::test]
    async fn test_delegate_key_from_validators_dir() {
        for entry in std::fs::read_dir(keystores("keys")).unwrap() {
            let pubkey: BlsPublicKey =
                entry.unwrap().file_name().to_str().unwrap().parse().unwrap();
            let mut config: PbsConfig = toml::from_str("").unwrap();
            config.delegate_key = Some(DelegateKeyConfig {
                pubkey: Some(pubkey.clone()),
                loader: Some(SignerLoader::ValidatorsDir {
                    keys_path: keystores("keys"),
                    secrets_path: keystores("secrets"),
                    format: ValidatorKeysFormat::Lighthouse,
                }),
            });
            let key = load_delegate(&config).await.unwrap();
            assert_eq!(*key.pubkey(), pubkey);
        }
    }

    /// The Signer service's loader environment variables don't reach it
    #[test]
    fn test_delegate_key_ignores_signer_env() {
        let entry = std::fs::read_dir(keystores("keys")).unwrap().next().unwrap().unwrap();
        let pubkey: BlsPublicKey = entry.file_name().to_str().unwrap().parse().unwrap();
        let loader = SignerLoader::ValidatorsDir {
            keys_path: keystores("keys"),
            secrets_path: keystores("secrets"),
            format: ValidatorKeysFormat::Lighthouse,
        };
        let nowhere = Some("/nonexistent");
        with_env(&[(SIGNER_DIR_KEYS_ENV, nowhere), (SIGNER_DIR_SECRETS_ENV, nowhere)], || {
            assert_eq!(*load_delegate_key(loader, pubkey.clone()).unwrap().pubkey(), pubkey);
        });
    }

    /// Keystores decrypt off the runtime: a task on a one-thread runtime runs
    /// while the loader's keys decrypt
    #[tokio::test]
    async fn test_delegate_key_decrypts_off_the_runtime() {
        let entry = std::fs::read_dir(keystores("keys")).unwrap().next().unwrap().unwrap();
        let pubkey: BlsPublicKey = entry.file_name().to_str().unwrap().parse().unwrap();
        let mut config: PbsConfig = toml::from_str("").unwrap();
        config.delegate_key = Some(DelegateKeyConfig {
            pubkey: Some(pubkey),
            loader: Some(SignerLoader::ValidatorsDir {
                keys_path: keystores("keys"),
                secrets_path: keystores("secrets"),
                format: ValidatorKeysFormat::Lighthouse,
            }),
        });
        let (loaded, ticked) = tokio::join!(
            async {
                load_delegate(&config).await.unwrap();
                std::time::Instant::now()
            },
            async {
                tokio::time::sleep(Duration::from_millis(1)).await;
                std::time::Instant::now()
            },
        );
        assert!(ticked < loaded, "the runtime was blocked while the keys decrypted");
    }

    /// The Signer service's loader takes its paths from the environment when
    /// set; a missing keys file is an error naming it, not a panic
    #[test]
    fn test_signer_loader_env_overrides_the_paths() {
        let nowhere = PathBuf::from("/nonexistent");
        let dir = SignerLoader::ValidatorsDir {
            keys_path: nowhere.clone(),
            secrets_path: nowhere.clone(),
            format: ValidatorKeysFormat::Lighthouse,
        };
        let file = SignerLoader::File { key_path: nowhere };
        let Err(err) = file.clone().load_from_paths() else { panic!("loaded a missing file") };
        assert!(format!("{err:#}").contains("/nonexistent"), "{err:#}");

        let keys = keystores("keys");
        let secrets = keystores("secrets");
        let key_file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/data/keys.example.json");
        let vars = [
            (SIGNER_DIR_KEYS_ENV, keys.to_str()),
            (SIGNER_DIR_SECRETS_ENV, secrets.to_str()),
            (SIGNER_KEYS_ENV, Some(key_file)),
        ];
        with_env(&vars, || {
            assert_eq!(dir.load_from_env().unwrap().len(), 2);
            assert_eq!(file.load_from_env().unwrap().len(), 2);
        });
    }

    #[tokio::test]
    async fn test_delegate_key_not_loaded() {
        let pubkey = BlsSecretKey::random().public_key();
        let mut config: PbsConfig = toml::from_str("").unwrap();
        config.delegate_key = Some(DelegateKeyConfig {
            pubkey: Some(pubkey.clone()),
            loader: Some(SignerLoader::File {
                key_path: concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/data/keys.example.json"
                )
                .into(),
            }),
        });
        let err = load_delegate(&config).await.unwrap_err();
        let expected =
            format!("[pbs.delegate_key] pubkey {pubkey} is not among the 2 keys its loader loaded");
        assert_eq!(err.to_string(), expected);

        config.delegate_key.as_mut().unwrap().loader = Some(SignerLoader::ValidatorsDir {
            keys_path: "/nonexistent/keys".into(),
            secrets_path: "/nonexistent/password.txt".into(),
            format: ValidatorKeysFormat::Lodestar,
        });
        let err = load_delegate(&config).await.unwrap_err();
        assert!(
            err.to_string().starts_with(
                "[pbs.delegate_key] loader can't read /nonexistent/keys and /nonexistent/password.txt"
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_deadline_buffer_range() {
        for (buffer, accepted) in [(0, false), (1, true), (11999, true), (12000, false)] {
            let config: CommitBoostConfig = toml::from_str(&config_with_buffer(buffer)).unwrap();
            assert_eq!(config.validate().await.is_ok(), accepted, "{buffer}");
        }
    }

    // The service and a custom PBS module load [pbs] through different functions
    #[test]
    fn test_loaders_reject_zero_deadline_buffer() {
        #[derive(Deserialize)]
        struct NoExtra {}
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cb-config.toml");
        std::fs::write(&path, config_with_buffer(0)).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let service = runtime.block_on(load_pbs_config(Some(path.clone()))).map(|_| ());
        let custom = with_env(&[(CONFIG_ENV, path.to_str())], || {
            runtime.block_on(load_pbs_custom_config::<NoExtra>()).map(|_| ())
        });
        for result in [service, custom] {
            let err = result.expect_err("a zero deadline buffer loaded");
            let expected =
                "proposer_deadline_buffer_ms must be greater than 0 and less than one slot";
            assert!(format!("{err:#}").contains(expected), "{err:#}");
        }
    }

    fn relay_with_headers(headers: &str) -> Result<RelayConfig, toml::de::Error> {
        toml::from_str(&format!("url = \"{RELAY_URL}\"\nheaders = {headers}\n"))
    }

    #[test]
    fn test_header_source_parses_all_shapes() {
        let config = relay_with_headers(
            r#"{ X-Literal = "plain", X-File = { file = "/run/secrets/key" }, X-Env = { env = "RELAY_KEY" } }"#,
        )
        .unwrap();
        let headers = config.headers.as_ref().unwrap();
        assert_eq!(headers["X-Literal"], HeaderSource::Literal("plain".into()));
        assert_eq!(headers["X-File"], HeaderSource::File { file: "/run/secrets/key".into() });
        assert_eq!(headers["X-Env"], HeaderSource::Env { env: "RELAY_KEY".into() });
        assert_eq!(headers["X-File"].as_file(), Some(Path::new("/run/secrets/key")));
        assert_eq!(headers["X-Env"].as_env(), Some("RELAY_KEY"));
        assert_eq!(headers["X-Literal"].as_file(), None);
        assert_eq!(headers["X-Literal"].as_env(), None);

        // A table matching neither shape is an error, not a silent literal
        let err = relay_with_headers(r#"{ X-Key = { path = "/x" } }"#).unwrap_err();
        assert!(err.to_string().contains("X-Key"), "{err}");

        // Both keys at once reads the file; the startup log names the source
        let config = relay_with_headers(r#"{ X-Key = { file = "/x", env = "Y" } }"#).unwrap();
        assert_eq!(config.headers.as_ref().unwrap()["X-Key"].as_file(), Some(Path::new("/x")));
    }

    #[test]
    fn test_header_source_file_resolution() {
        let file = |contents: &[u8]| {
            let mut f = tempfile::NamedTempFile::new().unwrap();
            f.write_all(contents).unwrap();
            f
        };
        let resolve = |path: &Path| HeaderSource::File { file: path.to_path_buf() }.resolve();

        // secret stores end the file with a newline; leading whitespace is kept
        assert_eq!(resolve(file(b"s3cret \n").path()).unwrap(), "s3cret");
        assert_eq!(resolve(file(b" pad \n").path()).unwrap(), " pad");
        // a literal is sent exactly as written, empty included
        assert_eq!(HeaderSource::Literal(String::new()).resolve().unwrap(), "");
        assert_eq!(HeaderSource::Literal(" x ".into()).resolve().unwrap(), " x ");

        // the cap is inclusive
        let max = RELAY_HEADER_FILE_MAX_BYTES as usize;
        assert_eq!(resolve(file(&vec![b'a'; max]).path()).unwrap().len(), max);

        let dir = tempfile::tempdir().unwrap();
        let big = file(&vec![b'a'; max + 1]);
        for (path, expected) in [
            (file(b"\n").path().to_path_buf(), "empty"),
            ("/nonexistent/relay-key".into(), "unable to read header file"),
            (dir.path().to_path_buf(), "unable to read header file"),
            (big.path().to_path_buf(), "larger than"),
        ] {
            let err = resolve(&path).unwrap_err();
            assert!(err.to_string().contains(expected), "{path:?}: {err}");
        }
    }

    #[test]
    fn test_header_source_env_var() {
        with_env(&[("CB_TEST_HEADER_SOURCE_KEY", Some("from-env\n"))], || {
            assert_eq!(
                HeaderSource::Env { env: "CB_TEST_HEADER_SOURCE_KEY".into() }.resolve().unwrap(),
                "from-env"
            );
        });
        with_env(&[("CB_TEST_HEADER_SOURCE_ABSENT", None)], || {
            let err = HeaderSource::Env { env: "CB_TEST_HEADER_SOURCE_ABSENT".into() }
                .resolve()
                .unwrap_err();
            assert!(err.to_string().contains("CB_TEST_HEADER_SOURCE_ABSENT"), "{err}");
        });
        with_env(&[("CB_TEST_HEADER_SOURCE_EMPTY", Some(""))], || {
            let err = HeaderSource::Env { env: "CB_TEST_HEADER_SOURCE_EMPTY".into() }
                .resolve()
                .unwrap_err();
            assert!(err.to_string().contains("empty"), "{err}");
        });
    }

    #[test]
    fn test_header_source_debug_redacts_literal() {
        let debug = format!("{:?}", HeaderSource::Literal("s3cret".into()));
        assert!(!debug.contains("s3cret"), "{debug}");
        // and the whole relay config inherits that
        let debug = format!("{:?}", relay_with_headers(r#"{ X-Api-Key = "s3cret" }"#).unwrap());
        assert!(!debug.contains("s3cret"), "{debug}");
    }
}
