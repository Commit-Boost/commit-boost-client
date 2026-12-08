# Release Changelog

### v0.9.6
- Fix pagination issue with SSV keys
- Bump rust toolchain to 1.91
- Bump lighthouse dependencies to v8.1.3

### v0.9.7-rc1
- Test new release process (duplicate of v0.9.6)

### v0.9.8
- Add new log that prints winning relay's id and bid amount

### v0.10.0-rc1
**Breaking changes**
- Unified binary: CLI, PBS, and Signer combined into a single `commit-boost` binary with subcommands (#425). This change changes the CLI, notably the `init` command is now invoked as `commit-boost init --config <config_name>`.
- New unified Docker image `commit-boost` (#464). Dedicated `commit-boost-pbs` and `commit-boost-signer` images continue to ship for backward compatibility.
- Signer service API updated, see signer-api.yml

**Security**
- Sigma Prime audit fixes for the signer service (#438)

**Features**
- SSV-node API support (#415)
- Custom chain ID support (#429)
- PBS reloads config on file changes without restart (#409)
- New log line for `get_header` auction winner (#443)

**Fixes**
- CLI double-parse bug (#428)
- Test updates for SSV API rename and PbsState signature change (#427)

**Infrastructure**
- New release process based on `.releases/` YAML model (#462 and #464)


### v0.10.0-rc2
- Fix string marshaling bug when fetching keys from local SSV nodes

### v0.10.0-rc3
- Fix Crypto TLS import ordering issue that caused Dirk signer path to panic.

### v0.10.0-rc4
- Minimal changes to support Stader validator registry following the pattern of Lido and SSV registries.

### v0.10.0
- Accumulation of rc1-rc4

### v0.10.1
- Add support for Lido Curated Module v2 (#489)
- Correct the reported version: v0.10.0 binaries self-reported as `0.10.0-rc4`
- Update dependencies to clear advisories present in v0.10.0: `h2` (RUSTSEC-2026-0258), `ruint` (RUSTSEC-2026-0220), and the yanked `spin` 0.9.8
- Add a publish-age cooldown for dependency resolution and `--locked` builds (#492)

### v0.11.0-rc1
- Introduces SSZ encodings for `get_header` and `submit_block`
- Introduces optional streaming endpoint to receive bids over WebSocket connection
- Fix Prysm issue #17136

### v0.11.0-rc2
- Relay API keys and other custom relay headers can be loaded from a secret file or an environment variable instead of being written in the config (#498)
- The WebSocket bid stream metrics for handshake latency, bid updates per window, unparseable frames and HTTP fallbacks counts under its own `get_header_stream` endpoint (#499)
- Add support for Lido Curated Module v2 (#489)
- Bump sigstore version (#494)

### v0.11.0-rc3
- A relay that refuses a `submit_blinded_block` now has its own explanation reported instead of a synthesised message, and the retry count is logged on both the v1 and v2 paths (#502)
- Update `rustls` to 0.23.45 to clear RUSTSEC-2026-0285 (#502)

### v0.11.0
- Mainnet release for bid streaming, bundling rc1 to rc3.

### v0.12.0-rc1
- ePBS (Gloas) support. Commit-Boost serves the three new builder API endpoints, for bids, builder preferences and the signed beacon block, and sends each bid or preferences request to the builder specified in `auth_data` (#505)
- An `auth_data` specifying a builder that isn't in Commit-Boost's config dials to that builder directly, with private and loopback addresses refused. Set `dial_unconfigured_builders = false` under `[pbs]` to turn this off (#506, #511)
- A relay entry with `get_header = "stream"` also streams ePBS bids over a websocket, and falls back to HTTP when the stream can't connect (#509)
- New `proposer_deadline_buffer_ms` setting, default 20, for the time held back from the beacon node's deadline on ePBS requests (#505, #511)
- Update `rustls` to 0.23.46 to clear RUSTSEC-2026-0346 to 0349 (#511)
- Backwards compatiblebefore the fork, PBS and existing configs work as they did in v0.11.0

### v0.11.1
- Distrust the compromised eMudhra intermediate CAs. Relay connections and the header stream accepted a certificate issued with their keys, which anyone can now recompute. Updates `rustls-webpki` to 0.103.16 (RUSTSEC-2026-0382) and `webpki-roots` to 1.0.11, which also drops three eMudhra roots (RUSTSEC-2026-0381) (#516)
- Update `rustls` to 0.23.46 to clear RUSTSEC-2026-0346 to 0349 (#516)

### v0.12.1-rc1
**Breaking changes**
- ePBS requests are signed with a delegate key. The validator client has one builder entry, for Commit-Boost, whose `auth_data` is the delegate key's public key. For each relay, Commit-Boost signs a request auth with the delegate key that carries the validator's signature, so one validator signature per slot covers every relay. A relay that doesn't support the delegated auth answers `400` and is left out of the auction (#518)
- `[pbs.delegate_key]` is required, also before the Gloas fork: its `pubkey`, the key's EIP-2335 `keystore`, and the keystore's `password` file. The PBS service exits at startup without it, and `commit-boost init` mounts both files into the PBS container (#518)
- Routing an ePBS request to the builder named in its `auth_data`, and dialing builders outside the config, are removed with `dial_unconfigured_builders` (#518)

**Features**
- ePBS bid and builder preferences requests go to every relay for the key, or only the mux's relays for a muxed key, as `get_header` does. Timing games settings apply to ePBS bid requests over HTTP (#518)
- The first builder preferences for a slot set the proposer's payment cap. Later ones get a `202` and are dropped (#518)

**Security**
- Clears the 10 advisories in v0.12.0-rc1's dependencies: `serde_json` 1.0.157 (RUSTSEC-2026-0649, 0650, 0659), `url` 2.5.9 (RUSTSEC-2026-0592), `quinn-proto` 0.11.19 and `quinn-udp` 0.5.16 (RUSTSEC-2026-0523, 0524, 0538), and `rustls-webpki` 0.103.17 with `webpki-roots` 1.0.12, which distrust the compromised eMudhra intermediate CAs as v0.11.1 does (RUSTSEC-2026-0381 to 0383) (#518, #519)
