---
description: Run Commit-Boost for ePBS proposals after the Gloas fork
---

# ePBS

:::info Unreleased
This page is for the ePBS design that signs builder requests with a delegate key (unreleased, from v0.12.0-rc2). v0.12.0-rc1 has an earlier ePBS design: it doesn't read `[pbs.delegate_key]`, so don't use it with this page. The `:latest` image doesn't have ePBS yet, so set the release's tag as `docker_image` in `[pbs]` when you use `commit-boost init`.
:::

From the Gloas fork, a proposer commits to a builder's signed execution payload bid instead of a blinded header, and the winning builder publishes the payload itself. Commit-Boost serves the [builder-API endpoints](https://ethereum.github.io/builder-specs/?urls.primaryName=dev) the beacon node calls for this, asks every builder in your config for the key, and returns the best bid.

## What changes at the fork

Normal PBS paths are unaffected. From the Gloas fork, apart from the `status` endpoint, the beacon node calls three new endpoints on Commit-Boost:

| Endpoint | What the beacon node sends | What Commit-Boost does |
|---|---|---|
| `POST /eth/v1/builder/execution_payload_bid/{slot}/{parent_hash}/{parent_root}/{proposer_pubkey}` | A bid request for the proposal slot | Asks every builder for the key and returns the bid worth the most to the proposer, or `204` without one |
| `POST /eth/v1/builder/builder_preferences/{proposer_pubkey}` | The proposer's `max_execution_payment` for a slot, ahead of it | Forwards it to every builder for the key |
| `POST /eth/v1/builder/beacon_blocks` | The signed beacon block that commits to the winning bid | Forwards it to every builder in `[[relays]]` and `[[mux.relays]]` |

The builders for a key are its `[[mux]]`'s relay entries when the key is in a mux, and the `[[relays]]` entries otherwise.

A bid is worth its `value` plus its `execution_payment` up to the proposer's `max_execution_payment` for that slot, which is how the beacon node counts it. If Commit-Boost restarted after the preferences arrived, it counts the whole `execution_payment`. Commit-Boost drops a bid for another slot or parent. The beacon node still validates the bid it gets and weighs it against your builder config (`min_bid`, `builder_boost_factor`) and its local block.

The ePBS bid endpoint does not use these PBS options, which will be deprecated after the hard fork:

- `skip_sigverify`, `min_bid_eth` and `extra_validation_enabled`: the beacon node checks the bid against the on-chain builder registry and applies the `min_bid` from its builder config.
- `timeout_get_header_ms` and `late_in_slot_time_ms`: the beacon node's deadline bounds the request instead (see [Timing](#timing)).

## How Commit-Boost authenticates to builders {#delegate-key}

After the Gloas fork, each validator key has a builder config: a list of entries, each a `url` and an `auth_data`. For every entry, the beacon node sends a bid request to the entry's `url`, carrying a `SignedBuilderRequestAuth` that the validator signs over the entry's `auth_data` and the slot. A builder accepts only an auth whose `auth_data` is the value agreed with it, by default its hostname, so an auth signed for one builder can't be used at another.

Commit-Boost has its own BLS key, the **delegate key**, so one validator client entry covers every builder:

1. Your validator client's builder config points at Commit-Boost's URL, with the delegate key's public key as `auth_data`.
2. For each proposal, the validator signs an auth over that `auth_data` and the slot, which binds the delegate key to that slot.
3. Commit-Boost receives the beacon node's `submitBuilderPreferences` and `getExecutionPayloadBid` requests, checks the validator's signature, and uses the delegate key to sign a new auth for each builder, for the same slot, with this `auth_data`:

```text
<builder's auth_data>?delegate=0x<delegate public key>&signature=0x<the validator's signature>
```

The builder checks both signatures: the validator's, over the delegate public key and the slot, and the delegate key's, over the whole.

A builder must support this delegated auth to bid through Commit-Boost. If it doesn't, it responds with a `400` (for example "auth.message.data does not match this builder's hostname").

The delegate key only signs request auths and isn't a validator key, so a leak leaves validator funds safe. A leaked delegate key lets its holder ask any builder that supports the delegated auth for bids, and send it builder preferences, as your validators, for any slot whose validator auth they have seen. To replace it, create a new key and change `auth_data` in your validator client and `[pbs.delegate_key]` in Commit-Boost; auths that name the old key stay usable until their slots pass. With `commit-boost init`, rerun it and restart Commit-Boost. If you replace the key's files in place, call `POST /reload` or restart Commit-Boost; it also reloads the key when its config file changes.

## Setup

These steps are for a network where the Gloas fork is active. Before the fork, Commit-Boost serves PBS as [Configuration](./configuration.md) describes. Commit-Boost needs the delegate key to start, before the fork too.

### 1. Create the delegate key {#create-delegate-key}

The delegate key is a BLS key. Create a new key just for Commit-Boost, separate from your validator keys. Commit-Boost reads it from a local keystore, as the Signer service reads validator keys. In [step 2](#run-commit-boost), `[pbs.delegate_key]` names the key by its public key, `pubkey`, and sets the `loader` that reads it.

Create a keystore with the tool you use for validator keys, for example `new-mnemonic` in a deposit CLI, and don't use its deposit data. Copy the keystore into a directory of its own and write its password to a file:

```bash
# /etc belongs to root: create the directory and make it yours
sudo mkdir -p /etc/commit-boost/delegate
sudo chown "$USER" /etc/commit-boost/delegate
mkdir /etc/commit-boost/delegate/keys
cp validator_keys/keystore-m_12381_3600_0_0_0-*.json /etc/commit-boost/delegate/keys/
printf '%s' 'the keystore password' > /etc/commit-boost/delegate/password.txt
find /etc/commit-boost/delegate -type f -exec chmod 400 {} +
chmod 500 /etc/commit-boost/delegate/keys
# 711 lets `commit-boost init`, run as you, check that the paths exist after the chown below
chmod 711 /etc/commit-boost/delegate
# 10001 is the user Commit-Boost runs as in its image; for the binary run as you, skip this
sudo chown -R 10001:10001 /etc/commit-boost/delegate
```

`pubkey` is the keystore's `pubkey` field with `0x` in front. The config for step 2:

```toml
[pbs.delegate_key]
pubkey = "0x8b5602ce59fb113eec6a6d917909b45e10560e69a4caa384d9006ab4fa1616c4883f89b4c731fcc932fac1b3b8bf82d6"
loader = { keys_path = "/etc/commit-boost/delegate/keys", secrets_path = "/etc/commit-boost/delegate/password.txt", format = "lodestar" }
```

`loader` takes the same forms as the Signer service's [loader](./configuration.md#local-signer), so `keys_path` and `secrets_path` can also be directories in a validator client's layout (`lighthouse`, `teku`, `lodestar`, `prysm` or `nimbus`), holding only the delegate key. Don't point them at your validator client's own keys: Commit-Boost would mount every validator's keystore and secret into its container and decrypt them all. It keeps only the key whose public key is `pubkey`, and warns when it found more than one. The `CB_SIGNER_LOADER_*` environment variables apply to the Signer service only, not to this loader.

In Kubernetes, mount the key's files from a Secret at the loader's paths, readable by user `10001`.

### 2. Run Commit-Boost with your builders {#run-commit-boost}

A minimal `cb-config.toml`:

```toml
chain = "Hoodi"

[pbs]
port = 18550

# From step 1. Absolute paths: `commit-boost init` mounts them into the container at the same paths
[pbs.delegate_key]
pubkey = "0x8b5602ce59fb113eec6a6d917909b45e10560e69a4caa384d9006ab4fa1616c4883f89b4c731fcc932fac1b3b8bf82d6"
loader = { keys_path = "/etc/commit-boost/delegate/keys", secrets_path = "/etc/commit-boost/delegate/password.txt", format = "lodestar" }

[[relays]]
id = "builder-a"
# Replace this with your relay's own URL, in the form scheme://<relay-pubkey>@<host>
url = "https://0xa1cec75a3f0661e99299274182938151e8433c61a19222347ea1313d839229cb4ce4e3e5aa2bdeb71c8fcf1b084963c2@builder-a.example.com"
# Uncomment only for a builder that serves the ePBS bid stream
# get_header = "stream"
```

Each `[[relays]]` table is a relay entry. It can point at a relay or at a builder; this page calls either a builder. The `example.com` URLs on this page are placeholders. [The EthStaker relay list](https://github.com/ethstaker/ethstaker-guides/blob/main/MEV-relay-list.md) has real relay URLs for each network, and for Hoodi so does [the Hoodi network's README](https://github.com/eth-clients/hoodi).

See [`examples/configs/epbs.toml`](https://github.com/Commit-Boost/commit-boost-client/blob/main/examples/configs/epbs.toml) for a fuller example config for Hoodi.

Some notes:
- Commit-Boost uses the hostname of each relay entry's `url` as that builder's `auth_data`, the builder specs' default.
- On a devnet, `chain` takes the [custom form](./configuration.md#custom-chains).
- Commit-Boost doesn't read the Gloas fork from `chain`. It serves the PBS and ePBS endpoints side by side, and the beacon node calls the ones its fork uses.
- If you run the image without `commit-boost init`, mount the loader's paths yourself and set `host = "0.0.0.0"` in `[pbs]` before you start it ([step 3](#commit-boost-url)).
- Commit-Boost exits at startup if `[pbs.delegate_key]` is missing `pubkey` or `loader`, or if the loader's keys don't include `pubkey`.
- Commit-Boost doesn't check ePBS bids against the BLS public key in a relay entry's `url`, but the URL must carry it.
- Commit-Boost needs at least one top-level `[[relays]]` entry (a relay entry only in a `[[mux]]` doesn't count), and by default it exits at startup unless one relay answers a status check. See [`relay_check`](./configuration.md#pbs-safety-and-tuning-options).

Start Commit-Boost with [Docker](./running/docker.md) or as a [binary](./running/binary.md). It logs the delegate key's public key at startup. The public key is the `auth_data` for [step 4](#validator-builder-config). With `commit-boost init`, find it with `docker logs cb_pbs 2>&1 | grep 'delegate key'`:

```text
INFO loaded the ePBS delegate key, the validator client's auth_data for Commit-Boost pubkey=0x8b5602ce59fb113eec6a6d917909b45e10560e69a4caa384d9006ab4fa1616c4883f89b4c731fcc932fac1b3b8bf82d6
```

### 3. Find Commit-Boost's URL for the beacon node {#commit-boost-url}

The beacon node sends the bid requests, so the URL to write in the builder config is Commit-Boost's address as the beacon node reaches it:

| Setup | URL | What to set |
|---|---|---|
| Docker via `commit-boost init`, beacon node in a container on the same Docker network | `http://cb_pbs:18550` | Nothing |
| Docker via `commit-boost init`, beacon node on the host | `http://127.0.0.1:18550` | Nothing |
| Docker without `commit-boost init`, such as your own `docker run` or compose file, beacon node in a container on the same Docker network | `http://<Commit-Boost container name>:18550` | `host = "0.0.0.0"` in `[pbs]` ([Without `commit-boost init`](./running/docker.md#without-commit-boost-init)) |
| Binary, or Commit-Boost on another machine | `http://<the address in host>:18550`, or with `0.0.0.0` any IPv4 address of the Commit-Boost host | `host` in `[pbs]`, an IPv4 address, `127.0.0.1` by default. Set it to an address the beacon node reaches, or `0.0.0.0` for every interface. The binary binds it, and under Docker the port is published on it ([Networking](./running/docker.md#networking)). [`CB_PBS_ENDPOINT`](./running/binary.md#pbs-service) overrides `host` and `port` for the binary |

Check it from where the beacon node runs, with your URL in place of `http://cb.example.com:18550`. If the beacon node's container has no curl, run it in Commit-Boost's own container with `docker exec`, since the Commit-Boost image has curl:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://cb.example.com:18550/eth/v1/builder/status
```

It prints `200`, or `502` when no relay answers ([`relay_check`](./configuration.md#pbs-safety-and-tuning-options)).

:::warning Keep the port private
Only your beacon node should reach Commit-Boost's port. Every builder you use sees your validators' auths for Commit-Boost, inside the auths Commit-Boost sends it. Anyone who has one and reaches the port can ask Commit-Boost for bids for that slot. Commit-Boost keeps and forwards only the first builder preferences for each slot, which set your validator's `max_execution_payment` for it, both in Commit-Boost, which ranks bids by it, and at every builder for the key. A restart clears them, so after one, the first preferences sent with a seen auth set it.
:::

Changing `host` or `port` needs a restart, after rerunning `commit-boost init` if you use it. Relay entries [reload](./configuration.md#automatic-reload-pbs-only) without one.

### 4. Point the validator client at Commit-Boost {#validator-builder-config}

The validator client holds each key's builder config, in its settings file or through its [keymanager API](#validator-builder-config-api). Add one builder entry for Commit-Boost:

- `url`: your [step 3](#commit-boost-url) URL
- `auth_data`: the delegate public key Commit-Boost logged in [step 2](#run-commit-boost)

One entry covers every builder in your Commit-Boost config, and its `max_execution_payment` applies to each of them. Put it in the client's default builder config and it applies to every validator key. Your validator client's docs say where its builder config lives and how it loads changes.

#### Through the keymanager API {#validator-builder-config-api}

To write a key's builder config through the validator client's [keymanager API](https://ethereum.github.io/keymanager-APIs/?urls.primaryName=dev#/Builder%20Config) instead, with the API at `$KEYMANAGER_URL`, its token in `$TOKEN` and the validator key in `$PUBKEY`:

```bash
curl -X POST "$KEYMANAGER_URL/eth/v1/validator/$PUBKEY/builder_config" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "builders": [
      {
        "url": "http://cb.example.com:18550",
        "auth_data": "0x8b5602ce59fb113eec6a6d917909b45e10560e69a4caa384d9006ab4fa1616c4883f89b4c731fcc932fac1b3b8bf82d6",
        "builder_pubkeys": []
      }
    ]
  }'
```

The API sets one key at a time, so repeat it for each key. The body replaces the key's config in full, and the validator client answers `202`. Your validator client's docs say where to find its keymanager API token.

`builder_pubkeys` limits which builders' bids the beacon node accepts, and an empty list accepts any. Don't copy the pubkey from a relay entry's URL into it, since that is the relay's key, not a builder's bid-signing key.

### 5. Check it worked {#check-it-worked}

Ahead of each key's proposal, Commit-Boost logs `builder preferences forwarded`, and at the proposal `auction winner`. [Expected healthy logs](./troubleshooting.md#builder-preferences) shows these in full and what their fields mean.

Commit-Boost answers the beacon node with these codes when it refuses a request:

| Code | Message | Cause |
|---|---|---|
| `400` | `auth.message.data is not this Commit-Boost's delegate pubkey` | The validator client's `auth_data` for Commit-Boost is missing or isn't the delegate public key |
| `401` | `signature verification failed` | The validator's auth doesn't verify for the proposer key in the path |
| `400` | `auth.message.slot does not match the proposal slot in the request path` | A bid request whose auth is for another slot |
| `400` | `X-CommitBoost-Version is set, so it came from another Commit-Boost` | Another Commit-Boost sent the request: a relay entry or builder config points one Commit-Boost at another |
| `400` | `Date-Milliseconds and X-Timeout-Ms headers are required` | The beacon node left out the timing headers |

With [metrics](./running/metrics.md) enabled, `cb_pbs_beacon_node_status_code_total{endpoint="get_execution_payload_bid"}` counts Commit-Boost's answers to bid requests: `200` with a bid, `204` without ([Metrics](#metrics)).

## Timing

The builder specs require each bid request to carry `Date-Milliseconds` and `X-Timeout-Ms`, which together say how long the beacon node will wait for a bid. Commit-Boost subtracts `[pbs] proposer_deadline_buffer_ms` (default `20`) from the time remaining and sends the result to each builder as its `X-Timeout-Ms`, so the builder knows how long it has to answer.

The buffer is the time Commit-Boost's answer needs to reach the beacon node, which discards responses that arrive after its deadline. Commit-Boost's own share is a few milliseconds, so the default suits a beacon node on the same host. When Commit-Boost and the beacon node run on different hosts, raise it by the time a response takes to travel from Commit-Boost to the beacon node, plus any difference between the two hosts' clocks, since Commit-Boost reads the beacon node's `Date-Milliseconds` against its own clock. It must be above `0` and under one slot.

A relay entry's [timing games](./configuration.md#per-relay-options) (`enable_timing_games`, `target_first_request_ms`, `frequency_get_header_ms`) apply to its HTTP bid requests as they do to `get_header`: the first request waits until `target_first_request_ms` into the slot, another follows every `frequency_get_header_ms` while time is left, and the latest bid for the slot is that builder's bid.

Commit-Boost answers the beacon node once every builder's request has ended, so the slowest builder, such as a streaming one or one with timing games, sets when the beacon node gets a bid.

Builder preferences use `timeout_register_validator_ms`, and the signed block `timeout_get_payload_ms`.

## Bid streaming

A builder answers an HTTP bid request once, so a better bid it makes after answering never reaches the beacon node. Over a websocket stream it can keep sending bids until just before the beacon node's deadline.

Compatible builders serve the ePBS bid stream, at `ws(s)://<relay host>/eth/v1/builder/execution_payload_bid_stream/{slot}/{parent_hash}/{parent_root}/{proposer_pubkey}`. Set `get_header = "stream"` on its relay entry, just as for [PBS streaming](./configuration.md#bid-streaming). The handshake carries the same request as the HTTP bid request: the builder's delegated auth goes in the `X-Request-Auth` header, and the entry's `headers` are sent too.

For each bid request to a streaming builder, Commit-Boost opens the stream and returns the latest streamed bid that decodes. A stream that fails to connect, because of a connection error or a handshake answered with anything but the upgrade, `204` included, is retried over HTTP with the time left, with the entry's timing games. A handshake still unanswered at the deadline, or a stream that breaks before a bid, leaves that builder out of the auction. That includes a builder that does not serve the stream, if its refusal comes after the deadline.

:::warning
Set `"stream"` only on builders that serve it.
:::

A streaming builder's bid reaches the beacon node later than an HTTP builder's, because Commit-Boost keeps the stream open to return the builder's latest bid. It replies once the stream has ended: when the builder closes it, when it fails, or at the beacon node's deadline minus `proposer_deadline_buffer_ms`. After a retry over HTTP, it replies once that request answers. `timeout_get_header_ms` does not shorten the wait. If the beacon node reports bid requests timing out on streaming builders, raise `proposer_deadline_buffer_ms`.

The stream follows the PBS stream's [connection rules](./configuration.md#connection), which differ from the HTTP request's for proxies and TLS. If your host reaches a builder only through a proxy, or its certificate comes from a private CA, keep it on `"http"`.

## Metrics

With [metrics](./running/metrics.md) enabled, the ePBS endpoints use the `endpoint` labels `get_execution_payload_bid`, `submit_builder_preferences` and `submit_signed_beacon_block`, and a [streaming](#bid-streaming) builder's stream uses `get_execution_payload_bid_stream`, with its own `cb_pbs_relay_epbs_stream_*` series ([Metrics > Bid stream](./running/metrics.md#bid-stream)).

| Question | Series |
|---|---|
| What did Commit-Boost answer the beacon node? | `cb_pbs_beacon_node_status_code_total`: `200` or `204` for a bid request, `202` for preferences and for the signed block whatever the builders answer, `4xx` for a rejected request ([Check it worked](#check-it-worked)), `500` on an internal error |
| What did each builder answer? | `cb_pbs_relay_status_code_total`, by `relay_id`: the builder's HTTP status, or `555` when no response arrived (timeout, DNS or connection failure; on the bid stream, only the deadline) |
| How fast are builders? | `cb_pbs_relay_latency`, by `relay_id` |
| Is a builder's bid stream working? | `cb_pbs_relay_status_code_total{endpoint="get_execution_payload_bid_stream"}`: `200` when the stream supplied a bid, `204` when it had none, `555` when the deadline ran out before the handshake completed, `556` when the connection failed, the handshake was answered with a success code instead of the upgrade, or the stream dropped before a bid, or the builder's own refusal code such as `404` |
| What are builders bidding? | `cb_pbs_relay_header_value` (the bid's `value` in Gwei, without the execution payment) and `cb_pbs_relay_last_slot`, by `relay_id`, from each bid a builder serves |
