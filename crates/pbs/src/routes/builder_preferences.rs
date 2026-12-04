use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
    response::IntoResponse,
};
use cb_common::{
    pbs::{BuilderPreferencesRequest, HEADER_VERSION_KEY, SubmitBuilderPreferencesParams},
    utils::{timestamp_of_slot_start_millis, utcnow_ms},
    wire::{EncodingType, decode_versioned_request_body, get_user_agent},
};
use reqwest::StatusCode;
use ssz::Encode;
use tracing::{info, warn};

use crate::{
    PbsStateGuard,
    constants::SUBMIT_BUILDER_PREFERENCES_ENDPOINT_TAG,
    delegated_auth::{relay_auths, verify_validator_auth},
    error::PbsClientError,
    state::{BuilderApiState, CapInsert, PbsState},
    utils::{
        epbs_base_send_headers, join_detached_sends, log_mux_selection, post_expect_accepted,
        record_beacon_status, record_request_failure, slot_passed,
    },
};

/// Preferences are sent in the epoch before their slot, so a slot more than two
/// epochs of 32 slots ahead is past the proposer lookahead
const MAX_SLOTS_AHEAD: u64 = 2 * 32;

pub async fn handle_submit_builder_preferences<S: BuilderApiState>(
    State(state): State<PbsStateGuard<S>>,
    req_headers: HeaderMap,
    Path(params): Path<SubmitBuilderPreferencesParams>,
    body: Bytes,
) -> Result<impl IntoResponse, PbsClientError> {
    let request =
        decode_versioned_request_body::<BuilderPreferencesRequest>(&req_headers, &body)
            .map_err(|err| record_request_failure(err, SUBMIT_BUILDER_PREFERENCES_ENDPOINT_TAG))?;
    tracing::Span::current().record("validator", tracing::field::debug(&params.proposer_pubkey));
    tracing::Span::current().record("slot", request.auth.message.slot.as_u64());

    let state = state.read().clone();
    let ua = get_user_agent(&req_headers);
    info!(
        ua,
        slot = %request.auth.message.slot,
        max_execution_payment = request.preferences.max_execution_payment,
        "new request"
    );

    match submit_builder_preferences(params, request, req_headers, state).await {
        Ok(()) => {
            record_beacon_status("202", SUBMIT_BUILDER_PREFERENCES_ENDPOINT_TAG);
            Ok(StatusCode::ACCEPTED.into_response())
        }
        Err(err) => Err(record_request_failure(err, SUBMIT_BUILDER_PREFERENCES_ENDPOINT_TAG)),
    }
}

/// Implements https://ethereum.github.io/builder-specs/?urls.primaryName=dev#/Builder/submitBuilderPreferences
/// Keeps the proposer's first cap for the slot to rank its bids, and forwards
/// those preferences to every relay with its delegated auth. Returns 202
/// whatever the relays answer: a beacon node that gets an error resends the
/// whole batch.
pub async fn submit_builder_preferences<S: BuilderApiState>(
    params: SubmitBuilderPreferencesParams,
    request: BuilderPreferencesRequest,
    req_headers: HeaderMap,
    state: PbsState<S>,
) -> Result<(), PbsClientError> {
    let delegate = &state.config.delegate_key;
    let chain = state.config.chain;
    let (pbs_config, relays, maybe_mux_id) = state.mux_config_and_relays(&params.proposer_pubkey);

    log_mux_selection(maybe_mux_id, relays.len(), &params.proposer_pubkey);

    if req_headers.contains_key(HEADER_VERSION_KEY) {
        return Err(PbsClientError::FromCommitBoost);
    }

    let slot = request.auth.message.slot;
    let now_ms = utcnow_ms();
    let window_ms = MAX_SLOTS_AHEAD.saturating_mul(chain.slot_time_sec().saturating_mul(1000));
    let too_far =
        timestamp_of_slot_start_millis(slot.as_u64(), chain) > now_ms.saturating_add(window_ms);
    // Return 202 even if slot passed or is over two epochs ahead, since some
    // BNs resend whole batch on error
    if slot_passed(slot.as_u64(), chain, now_ms) || too_far {
        warn!(%slot, "preferences for a passed slot or one over two epochs ahead, not forwarded");
        return Ok(());
    }
    verify_validator_auth(chain, delegate, &params.proposer_pubkey, &request.auth)?;

    let cap = request.preferences.max_execution_payment;
    // The cap isn't signed, so the first valid preferences for a slot win. Kept
    // whatever the relays answer: the beacon node applies the cap either way
    let pubkey = &params.proposer_pubkey;
    match state.caps.insert_first(chain, pubkey, slot.as_u64(), cap, now_ms) {
        CapInsert::Kept => {}
        CapInsert::Exists(first) => {
            info!(%slot, first, cap, "preferences already received for the slot, not forwarded");
            return Ok(());
        }
        // Validators sign auths for their own proposals, about 64 live at once,
        // so a full map holds auths for slots they don't propose
        CapInsert::Full => warn!(
            %slot,
            cap,
            "too many proposer caps held, so bids for this slot rank by their whole execution payment"
        ),
    }
    let auths = relay_auths(chain, delegate, relays, &request.auth);

    let base_headers = epbs_base_send_headers(&req_headers)?;
    // Preferences are submitted an epoch ahead, so they share the registration
    // timeout rather than the block-production one
    let timeout_ms = pbs_config.timeout_register_validator_ms;
    let results = join_detached_sends(auths.iter().map(|(relay, auth)| {
        // SSZ on the relay hop
        let body = BuilderPreferencesRequest {
            preferences: request.preferences.clone(),
            auth: auth.clone(),
        }
        .as_ssz_bytes();
        let (relay, body, pubkey, send_headers) = (
            (*relay).clone(),
            Bytes::from(body),
            params.proposer_pubkey.clone(),
            base_headers.clone(),
        );
        async move {
            let url = relay.submit_builder_preferences_url(&pubkey)?;
            post_expect_accepted(
                &relay,
                url,
                body,
                EncodingType::Ssz,
                send_headers,
                timeout_ms,
                SUBMIT_BUILDER_PREFERENCES_ENDPOINT_TAG,
            )
            .await
        }
    }))
    .await;
    let accepted = results
        .zip(&auths)
        .filter(|(res, (relay, _))| match res {
            Ok(()) => true,
            Err(err) => {
                warn!(relay_id = relay.id.as_ref(), %err, "relay did not accept the preferences");
                false
            }
        })
        .count();
    info!(accepted, relays = relays.len(), "builder preferences forwarded");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };

    use axum::http::Method;
    use cb_common::{
        config::{PbsModuleConfig, RelayConfig},
        pbs::{BuilderPreferences, BuilderRequestAuth, DelegateKey, RelayClient},
        signature::sign_builder_request_auth,
        types::{BlsSecretKey, Chain},
    };
    use lh_types::Slot;
    use tokio::net::TcpListener;

    use super::*;

    // A full cap store is Commit-Boost's own limit, so the preferences still
    // reach the relays and the beacon node gets 202
    #[tokio::test]
    async fn test_full_cap_store_still_forwards() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let posts = Arc::new(AtomicU64::new(0));
        let counted = posts.clone();
        let relay = axum::Router::new().fallback(move |method: Method| async move {
            if method == Method::POST {
                counted.fetch_add(1, Ordering::Relaxed);
            }
            StatusCode::ACCEPTED
        });
        tokio::spawn(async move { axum::serve(listener, relay).await });

        let chain = Chain::Hoodi;
        let proposer = BlsSecretKey::random();
        let delegate = DelegateKey::new(BlsSecretKey::random());
        let url = format!("http://{}@{addr}", BlsSecretKey::random().public_key());
        let config = serde_json::json!({ "id": "relay", "url": url });
        let relay =
            RelayClient::new(serde_json::from_value::<RelayConfig>(config).unwrap()).unwrap();
        let state = PbsState::new(
            PbsModuleConfig {
                chain,
                endpoint: addr,
                pbs_config: Arc::new(serde_json::from_value(serde_json::json!({})).unwrap()),
                relays: vec![relay.clone()],
                all_relays: vec![relay],
                signer_client: None,
                registry_muxes: None,
                mux_lookup: None,
                delegate_key: delegate.clone(),
            },
            Default::default(),
        );

        let now_ms = utcnow_ms();
        let slot = (now_ms / 1000 - chain.genesis_time_sec()) / chain.slot_time_sec() + 2;
        let filler = BlsSecretKey::random().public_key();
        let mut far = slot + 1_000;
        while state.caps.insert_first(chain, &filler, far, 1, now_ms) != CapInsert::Full {
            far += 1;
        }

        let data = delegate.pubkey().serialize().to_vec().try_into().unwrap();
        let auth = sign_builder_request_auth(chain, &proposer, BuilderRequestAuth {
            data,
            slot: Slot::new(slot),
        });
        let preferences = BuilderPreferences { max_execution_payment: 5 };
        let request = BuilderPreferencesRequest { preferences, auth };
        let params = SubmitBuilderPreferencesParams { proposer_pubkey: proposer.public_key() };
        submit_builder_preferences(params, request, HeaderMap::new(), state.clone()).await.unwrap();
        assert_eq!(posts.load(Ordering::Relaxed), 1);
        assert_eq!(state.caps.get(&proposer.public_key(), slot), None);
    }
}
