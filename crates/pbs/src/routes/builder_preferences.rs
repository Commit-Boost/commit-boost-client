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
    state::{BuilderApiState, PbsState},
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
    if let Some(first) = state.caps.insert_first(chain, pubkey, slot.as_u64(), cap, now_ms) {
        info!(%slot, first, cap, "preferences already received for the slot, not forwarded");
        return Ok(());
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
