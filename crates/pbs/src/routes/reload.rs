use axum::{extract::State, http::HeaderMap, response::IntoResponse};
use cb_common::wire::get_user_agent;
use reqwest::StatusCode;
use tracing::{error, info};

use crate::{
    BuilderApi, RELOAD_ENDPOINT_TAG,
    error::PbsClientError,
    metrics::BEACON_NODE_STATUS,
    state::{BuilderApiState, PbsStateGuard},
};

pub async fn handle_reload<S: BuilderApiState, A: BuilderApi<S>>(
    req_headers: HeaderMap,
    State(state): State<PbsStateGuard<S>>,
) -> Result<impl IntoResponse, PbsClientError> {
    let prev_state = state.read().clone();

    let ua = get_user_agent(&req_headers);

    info!(ua, relay_check = prev_state.config.pbs_config.relay_check);

    let caps = prev_state.caps.clone();
    match A::reload(prev_state).await {
        Ok(mut new_state) => {
            info!("config reload successful");
            // Preferences come an epoch ahead, so their caps must outlive a reload
            new_state.caps = caps;

            *state.write() = new_state;

            BEACON_NODE_STATUS.with_label_values(&["200", RELOAD_ENDPOINT_TAG]).inc();
            Ok((StatusCode::OK, "OK"))
        }
        Err(err) => {
            // The whole chain, so the log says which step failed
            error!(err = %format!("{err:#}"), "config reload failed");

            let err = PbsClientError::Internal;
            BEACON_NODE_STATUS
                .with_label_values(&[err.status_code().as_str(), RELOAD_ENDPOINT_TAG])
                .inc();
            Err(err)
        }
    }
}
