use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use cb_common::wire::{AcceptedEncodingsError, BodyDeserializeError};
use serde::Serialize;
use thiserror::Error;

/// The Builder API `ErrorMessage` error body: JSON `{code, message}`, where
/// `code` is the HTTP status.
#[derive(Debug, Serialize)]
struct ErrorResponse {
    code: u16,
    message: String,
}

#[derive(Debug, Error)]
/// Errors that the PbsService returns to client
pub enum PbsClientError {
    #[error("no response from relays")]
    NoResponse,
    #[error(
        "Invalid SignedBuilderRequestAuth: auth.message.data is not this Commit-Boost's delegate pubkey"
    )]
    AuthDataNotDelegate,
    #[error("Invalid SignedBuilderRequestAuth: signature verification failed")]
    InvalidRequestAuthSignature,
    #[error("Invalid request: X-CommitBoost-Version is set, so it came from another Commit-Boost")]
    FromCommitBoost,
    #[error("Invalid request: Date-Milliseconds and X-Timeout-Ms headers are required")]
    MissingTimingHeader,
    #[error(
        "Invalid SignedBuilderRequestAuth: auth.message.slot does not match the proposal slot in the request path"
    )]
    AuthSlotMismatch,
    #[error("no payload from relays")]
    NoPayload,
    #[error("internal server error")]
    Internal,
    #[error("failed to deserialize body: {0}")]
    DecodeError(#[from] BodyDeserializeError),
    #[error("invalid accept types: {0}")]
    HeaderError(#[from] AcceptedEncodingsError),
}

impl PbsClientError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            PbsClientError::NoResponse => StatusCode::BAD_GATEWAY,
            PbsClientError::AuthDataNotDelegate => StatusCode::BAD_REQUEST,
            PbsClientError::InvalidRequestAuthSignature => StatusCode::UNAUTHORIZED,
            PbsClientError::FromCommitBoost => StatusCode::BAD_REQUEST,
            PbsClientError::MissingTimingHeader => StatusCode::BAD_REQUEST,
            PbsClientError::AuthSlotMismatch => StatusCode::BAD_REQUEST,
            PbsClientError::NoPayload => StatusCode::BAD_GATEWAY,
            PbsClientError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            PbsClientError::DecodeError(BodyDeserializeError::UnsupportedMediaType) => {
                StatusCode::UNSUPPORTED_MEDIA_TYPE
            }
            PbsClientError::DecodeError(_) => StatusCode::BAD_REQUEST,
            PbsClientError::HeaderError(_) => StatusCode::NOT_ACCEPTABLE,
        }
    }
}

impl IntoResponse for PbsClientError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let message = match &self {
            PbsClientError::DecodeError(err) => format!("error decoding request: {err}"),
            PbsClientError::HeaderError(err) => format!("header error: {err}"),
            _ => self.to_string(),
        };

        // Return the spec's JSON `ErrorMessage` rather than plain text so clients
        // can parse the error per the Builder API.
        (status, Json(ErrorResponse { code: status.as_u16(), message })).into_response()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn unsupported_media_type_maps_to_415() {
        assert_eq!(
            PbsClientError::DecodeError(BodyDeserializeError::UnsupportedMediaType).status_code(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        );
    }

    #[test]
    fn other_decode_errors_map_to_400() {
        assert_eq!(
            PbsClientError::DecodeError(BodyDeserializeError::MissingVersionHeader).status_code(),
            StatusCode::BAD_REQUEST,
        );
        // The unrecognized-fork variant must stay 400: it sits under the
        // variant-specific 415 arm, and only the DecodeError(_) catch-all
        // routes it today
        assert_eq!(
            PbsClientError::DecodeError(BodyDeserializeError::InvalidVersionHeader(
                "futurefork".to_string()
            ))
            .status_code(),
            StatusCode::BAD_REQUEST,
        );
    }

    #[tokio::test]
    async fn error_response_is_json_with_code_and_message() {
        let err = PbsClientError::NoPayload;
        let status = err.status_code();
        let resp = err.into_response();

        assert_eq!(resp.status(), status);
        let content_type = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            content_type.starts_with("application/json"),
            "error content-type must be JSON, got: {content_type}"
        );

        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], status.as_u16());
        assert_eq!(json["message"], "no payload from relays");
    }
}
