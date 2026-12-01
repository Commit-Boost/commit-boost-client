use std::{fmt, sync::Arc};

use ssz_types::VariableList;

use super::{BuilderRequestAuth, SignedBuilderRequestAuth};
use crate::{
    signature::sign_builder_request_auth,
    types::{BlsPublicKey, BlsSecretKey, Chain},
};

/// The key Commit-Boost signs one request auth per relay with. The beacon
/// node's own request auth names its pubkey as `data`.
#[derive(Clone)]
pub struct DelegateKey {
    secret: Arc<BlsSecretKey>,
    pubkey: BlsPublicKey,
}

impl DelegateKey {
    pub fn new(secret: BlsSecretKey) -> Self {
        let pubkey = secret.public_key();
        Self { secret: Arc::new(secret), pubkey }
    }

    pub fn pubkey(&self) -> &BlsPublicKey {
        &self.pubkey
    }

    /// The auth for a relay whose auth data is `auth_data`, carrying the
    /// beacon node's `validator_auth`
    pub fn delegate(
        &self,
        chain: Chain,
        auth_data: &str,
        validator_auth: &SignedBuilderRequestAuth,
    ) -> SignedBuilderRequestAuth {
        let data =
            format!("{auth_data}?delegate={}&signature={}", self.pubkey, validator_auth.signature);
        let data = VariableList::new(data.into_bytes())
            .expect("a hostname, at most 253 bytes, leaves room for the delegation");
        let message = BuilderRequestAuth { data, slot: validator_auth.message.slot };
        sign_builder_request_auth(chain, &self.secret, message)
    }
}

impl fmt::Debug for DelegateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegateKey").field("pubkey", &self.pubkey).finish_non_exhaustive()
    }
}
