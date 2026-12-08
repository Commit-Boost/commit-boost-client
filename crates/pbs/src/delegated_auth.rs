//! The beacon node signs one request auth per proposal, whose `data` is this
//! Commit-Boost's delegate pubkey. Each relay is sent, in its place, an auth
//! signed with the delegate key for the same slot, whose `data` is
//! `<relay auth data>?delegate=0x<delegate pubkey>&signature=0x<signature>`.
//! The relay rebuilds the beacon node's auth from the delegate pubkey and the
//! slot.

use cb_common::{
    pbs::{DelegateKey, RelayClient, SignedBuilderRequestAuth},
    signature::verify_builder_request_auth,
    types::{BlsPublicKey, Chain},
};

use crate::error::PbsClientError;

/// The beacon node's auth must name the delegate pubkey and be the proposer's
pub(crate) fn verify_validator_auth(
    chain: Chain,
    delegate: &DelegateKey,
    proposer_pubkey: &BlsPublicKey,
    auth: &SignedBuilderRequestAuth,
) -> Result<(), PbsClientError> {
    if auth.message.data[..] != delegate.pubkey().serialize()[..] {
        return Err(PbsClientError::AuthDataNotDelegate);
    }
    if !verify_builder_request_auth(chain, proposer_pubkey, auth) {
        return Err(PbsClientError::InvalidRequestAuthSignature);
    }
    Ok(())
}

/// Each relay's auth carrying `validator_auth`
pub(crate) fn relay_auths<'a>(
    chain: Chain,
    delegate: &DelegateKey,
    relays: &'a [RelayClient],
    validator_auth: &SignedBuilderRequestAuth,
) -> Vec<(&'a RelayClient, SignedBuilderRequestAuth)> {
    relays
        .iter()
        .map(|relay| (relay, delegate.delegate(chain, relay.auth_data(), validator_auth)))
        .collect()
}

#[cfg(test)]
mod tests {
    use alloy::hex;
    use cb_common::{
        config::RelayConfig, pbs::BuilderRequestAuth, signature::sign_builder_request_auth,
        types::BlsSecretKey,
    };
    use lh_types::Slot;
    use ssz::Encode;

    use super::*;

    // helix asserts the same vector: both sides must sign and encode these bytes
    const PROPOSER_SECRET: [u8; 32] = [0x11; 32];
    const DELEGATE_SECRET: [u8; 32] = [0x22; 32];
    const SLOT: u64 = 1_234_567;
    const PROPOSER_PUBKEY: &str = "0x97248533cef0908a5ebe52c3b487471301bf6369010e6167f63dd74feddac2dfb5336a59a331d38eb0e454d6f6fcb1a4";
    const DELEGATE_PUBKEY: &str = "0x8b5602ce59fb113eec6a6d917909b45e10560e69a4caa384d9006ab4fa1616c4883f89b4c731fcc932fac1b3b8bf82d6";
    const VALIDATOR_AUTH_SIGNATURE: &str = "0xa1866014d14eadbaacbf0644ae71b6563a17226edd2932874ea36e8883b32973c49e377d40534949bd56c08a8877d53604e5aa0682bba00c64297a03de0616be7b798989c57e52d822b05167aee15ab53a4070a5a732367a596ce7409759d6fa";
    /// The delegated auth's ssz, as hex
    const DELEGATED_AUTH: &str = "640000008ea4199facf03095fd750a7979d20e48e51c42d217c89b4a2e452b49303856d62cfa7d1561fbb752551ac3d782d34a510edefab27725f2c2d08679a2f4def459eb5e0e14046c92e55347497166cb05af987138d57ed372ea5b4393345cece9160c00000087d612000000000072656c61792e6578616d706c652e636f6d3f64656c65676174653d3078386235363032636535396662313133656563366136643931373930396234356531303536306536396134636161333834643930303661623466613136313663343838336638396234633733316663633933326661633162336238626638326436267369676e61747572653d3078613138363630313464313465616462616163626630363434616537316236353633613137323236656464323933323837346561333665383838336233323937336334396533373764343035333439343962643536633038613838373764353336303465356161303638326262613030633634323937613033646530363136626537623739383938396335376535326438323262303531363761656531356162353361343037306135613733323336376135393663653734303937353964366661";

    fn secret(bytes: &[u8; 32]) -> BlsSecretKey {
        BlsSecretKey::deserialize(bytes).unwrap()
    }

    fn validator_auth(
        proposer: &BlsSecretKey,
        data: Vec<u8>,
        slot: u64,
    ) -> SignedBuilderRequestAuth {
        let message = BuilderRequestAuth { data: data.try_into().unwrap(), slot: Slot::new(slot) };
        sign_builder_request_auth(Chain::Hoodi, proposer, message)
    }

    fn relay() -> RelayClient {
        let url = format!("http://{DELEGATE_PUBKEY}@relay.example.com");
        RelayClient::new(
            serde_json::from_value::<RelayConfig>(serde_json::json!({ "url": url })).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn shared_vector() {
        let proposer = secret(&PROPOSER_SECRET);
        let delegate = DelegateKey::new(secret(&DELEGATE_SECRET));
        assert_eq!(proposer.public_key().to_string(), PROPOSER_PUBKEY);
        assert_eq!(delegate.pubkey().to_string(), DELEGATE_PUBKEY);

        let auth = validator_auth(&proposer, delegate.pubkey().serialize().to_vec(), SLOT);
        assert_eq!(auth.signature.to_string(), VALIDATOR_AUTH_SIGNATURE);
        verify_validator_auth(Chain::Hoodi, &delegate, &proposer.public_key(), &auth).unwrap();

        let relays = [relay()];
        let auths = relay_auths(Chain::Hoodi, &delegate, &relays, &auth);
        let [(_, delegated)] = &auths[..] else { panic!("one relay, one auth") };
        let data = format!(
            "relay.example.com?delegate={DELEGATE_PUBKEY}&signature={VALIDATOR_AUTH_SIGNATURE}"
        );
        assert_eq!(delegated.message.data[..], *data.as_bytes());
        assert_eq!(delegated.message.slot, SLOT);
        assert_eq!(hex::encode(delegated.as_ssz_bytes()), DELEGATED_AUTH);
    }

    /// The data is the delegate pubkey exactly, not data starting with it
    #[test]
    fn validator_auth_data_is_the_delegate_pubkey_exactly() {
        let proposer = secret(&PROPOSER_SECRET);
        let delegate = DelegateKey::new(secret(&DELEGATE_SECRET));
        let named_and_more = [&delegate.pubkey().serialize()[..], b"?"].concat();
        let auth = validator_auth(&proposer, named_and_more, SLOT);
        let res = verify_validator_auth(Chain::Hoodi, &delegate, &proposer.public_key(), &auth);
        assert!(matches!(res, Err(PbsClientError::AuthDataNotDelegate)));
    }
}
