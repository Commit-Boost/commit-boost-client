use std::{collections::HashMap, path::PathBuf, sync::Arc};

use cb_common::{
    config::{PbsConfig, PbsModuleConfig},
    pbs::RelayClient,
    types::{BlsPublicKey, Chain},
};
use parking_lot::{Mutex, RwLock};

use crate::utils::slot_passed;

pub trait BuilderApiState: Clone + Sync + Send + 'static {}
impl BuilderApiState for () {}

pub type PbsStateGuard<S> = Arc<RwLock<PbsState<S>>>;

/// Config for the Pbs module. It can be extended by adding extra data to the
/// state for modules that need it
// TODO: consider remove state from the PBS module altogether
#[derive(Clone)]
pub struct PbsState<S: BuilderApiState = ()> {
    /// Config data for the Pbs service
    pub config: Arc<PbsModuleConfig>,
    /// Path of the config file, for watching changes
    pub config_path: Arc<PathBuf>,
    /// Opaque extra data for library use
    pub data: S,
    /// Caps from the proposers' preferences, kept across reloads
    pub(crate) caps: Arc<ProposerCaps>,
}

/// One cap per proposer and slot, for slots up to two epochs ahead. Each slot
/// has one proposer, so about 64 are live however many keys there are. The
/// bound matters only for preferences from keys that don't propose the slot:
/// once the map is full, a new slot's cap is dropped, and bids for that slot
/// rank by their whole execution_payment
const MAX_PROPOSER_CAPS: usize = 1024;

/// The `max_execution_payment` from each proposer's preferences, per slot
#[derive(Default)]
pub(crate) struct ProposerCaps(Mutex<HashMap<(BlsPublicKey, u64), u64>>);

/// What became of a cap given to [`ProposerCaps::insert_first`]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CapInsert {
    Kept,
    /// The slot already had a cap, this one
    Exists(u64),
    /// The map is full, so the cap was dropped
    Full,
}

impl ProposerCaps {
    /// Keeps `cap` for the proposer's `slot` unless it already has one, and
    /// drops the caps of passed slots
    pub(crate) fn insert_first(
        &self,
        chain: Chain,
        pubkey: &BlsPublicKey,
        slot: u64,
        cap: u64,
        now_ms: u64,
    ) -> CapInsert {
        let mut caps = self.0.lock();
        caps.retain(|(_, slot), _| !slot_passed(*slot, chain, now_ms));
        let key = (pubkey.clone(), slot);
        if let Some(&first) = caps.get(&key) {
            return CapInsert::Exists(first);
        }
        if caps.len() >= MAX_PROPOSER_CAPS {
            return CapInsert::Full;
        }
        caps.insert(key, cap);
        CapInsert::Kept
    }

    pub(crate) fn get(&self, pubkey: &BlsPublicKey, slot: u64) -> Option<u64> {
        self.0.lock().get(&(pubkey.clone(), slot)).copied()
    }
}

impl PbsState<()> {
    pub fn new(config: PbsModuleConfig, config_path: PathBuf) -> Self {
        Self {
            config: Arc::new(config),
            config_path: Arc::new(config_path),
            data: (),
            caps: Arc::default(),
        }
    }

    pub fn with_data<S: BuilderApiState>(self, data: S) -> PbsState<S> {
        PbsState { data, config: self.config, config_path: self.config_path, caps: self.caps }
    }
}

impl<S> PbsState<S>
where
    S: BuilderApiState,
{
    // Getters
    pub fn pbs_config(&self) -> &PbsConfig {
        &self.config.pbs_config
    }

    /// Returns all the relays (including those in muxes)
    /// DO NOT use this through the PBS module, use
    /// [`PbsState::mux_config_and_relays`] instead
    pub fn all_relays(&self) -> &[RelayClient] {
        &self.config.all_relays
    }

    /// Returns the default relays, `[[relays]]`, in config order
    pub fn default_relays(&self) -> &[RelayClient] {
        &self.config.relays
    }

    /// Returns the PBS config and relay clients for the given validator pubkey.
    /// If the pubkey is not found in any mux, the default configs are
    /// returned
    pub fn mux_config_and_relays(
        &self,
        pubkey: &BlsPublicKey,
    ) -> (&PbsConfig, &[RelayClient], Option<&str>) {
        match self.config.mux_lookup.as_ref().and_then(|muxes| muxes.get(pubkey)) {
            Some(mux) => (&mux.config, mux.relays.as_slice(), Some(&mux.id)),
            // return only the default relays if there's no match
            None => (self.pbs_config(), &self.config.relays, None),
        }
    }

    pub fn extra_validation_enabled(&self) -> bool {
        self.config.pbs_config.extra_validation_enabled
    }
}

#[cfg(test)]
mod tests {
    use cb_common::{types::BlsSecretKey, utils::timestamp_of_slot_start_millis};

    use super::*;

    #[test]
    fn test_proposer_caps_keep_the_first_and_drop_passed_slots() {
        let chain = Chain::Hoodi;
        let (a, b) = (BlsSecretKey::random().public_key(), BlsSecretKey::random().public_key());
        let caps = ProposerCaps::default();
        let now_ms = timestamp_of_slot_start_millis(100, chain);
        assert_eq!(caps.insert_first(chain, &a, 100, 5, now_ms), CapInsert::Kept);
        assert_eq!(caps.insert_first(chain, &a, 100, 7, now_ms), CapInsert::Exists(5));
        caps.insert_first(chain, &b, 101, 9, now_ms);
        assert_eq!(caps.get(&a, 100), Some(5));
        assert_eq!(caps.get(&b, 100), None);
        assert_eq!(caps.get(&b, 101), Some(9));

        caps.insert_first(chain, &b, 102, 1, timestamp_of_slot_start_millis(101, chain));
        assert_eq!(caps.get(&a, 100), None);
        assert_eq!(caps.get(&b, 101), Some(9));

        let now_ms = timestamp_of_slot_start_millis(200, chain);
        let full = ProposerCaps::default();
        for slot in 200..200 + MAX_PROPOSER_CAPS as u64 {
            full.insert_first(chain, &a, slot, 1, now_ms);
        }
        assert_eq!(full.insert_first(chain, &b, 200, 2, now_ms), CapInsert::Full);
        assert_eq!(full.get(&b, 200), None);
    }
}
