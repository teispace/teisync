//! Signed records (design §7.8): in a `signed = true` collection, this device signs each record it creates (with
//! [`crate::Config::account`]; without it such a create is refused), and [`crate::Client::verify_record`] checks a
//! record's signature on any device, with no key and no network.

use std::collections::BTreeMap;
use std::sync::Arc;

pub use teisync_client::signed::SignatureStatus;
use teisync_crypto::keys::SignPublic;
use teisync_foundation::{DeviceId, FieldTag, Value};
use teisync_schema::Collection;
use teisync_store::Store;

use crate::{Config, Error};

/// The keyring of [`Config::account`], when set; with this device's keys the store then signs what it creates in
/// `signed` collections.
pub(crate) fn open_ring(
    store: &mut Store,
    config: &Config,
) -> Result<Option<Arc<teisync_client::StoreKeyring>>, Error> {
    let Some(account) = &config.account else { return Ok(None) };
    let ring = Arc::new(teisync_client::StoreKeyring::open(store, account.clone())?);
    if let Some(keys) = teisync_client::Keyring::device_keys(ring.as_ref()) {
        let cert = ring.cert(config.clock.now_ms());
        store.set_record_signer(Some(Arc::new(teisync_client::signed::DeviceSigner::new(keys, cert))));
    }
    Ok(Some(ring))
}

/// A record's signature, checked against the record as this device holds it.
///
/// The signature covers what the record's create wrote (the fields a signature covers: not `local` ones, nor those
/// with their own visibility, `server_encrypt` or class `c3`/`c4`), so a later edit leaves it
/// [`SignatureStatus::Edited`]: the
/// signed values stay readable in [`RecordSignature::signed`], and [`RecordSignature::edited`] names what changed.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub struct RecordSignature {
    /// What it says.
    pub status: SignatureStatus,
    /// The device that signed, when the certificate and signature verify.
    pub device: Option<DeviceId>,
    /// The account identity that certified that device: compare it with the identity of an account card the app
    /// trusts (a workshop's) to know who signed.
    pub identity: Option<SignPublic>,
    /// When the device signed: the create's time (Unix ms); 0 when unsigned or unreadable.
    pub signed_ms: u64,
    /// The signed values by field name (a field this schema doesn't know by its tag, in decimal).
    pub signed: BTreeMap<String, Value>,
    /// The signed fields whose value changed since, by name.
    pub edited: Vec<String>,
    /// Why it's [`SignatureStatus::Invalid`].
    pub problem: Option<&'static str>,
}

impl RecordSignature {
    /// Whether the record still verifies: signed, the signature good, and unchanged since.
    pub fn verifies(&self) -> bool {
        self.status == SignatureStatus::Intact
    }

    pub(crate) fn of(c: &Collection, check: teisync_client::signed::SignatureCheck) -> Self {
        let name = |t: FieldTag| c.field_by_tag(t).map_or_else(|| t.0.to_string(), |f| f.name.clone());
        Self {
            status: check.status,
            device: check.signer.map(|s| s.device),
            identity: check.signer.map(|s| s.identity),
            signed_ms: check.signed_ms,
            signed: check.signed.into_iter().map(|(t, v)| (name(t), v)).collect(),
            edited: check.edited.into_iter().map(name).collect(),
            problem: check.problem,
        }
    }
}
