//! Signed records (design §7.8): this device's [`RecordSigner`] for the store, and the check of a record's
//! signature against the record as it is now.
//!
//! A value is signed as its canonical encoding, protobuf `ValueMsg` (maps sorted by key). A check needs no key and no
//! network: the certificate in the signature names the device and the account identity that certified it.

use std::sync::Arc;

use prost::Message;
use teisync_crypto::keys::{DeviceCert, DeviceKeys};
use teisync_crypto::signed::{RecordSignature, Signer};
use teisync_foundation::{CollectionId, FieldTag, RecordId, Value};
use teisync_merge::{FieldState, Record};
use teisync_proto::pb::ValueMsg;
use teisync_schema::Collection;
use teisync_store::RecordSigner;

/// Signs this device's creates in `signed` collections with its signing key and certificate.
pub struct DeviceSigner {
    keys: Arc<DeviceKeys>,
    cert: DeviceCert,
}

impl std::fmt::Debug for DeviceSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceSigner").finish_non_exhaustive()
    }
}

impl DeviceSigner {
    /// A signer for the device whose keys are `keys`, certified by `cert`.
    pub fn new(keys: Arc<DeviceKeys>, cert: DeviceCert) -> Self {
        Self { keys, cert }
    }
}

impl RecordSigner for DeviceSigner {
    fn sign(
        &self,
        coll: CollectionId,
        rec: RecordId,
        signed_ms: u64,
        values: &[(FieldTag, Value)],
    ) -> Result<Vec<u8>, String> {
        let fields = values.iter().map(|(t, v)| (t.0, encode(v))).collect();
        RecordSignature::sign(&self.keys, &self.cert, coll.0, rec, signed_ms, fields)
            .and_then(|s| s.to_bytes())
            .map_err(|e| format!("signing the record: {e}"))
    }
}

/// A value's canonical encoding, as signed.
fn encode(v: &Value) -> Vec<u8> {
    ValueMsg::from(v.clone()).encode_to_vec()
}

/// What a record's signature says of it now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum SignatureStatus {
    /// Its collection isn't `signed`, or the record has no signature (created before the collection was signed, by
    /// an app on an older schema, or by the app's backend).
    Unsigned,
    /// The signature and certificate verify, and every signed field still holds its signed value.
    Intact,
    /// The signature and certificate verify, but fields changed since: [`SignatureCheck::edited`].
    Edited,
    /// The signature can't be trusted: it doesn't read, the certificate or signature doesn't verify, it was made for
    /// another record, or a write other than the record's create put it there or took it away
    /// ([`SignatureCheck::problem`]).
    Invalid,
}

/// A record's signature, checked.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub struct SignatureCheck {
    /// What it says.
    pub status: SignatureStatus,
    /// Who signed: set when the certificate and signature verify (also when made for another record).
    pub signer: Option<Signer>,
    /// When the device signed (the create's time, Unix ms); 0 when unsigned or unreadable.
    pub signed_ms: u64,
    /// The signed values by field tag, sorted: what the signer wrote. Empty unless the signature verifies.
    pub signed: Vec<(FieldTag, Value)>,
    /// The signed fields whose value changed since, sorted.
    pub edited: Vec<FieldTag>,
    /// Why it's [`SignatureStatus::Invalid`].
    pub problem: Option<&'static str>,
}

impl SignatureCheck {
    /// Whether the record still verifies: signed, the signature good, and unchanged since.
    pub fn verifies(&self) -> bool {
        self.status == SignatureStatus::Intact
    }

    fn unsigned() -> Self {
        Self {
            status: SignatureStatus::Unsigned,
            signer: None,
            signed_ms: 0,
            signed: Vec::new(),
            edited: Vec::new(),
            problem: None,
        }
    }

    fn invalid(problem: &'static str) -> Self {
        Self { status: SignatureStatus::Invalid, problem: Some(problem), ..Self::unsigned() }
    }
}

/// Checks the signature of `rec`, a record of `c`, against its values now.
pub fn check(c: &Collection, rec: &Record) -> SignatureCheck {
    let Some(field) = c.signature_field() else { return SignatureCheck::unsigned() };
    // Only the record's create writes its signature. A write with any other stamp (a modified client's, which may
    // stamp it earlier to win the `immutable` merge) removed or replaced it.
    let bundle = match rec.fields.get(&field.tag) {
        Some(FieldState::Register { stamp, .. }) if Some(*stamp) != rec.created => {
            return SignatureCheck::invalid("the signature wasn't written by the record's create");
        }
        None | Some(FieldState::Register { value: Value::Null, .. }) => return SignatureCheck::unsigned(),
        Some(FieldState::Register { value: Value::Bytes(b), .. }) => b,
        Some(_) => return SignatureCheck::invalid("the signature field holds no signature"),
    };
    let Ok(sig) = RecordSignature::from_bytes(bundle) else {
        return SignatureCheck::invalid("the signature doesn't read");
    };
    let Ok(who) = sig.verify() else {
        return SignatureCheck::invalid("the certificate or the signature doesn't verify");
    };
    let signed_ms = sig.signed_ms;
    if sig.collection != c.id.0 || sig.record != rec.id {
        return SignatureCheck { signer: Some(who), signed_ms, ..SignatureCheck::invalid("signed for another record") };
    }
    let mut signed = Vec::with_capacity(sig.fields.len());
    let mut edited = Vec::new();
    for (tag, bytes) in &sig.fields {
        let tag = FieldTag(*tag);
        let Some(value) = ValueMsg::decode(bytes.as_slice()).ok().and_then(|m| Value::try_from(m).ok()) else {
            return SignatureCheck {
                signer: Some(who),
                signed_ms,
                ..SignatureCheck::invalid("a signed value doesn't read")
            };
        };
        if encode(&rec.get(tag).unwrap_or(Value::Null)) != *bytes {
            edited.push(tag);
        }
        signed.push((tag, value));
    }
    let status = if edited.is_empty() { SignatureStatus::Intact } else { SignatureStatus::Edited };
    SignatureCheck { status, signer: Some(who), signed_ms, signed, edited, problem: None }
}
