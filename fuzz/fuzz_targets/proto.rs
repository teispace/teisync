//! Protobuf messages to engine types: change sets, records, values, sealed changes and envelopes. Whatever
//! decodes and converts must convert back to the same thing.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prost::Message;
use teisync_client::Envelope;
use teisync_foundation::Value;
use teisync_merge::{ChangeSet, Record};
use teisync_proto::pb;

fuzz_target!(|data: &[u8]| {
    let Some((&which, bytes)) = data.split_first() else { return };
    match which % 5 {
        0 => {
            if let Ok(m) = pb::ChangeSetMsg::decode(bytes)
                && let Ok(cs) = ChangeSet::try_from(m)
            {
                let back = ChangeSet::try_from(pb::ChangeSetMsg::try_from(cs.clone()).expect("encodes")).expect("decodes");
                assert_eq!(format!("{back:?}"), format!("{cs:?}"));
            }
        }
        1 => {
            if let Ok(m) = pb::RecordMsg::decode(bytes)
                && let Ok(r) = Record::try_from(m)
            {
                let back = Record::try_from(pb::RecordMsg::from(r.clone())).expect("decodes");
                assert_eq!(format!("{back:?}"), format!("{r:?}"));
            }
        }
        2 => {
            if let Ok(m) = pb::ValueMsg::decode(bytes)
                && let Ok(v) = Value::try_from(m)
            {
                let back = Value::try_from(pb::ValueMsg::from(v.clone())).expect("decodes");
                assert_eq!(back.canonical(), v.canonical());
            }
        }
        3 => {
            if let Ok(m) = pb::SealedChange::decode(bytes)
                && let Ok(s) = teisync_crypto::sealed::SealedChange::try_from(m)
            {
                let back = teisync_crypto::sealed::SealedChange::try_from(pb::SealedChange::from(s.clone()))
                    .expect("decodes");
                assert_eq!(back, s);
            }
        }
        _ => {
            if let Ok(m) = pb::ChangeEnvelope::decode(bytes)
                && let Ok(e) = Envelope::try_from(m)
            {
                let b = e.to_bytes().expect("encodes");
                let back = Envelope::from_bytes(&b).expect("decodes");
                assert_eq!(format!("{back:?}"), format!("{e:?}"));
            }
        }
    }
});
