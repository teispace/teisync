//! The client API's error codes agree with the sync protocol's, and messages round-trip.
#![allow(clippy::unwrap_used)]

use prost::Message;
use teisync_client_proto::pb::{self, ErrorCode, Method, WriteOp, WriteRequest, write_op};
use teisync_foundation::{ErrorKind, Value};

#[test]
fn error_codes_match_the_sync_protocol() {
    for kind in ErrorKind::ALL {
        let client = ErrorCode::from(kind);
        let sync = teisync_proto::pb::ErrorCode::from(kind);
        assert_eq!(client as i32, sync as i32, "{kind:?}");
        assert_eq!(client.as_str_name().trim_start_matches("ERROR_CODE_").to_lowercase(), kind.code());
    }
}

#[test]
#[allow(clippy::too_many_lines)] // one row per method id
fn method_ids_are_frozen() {
    let ids = [
        (Method::Open, 1),
        (Method::Start, 2),
        (Method::Stop, 3),
        (Method::SetToken, 4),
        (Method::Write, 5),
        (Method::Get, 6),
        (Method::List, 7),
        (Method::KvGet, 8),
        (Method::Query, 9),
        (Method::Status, 10),
        (Method::Changes, 11),
        (Method::Close, 12),
        (Method::Subscribe, 13),
        (Method::Refresh, 14),
        (Method::Unsubscribe, 15),
        (Method::Window, 16),
        (Method::Attach, 17),
        (Method::Fetch, 18),
        (Method::UploadState, 19),
        (Method::AccountCard, 20),
        (Method::Members, 21),
        (Method::HasKey, 22),
        (Method::CreatePrivateSpace, 23),
        (Method::StartPrivateSpace, 24),
        (Method::AddMember, 25),
        (Method::RemoveMember, 26),
        (Method::DeriveId, 27),
        (Method::KvEntries, 28),
        (Method::Send, 29),
        (Method::Ephemeral, 30),
        (Method::Presence, 31),
        (Method::Spaces, 32),
        (Method::Account, 33),
        (Method::NewRecoveryCode, 34),
        (Method::ParseRecoveryCode, 35),
        (Method::SaveRecovery, 36),
        (Method::Recover, 37),
        (Method::Invite, 38),
        (Method::Invitations, 39),
        (Method::Accept, 40),
        (Method::Decline, 41),
        (Method::CouldntSync, 42),
        (Method::Quarantined, 43),
        (Method::Pending, 44),
        (Method::AttachPath, 45),
        (Method::FetchToPath, 46),
        (Method::ReleaseFile, 57),
        (Method::FileUsage, 58),
        (Method::SetTransferConditions, 59),
        (Method::SetTransferPolicy, 60),
        (Method::AppendSeries, 61),
        (Method::ReadSeries, 62),
        (Method::DeleteSeries, 63),
        (Method::SealForSpace, 64),
        (Method::OpenSealed, 65),
        (Method::Leave, 66),
        (Method::SetRole, 67),
        (Method::DeletePrivateSpace, 68),
        (Method::CreateInvite, 69),
        (Method::Invites, 70),
        (Method::RevokeInvite, 71),
        (Method::RedeemInvite, 72),
        (Method::AccountHasKeys, 73),
        (Method::Franking, 74),
        (Method::FrankingOpeningKey, 75),
        (Method::FrankingCommitment, 76),
        (Method::OpenPrivateSpace, 160),
        (Method::PrivateState, 161),
        (Method::ExportSpace, 190),
        (Method::ImportSpace, 191),
        (Method::CreateShare, 200),
        (Method::Shares, 201),
        (Method::RevokeShare, 202),
        (Method::ReadShare, 203),
        (Method::ScheduleNotify, 260),
        (Method::ExtendScheduled, 261),
        (Method::CancelScheduled, 262),
        (Method::Scheduled, 263),
        (Method::SetPushTarget, 290),
        (Method::RemovePushTarget, 291),
        (Method::PushTargets, 292),
        (Method::Notify, 293),
        (Method::NoticeBundle, 294),
        (Method::OpenPush, 295),
        (Method::AddLiveShare, 300),
        (Method::LiveShares, 301),
        (Method::DropLiveShare, 302),
        (Method::SendEphemeralHttp, 220),
        (Method::Watch, 221),
        (Method::Unwatch, 222),
        (Method::Watchers, 223),
        (Method::Pin, 410),
        (Method::Unpin, 411),
        (Method::Pinned, 412),
        (Method::Offload, 413),
        (Method::OpenRecord, 414),
        (Method::Evicted, 415),
        (Method::Wipe, 450),
        (Method::SyncInfo, 480),
        (Method::Conflicts, 481),
        (Method::Conflicted, 482),
        (Method::Unsynced, 500),
        (Method::Flush, 501),
        (Method::DiscardPending, 502),
        (Method::CreateLocalSpace, 503),
        (Method::LocalSpaces, 504),
        (Method::DeleteLocalSpace, 505),
        (Method::CopyToLocal, 506),
        (Method::ImportLocal, 507),
        (Method::HandOver, 510),
    ];
    for (m, id) in ids {
        assert_eq!(m as i32, id, "{m:?}");
    }
}

#[test]
fn a_write_round_trips() {
    let req = WriteRequest {
        space: vec![1; 16],
        ops: vec![WriteOp {
            op: Some(write_op::Op::Create(write_op::Create {
                collection: "note".into(),
                id: vec![],
                fields: [("body".to_owned(), Value::from("hi").into())].into(),
            })),
        }],
        mutation: None,
    };
    let back = WriteRequest::decode(req.encode_to_vec().as_slice()).unwrap();
    assert_eq!(back, req);
    let err = pb::Error::new(ErrorKind::NotFound, "no such note");
    assert_eq!(err.code(), ErrorCode::NotFound);
}

#[test]
fn roles_are_the_membership_logs() {
    assert_eq!(pb::Role::Admin as i32, 1);
    assert_eq!(pb::Role::Writer as i32, 2);
    assert_eq!(pb::Role::Reader as i32, 3);
}

#[test]
fn an_error_carries_the_servers_wait() {
    let plain = pb::Error::new(ErrorKind::Quota, "slow down");
    assert_eq!(plain.retry_after_ms, 0);
    let e = plain.with_retry_after_ms(1500);
    let back = pb::Error::decode(e.encode_to_vec().as_slice()).unwrap();
    assert_eq!(back.retry_after_ms, 1500);
    assert_eq!(back.code(), ErrorCode::Quota);
    assert_eq!(back.message, "slow down");
}
