//! The unary methods: decode the request, run it on the client, encode the reply. Safe Rust.
//!
//! [`call_local`] runs the methods that only touch the database, on the engine's blocking pool; [`call_remote`]
//! runs the ones that wait on the server (files, private spaces), on the runtime. [`remote`] says which is which.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use prost::Message;
use teisync::{
    AccountId, AskApproval, Client, ContactRecovery, CopyFilter, DeviceId, FileMode, LinkApproval, LinkRequest, Schema,
    SeriesRange, SpaceId, Store, TenantId, TransferConditions, TransferPlan, TransferPolicy, TransferReport, keys,
};
use teisync_client_proto::pb::{self, Method, derive_id_request};
use teisync_foundation::ErrorKind;

use crate::convert::{self, Fail, Op, invalid};

/// A request message, decoded.
fn decode<M: Message + Default>(req: &[u8]) -> Result<M, Fail> {
    M::decode(req).map_err(|e| invalid(format!("{}: {e}", std::any::type_name::<M>())))
}

/// An SDK error as a reply.
#[allow(clippy::needless_pass_by_value)] // for `map_err(sdk)`
fn sdk(e: teisync::Error) -> Fail {
    let wait = e.retry_after().map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    pb::Error::new(e.kind(), e.to_string()).with_retry_after_ms(wait)
}

/// Change ids (16 bytes each) from a request.
fn change_ids(ids: &[Vec<u8>]) -> Result<Vec<teisync::ChangeId>, Fail> {
    ids.iter()
        .map(|c| {
            teisync::ChangeId::from_slice(c)
                .ok_or_else(|| invalid(format!("change id has {} bytes, expected 16", c.len())))
        })
        .collect()
}

/// The methods that wait on the server, as a pattern.
macro_rules! remote_methods {
    () => {
        Method::Fetch
            | Method::FetchToPath
            | Method::FetchVariant
            | Method::FetchVariantToPath
            | Method::AccountCard
            | Method::CreatePrivateSpace
            | Method::StartPrivateSpace
            | Method::AddMember
            | Method::RemoveMember
            | Method::SaveRecovery
            | Method::Recover
            | Method::SavePasskeyWrap
            | Method::PasskeyWraps
            | Method::DeletePasskeyWrap
            | Method::RecoverWithPasskey
            | Method::RotateAccount
            | Method::AdoptAccountChange
            | Method::ResetAccount
            | Method::SaveRecoveryContacts
            | Method::RecoveryContacts
            | Method::DeleteRecoveryContacts
            | Method::RecoveryAsks
            | Method::RecoveryAskBegin
            | Method::RecoveryAskApprove
            | Method::RecoveryAskDeny
            | Method::ContactRecoveryStart
            | Method::ContactRecoveryAsk
            | Method::ContactRecoveryCode
            | Method::ContactRecoveryCollect
            | Method::ContactRecoveryFinish
            | Method::ContactRecoveryCancel
            | Method::AccountHasKeys
            | Method::Invite
            | Method::Accept
            | Method::Decline
            | Method::Leave
            | Method::AttachSpace
            | Method::DetachSpace
            | Method::SetRole
            | Method::DeletePrivateSpace
            | Method::CreateInvite
            | Method::Invites
            | Method::RevokeInvite
            | Method::RedeemInvite
            | Method::LinkRequest
            | Method::LinkCode
            | Method::LinkFinish
            | Method::LinkCancel
            | Method::LinkRequests
            | Method::LinkBegin
            | Method::LinkApprove
            | Method::LinkDeny
            | Method::HandOver
            | Method::Devices
            | Method::RevokeDevice
            | Method::FileUsage
            | Method::ExportSpace
            | Method::CreateShare
            | Method::Shares
            | Method::RevokeShare
            | Method::ReadShare
            | Method::AddLiveShare
            | Method::SendEphemeralHttp
            | Method::AskToJoin
            | Method::Watch
            | Method::Unwatch
            | Method::ScheduleNotify
            | Method::ExtendScheduled
            | Method::CancelScheduled
            | Method::Scheduled
            | Method::SetPushTarget
            | Method::RemovePushTarget
            | Method::PushTargets
            | Method::Notify
            | Method::SupportRequests
            | Method::ApproveSupport
            | Method::DenySupport
            | Method::RevokeSupport
            | Method::LeaveWith
            | Method::Flush
            | Method::OpenRecord
            | Method::PlanUploads
            | Method::PlanDownload
            | Method::ReportTransfer
    };
}

/// What the remote methods share across calls: OpenRequest.api_url, the secrets of device links in progress (they
/// never leave the engine), and the guards of WATCH calls not yet ended by UNWATCH.
#[derive(Debug, Default)]
pub(crate) struct Remote {
    pub(crate) api_url: String,
    requests: Mutex<HashMap<String, Arc<LinkRequest>>>,
    approvals: Mutex<HashMap<String, Arc<LinkApproval>>>,
    watching: Mutex<HashMap<(SpaceId, String), Vec<teisync::Watching>>>,
    asks: Mutex<HashMap<String, Arc<AskApproval>>>,
    recoveries: Mutex<HashMap<String, Arc<ContactRecovery>>>,
}

/// The most device links an engine keeps in progress on each side; the oldest goes first.
const MAX_LINKS: usize = 8;

impl Remote {
    pub(crate) fn new(api_url: String) -> Self {
        Self { api_url, ..Self::default() }
    }

    fn keep<T>(map: &Mutex<HashMap<String, Arc<T>>>, id: String, v: T) {
        let mut m = map.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() >= MAX_LINKS
            && let Some(k) = m.keys().next().cloned()
        {
            m.remove(&k);
        }
        m.insert(id, Arc::new(v));
    }

    fn get<T>(map: &Mutex<HashMap<String, Arc<T>>>, id: &str) -> Result<Arc<T>, Fail> {
        map.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
            .ok_or_else(|| pb::Error::new(ErrorKind::NotFound, "no such link, ask or recovery in this engine"))
    }

    fn forget<T>(map: &Mutex<HashMap<String, Arc<T>>>, id: &str) {
        map.lock().unwrap_or_else(PoisonError::into_inner).remove(id);
    }
}

/// A transfer plan as its reply.
fn transfer_plan(p: TransferPlan) -> Vec<u8> {
    let tasks = p.tasks.into_iter().map(|t| pb::TransferTask {
        id: t.id,
        upload: t.upload,
        method: t.method,
        url: t.url,
        headers: t.headers.into_iter().map(|(name, value)| pb::TransferHeader { name, value }).collect(),
        path: t.path.to_string_lossy().into_owned(),
        size: t.size,
    });
    pb::TransferPlanReply {
        tasks: tasks.collect(),
        on_metered: p.policy.on_metered,
        on_low_power: p.policy.on_low_power,
        next_at_ms: p.next_at_ms.unwrap_or(0),
    }
    .encode_to_vec()
}

/// The method behind `method` if it waits on the server, else `None`.
pub(crate) fn remote(method: u32) -> Option<Method> {
    match Method::try_from(method as i32) {
        Ok(m @ (remote_methods!())) => Some(m),
        _ => None,
    }
}

/// Runs a method that waits on the server. `api_url` is OpenRequest.api_url (RECOVER's default).
#[allow(clippy::too_many_lines)] // a dispatch table: one short arm per method
pub(crate) async fn call_remote(client: &Client, remote: &Remote, method: Method, req: &[u8]) -> Result<Vec<u8>, Fail> {
    let api_url = remote.api_url.as_str();
    Ok(match method {
        Method::OpenRecord => {
            let r: pb::GetRequest = decode(req)?;
            let (space, id) = (convert::space(&r.space)?, convert::record(&r.id)?);
            let row = client.open_record(space, &r.collection, id).await.map_err(sdk)?;
            pb::GetReply { row: row.map(convert::row) }.encode_to_vec()
        }
        Method::Fetch => {
            let value = convert::value(decode::<pb::FetchRequest>(req)?.value)?;
            pb::FetchReply { data: client.fetch(&value).await.map_err(sdk)? }.encode_to_vec()
        }
        Method::FetchVariant => {
            let r: pb::FetchVariantRequest = decode(req)?;
            let value = convert::value(r.value)?;
            pb::FetchVariantReply { data: client.fetch_variant(&value, &r.name).await.map_err(sdk)? }.encode_to_vec()
        }
        Method::FetchVariantToPath => {
            let r: pb::FetchVariantToPathRequest = decode(req)?;
            if r.path.is_empty() {
                return Err(invalid("fetch_variant_to_path needs a path"));
            }
            let value = convert::value(r.value)?;
            let found =
                client.fetch_variant_to_path(&value, &r.name, std::path::Path::new(&r.path)).await.map_err(sdk)?;
            pb::FetchVariantToPathReply { found }.encode_to_vec()
        }
        Method::FetchToPath => {
            let r: pb::FetchToPathRequest = decode(req)?;
            if r.path.is_empty() {
                return Err(invalid("fetch_to_path needs a path"));
            }
            let value = convert::value(r.value)?;
            client.fetch_to_path(&value, std::path::Path::new(&r.path)).await.map_err(sdk)?;
            pb::FetchToPathReply {}.encode_to_vec()
        }
        Method::PlanUploads => {
            let max = decode::<pb::PlanUploadsRequest>(req)?.max_files;
            let max = if max == 0 { 8 } else { max as usize };
            transfer_plan(client.plan_uploads(max).await.map_err(sdk)?)
        }
        Method::PlanDownload => {
            let r: pb::PlanDownloadRequest = decode(req)?;
            if r.path.is_empty() {
                return Err(invalid("plan_download needs a path"));
            }
            let value = convert::value(r.value)?;
            transfer_plan(client.plan_download(&value, std::path::Path::new(&r.path)).await.map_err(sdk)?)
        }
        Method::ReportTransfer => {
            let r: pb::ReportTransferRequest = decode(req)?;
            let error = (!r.ok).then_some(if r.error.is_empty() { "failed" } else { r.error.as_str() });
            let mut out = pb::ReportTransferReply::default();
            let state = match client.report_transfer(r.task, error).await.map_err(sdk)? {
                TransferReport::Pending => pb::TransferState::Pending,
                TransferReport::Done => pb::TransferState::Done,
                TransferReport::Retry { at_ms } => {
                    out.retry_at_ms = at_ms;
                    pb::TransferState::Retry
                }
                TransferReport::Failed(why) => {
                    out.error = why;
                    pb::TransferState::Failed
                }
                _ => pb::TransferState::Unknown,
            };
            out.set_state(state);
            out.encode_to_vec()
        }
        Method::ExportSpace => {
            let r: pb::ExportSpaceRequest = decode(req)?;
            if r.path.is_empty() {
                return Err(invalid("export_space needs a path"));
            }
            let space = convert::space(&r.space)?;
            let s = client.export_space(space, std::path::Path::new(&r.path)).await.map_err(sdk)?;
            pb::ExportSpaceReply {
                counts: Some(convert::export_counts(s.counts)),
                files: s.files,
                missing_files: s.missing_files,
            }
            .encode_to_vec()
        }
        Method::Watch => {
            let r: pb::WatchRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            let guard = client.watch(space, &r.channel);
            remote
                .watching
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry((space, r.channel))
                .or_default()
                .push(guard);
            pb::WatchReply {}.encode_to_vec()
        }
        Method::Unwatch => {
            let r: pb::UnwatchRequest = decode(req)?;
            let key = (convert::space(&r.space)?, r.channel);
            let guard = {
                let mut watching = remote.watching.lock().unwrap_or_else(PoisonError::into_inner);
                let guard = watching.get_mut(&key).and_then(Vec::pop);
                if watching.get(&key).is_some_and(Vec::is_empty) {
                    watching.remove(&key);
                }
                guard
            };
            drop(guard);
            pb::UnwatchReply {}.encode_to_vec()
        }
        Method::LeaveWith => {
            let r: pb::LeaveWithRequest = decode(req)?;
            let (from, to) = (convert::space(&r.from)?, convert::space(&r.to)?);
            let out = client.leave_with(from, to, std::time::Duration::from_millis(r.timeout_ms)).await.map_err(sdk)?;
            pb::LeaveWithReply {
                moved: out.moved as u64,
                pending: out.pending as u64,
                left: out.left,
                refused: out.refused as u64,
            }
            .encode_to_vec()
        }
        Method::Flush => {
            let timeout = std::time::Duration::from_millis(decode::<pb::FlushRequest>(req)?.timeout_ms);
            let left = client.flush(timeout).await.map_err(sdk)?;
            pb::UnsyncedReply { changes: left.changes as u64, uploads: left.uploads as u64 }.encode_to_vec()
        }
        Method::AskToJoin => {
            let space = convert::space(&decode::<pb::AskToJoinRequest>(req)?.space)?;
            pb::AskToJoinReply { requested: client.ask_to_join(space).await.map_err(sdk)? }.encode_to_vec()
        }
        Method::SendEphemeralHttp => {
            let r: pb::SendEphemeralHttpRequest = decode(req)?;
            let messages = r
                .messages
                .into_iter()
                .map(|m| {
                    Ok(teisync::EphemeralOut {
                        space: convert::space(&m.space)?,
                        channel: m.channel,
                        value: convert::value(m.value)?,
                        ttl_ms: m.ttl_ms,
                        at_ms: m.at_ms,
                    })
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            let results = client.send_ephemeral_http(messages).await.map_err(sdk)?;
            pb::SendEphemeralHttpReply { results: results.into_iter().map(convert::published).collect() }
                .encode_to_vec()
        }
        Method::FileUsage => {
            let r: pb::FileUsageRequest = decode(req)?;
            let space = if r.space.is_empty() { None } else { Some(convert::space(&r.space)?) };
            let u = client.file_usage(space).await.map_err(sdk)?;
            pb::FileUsageReply {
                account_bytes: u.account_bytes,
                account_quota: u.account_quota,
                space_bytes: u.space_bytes,
                space_quota: u.space_quota,
            }
            .encode_to_vec()
        }
        Method::AccountCard => {
            let r: pb::AccountCardRequest = decode(req)?;
            let card = if r.account.is_empty() {
                client.account_card()
            } else {
                client.card_of(convert::account(&r.account)?).await
            }
            .map_err(sdk)?;
            convert::card(&card)?.encode_to_vec()
        }
        Method::CreatePrivateSpace => {
            let r: pb::CreatePrivateSpaceRequest = decode(req)?;
            let space = client.create_private_space(&r.kind).await.map_err(sdk)?;
            pb::CreatePrivateSpaceReply { space: space.as_bytes().to_vec() }.encode_to_vec()
        }
        Method::StartPrivateSpace => {
            let space = convert::space(&decode::<pb::StartPrivateSpaceRequest>(req)?.space)?;
            client.start_private_space(space).await.map_err(sdk)?;
            pb::StartPrivateSpaceReply {}.encode_to_vec()
        }
        Method::AddMember => {
            let r: pb::AddMemberRequest = decode(req)?;
            let (space, role) = (convert::space(&r.space)?, convert::role(r.role)?);
            match r.who.ok_or_else(|| invalid("say who to add: a card or an account"))? {
                pb::add_member_request::Who::Card(c) => {
                    let card = keys::AccountCard::from_bytes(&c).map_err(|e| invalid(format!("card: {e}")))?;
                    client.add_member(space, &card, role).await
                }
                pb::add_member_request::Who::Account(a) => client.add_account(space, convert::account(&a)?, role).await,
            }
            .map_err(sdk)?;
            pb::AddMemberReply {}.encode_to_vec()
        }
        Method::RemoveMember => {
            let r: pb::RemoveMemberRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            match r.who.ok_or_else(|| invalid("say who to remove: an identity or an account"))? {
                pb::remove_member_request::Who::Identity(i) => {
                    client.remove_member(space, keys::SignPublic(convert::array(&i, "identity")?)).await
                }
                pb::remove_member_request::Who::Account(a) => client.remove_account(space, convert::account(&a)?).await,
            }
            .map_err(sdk)?;
            pb::RemoveMemberReply {}.encode_to_vec()
        }
        Method::SaveRecovery => {
            let code = recovery_code(&decode::<pb::SaveRecoveryRequest>(req)?.code)?;
            client.save_recovery(&code).await.map_err(sdk)?;
            pb::SaveRecoveryReply {}.encode_to_vec()
        }
        Method::Recover => {
            let r: pb::RecoverRequest = decode(req)?;
            let code = recovery_code(&r.code)?;
            let url = if r.url.is_empty() { api_url } else { r.url.as_str() };
            if url.is_empty() {
                return Err(invalid("recover needs a url (RecoverRequest.url or OpenRequest.api_url)"));
            }
            let keys = teisync::recover(url, &r.token, &code).await.map_err(sdk)?;
            pb::RecoverReply { account_root: keys.root().expose().to_vec() }.encode_to_vec()
        }
        Method::SavePasskeyWrap => {
            let r: pb::SavePasskeyWrapRequest = decode(req)?;
            let prf = convert::array::<32>(&r.prf, "prf")?;
            client.save_passkey_wrap(&r.credential_id, &prf).await.map_err(sdk)?;
            pb::SavePasskeyWrapReply {}.encode_to_vec()
        }
        Method::PasskeyWraps => {
            decode::<pb::PasskeyWrapsRequest>(req)?;
            let list = client.passkey_wraps().await.map_err(sdk)?;
            pb::PasskeyWrapsReply { credentials: list.iter().map(|c| c.to_vec()).collect() }.encode_to_vec()
        }
        Method::DeletePasskeyWrap => {
            let r: pb::DeletePasskeyWrapRequest = decode(req)?;
            let credential = convert::array::<32>(&r.credential, "credential")?;
            let existed = client.delete_passkey_wrap(&credential).await.map_err(sdk)?;
            pb::DeletePasskeyWrapReply { existed }.encode_to_vec()
        }
        Method::RecoverWithPasskey => {
            let r: pb::RecoverWithPasskeyRequest = decode(req)?;
            let prf = convert::array::<32>(&r.prf, "prf")?;
            let url = if r.url.is_empty() { api_url } else { r.url.as_str() };
            if url.is_empty() {
                return Err(invalid(
                    "recover_with_passkey needs a url (RecoverWithPasskeyRequest.url or OpenRequest.api_url)",
                ));
            }
            let keys = teisync::recover_with_passkey(url, &r.token, &r.credential_id, &prf).await.map_err(sdk)?;
            pb::RecoverReply { account_root: keys.root().expose().to_vec() }.encode_to_vec()
        }
        Method::RotateAccount => {
            let r: pb::RotateAccountRequest = decode(req)?;
            let keep = r
                .keep
                .iter()
                .map(|b| {
                    DeviceId::from_slice(b).ok_or_else(|| invalid(format!("keep has {} bytes, expected 16", b.len())))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let keys = client.rotate_account(&keep).await.map_err(sdk)?;
            pb::RecoverReply { account_root: keys.root().expose().to_vec() }.encode_to_vec()
        }
        Method::ResetAccount => {
            let r: pb::ResetAccountRequest = decode(req)?;
            let url = if r.url.is_empty() { api_url } else { r.url.as_str() };
            if url.is_empty() {
                return Err(invalid("reset_account needs a url (ResetAccountRequest.url or OpenRequest.api_url)"));
            }
            let keys = teisync::reset_account(url, &r.token).await.map_err(sdk)?;
            pb::RecoverReply { account_root: keys.root().expose().to_vec() }.encode_to_vec()
        }
        Method::AdoptAccountChange => {
            decode::<pb::AdoptAccountChangeRequest>(req)?;
            let keys = client.adopt_account_change().await.map_err(sdk)?;
            pb::AdoptAccountChangeReply { account_root: keys.map(|k| k.root().expose().to_vec()).unwrap_or_default() }
                .encode_to_vec()
        }
        Method::SaveRecoveryContacts => {
            let r: pb::SaveRecoveryContactsRequest = decode(req)?;
            let cards = r
                .cards
                .iter()
                .map(|c| keys::AccountCard::from_bytes(c).map_err(|e| invalid(format!("card: {e}"))))
                .collect::<Result<Vec<_>, _>>()?;
            let threshold = u8::try_from(r.threshold).map_err(|_| invalid("threshold is at most 8"))?;
            client.save_recovery_contacts(&cards, threshold).await.map_err(sdk)?;
            pb::SaveRecoveryContactsReply {}.encode_to_vec()
        }
        Method::RecoveryContacts => {
            decode::<pb::RecoveryContactsRequest>(req)?;
            let reply = match client.recovery_contacts().await.map_err(sdk)? {
                Some(c) => pb::RecoveryContactsReply {
                    present: true,
                    threshold: u32::from(c.threshold),
                    contacts: c.contacts.iter().map(|k| k.0.to_vec()).collect(),
                    created_ms: c.created_ms,
                },
                None => pb::RecoveryContactsReply::default(),
            };
            reply.encode_to_vec()
        }
        Method::DeleteRecoveryContacts => {
            decode::<pb::DeleteRecoveryContactsRequest>(req)?;
            pb::DeleteRecoveryContactsReply { existed: client.delete_recovery_contacts().await.map_err(sdk)? }
                .encode_to_vec()
        }
        Method::RecoveryAsks => {
            decode::<pb::RecoveryAsksRequest>(req)?;
            let asks = client.recovery_asks().await.map_err(sdk)?;
            let asks = asks
                .into_iter()
                .map(|a| pb::RecoveryAsk {
                    id: a.id,
                    owner: a.owner.as_bytes().to_vec(),
                    created_ms: a.created_ms,
                    expires_ms: a.expires_ms,
                    challenged: a.challenged,
                })
                .collect();
            pb::RecoveryAsksReply { asks }.encode_to_vec()
        }
        Method::RecoveryAskBegin => {
            let id = decode::<pb::RecoveryAskBeginRequest>(req)?.id;
            let approval = client.recovery_ask_begin(&id).await.map_err(sdk)?;
            let reply = pb::RecoveryAskBeginReply {
                id: approval.id(),
                code: approval.code().to_owned(),
                owner_identity: approval.owner().0.to_vec(),
            };
            Remote::keep(&remote.asks, approval.id(), approval);
            reply.encode_to_vec()
        }
        Method::RecoveryAskApprove => {
            let id = decode::<pb::RecoveryAskApproveRequest>(req)?.id;
            let approval = Remote::get(&remote.asks, &id)?;
            client.recovery_ask_approve(&approval).await.map_err(sdk)?;
            Remote::forget(&remote.asks, &id);
            pb::RecoveryAskApproveReply {}.encode_to_vec()
        }
        Method::RecoveryAskDeny => {
            let id = decode::<pb::RecoveryAskDenyRequest>(req)?.id;
            Remote::forget(&remote.asks, &id);
            client.recovery_ask_deny(&id).await.map_err(sdk)?;
            pb::RecoveryAskDenyReply {}.encode_to_vec()
        }
        Method::ContactRecoveryStart => {
            let r: pb::ContactRecoveryStartRequest = decode(req)?;
            let url = if r.url.is_empty() { api_url } else { r.url.as_str() };
            if url.is_empty() {
                return Err(invalid(
                    "contact_recovery needs a url (ContactRecoveryStartRequest.url or OpenRequest.api_url)",
                ));
            }
            let recovery = teisync::contact_recovery(url, &r.token).await.map_err(sdk)?;
            let random = keys::Secret::random().map_err(|e| invalid(e.to_string()))?;
            let session = random.expose()[..16].iter().fold(String::with_capacity(32), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
            let reply = pb::ContactRecoveryStartReply {
                session: session.clone(),
                threshold: u32::from(recovery.threshold()),
                contacts: recovery.contacts().iter().map(|k| k.0.to_vec()).collect(),
            };
            Remote::keep(&remote.recoveries, session, recovery);
            reply.encode_to_vec()
        }
        Method::ContactRecoveryAsk => {
            let r: pb::ContactRecoveryAskRequest = decode(req)?;
            let recovery = Remote::get(&remote.recoveries, &r.session)?;
            let contact = keys::SignPublic(convert::array::<32>(&r.contact, "contact")?);
            pb::ContactRecoveryAskReply { id: recovery.ask(contact).await.map_err(sdk)? }.encode_to_vec()
        }
        Method::ContactRecoveryCode => {
            let r: pb::ContactRecoveryCodeRequest = decode(req)?;
            let recovery = Remote::get(&remote.recoveries, &r.session)?;
            pb::ContactRecoveryCodeReply { code: recovery.code(&r.id).await.map_err(sdk)? }.encode_to_vec()
        }
        Method::ContactRecoveryCollect => {
            let r: pb::ContactRecoveryCollectRequest = decode(req)?;
            let recovery = Remote::get(&remote.recoveries, &r.session)?;
            recovery.collect(&r.id).await.map_err(sdk)?;
            let collected = u32::try_from(recovery.collected()).unwrap_or(u32::MAX);
            pb::ContactRecoveryCollectReply { collected }.encode_to_vec()
        }
        Method::ContactRecoveryFinish => {
            let session = decode::<pb::ContactRecoveryFinishRequest>(req)?.session;
            let recovery = Remote::get(&remote.recoveries, &session)?;
            let keys = recovery.finish().map_err(sdk)?;
            Remote::forget(&remote.recoveries, &session);
            pb::RecoverReply { account_root: keys.root().expose().to_vec() }.encode_to_vec()
        }
        Method::ContactRecoveryCancel => {
            let session = decode::<pb::ContactRecoveryCancelRequest>(req)?.session;
            let recovery = Remote::get(&remote.recoveries, &session)?;
            Remote::forget(&remote.recoveries, &session);
            recovery.cancel().await.map_err(sdk)?;
            pb::ContactRecoveryCancelReply {}.encode_to_vec()
        }
        Method::AccountHasKeys => {
            let r: pb::AccountHasKeysRequest = decode(req)?;
            let url = if r.url.is_empty() { api_url } else { r.url.as_str() };
            if url.is_empty() {
                return Err(invalid("account_has_keys needs a url (AccountHasKeysRequest.url or OpenRequest.api_url)"));
            }
            pb::AccountHasKeysReply { keys: teisync::account_has_keys(url, &r.token).await.map_err(sdk)? }
                .encode_to_vec()
        }
        Method::LinkRequest => {
            let r: pb::LinkRequestRequest = decode(req)?;
            let url = if r.url.is_empty() { api_url } else { r.url.as_str() };
            if url.is_empty() {
                return Err(invalid("link_request needs a url (LinkRequestRequest.url or OpenRequest.api_url)"));
            }
            let request = teisync::link_request(url, &r.token).await.map_err(sdk)?;
            let reply =
                pb::LinkRequestReply { id: request.id(), payload: request.payload(), expires_ms: request.expires_ms() };
            Remote::keep(&remote.requests, request.id(), request);
            reply.encode_to_vec()
        }
        Method::LinkCode => {
            let request = Remote::get(&remote.requests, &decode::<pb::LinkCodeRequest>(req)?.id)?;
            pb::LinkCodeReply { code: request.code().await.map_err(sdk)? }.encode_to_vec()
        }
        Method::LinkFinish => {
            let id = decode::<pb::LinkFinishRequest>(req)?.id;
            let request = Remote::get(&remote.requests, &id)?;
            let finished = request.finish().await;
            if !matches!(&finished, Err(teisync::Error::NotConfigured(_))) {
                Remote::forget(&remote.requests, &id);
            }
            let keys = finished.map_err(sdk)?;
            pb::LinkFinishReply { account_root: keys.root().expose().to_vec() }.encode_to_vec()
        }
        Method::LinkCancel => {
            let id = decode::<pb::LinkCancelRequest>(req)?.id;
            let request = Remote::get(&remote.requests, &id)?;
            Remote::forget(&remote.requests, &id);
            request.cancel().await.map_err(sdk)?;
            pb::LinkCancelReply {}.encode_to_vec()
        }
        Method::LinkRequests => {
            let links = client.link_requests().await.map_err(sdk)?;
            let links = links
                .into_iter()
                .map(|l| pb::PendingLink {
                    id: l.id,
                    created_ms: l.created_ms,
                    expires_ms: l.expires_ms,
                    challenged: l.challenged,
                })
                .collect();
            pb::LinkRequestsReply { links }.encode_to_vec()
        }
        Method::LinkBegin => {
            let approval = client.link_begin(&decode::<pb::LinkBeginRequest>(req)?.request).await.map_err(sdk)?;
            let reply = pb::LinkBeginReply { id: approval.id(), code: approval.code().to_owned() };
            Remote::keep(&remote.approvals, approval.id(), approval);
            reply.encode_to_vec()
        }
        Method::LinkApprove => {
            let id = decode::<pb::LinkApproveRequest>(req)?.id;
            let approval = Remote::get(&remote.approvals, &id)?;
            client.link_approve(&approval).await.map_err(sdk)?;
            // Kept for METHOD_HAND_OVER, which forgets it (as does METHOD_LINK_DENY).
            pb::LinkApproveReply {}.encode_to_vec()
        }
        Method::HandOver => {
            let r: pb::HandOverRequest = decode(req)?;
            let approval = Remote::get(&remote.approvals, &r.id)?;
            let out = client.hand_over(&approval, std::time::Duration::from_millis(r.wait_ms)).await.map_err(sdk)?;
            Remote::forget(&remote.approvals, &r.id);
            pb::HandOverReply { device: out.device.as_bytes().to_vec(), rekeyed: out.rekeyed }.encode_to_vec()
        }
        Method::LinkDeny => {
            let id = decode::<pb::LinkDenyRequest>(req)?.id;
            Remote::forget(&remote.approvals, &id);
            client.link_deny(&id).await.map_err(sdk)?;
            pb::LinkDenyReply {}.encode_to_vec()
        }
        Method::Devices => {
            let devices = client.devices().await.map_err(sdk)?;
            let devices = devices
                .into_iter()
                .map(|d| pb::AccountDevice {
                    device: d.device.as_bytes().to_vec(),
                    created_ms: d.created_ms,
                    revoked_ms: d.revoked_ms,
                })
                .collect();
            pb::DevicesReply { devices }.encode_to_vec()
        }
        Method::RevokeDevice => {
            let bytes = decode::<pb::RevokeDeviceRequest>(req)?.device;
            let device = DeviceId::from_slice(&bytes)
                .ok_or_else(|| invalid(format!("device has {} bytes, expected 16", bytes.len())))?;
            client.revoke_device(device).await.map_err(sdk)?;
            pb::RevokeDeviceReply {}.encode_to_vec()
        }
        Method::Invite => {
            let r: pb::InviteRequest = decode(req)?;
            let (space, role) = (convert::space(&r.space)?, convert::role(r.role)?);
            match r.who.ok_or_else(|| invalid("say who to invite: a card or an account"))? {
                pb::invite_request::Who::Card(c) => {
                    let card = keys::AccountCard::from_bytes(&c).map_err(|e| invalid(format!("card: {e}")))?;
                    client.invite(space, &card, role, r.history).await
                }
                pb::invite_request::Who::Account(a) => {
                    client.invite_account(space, convert::account(&a)?, role, r.history).await
                }
            }
            .map_err(sdk)?;
            pb::InviteReply {}.encode_to_vec()
        }
        Method::Accept => {
            client.accept(convert::space(&decode::<pb::AcceptRequest>(req)?.space)?).await.map_err(sdk)?;
            pb::AcceptReply {}.encode_to_vec()
        }
        Method::Decline => {
            client.decline(convert::space(&decode::<pb::DeclineRequest>(req)?.space)?).await.map_err(sdk)?;
            pb::DeclineReply {}.encode_to_vec()
        }
        Method::Leave => {
            client.leave(convert::space(&decode::<pb::LeaveRequest>(req)?.space)?).await.map_err(sdk)?;
            pb::LeaveReply {}.encode_to_vec()
        }
        Method::AttachSpace => {
            let r: pb::AttachSpaceRequest = decode(req)?;
            client.attach_space(convert::space(&r.space)?, convert::space(&r.parent)?).await.map_err(sdk)?;
            pb::AttachSpaceReply {}.encode_to_vec()
        }
        Method::DetachSpace => {
            let r: pb::DetachSpaceRequest = decode(req)?;
            client.detach_space(convert::space(&r.space)?).await.map_err(sdk)?;
            pb::DetachSpaceReply {}.encode_to_vec()
        }
        Method::SetRole => {
            let r: pb::SetRoleRequest = decode(req)?;
            let (space, role) = (convert::space(&r.space)?, convert::role(r.role)?);
            match r.who.ok_or_else(|| invalid("say whose role: an identity or an account"))? {
                pb::set_role_request::Who::Identity(i) => {
                    client.set_role(space, keys::SignPublic(convert::array(&i, "identity")?), role).await
                }
                pb::set_role_request::Who::Account(a) => {
                    client.set_account_role(space, convert::account(&a)?, role).await
                }
            }
            .map_err(sdk)?;
            pb::SetRoleReply {}.encode_to_vec()
        }
        Method::DeletePrivateSpace => {
            let space = convert::space(&decode::<pb::DeletePrivateSpaceRequest>(req)?.space)?;
            client.delete_private_space(space).await.map_err(sdk)?;
            pb::DeletePrivateSpaceReply {}.encode_to_vec()
        }
        Method::CreateInvite => {
            let r: pb::CreateInviteRequest = decode(req)?;
            let (space, role) = (convert::space(&r.space)?, convert::role(r.role)?);
            let ttl = std::time::Duration::from_millis(r.ttl_ms);
            let made = client.create_invite(space, role, r.history, ttl).await.map_err(sdk)?;
            pb::CreateInviteReply { code: made.code, id: made.id.to_vec(), expires_ms: made.expires_ms }.encode_to_vec()
        }
        Method::Invites => {
            let space = convert::space(&decode::<pb::InvitesRequest>(req)?.space)?;
            let invites = client.invites(space).await.map_err(sdk)?;
            let invites = invites
                .into_iter()
                .map(|i| pb::OpenInvite {
                    id: i.id.to_vec(),
                    created_ms: i.created_ms,
                    expires_ms: i.expires_ms,
                    claimed: i.claimed,
                })
                .collect();
            pb::InvitesReply { invites }.encode_to_vec()
        }
        Method::RevokeInvite => {
            let r: pb::RevokeInviteRequest = decode(req)?;
            let id: [u8; 16] = convert::array(&r.id, "id")?;
            client.revoke_invite(convert::space(&r.space)?, id).await.map_err(sdk)?;
            pb::RevokeInviteReply {}.encode_to_vec()
        }
        Method::CreateShare => {
            let r: pb::CreateShareRequest = decode(req)?;
            let content = teisync::ShareContent { content_type: r.content_type, title: r.title, body: r.body };
            let options = teisync::ShareOptions {
                ttl: std::time::Duration::from_millis(r.ttl_ms),
                max_opens: Some(r.max_opens).filter(|&n| n > 0),
                pin: Some(r.pin).filter(|p| !p.is_empty()),
                live: Some(r.live_channel).filter(|c| !c.is_empty()),
            };
            let made = client.create_share(convert::space(&r.space)?, &content, &options).await.map_err(sdk)?;
            pb::CreateShareReply { url: made.url.clone(), id: made.id.to_vec(), expires_ms: made.expires_ms }
                .encode_to_vec()
        }
        Method::Shares => {
            let space = convert::space(&decode::<pb::SharesRequest>(req)?.space)?;
            let shares = client
                .shares(space)
                .await
                .map_err(sdk)?
                .into_iter()
                .map(|l| pb::ShareLinkInfo {
                    id: l.id.to_vec(),
                    created_ms: l.created_ms,
                    expires_ms: l.expires_ms,
                    max_opens: l.max_opens.unwrap_or(0),
                    opens: l.opens,
                    pin: l.pin,
                    locked: l.locked,
                })
                .collect();
            pb::SharesReply { shares }.encode_to_vec()
        }
        Method::RevokeShare => {
            let r: pb::RevokeShareRequest = decode(req)?;
            let id: [u8; 16] = convert::array(&r.id, "id")?;
            client.revoke_share(convert::space(&r.space)?, id).await.map_err(sdk)?;
            pb::RevokeShareReply {}.encode_to_vec()
        }
        Method::ScheduleNotify => {
            let r: pb::ScheduleNotifyRequest = decode(req)?;
            let when = match (r.fire_at_ms, r.silence_ms) {
                (at, 0) if at > 0 && r.extend_on.is_empty() => teisync::FireWhen::At(at),
                (0, silence) if silence > 0 && r.extend_on.is_empty() => {
                    teisync::FireWhen::Silence(std::time::Duration::from_millis(silence))
                }
                (0, silence) if silence > 0 => teisync::FireWhen::SilenceOn {
                    silence: std::time::Duration::from_millis(silence),
                    channel: r.extend_on.clone(),
                },
                _ => return Err(invalid("give one of fire_at_ms and silence_ms; extend_on goes with silence_ms")),
            };
            let (class, space) = (notify_class(r.notify_class()), convert::space(&r.space)?);
            let purpose = r.purpose.unwrap_or_default();
            let notice = teisync::Notice {
                to: recipients(&r.to)?,
                class,
                collapse_key: Some(r.collapse_key).filter(|k| !k.is_empty()),
                payload: r.payload,
                label: purpose.label,
                sign_label: purpose.sign_label,
                context: r.context,
                disclosed: convert::params(r.disclosed)?,
            };
            let due_ms = client.schedule_notify(&r.name, space, when, &notice).await.map_err(sdk)?;
            pb::ScheduleNotifyReply { due_ms }.encode_to_vec()
        }
        Method::ExtendScheduled => {
            let r: pb::ExtendScheduledRequest = decode(req)?;
            let at = Some(r.fire_at_ms).filter(|&at| at > 0);
            pb::ExtendScheduledReply { due_ms: client.extend_scheduled(&r.name, at).await.map_err(sdk)? }
                .encode_to_vec()
        }
        Method::CancelScheduled => {
            let name = decode::<pb::CancelScheduledRequest>(req)?.name;
            pb::CancelScheduledReply { cancelled: client.cancel_scheduled(&name).await.map_err(sdk)? }.encode_to_vec()
        }
        Method::SupportRequests => {
            decode::<pb::SupportRequestsRequest>(req)?;
            let requests = client.support_requests().await.map_err(sdk)?;
            pb::SupportRequestsReply { requests: requests.into_iter().map(support_request).collect() }.encode_to_vec()
        }
        Method::ApproveSupport => {
            client.approve_support(&decode::<pb::ApproveSupportRequest>(req)?.id).await.map_err(sdk)?;
            pb::ApproveSupportReply {}.encode_to_vec()
        }
        Method::DenySupport => {
            client.deny_support(&decode::<pb::DenySupportRequest>(req)?.id).await.map_err(sdk)?;
            pb::DenySupportReply {}.encode_to_vec()
        }
        Method::RevokeSupport => {
            client.revoke_support(&decode::<pb::RevokeSupportRequest>(req)?.id).await.map_err(sdk)?;
            pb::RevokeSupportReply {}.encode_to_vec()
        }
        Method::Scheduled => {
            decode::<pb::ScheduledRequest>(req)?;
            let scheduled = client
                .scheduled()
                .await
                .map_err(sdk)?
                .into_iter()
                .map(|s| pb::ScheduledNotify {
                    name: s.name,
                    space: s.space.as_bytes().to_vec(),
                    due_ms: s.due_ms,
                    silence_ms: s.silence_ms.unwrap_or(0),
                    created_ms: s.created_ms,
                    extend_on: s.extend_on.unwrap_or_default(),
                })
                .collect();
            pb::ScheduledReply { scheduled }.encode_to_vec()
        }
        Method::SetPushTarget => {
            let r: pb::SetPushTargetRequest = decode(req)?;
            let platform = match r.platform() {
                pb::PushPlatform::Apns => teisync::PushPlatform::Apns,
                pb::PushPlatform::ApnsSandbox => teisync::PushPlatform::ApnsSandbox,
                pb::PushPlatform::Fcm => teisync::PushPlatform::Fcm,
                pb::PushPlatform::Webpush => teisync::PushPlatform::WebPush,
                pb::PushPlatform::Unspecified => return Err(invalid("name the push target's platform")),
            };
            let kind = match r.kind() {
                pb::PushKind::LiveActivity => teisync::PushKind::LiveActivity,
                pb::PushKind::Unspecified | pb::PushKind::Device => teisync::PushKind::Device,
            };
            let mut target = teisync::PushTarget::new(platform, r.token).kind(kind);
            if !r.topic.is_empty() {
                target = target.topic(r.topic);
            }
            client.set_push_target(&r.id, &target).await.map_err(sdk)?;
            pb::SetPushTargetReply {}.encode_to_vec()
        }
        Method::RemovePushTarget => {
            let id = decode::<pb::RemovePushTargetRequest>(req)?.id;
            pb::RemovePushTargetReply { removed: client.remove_push_target(&id).await.map_err(sdk)? }.encode_to_vec()
        }
        Method::PushTargets => {
            decode::<pb::PushTargetsRequest>(req)?;
            let targets = client
                .push_targets()
                .await
                .map_err(sdk)?
                .into_iter()
                .map(|t| {
                    let platform = match t.platform {
                        teisync::PushPlatform::Apns => pb::PushPlatform::Apns,
                        teisync::PushPlatform::ApnsSandbox => pb::PushPlatform::ApnsSandbox,
                        teisync::PushPlatform::Fcm => pb::PushPlatform::Fcm,
                        teisync::PushPlatform::WebPush => pb::PushPlatform::Webpush,
                        _ => pb::PushPlatform::Unspecified,
                    };
                    let kind = match t.kind {
                        teisync::PushKind::LiveActivity => pb::PushKind::LiveActivity,
                        _ => pb::PushKind::Device,
                    };
                    pb::PushTargetInfo {
                        id: t.id,
                        platform: platform.into(),
                        topic: t.topic.unwrap_or_default(),
                        kind: kind.into(),
                        updated_ms: t.updated_ms,
                    }
                })
                .collect();
            pb::PushTargetsReply { targets }.encode_to_vec()
        }
        Method::Notify => {
            let r: pb::NotifyRequest = decode(req)?;
            let (class, space) = (notify_class(r.notify_class()), convert::space(&r.space)?);
            let purpose = r.purpose.unwrap_or_default();
            let notice = teisync::Notice {
                to: recipients(&r.to)?,
                class,
                collapse_key: Some(r.collapse_key).filter(|k| !k.is_empty()),
                payload: r.payload,
                label: purpose.label,
                sign_label: purpose.sign_label,
                context: r.context,
                disclosed: convert::params(r.disclosed)?,
            };
            let sent = client.notify(space, &notice).await.map_err(sdk)?;
            pb::NotifyReply { id: sent.id, recipients: sent.recipients }.encode_to_vec()
        }
        Method::AddLiveShare => {
            let r: pb::AddLiveShareRequest = decode(req)?;
            let share = client.add_live_share(convert::space(&r.space)?, &r.channel, &r.url).await.map_err(sdk)?;
            pb::AddLiveShareReply { share: Some(live_share(share)) }.encode_to_vec()
        }
        Method::ReadShare => {
            let r: pb::ReadShareRequest = decode(req)?;
            let pin = Some(r.pin.as_str()).filter(|p| !p.is_empty());
            let got = teisync::read_share(&r.url, pin).await.map_err(sdk)?;
            pb::ReadShareReply { content_type: got.content_type, title: got.title, body: got.body }.encode_to_vec()
        }
        Method::RedeemInvite => {
            let r: pb::RedeemInviteRequest = decode(req)?;
            let got = client.redeem_invite(&r.code).await.map_err(sdk)?;
            let role = match got.role {
                keys::ROLE_ADMIN => pb::Role::Admin,
                keys::ROLE_WRITER => pb::Role::Writer,
                keys::ROLE_READER => pb::Role::Reader,
                _ => pb::Role::Unspecified,
            };
            pb::RedeemInviteReply { space: got.space.as_bytes().to_vec(), role: role.into(), history: got.history }
                .encode_to_vec()
        }
        m => return Err(pb::Error::new(ErrorKind::Internal, format!("{m:?} is not a remote method"))),
    })
}

/// Runs a method that only touches the database (it may block on its lock).
#[allow(clippy::too_many_lines)] // a dispatch table: one short arm per method
pub(crate) fn call_local(client: &Client, schema: &Schema, method: u32, req: &[u8]) -> Result<Vec<u8>, Fail> {
    Ok(match Method::try_from(method as i32) {
        Ok(Method::Start) => {
            decode::<pb::StartRequest>(req)?;
            client.start();
            pb::StartReply {}.encode_to_vec()
        }
        Ok(Method::Stop) => {
            decode::<pb::StopRequest>(req)?;
            client.stop();
            pb::StopReply {}.encode_to_vec()
        }
        Ok(Method::SetToken) => {
            client.set_token(decode::<pb::SetTokenRequest>(req)?.token);
            pb::SetTokenReply {}.encode_to_vec()
        }
        Ok(Method::Write) => write(client, decode(req)?)?.encode_to_vec(),
        Ok(Method::Get) => {
            let r: pb::GetRequest = decode(req)?;
            let (space, id) = (convert::space(&r.space)?, convert::record(&r.id)?);
            let row = client.read(|s| s.get(space, &r.collection, id)).map_err(sdk)?;
            pb::GetReply { row: row.map(convert::row) }.encode_to_vec()
        }
        Ok(Method::SyncInfo) => {
            decode::<pb::SyncInfoRequest>(req)?;
            let info = client.sync_info().map_err(sdk)?;
            pb::SyncInfoReply {
                status: convert::status(info.status).into(),
                pending: info.pending,
                couldnt_sync: info.couldnt_sync,
                uploads: info.uploads,
                last_error: info.last_error.map(|e| pb::Error::new(e.kind, e.message)),
            }
            .encode_to_vec()
        }
        Ok(Method::Conflicts) => {
            let r: pb::ConflictsRequest = decode(req)?;
            let (space, id) = (convert::space(&r.space)?, convert::record(&r.id)?);
            let conflicts = client.conflicts(space, &r.collection, id).map_err(sdk)?;
            let conflicts = conflicts
                .into_iter()
                .map(|c| pb::Conflict {
                    field: c.field,
                    shown: Some(c.shown.into()),
                    others: c.others.into_iter().map(Into::into).collect(),
                })
                .collect();
            pb::ConflictsReply { conflicts }.encode_to_vec()
        }
        Ok(Method::Conflicted) => {
            let r: pb::ConflictedRequest = decode(req)?;
            let ids = client.conflicted(convert::space(&r.space)?, &r.collection).map_err(sdk)?;
            pb::ConflictedReply { ids: ids.iter().map(|i| i.as_bytes().to_vec()).collect() }.encode_to_vec()
        }
        Ok(Method::List) => {
            let r: pb::ListRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            let rows = client.read(|s| s.list(space, &r.collection, r.trash)).map_err(sdk)?;
            pb::ListReply { rows: rows.into_iter().map(convert::row).collect() }.encode_to_vec()
        }
        Ok(Method::KvGet) => {
            let r: pb::KvGetRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            let value = client.read(|s| s.kv_get(space, &r.collection, &r.key)).map_err(sdk)?;
            pb::KvGetReply { value: value.map(Into::into) }.encode_to_vec()
        }
        Ok(Method::KvEntries) => {
            let r: pb::KvEntriesRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            let entries = client.read(|s| s.kv_entries(space, &r.collection)).map_err(sdk)?;
            let entries = entries.into_iter().map(|(key, v)| pb::KvEntry { key, value: Some(v.into()) }).collect();
            pb::KvEntriesReply { entries }.encode_to_vec()
        }
        Ok(Method::Query) => {
            let r: pb::QueryRequest = decode(req)?;
            let args = r.args.into_iter().map(|v| convert::value(Some(v))).collect::<Result<Vec<_>, _>>()?;
            let rows = client.read(|s| s.query(&r.sql, &args)).map_err(sdk)?;
            let rows =
                rows.into_iter().map(|r| pb::QueryRow { values: r.into_iter().map(Into::into).collect() }).collect();
            pb::QueryReply { rows }.encode_to_vec()
        }
        Ok(Method::Subscribe) => {
            let r: pb::SubscribeRequest = decode(req)?;
            let params = convert::params(r.params)?;
            let id = if r.limit > 0 || !r.cursor.is_empty() {
                client.subscribe_page(&r.stream, &params, r.limit, &r.cursor)
            } else {
                client.subscribe(&r.stream, &params)
            }
            .map_err(sdk)?;
            pb::SubscribeReply { id }.encode_to_vec()
        }
        Ok(Method::Refresh) => {
            client.refresh(decode::<pb::RefreshRequest>(req)?.id);
            pb::RefreshReply {}.encode_to_vec()
        }
        Ok(Method::Unsubscribe) => {
            client.unsubscribe(decode::<pb::UnsubscribeRequest>(req)?.id).map_err(sdk)?;
            pb::UnsubscribeReply {}.encode_to_vec()
        }
        Ok(Method::FileInfo) => {
            let value = convert::value(decode::<pb::FileInfoRequest>(req)?.value)?;
            let i = client.file_info(&value).map_err(sdk)?;
            let mode = match i.mode {
                Some(FileMode::Inline) => pb::FileMode::Inline,
                Some(FileMode::Direct) => pb::FileMode::Direct,
                Some(_) => pb::FileMode::Sealed,
                None => pb::FileMode::External,
            };
            pb::FileInfoReply {
                size: i.size,
                media_type: i.media_type,
                name: i.name,
                width: i.dims.map(|d| d.0),
                height: i.dims.map(|d| d.1),
                duration_ms: i.duration_ms,
                variants: i.variants,
                mode: mode.into(),
            }
            .encode_to_vec()
        }
        Ok(Method::Window) => {
            let window = client.window(decode::<pb::WindowRequest>(req)?.id).map_err(sdk)?;
            pb::WindowReply { window: window.map(convert::window) }.encode_to_vec()
        }
        Ok(Method::Attach) => {
            let r: pb::AttachRequest = decode(req)?;
            let (space, mode) = (convert::space(&r.space)?, file_mode(r.mode())?);
            let value = if r.collection.is_empty() && r.field.is_empty() {
                client.attach(space, &r.data, mode, &r.media_type, r.name)
            } else {
                client.attach_field(space, &r.collection, &r.field, &r.data, &r.media_type, r.name)
            };
            pb::AttachReply { value: Some(value.map_err(sdk)?.into()) }.encode_to_vec()
        }
        Ok(Method::AttachPath) => {
            let r: pb::AttachPathRequest = decode(req)?;
            if r.path.is_empty() {
                return Err(invalid("attach_path needs a path"));
            }
            let (space, mode, path) = (convert::space(&r.space)?, file_mode(r.mode())?, std::path::Path::new(&r.path));
            let value = if r.collection.is_empty() && r.field.is_empty() {
                client.attach_path(space, path, mode, &r.media_type, r.name)
            } else {
                client.attach_field_path(space, &r.collection, &r.field, path, &r.media_type, r.name)
            };
            pb::AttachReply { value: Some(value.map_err(sdk)?.into()) }.encode_to_vec()
        }
        Ok(Method::Pin) => {
            let r: pb::PinRequest = decode(req)?;
            let (space, id) = (convert::space(&r.space)?, convert::record(&r.id)?);
            client.pin(space, &r.collection, id).map_err(sdk)?;
            pb::PinReply {}.encode_to_vec()
        }
        Ok(Method::Unpin) => {
            let r: pb::UnpinRequest = decode(req)?;
            let (space, id) = (convert::space(&r.space)?, convert::record(&r.id)?);
            client.unpin(space, &r.collection, id).map_err(sdk)?;
            pb::UnpinReply {}.encode_to_vec()
        }
        Ok(Method::Pinned) => {
            let r: pb::PinnedRequest = decode(req)?;
            let records = client
                .pinned(convert::space(&r.space)?)
                .map_err(sdk)?
                .into_iter()
                .map(|(collection, id)| pb::PinnedRecord { collection, id: id.as_bytes().to_vec() })
                .collect();
            pb::PinnedReply { records }.encode_to_vec()
        }
        Ok(Method::Evicted) => {
            let r: pb::EvictedRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            let records = client
                .evicted(space, &r.collection, r.limit as usize)
                .map_err(sdk)?
                .into_iter()
                .map(|(id, by)| pb::EvictedRecord { id: id.as_bytes().to_vec(), by })
                .collect();
            pb::EvictedReply { records }.encode_to_vec()
        }
        Ok(Method::Resolve) => {
            let r: pb::ResolveRequest = decode(req)?;
            let (space, id) = (convert::space(&r.space)?, convert::record(&r.id)?);
            let id = client.resolve(space, &r.collection, id).map_err(sdk)?;
            pb::ResolveReply { id: id.as_bytes().to_vec() }.encode_to_vec()
        }
        Ok(Method::Offload) => {
            let r: pb::OffloadRequest = decode(req)?;
            let freed = client.offload(&convert::value(r.value)?).map_err(sdk)?;
            pb::OffloadReply { freed }.encode_to_vec()
        }
        Ok(Method::ReleaseFile) => {
            let r: pb::ReleaseFileRequest = decode(req)?;
            let (space, value) = (convert::space(&r.space)?, convert::value(r.value)?);
            client.release_file(space, &value).map_err(sdk)?;
            pb::ReleaseFileReply {}.encode_to_vec()
        }
        Ok(Method::SetTransferConditions) => {
            let r: pb::SetTransferConditionsRequest = decode(req)?;
            client.set_transfer_conditions(TransferConditions {
                online: r.online,
                metered: r.metered,
                low_power: r.low_power,
            });
            pb::SetTransferConditionsReply {}.encode_to_vec()
        }
        Ok(Method::SetTransferPolicy) => {
            let r: pb::SetTransferPolicyRequest = decode(req)?;
            client.set_transfer_policy(TransferPolicy { on_metered: r.on_metered, on_low_power: r.on_low_power });
            pb::SetTransferPolicyReply {}.encode_to_vec()
        }
        Ok(Method::AppendSeries) => {
            let r: pb::AppendSeriesRequest = decode(req)?;
            let (space, parent) = (convert::space(&r.space)?, convert::record(&r.parent)?);
            let points = convert::points(r.points)?;
            let (seq, change) = client.append_series(space, &r.collection, parent, &points).map_err(sdk)?;
            pb::AppendSeriesReply { seq, change_id: convert::change_id(change) }.encode_to_vec()
        }
        Ok(Method::ReadSeries) => {
            let r: pb::ReadSeriesRequest = decode(req)?;
            let (space, parent) = (convert::space(&r.space)?, convert::record(&r.parent)?);
            let range = SeriesRange { from: r.from, to: r.to, limit: r.limit as usize };
            convert::series(client.read_series(space, &r.collection, parent, range).map_err(sdk)?).encode_to_vec()
        }
        Ok(Method::DeleteSeries) => {
            let r: pb::DeleteSeriesRequest = decode(req)?;
            let (space, parent) = (convert::space(&r.space)?, convert::record(&r.parent)?);
            let change = client.delete_series(space, &r.collection, parent).map_err(sdk)?;
            pb::DeleteSeriesReply { change_id: convert::change_id(change) }.encode_to_vec()
        }
        Ok(Method::UploadState) => {
            let value = convert::value(decode::<pb::UploadStateRequest>(req)?.value)?;
            let state = client.upload_state(&value).map_err(sdk)?;
            pb::UploadStateReply { state: state.map(convert::upload_state) }.encode_to_vec()
        }
        Ok(Method::Members) => {
            let space = convert::space(&decode::<pb::MembersRequest>(req)?.space)?;
            let members = client.members(space).map_err(sdk)?;
            pb::MembersReply { members: members.into_iter().map(|(id, m)| convert::member(id, m)).collect() }
                .encode_to_vec()
        }
        Ok(Method::IdentityChanges) => {
            let space = convert::space(&decode::<pb::IdentityChangesRequest>(req)?.space)?;
            let changes = client.identity_changes(space).map_err(sdk)?;
            pb::IdentityChangesReply {
                changes: changes
                    .into_iter()
                    .map(|m| pb::IdentityChange {
                        old_identity: m.old.0.to_vec(),
                        new_identity: m.new.0.to_vec(),
                        signed: m.signed,
                        card: m.card.unwrap_or_default(),
                    })
                    .collect(),
            }
            .encode_to_vec()
        }
        Ok(Method::HasKey) => {
            let space = convert::space(&decode::<pb::HasKeyRequest>(req)?.space)?;
            pb::HasKeyReply { has_key: client.has_key(space).map_err(sdk)? }.encode_to_vec()
        }
        Ok(Method::ImportSpace) => {
            let r: pb::ImportSpaceRequest = decode(req)?;
            if r.path.is_empty() {
                return Err(invalid("import_space needs a path"));
            }
            let s = client.import_space(std::path::Path::new(&r.path)).map_err(sdk)?;
            pb::ImportSpaceReply {
                space: s.space.as_bytes().to_vec(),
                counts: Some(convert::export_counts(s.counts)),
                files: s.files,
                missing_files: s.missing_files,
            }
            .encode_to_vec()
        }
        Ok(Method::OpenPrivateSpace) => {
            let space = convert::space(&decode::<pb::OpenPrivateSpaceRequest>(req)?.space)?;
            client.open_private_space(space).map_err(sdk)?;
            pb::OpenPrivateSpaceReply {}.encode_to_vec()
        }
        Ok(Method::PrivateState) => {
            let space = convert::space(&decode::<pb::PrivateStateRequest>(req)?.space)?;
            let state = convert::private_state(client.private_state(space).map_err(sdk)?);
            pb::PrivateStateReply { state: state.into() }.encode_to_vec()
        }
        Ok(Method::SealForSpace) => {
            let r: pb::SealForSpaceRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            let p = r.purpose.unwrap_or_default();
            let sealed = client.seal_for_space(space, &convert::purpose(&p), &r.context, &r.plaintext).map_err(sdk)?;
            // The header names the epoch (4 bytes, big-endian).
            let epoch = sealed.first_chunk::<4>().map_or(0, |e| u32::from_be_bytes(*e));
            pb::SealForSpaceReply { sealed, epoch }.encode_to_vec()
        }
        Ok(Method::OpenSealed) => {
            let r: pb::OpenSealedRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            let p = r.purpose.unwrap_or_default();
            let o = client.open_sealed(space, &convert::purpose(&p), &r.context, &r.sealed).map_err(sdk)?;
            pb::OpenSealedReply { plaintext: o.plaintext, sender: o.sender.0.to_vec(), epoch: o.epoch }.encode_to_vec()
        }
        Ok(Method::Franking) => {
            let r: pb::FrankingRequest = decode(req)?;
            let franked = client.franking(convert::space(&r.space)?, convert::record(&r.record)?).map_err(sdk)?;
            let franking = franked.map(|f| pb::Franked { commitment: f.commitment.to_vec(), tag: f.tag.to_vec() });
            pb::FrankingReply { franking }.encode_to_vec()
        }
        Ok(Method::FrankingOpeningKey) => {
            decode::<pb::FrankingOpeningKeyRequest>(req)?;
            let key = teisync::franking::opening_key().map_err(|e| pb::Error::new(e.kind(), e.to_string()))?;
            pb::FrankingOpeningKeyReply { key: key.to_vec() }.encode_to_vec()
        }
        Ok(Method::FrankingCommitment) => {
            let r: pb::FrankingCommitmentRequest = decode(req)?;
            let key: [u8; 32] =
                r.opening_key.as_slice().try_into().map_err(|_| invalid("an opening key is 32 bytes"))?;
            let commitment = teisync::franking::commitment(&key, &r.plaintext);
            pb::FrankingCommitmentReply { commitment: commitment.to_vec() }.encode_to_vec()
        }
        Ok(Method::Send) => {
            let r: pb::SendRequest = decode(req)?;
            client.send(convert::space(&r.space)?, &r.channel, convert::value(r.value)?, r.ttl_ms);
            pb::SendReply {}.encode_to_vec()
        }
        Ok(Method::Watchers) => {
            let r: pb::WatchersRequest = decode(req)?;
            pb::WatchersReply { watchers: client.watchers(convert::space(&r.space)?, &r.channel) }.encode_to_vec()
        }
        Ok(Method::Presence) => {
            let r: pb::PresenceRequest = decode(req)?;
            let messages = client.presence(convert::space(&r.space)?, &r.channel);
            pb::PresenceReply { messages: messages.into_iter().map(convert::ephemeral).collect() }.encode_to_vec()
        }
        Ok(Method::Spaces) => {
            decode::<pb::SpacesRequest>(req)?;
            let spaces = client.spaces().map_err(sdk)?;
            pb::SpacesReply { spaces: spaces.into_iter().map(convert::grant).collect() }.encode_to_vec()
        }
        Ok(Method::Account) => {
            decode::<pb::AccountRequest>(req)?;
            let account = client.account().map_err(sdk)?;
            pb::AccountReply { account: account.map(|a| a.as_bytes().to_vec()).unwrap_or_default() }.encode_to_vec()
        }
        Ok(Method::NewRecoveryCode) => {
            decode::<pb::NewRecoveryCodeRequest>(req)?;
            let code = keys::RecoveryCode::generate().map_err(|e| pb::Error::new(e.kind(), e.to_string()))?;
            pb::RecoveryCodeReply { code: code.display() }.encode_to_vec()
        }
        Ok(Method::PasskeyPrfInput) => {
            decode::<pb::PasskeyPrfInputRequest>(req)?;
            pb::PasskeyPrfInputReply { input: keys::passkey_prf_input().to_vec() }.encode_to_vec()
        }
        Ok(Method::PasskeyRef) => {
            let r: pb::PasskeyRefRequest = decode(req)?;
            pb::PasskeyRefReply { r#ref: keys::passkey_ref(&r.credential_id).to_vec() }.encode_to_vec()
        }
        Ok(Method::ParseRecoveryCode) => {
            let code = recovery_code(&decode::<pb::ParseRecoveryCodeRequest>(req)?.text)?;
            pb::RecoveryCodeReply { code: code.display() }.encode_to_vec()
        }
        Ok(Method::Invitations) => {
            decode::<pb::InvitationsRequest>(req)?;
            let invitations = client.invitations().map_err(sdk)?;
            pb::InvitationsReply { invitations: invitations.into_iter().map(convert::invitation).collect() }
                .encode_to_vec()
        }
        Ok(Method::CouldntSync) => {
            decode::<pb::CouldntSyncRequest>(req)?;
            let refused = client.read(Store::couldnt_sync).map_err(sdk)?;
            let changes = refused
                .iter()
                .map(|(c, code, message)| pb::CouldntSync {
                    change: Some(convert::local_change(schema, c)),
                    code: code.clone(),
                    message: message.clone(),
                })
                .collect();
            pb::CouldntSyncReply { changes }.encode_to_vec()
        }
        Ok(Method::LiveShares) => {
            decode::<pb::LiveSharesRequest>(req)?;
            let shares = client.live_shares().map_err(sdk)?;
            pb::LiveSharesReply { shares: shares.into_iter().map(live_share).collect() }.encode_to_vec()
        }
        Ok(Method::DropLiveShare) => {
            let r: pb::DropLiveShareRequest = decode(req)?;
            let id: [u8; 16] = convert::array(&r.id, "id")?;
            pb::DropLiveShareReply { dropped: client.drop_live_share(id).map_err(sdk)? }.encode_to_vec()
        }
        Ok(Method::LeftSpaces) => {
            decode::<pb::LeftSpacesRequest>(req)?;
            let left = client.left_spaces().map_err(sdk)?;
            pb::LeftSpacesReply { spaces: left.into_iter().map(convert::left_space).collect() }.encode_to_vec()
        }
        Ok(Method::DismissLeftSpaces) => {
            let r: pb::DismissLeftSpacesRequest = decode(req)?;
            let spaces = r.spaces.iter().map(|s| convert::space(s)).collect::<Result<Vec<_>, _>>()?;
            client.dismiss_left_spaces(&spaces).map_err(sdk)?;
            pb::DismissLeftSpacesReply {}.encode_to_vec()
        }
        Ok(Method::VerifyRecord) => {
            let r: pb::VerifyRecordRequest = decode(req)?;
            let signature = client
                .verify_record(convert::space(&r.space)?, &r.collection, convert::record(&r.id)?)
                .map_err(sdk)?
                .map(convert::record_signature);
            pb::VerifyRecordReply { signature }.encode_to_vec()
        }
        Ok(Method::LostClaims) => {
            decode::<pb::LostClaimsRequest>(req)?;
            let lost = client.lost_claims().map_err(sdk)?;
            pb::LostClaimsReply { claims: lost.into_iter().map(convert::lost_claim).collect() }.encode_to_vec()
        }
        Ok(Method::DismissLostClaims) => {
            let r: pb::DismissLostClaimsRequest = decode(req)?;
            client.dismiss_lost_claims(&change_ids(&r.changes)?).map_err(sdk)?;
            pb::DismissLostClaimsReply {}.encode_to_vec()
        }
        Ok(Method::Wipe) => {
            // The engine refuses every later call and stream once this starts (`Engine::call`).
            if decode::<pb::WipeRequest>(req)?.keep_local {
                client.wipe_keeping_local().map_err(sdk)?;
            } else {
                client.wipe().map_err(sdk)?;
            }
            pb::WipeReply {}.encode_to_vec()
        }
        Ok(Method::Unsynced) => {
            decode::<pb::UnsyncedRequest>(req)?;
            let left = client.unsynced().map_err(sdk)?;
            pb::UnsyncedReply { changes: left.changes as u64, uploads: left.uploads as u64 }.encode_to_vec()
        }
        Ok(Method::DiscardPending) => {
            let r: pb::DiscardPendingRequest = decode(req)?;
            client.discard_pending(&change_ids(&r.changes)?).map_err(sdk)?;
            pb::DiscardPendingReply {}.encode_to_vec()
        }
        Ok(Method::CreateLocalSpace) => {
            let r: pb::CreateLocalSpaceRequest = decode(req)?;
            let space = client.create_local_space(&r.kind).map_err(sdk)?;
            pb::CreateLocalSpaceReply { space: space.as_bytes().to_vec() }.encode_to_vec()
        }
        Ok(Method::LocalSpaces) => {
            decode::<pb::LocalSpacesRequest>(req)?;
            let spaces = client.local_spaces().map_err(sdk)?.into_iter().map(|l| pb::LocalSpace {
                space: l.space.as_bytes().to_vec(),
                kind: l.kind,
                created_ms: l.created_ms,
            });
            pb::LocalSpacesReply { spaces: spaces.collect() }.encode_to_vec()
        }
        Ok(Method::DeleteLocalSpace) => {
            let r: pb::DeleteLocalSpaceRequest = decode(req)?;
            client.delete_local_space(convert::space(&r.space)?).map_err(sdk)?;
            pb::DeleteLocalSpaceReply {}.encode_to_vec()
        }
        Ok(Method::CopyToLocal) => {
            use pb::copy_to_local_request::What;
            let r: pb::CopyToLocalRequest = decode(req)?;
            let target = convert::space(&r.target)?;
            let filter = match r.what {
                Some(What::Pending(_)) => CopyFilter::Pending,
                Some(What::Changes(c)) => CopyFilter::Changes(change_ids(&c.changes)?),
                Some(What::Space(s)) => CopyFilter::Space(convert::space(&s)?),
                None => return Err(invalid("copy_to_local needs what to copy: pending, changes or a space")),
            };
            let copied = client.copy_to_local(target, &filter).map_err(sdk)?;
            pb::CopyToLocalReply { copied: copied as u64 }.encode_to_vec()
        }
        Ok(Method::ImportLocal) => {
            let r: pb::ImportLocalRequest = decode(req)?;
            let out = client.import_local(convert::space(&r.from)?, convert::space(&r.into)?).map_err(sdk)?;
            let duplicates = out.duplicates.into_iter().map(|d| pb::LocalDuplicate {
                collection: d.collection,
                imported: d.imported.as_bytes().to_vec(),
                existing: d.existing.as_bytes().to_vec(),
            });
            pb::ImportLocalReply {
                records: out.records as u64,
                entries: out.entries as u64,
                chunks: out.chunks as u64,
                duplicates: duplicates.collect(),
            }
            .encode_to_vec()
        }
        Ok(Method::History) => {
            let r: pb::HistoryRequest = decode(req)?;
            let entries = client
                .history(convert::space(&r.space)?, &r.collection, convert::record(&r.id)?)
                .map_err(sdk)?
                .into_iter()
                .map(convert::history_entry)
                .collect();
            pb::HistoryReply { entries }.encode_to_vec()
        }
        Ok(Method::Undo) => {
            let r: pb::UndoRequest = decode(req)?;
            let change = teisync::ChangeId::from_slice(&r.change_id)
                .ok_or_else(|| invalid(format!("change id has {} bytes, expected 16", r.change_id.len())))?;
            convert::undone(client.undo(change).map_err(sdk)?).encode_to_vec()
        }
        Ok(Method::Trash) => {
            let r: pb::TrashRequest = decode(req)?;
            let items = client.trash(convert::space(&r.space)?).map_err(sdk)?.into_iter().map(convert::trash_item);
            pb::TrashReply { items: items.collect() }.encode_to_vec()
        }
        Ok(Method::WakeSpace) => {
            let r: pb::WakeSpaceRequest = decode(req)?;
            client.wake_space(convert::space(&r.space)?);
            pb::WakeSpaceReply {}.encode_to_vec()
        }
        Ok(Method::Search) => {
            let r: pb::SearchRequest = decode(req)?;
            let space = if r.space.is_empty() { None } else { Some(convert::space(&r.space)?) };
            let hits = match r.snippet {
                Some(s) => {
                    let marks =
                        teisync::Snippet { open: s.open, close: s.close, ellipsis: s.ellipsis, tokens: s.tokens };
                    client.search_snippets(space, &r.collection, &r.text, r.limit, &marks)
                }
                None => client.search(space, &r.collection, &r.text, r.limit),
            }
            .map_err(sdk)?;
            let hits = hits
                .into_iter()
                .map(|h| pb::SearchHit {
                    space: h.space.as_bytes().to_vec(),
                    id: h.id.as_bytes().to_vec(),
                    score: h.score,
                    snippet: h.snippet,
                })
                .collect();
            pb::SearchReply { hits }.encode_to_vec()
        }
        Ok(Method::Quarantined) => {
            decode::<pb::QuarantinedRequest>(req)?;
            let held = client.read(Store::quarantined).map_err(sdk)?;
            let changes = held
                .into_iter()
                .map(|q| pb::Quarantined {
                    space: q.space.as_bytes().to_vec(),
                    seq: q.seq.0,
                    change_id: q.change_id.as_bytes().to_vec(),
                    reason: q.reason,
                })
                .collect();
            pb::QuarantinedReply { changes }.encode_to_vec()
        }
        Ok(Method::Pending) => {
            let r: pb::PendingRequest = decode(req)?;
            let limit = if r.limit == 0 { i64::MAX as usize } else { r.limit as usize };
            let only = if r.space.is_empty() { None } else { Some(convert::space(&r.space)?) };
            let pending = client
                .read(|s| {
                    let spaces = match only {
                        Some(space) => vec![space],
                        None => s.pending_spaces()?,
                    };
                    let mut out = Vec::new();
                    for space in spaces {
                        out.extend(s.pending(space, limit)?);
                    }
                    Ok(out)
                })
                .map_err(sdk)?;
            pb::PendingReply { changes: pending.iter().map(|c| convert::local_change(schema, c)).collect() }
                .encode_to_vec()
        }
        Ok(Method::NoticeBundle) => {
            let r: pb::NoticeBundleRequest = decode(req)?;
            let spaces = r.spaces.iter().map(|s| convert::space(s)).collect::<Result<Vec<_>, _>>()?;
            let epochs = if r.max_epochs == 0 { 2 } else { r.max_epochs as usize };
            let bundle = client.notice_bundle(&spaces, epochs).map_err(sdk)?.to_bytes();
            // The reply's own copy of the keys is wiped once encoded; the host wipes what it is handed.
            let mut reply = pb::NoticeBundleReply { bundle: bundle.to_vec() };
            let out = reply.encode_to_vec();
            zeroize::Zeroize::zeroize(&mut reply.bundle);
            out
        }
        Ok(Method::OpenPush) => {
            let r: pb::OpenPushRequest = decode(req)?;
            let p = r.purpose.unwrap_or_default();
            let purpose = convert::purpose(&p);
            let opened = if r.bundle.is_empty() {
                client.open_push(&r.push, &purpose, &r.context)
            } else {
                let bundle = teisync::NoticeBundle::from_bytes(&r.bundle).map_err(sdk)?;
                teisync::open_push(&bundle, &r.push, &purpose, &r.context)
            };
            open_push_reply(opened.map_err(sdk)?).encode_to_vec()
        }
        Ok(Method::DeriveId) => pb::DeriveIdReply { id: derive_id(client, decode(req)?)? }.encode_to_vec(),
        Ok(m @ (Method::Open | Method::Close)) => {
            return Err(invalid(format!("{m:?} goes through tsync_v1_open and tsync_v1_close")));
        }
        Ok(Method::Status | Method::Changes | Method::Ephemeral) => {
            return Err(invalid("a stream method needs tsync_v1_stream_open"));
        }
        Ok(m @ (remote_methods!())) => {
            return Err(pb::Error::new(ErrorKind::Internal, format!("{m:?} is a remote method")));
        }
        Ok(Method::Unspecified) | Err(_) => {
            return Err(pb::Error::new(ErrorKind::Unsupported, format!("unknown method {method}")));
        }
    })
}

/// How to store a file; unspecified is sealed.
fn file_mode(mode: pb::FileMode) -> Result<FileMode, Fail> {
    match mode {
        pb::FileMode::Inline => Ok(FileMode::Inline),
        pb::FileMode::Direct => Ok(FileMode::Direct),
        pb::FileMode::Unspecified | pb::FileMode::Sealed => Ok(FileMode::Sealed),
        // The app's own files: teisync only syncs a reference the app writes.
        pb::FileMode::External => Err(invalid("external files aren't attached through teisync")),
    }
}

/// How urgent a notification is; unspecified is normal.
fn notify_class(class: pb::NotifyClass) -> teisync::NotifyClass {
    match class {
        pb::NotifyClass::Critical => teisync::NotifyClass::Critical,
        pb::NotifyClass::TimeSensitive => teisync::NotifyClass::TimeSensitive,
        pb::NotifyClass::Background => teisync::NotifyClass::Background,
        pb::NotifyClass::Unspecified | pb::NotifyClass::Normal => teisync::NotifyClass::Normal,
    }
}

/// Who a notification goes to: these accounts, or every member but the sender when none are named.
fn recipients(to: &[Vec<u8>]) -> Result<teisync::NotifyTo, Fail> {
    if to.is_empty() {
        return Ok(teisync::NotifyTo::Members);
    }
    Ok(teisync::NotifyTo::Accounts(to.iter().map(|a| convert::account(a)).collect::<Result<_, _>>()?))
}

/// An opened push for the wire.
fn support_request(r: teisync::SupportRequest) -> pb::SupportRequest {
    use pb::SupportStatus as P;
    use teisync::SupportStatus as S;
    let status = match r.status {
        S::Pending => P::Pending,
        S::Lapsed => P::Lapsed,
        S::Active => P::Active,
        S::Ended => P::Ended,
        S::Denied => P::Denied,
        S::Revoked => P::Revoked,
        _ => P::Unspecified,
    };
    pb::SupportRequest {
        id: r.id,
        operator: r.operator,
        reason: r.reason,
        read_only: r.read_only,
        status: status.into(),
        created_ms: r.created_ms,
        expires_ms: r.expires_ms,
        decided_ms: r.decided_ms.unwrap_or(0),
        ends_ms: r.ends_ms.unwrap_or(0),
        used_ms: r.used_ms.unwrap_or(0),
        device: r.device.as_bytes().to_vec(),
    }
}

fn live_share(l: teisync::LiveShare) -> pb::LiveShare {
    pb::LiveShare {
        id: l.id.to_vec(),
        space: l.space.as_bytes().to_vec(),
        channel: l.channel,
        expires_ms: l.expires_ms,
    }
}

fn open_push_reply(n: teisync::PushNotice) -> pb::OpenPushReply {
    let class = match n.class {
        teisync::NotifyClass::Critical => pb::NotifyClass::Critical,
        teisync::NotifyClass::TimeSensitive => pb::NotifyClass::TimeSensitive,
        teisync::NotifyClass::Background => pb::NotifyClass::Background,
        _ => pb::NotifyClass::Normal,
    };
    pb::OpenPushReply {
        id: n.id,
        notice: n.notice,
        space: n.space.as_bytes().to_vec(),
        from: n.from.map(|a| a.as_bytes().to_vec()).unwrap_or_default(),
        notify_class: class.into(),
        collapse_key: n.collapse_key.unwrap_or_default(),
        created_ms: n.created_ms,
        sender: n.sender.map(|s| s.0.to_vec()).unwrap_or_default(),
        epoch: n.epoch.unwrap_or_default(),
        payload: n.payload,
        disclosed: teisync_foundation::collect_map(n.disclosed.into_iter().map(|(k, v)| (k, v.into())).collect()),
    }
}

/// A recovery code the user typed.
fn recovery_code(text: &str) -> Result<keys::RecoveryCode, Fail> {
    keys::RecoveryCode::parse(text).map_err(|e| invalid(format!("recovery code: {e}")))
}

/// Applies a write in one transaction.
fn write(client: &Client, req: pb::WriteRequest) -> Result<pb::WriteReply, Fail> {
    let space = convert::space(&req.space)?;
    let ops = req.ops.into_iter().map(Op::try_from).collect::<Result<Vec<_>, _>>()?;
    let mutation = req.mutation.map(|m| Ok::<_, Fail>((m.name, m.version, convert::value(m.args)?))).transpose()?;
    let (created, change) = client
        .write(space, move |w| {
            let mut created = Vec::new();
            for op in ops {
                match op {
                    Op::Create { coll, id: Some(id), fields } => {
                        w.create_with_id(&coll, id, fields.iter().map(|(n, v)| (n.as_str(), v.clone())))?;
                        created.push(id);
                    }
                    Op::Create { coll, id: None, fields } => {
                        created.push(w.create(&coll, fields.iter().map(|(n, v)| (n.as_str(), v.clone())))?);
                    }
                    Op::Set { coll, id, field, value } => w.set(&coll, id, &field, value)?,
                    Op::Resolve { coll, id, field, value } => w.resolve(&coll, id, &field, value)?,
                    Op::Reset { coll, id, field, value } => w.reset(&coll, id, &field, value)?,
                    Op::Add { coll, id, field, delta } => w.add(&coll, id, &field, delta)?,
                    Op::SetAdd { coll, id, field, elem } => w.set_add(&coll, id, &field, elem)?,
                    Op::SetRemove { coll, id, field, elem } => w.set_remove(&coll, id, &field, elem)?,
                    Op::Put { coll, id, field, key, value } => w.put(&coll, id, &field, &key, value)?,
                    Op::Del { coll, id, field, key } => w.del_key(&coll, id, &field, &key)?,
                    Op::MapAdd { coll, id, field, key, delta } => w.map_add(&coll, id, &field, &key, delta)?,
                    Op::MapSetAdd { coll, id, field, key, elem } => w.map_set_add(&coll, id, &field, &key, elem)?,
                    Op::MapSetRemove { coll, id, field, key, elem } => {
                        w.map_set_remove(&coll, id, &field, &key, elem)?;
                    }
                    Op::Delete { coll, id } => w.delete(&coll, id)?,
                    Op::Restore { coll, id } => w.restore(&coll, id)?,
                    Op::KvPut { coll, key, value, expires_at } => w.kv_put(&coll, &key, value, expires_at)?,
                    Op::KvDel { coll, key } => w.kv_del(&coll, &key)?,
                    Op::Append { coll, items } => created.push(w.append(&coll, items)?),
                    Op::Ensure { coll, key, fields } => {
                        created.push(w.ensure(&coll, &key, fields.iter().map(|(n, v)| (n.as_str(), v.clone())))?);
                    }
                    Op::Redirect { coll, id, to } => w.redirect(&coll, id, to)?,
                }
            }
            if let Some((name, version, args)) = mutation {
                w.mutation(&name, version, args);
            }
            Ok(created)
        })
        .map_err(sdk)?;
    Ok(pb::WriteReply {
        created: created.iter().map(|id| id.as_bytes().to_vec()).collect(),
        change_id: convert::change_id(change),
    })
}

/// An id every device derives the same way.
fn derive_id(client: &Client, req: pb::DeriveIdRequest) -> Result<Vec<u8>, Fail> {
    use derive_id_request::Kind;
    let tenant =
        |b: &[u8]| TenantId::from_slice(b).ok_or_else(|| invalid(format!("tenant has {} bytes, expected 16", b.len())));
    let id = match req.kind.ok_or_else(|| invalid("say which id to derive"))? {
        Kind::Account(a) => *AccountId::derived(tenant(&a.tenant)?, &a.issuer, &a.subject).as_bytes(),
        Kind::PersonalSpace(p) => *SpaceId::personal(tenant(&p.tenant)?, convert::account(&p.account)?).as_bytes(),
        Kind::DirectSpace(d) => {
            let (a, b) = (convert::account(&d.a)?, convert::account(&d.b)?);
            *SpaceId::direct(tenant(&d.tenant)?, &d.kind, a, b).as_bytes()
        }
        Kind::Record(r) => *client.record_id(convert::space(&r.space)?, &r.collection, &r.key).map_err(sdk)?.as_bytes(),
    };
    Ok(id.to_vec())
}
