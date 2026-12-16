//! The unary methods: decode the request, run it on the client, encode the reply. Safe Rust.
//!
//! [`call_local`] runs the methods that only touch the database, on the engine's blocking pool; [`call_remote`]
//! runs the ones that wait on the server (files, private spaces), on the runtime. [`remote`] says which is which.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use prost::Message;
use teisync::{
    AccountId, Client, DeviceId, FileMode, LinkApproval, LinkRequest, RecordId, Schema, SeriesRange, SpaceId, Store,
    TenantId, TransferConditions, TransferPolicy, keys,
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
    pb::Error::new(e.kind(), e.to_string())
}

/// The methods that wait on the server, as a pattern.
macro_rules! remote_methods {
    () => {
        Method::Fetch
            | Method::FetchToPath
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
            | Method::AccountHasKeys
            | Method::Invite
            | Method::Accept
            | Method::Decline
            | Method::Leave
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
            | Method::Devices
            | Method::RevokeDevice
            | Method::FileUsage
            | Method::Flush
            | Method::ExportTo
    };
}

/// What the remote methods share across calls: OpenRequest.api_url, and the secrets of device links in progress
/// (they never leave the engine).
#[derive(Debug, Default)]
pub(crate) struct Remote {
    pub(crate) api_url: String,
    requests: Mutex<HashMap<String, Arc<LinkRequest>>>,
    approvals: Mutex<HashMap<String, Arc<LinkApproval>>>,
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
            .ok_or_else(|| pb::Error::new(ErrorKind::NotFound, "no such link in this engine"))
    }

    fn forget<T>(map: &Mutex<HashMap<String, Arc<T>>>, id: &str) {
        map.lock().unwrap_or_else(PoisonError::into_inner).remove(id);
    }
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
        Method::Fetch => {
            let value = convert::value(decode::<pb::FetchRequest>(req)?.value)?;
            pb::FetchReply { data: client.fetch(&value).await.map_err(sdk)? }.encode_to_vec()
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
        Method::Flush => {
            let timeout = std::time::Duration::from_millis(decode::<pb::FlushRequest>(req)?.timeout_ms);
            convert::unsynced(client.flush(timeout).await.map_err(sdk)?).encode_to_vec()
        }
        Method::ExportTo => {
            let r: pb::ExportToRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            let out = client.export_to(space, std::path::Path::new(&r.path)).await.map_err(sdk)?;
            pb::ExportToReply {
                items: out.items as u64,
                files: out.files as u64,
                missing_files: out.missing_files as u64,
            }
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
            Remote::forget(&remote.approvals, &id);
            pb::LinkApproveReply {}.encode_to_vec()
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
            let id = client.subscribe(&r.stream, &convert::params(r.params)?).map_err(sdk)?;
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
        Ok(Method::Window) => {
            let window = client.window(decode::<pb::WindowRequest>(req)?.id).map_err(sdk)?;
            pb::WindowReply { window: window.map(convert::window) }.encode_to_vec()
        }
        Ok(Method::Attach) => {
            let r: pb::AttachRequest = decode(req)?;
            let mode = file_mode(r.mode());
            let value = client.attach(convert::space(&r.space)?, &r.data, mode, &r.media_type, r.name).map_err(sdk)?;
            pb::AttachReply { value: Some(value.into()) }.encode_to_vec()
        }
        Ok(Method::AttachPath) => {
            let r: pb::AttachPathRequest = decode(req)?;
            if r.path.is_empty() {
                return Err(invalid("attach_path needs a path"));
            }
            let (space, mode) = (convert::space(&r.space)?, file_mode(r.mode()));
            let value =
                client.attach_path(space, std::path::Path::new(&r.path), mode, &r.media_type, r.name).map_err(sdk)?;
            pb::AttachReply { value: Some(value.into()) }.encode_to_vec()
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
        Ok(Method::Unsynced) => {
            decode::<pb::UnsyncedRequest>(req)?;
            convert::unsynced(client.unsynced().map_err(sdk)?).encode_to_vec()
        }
        Ok(Method::DiscardPending) => {
            let r: pb::DiscardPendingRequest = decode(req)?;
            let changes = r.changes.iter().map(|c| convert::change(c)).collect::<Result<Vec<_>, _>>()?;
            client.discard_pending(&changes).map_err(sdk)?;
            pb::DiscardPendingReply {}.encode_to_vec()
        }
        Ok(Method::Wipe) => {
            decode::<pb::WipeRequest>(req)?;
            client.wipe().map_err(sdk)?;
            pb::WipeReply {}.encode_to_vec()
        }
        Ok(Method::CreateLocalSpace) => {
            let r: pb::CreateLocalSpaceRequest = decode(req)?;
            let space = client.create_local_space(&r.kind).map_err(sdk)?;
            pb::CreateLocalSpaceReply { space: space.as_bytes().to_vec() }.encode_to_vec()
        }
        Ok(Method::LocalSpaces) => {
            decode::<pb::LocalSpacesRequest>(req)?;
            let spaces = client.local_spaces().map_err(sdk)?;
            pb::LocalSpacesReply {
                spaces: spaces
                    .into_iter()
                    .map(|l| pb::LocalSpace {
                        space: l.space.as_bytes().to_vec(),
                        kind: l.kind,
                        created_ms: l.created_ms,
                    })
                    .collect(),
            }
            .encode_to_vec()
        }
        Ok(Method::DeleteLocalSpace) => {
            let space = convert::space(&decode::<pb::DeleteLocalSpaceRequest>(req)?.space)?;
            client.delete_local_space(space).map_err(sdk)?;
            pb::DeleteLocalSpaceReply {}.encode_to_vec()
        }
        Ok(Method::CopyToLocal) => {
            let r: pb::CopyToLocalRequest = decode(req)?;
            let target = convert::space(&r.target)?;
            let filter = convert::copy_filter(&r)?;
            let copied = client.copy_to_local(target, &filter).map_err(sdk)?;
            pb::CopyToLocalReply { copied: copied as u64 }.encode_to_vec()
        }
        Ok(Method::ImportLocal) => {
            let r: pb::ImportLocalRequest = decode(req)?;
            let out = client.import_local(convert::space(&r.from)?, convert::space(&r.into)?).map_err(sdk)?;
            convert::imported(out).encode_to_vec()
        }
        Ok(Method::ImportFrom) => {
            let r: pb::ImportFromRequest = decode(req)?;
            let space = client.import_from(std::path::Path::new(&r.path)).map_err(sdk)?;
            pb::ImportFromReply { space: space.as_bytes().to_vec() }.encode_to_vec()
        }
        Ok(Method::History) => {
            let r: pb::HistoryRequest = decode(req)?;
            let (space, id) = (convert::space(&r.space)?, convert::record(&r.id)?);
            let entries = client.history(space, &r.collection, id).map_err(sdk)?;
            pb::HistoryReply { entries: entries.into_iter().map(convert::history_entry).collect() }.encode_to_vec()
        }
        Ok(Method::Undo) => {
            let change = convert::change(&decode::<pb::UndoRequest>(req)?.change)?;
            convert::undone(client.undo(change).map_err(sdk)?).encode_to_vec()
        }
        Ok(Method::Trash) => {
            let space = convert::space(&decode::<pb::TrashRequest>(req)?.space)?;
            let rows = client.trash(space).map_err(sdk)?;
            pb::TrashReply {
                rows: rows
                    .into_iter()
                    .map(|(collection, r)| pb::TrashedRow { collection, row: Some(convert::row(r)) })
                    .collect(),
            }
            .encode_to_vec()
        }
        Ok(Method::WipeKeepingLocal) => {
            decode::<pb::WipeKeepingLocalRequest>(req)?;
            client.wipe_keeping_local().map_err(sdk)?;
            pb::WipeKeepingLocalReply {}.encode_to_vec()
        }
        Ok(Method::HasKey) => {
            let space = convert::space(&decode::<pb::HasKeyRequest>(req)?.space)?;
            pb::HasKeyReply { has_key: client.has_key(space).map_err(sdk)? }.encode_to_vec()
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
                        // A discarded change only keeps its turn in the upload order: nothing to show.
                        out.extend(s.pending(space, limit)?.into_iter().filter(|c| !teisync::is_discarded(c)));
                    }
                    Ok(out)
                })
                .map_err(sdk)?;
            pb::PendingReply { changes: pending.iter().map(|c| convert::local_change(schema, c)).collect() }
                .encode_to_vec()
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
fn file_mode(mode: pb::FileMode) -> FileMode {
    match mode {
        pb::FileMode::Inline => FileMode::Inline,
        pb::FileMode::Direct => FileMode::Direct,
        pb::FileMode::Unspecified | pb::FileMode::Sealed => FileMode::Sealed,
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
                    Op::Add { coll, id, field, delta } => w.add(&coll, id, &field, delta)?,
                    Op::SetAdd { coll, id, field, elem } => w.set_add(&coll, id, &field, elem)?,
                    Op::SetRemove { coll, id, field, elem } => w.set_remove(&coll, id, &field, elem)?,
                    Op::Put { coll, id, field, key, value } => w.put(&coll, id, &field, &key, value)?,
                    Op::Del { coll, id, field, key } => w.del_key(&coll, id, &field, &key)?,
                    Op::Delete { coll, id } => w.delete(&coll, id)?,
                    Op::Restore { coll, id } => w.restore(&coll, id)?,
                    Op::KvPut { coll, key, value, expires_at } => w.kv_put(&coll, &key, value, expires_at)?,
                    Op::KvDel { coll, key } => w.kv_del(&coll, &key)?,
                    Op::Append { coll, items } => created.push(w.append(&coll, items)?),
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
        Kind::Record(r) => {
            let space = convert::space(&r.space)?;
            let coll = client
                .read(|s| Ok(s.schema().collection(&r.collection).map(|c| c.id)))
                .map_err(sdk)?
                .ok_or_else(|| pb::Error::new(ErrorKind::NotFound, format!("no collection {}", r.collection)))?;
            *RecordId::derived(space, coll, &r.key).as_bytes()
        }
    };
    Ok(id.to_vec())
}
