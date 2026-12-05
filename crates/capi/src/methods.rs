//! The unary methods: decode the request, run it on the client, encode the reply. Safe Rust.
//!
//! [`call_local`] runs the methods that only touch the database, on the engine's blocking pool; [`call_remote`]
//! runs the ones that wait on the server (files, private spaces), on the runtime. [`remote`] says which is which.

use prost::Message;
use teisync::{AccountId, Client, FileMode, RecordId, SpaceId, TenantId, keys};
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
            | Method::AccountCard
            | Method::CreatePrivateSpace
            | Method::StartPrivateSpace
            | Method::AddMember
            | Method::RemoveMember
    };
}

/// The method behind `method` if it waits on the server, else `None`.
pub(crate) fn remote(method: u32) -> Option<Method> {
    match Method::try_from(method as i32) {
        Ok(m @ (remote_methods!())) => Some(m),
        _ => None,
    }
}

/// Runs a method that waits on the server.
pub(crate) async fn call_remote(client: &Client, method: Method, req: &[u8]) -> Result<Vec<u8>, Fail> {
    Ok(match method {
        Method::Fetch => {
            let value = convert::value(decode::<pb::FetchRequest>(req)?.value)?;
            pb::FetchReply { data: client.fetch(&value).await.map_err(sdk)? }.encode_to_vec()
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
        m => return Err(pb::Error::new(ErrorKind::Internal, format!("{m:?} is not a remote method"))),
    })
}

/// Runs a method that only touches the database (it may block on its lock).
#[allow(clippy::too_many_lines)] // a dispatch table: one short arm per method
pub(crate) fn call_local(client: &Client, method: u32, req: &[u8]) -> Result<Vec<u8>, Fail> {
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
            let mode = match r.mode() {
                pb::FileMode::Inline => FileMode::Inline,
                pb::FileMode::Direct => FileMode::Direct,
                pb::FileMode::Unspecified | pb::FileMode::Sealed => FileMode::Sealed,
            };
            let value = client.attach(convert::space(&r.space)?, &r.data, mode, &r.media_type, r.name).map_err(sdk)?;
            pb::AttachReply { value: Some(value.into()) }.encode_to_vec()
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
        Ok(Method::HasKey) => {
            let space = convert::space(&decode::<pb::HasKeyRequest>(req)?.space)?;
            pb::HasKeyReply { has_key: client.has_key(space).map_err(sdk)? }.encode_to_vec()
        }
        Ok(Method::DeriveId) => pb::DeriveIdReply { id: derive_id(client, decode(req)?)? }.encode_to_vec(),
        Ok(m @ (Method::Open | Method::Close)) => {
            return Err(invalid(format!("{m:?} goes through tsync_v1_open and tsync_v1_close")));
        }
        Ok(Method::Status | Method::Changes) => return Err(invalid("a stream method needs tsync_v1_stream_open")),
        Ok(m @ (remote_methods!())) => {
            return Err(pb::Error::new(ErrorKind::Internal, format!("{m:?} is a remote method")));
        }
        Ok(Method::Unspecified) | Err(_) => {
            return Err(pb::Error::new(ErrorKind::Unsupported, format!("unknown method {method}")));
        }
    })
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
        change_id: change.map(|c| c.as_bytes().to_vec()).unwrap_or_default(),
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
