//! Recovery contacts (design §7.4), kept and relayed by the server.
//!
//! - An account keeps one [`ContactSet`] (its root key split among contacts, signed by its pinned identity): the
//!   server checks the signature and that every contact is a registered account, and can open no share. It is a
//!   recovery row (method [`CONTACTS_METHOD`]), so re-pinning the account deletes it.
//! - A new device of the account, signed in but holding no key, asks one contact at a time for its share, through
//!   the steps of a device link ([`crate::link`]): its box key and a commitment, the contact's nonce, the reveal,
//!   the contact's signed answer. Only the account (the owner) opens and reveals an ask, and only the contact asked
//!   challenges and answers it; either may end it. The server checks the reveal against the commitment and the
//!   answer's signature against the contact's pinned identity, each step is written once, an ask lapses after
//!   [`ASK_TTL_MS`], an account has at most [`MAX_OPEN_ASKS`] open, and the ask, each answer and each end go to the
//!   audit log.

use teisync_crypto::contacts::{ContactSet, MAX_CONTACTS, ShareAnswer};
use teisync_crypto::delivery::AccountCard;
use teisync_crypto::keys::SignPublic;
use teisync_crypto::link::{commitment, transcript_of};
use teisync_foundation::{AccountId, ErrorKind, TenantId};
use teisync_storage::{AuditEntry, ContactAsk, DeviceLink, LinkStep, SyncStore};

use crate::link::link_key;
use crate::{CoreError, Server};

/// The recovery method a contact set is kept under.
pub const CONTACTS_METHOD: &str = "contacts";
/// How long an ask lives (10 minutes: the owner calls each contact).
pub const ASK_TTL_MS: i64 = 10 * 60 * 1000;
/// The most asks an account has open at once (one per contact).
pub const MAX_OPEN_ASKS: u32 = MAX_CONTACTS as u32;
/// The largest contact set: a hybrid wrap of a share per contact, and a signature.
pub const MAX_CONTACT_SET_BYTES: usize = 16 * 1024;
/// The largest answer: a share sealed with the hybrid KEM (about 1.4 KB), and a signature.
pub const MAX_ASK_ANSWER_BYTES: usize = 2048;

fn refused(kind: ErrorKind, why: &str) -> CoreError {
    CoreError::Refused(kind, why.to_owned())
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Which side of an ask a caller is on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AskSide {
    /// The account getting its key back.
    Owner,
    /// The contact asked.
    Contact,
}

impl<S: SyncStore> Server<S> {
    fn ask_now(&self) -> i64 {
        i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX)
    }

    async fn audit_contacts(
        &self,
        tenant: TenantId,
        account: AccountId,
        action: &str,
        detail: serde_json::Value,
    ) -> Result<(), CoreError> {
        let entry = AuditEntry {
            at_ms: self.ask_now(),
            tenant: Some(tenant),
            action: action.to_owned(),
            target: account.to_string(),
            request_id: None,
            detail: detail.to_string(),
        };
        self.store.audit_append(entry).await?;
        Ok(())
    }

    /// Keeps `account`'s recovery contacts: a [`ContactSet`] signed by its pinned identity, every contact a
    /// registered account. Replaces the one it had.
    pub async fn set_recovery_contacts(
        &self,
        tenant: TenantId,
        account: AccountId,
        set: &[u8],
    ) -> Result<(), CoreError> {
        if set.len() > MAX_CONTACT_SET_BYTES {
            return Err(refused(ErrorKind::TooLarge, "a contact set is at most 16 KiB"));
        }
        let parsed = ContactSet::from_bytes(set)
            .map_err(|_| refused(ErrorKind::Invalid, "contacts: the signature doesn't verify"))?;
        for c in parsed.contacts() {
            if self.store.account_by_identity(tenant, c.0).await?.is_none_or(|a| a == account) {
                return Err(refused(ErrorKind::Invalid, "every contact must be another registered account"));
            }
        }
        let owner = parsed.owner().0;
        if !self.store.recovery_set(tenant, account, owner, CONTACTS_METHOD, set.to_vec()).await? {
            return Err(refused(ErrorKind::Forbidden, "the contacts must be signed by the account's identity"));
        }
        let detail = serde_json::json!({ "method": CONTACTS_METHOD, "contacts": parsed.contacts().len() });
        self.audit_contacts(tenant, account, "recovery.set", detail).await
    }

    /// `account`'s recovery contacts, as kept.
    pub async fn recovery_contacts(&self, tenant: TenantId, account: AccountId) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.store.recovery(tenant, account, CONTACTS_METHOD).await?)
    }

    /// Forgets `account`'s recovery contacts; `false` when it had none.
    pub async fn delete_recovery_contacts(&self, tenant: TenantId, account: AccountId) -> Result<bool, CoreError> {
        let gone = self.store.recovery_delete(tenant, account, CONTACTS_METHOD).await?;
        if gone {
            let detail = serde_json::json!({ "method": CONTACTS_METHOD });
            self.audit_contacts(tenant, account, "recovery.delete", detail).await?;
        }
        Ok(gone)
    }

    /// Opens an ask from a new device of `owner` to the contact whose identity is `contact`: the ask's id, the
    /// device's box public key, the ML-KEM-768 key beside it (`None` from a device made before #129, which gets a
    /// classic answer) and its commitment.
    #[allow(clippy::too_many_arguments)] // one per field of the ask
    pub async fn ask_open(
        &self,
        tenant: TenantId,
        owner: AccountId,
        contact: [u8; 32],
        id: [u8; 16],
        public: [u8; 32],
        pq: Option<Vec<u8>>,
        commit: [u8; 32],
    ) -> Result<ContactAsk, CoreError> {
        link_key(public, pq.as_deref())?;
        let set = self
            .recovery_contacts(tenant, owner)
            .await?
            .ok_or_else(|| refused(ErrorKind::NotFound, "the account keeps no recovery contacts"))?;
        let set =
            ContactSet::from_bytes(&set).map_err(|_| refused(ErrorKind::Internal, "the stored contacts don't read"))?;
        if !set.contacts().contains(&SignPublic(contact)) {
            return Err(refused(ErrorKind::Invalid, "not one of the account's recovery contacts"));
        }
        let contact = self
            .store
            .account_by_identity(tenant, contact)
            .await?
            .ok_or_else(|| refused(ErrorKind::NotFound, "that contact has no account here any more"))?;
        let now = self.ask_now();
        let link = DeviceLink {
            id,
            public,
            pq,
            commitment: commit,
            created_ms: now,
            expires_ms: now.saturating_add(ASK_TTL_MS),
            challenge: None,
            reveal: None,
            answer: None,
        };
        let ask = ContactAsk { owner, contact, link };
        if !self.store.ask_create(tenant, ask.clone(), MAX_OPEN_ASKS, now).await? {
            let why = format!("an account has at most {MAX_OPEN_ASKS} asks open, each with its own id");
            return Err(CoreError::Refused(ErrorKind::Quota, why));
        }
        let detail = serde_json::json!({ "ask": hex(&id), "contact": contact.to_string() });
        self.audit_contacts(tenant, owner, "recovery.contacts.ask", detail).await?;
        Ok(ask)
    }

    /// The open asks `account` is the owner or the contact of, oldest first.
    pub async fn asks(&self, tenant: TenantId, account: AccountId) -> Result<Vec<ContactAsk>, CoreError> {
        Ok(self.store.asks(tenant, account, self.ask_now()).await?)
    }

    /// One open ask, and which side of it `account` is on (refused when neither).
    pub async fn ask(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
    ) -> Result<(ContactAsk, AskSide), CoreError> {
        let none = || refused(ErrorKind::NotFound, "no such ask (it may have lapsed)");
        let ask = self.store.ask(tenant, id, self.ask_now()).await?.ok_or_else(none)?;
        let side = if ask.owner == account {
            AskSide::Owner
        } else if ask.contact == account {
            AskSide::Contact
        } else {
            return Err(none());
        };
        Ok((ask, side))
    }

    async fn ask_on(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
        side: AskSide,
    ) -> Result<ContactAsk, CoreError> {
        let (ask, on) = self.ask(tenant, account, id).await?;
        if on != side {
            return Err(refused(ErrorKind::Forbidden, "the other side of the ask takes that step"));
        }
        Ok(ask)
    }

    async fn ask_step(&self, tenant: TenantId, id: [u8; 16], step: LinkStep, value: Vec<u8>) -> Result<(), CoreError> {
        if self.store.ask_step(tenant, id, step, value, self.ask_now()).await? {
            Ok(())
        } else {
            Err(refused(ErrorKind::Conflict, "that step was taken already, or out of order"))
        }
    }

    /// The contact's nonce. Only the first one counts.
    pub async fn ask_challenge(
        &self,
        tenant: TenantId,
        contact: AccountId,
        id: [u8; 16],
        nonce: [u8; 32],
    ) -> Result<(), CoreError> {
        self.ask_on(tenant, contact, id, AskSide::Contact).await?;
        self.ask_step(tenant, id, LinkStep::Challenge, nonce.to_vec()).await
    }

    /// The owner's nonce, which must match its commitment; a wrong one ends the ask.
    pub async fn ask_reveal(
        &self,
        tenant: TenantId,
        owner: AccountId,
        id: [u8; 16],
        nonce: [u8; 32],
    ) -> Result<(), CoreError> {
        let ask = self.ask_on(tenant, owner, id, AskSide::Owner).await?;
        if commitment(&id, &link_key(ask.link.public, ask.link.pq.as_deref())?, &nonce) != ask.link.commitment {
            self.store.ask_delete(tenant, id).await?;
            let detail = serde_json::json!({ "ask": hex(&id) });
            self.audit_contacts(tenant, owner, "recovery.contacts.cancel", detail).await?;
            return Err(refused(ErrorKind::Invalid, "the nonce doesn't match the commitment"));
        }
        self.ask_step(tenant, id, LinkStep::Reveal, nonce.to_vec()).await
    }

    /// The contact's answer: signed by its pinned identity, for this ask's transcript.
    pub async fn ask_answer(
        &self,
        tenant: TenantId,
        contact: AccountId,
        id: [u8; 16],
        answer: &[u8],
    ) -> Result<(), CoreError> {
        if answer.len() > MAX_ASK_ANSWER_BYTES {
            return Err(refused(ErrorKind::TooLarge, "an answer is at most 2048 bytes"));
        }
        let ask = self.ask_on(tenant, contact, id, AskSide::Contact).await?;
        let (Some(challenge), Some(reveal)) = (ask.link.challenge, ask.link.reveal) else {
            return Err(refused(ErrorKind::Conflict, "the asking device hasn't revealed its nonce yet"));
        };
        let card = self
            .store
            .account_card(tenant, contact)
            .await?
            .ok_or_else(|| refused(ErrorKind::NotFound, "the contact has no keys"))?;
        let identity = AccountCard::from_bytes(&card)
            .map_err(|_| refused(ErrorKind::Internal, "the contact's stored card doesn't read"))?
            .identity()
            .0;
        let parsed = ShareAnswer::from_bytes(answer).map_err(|_| refused(ErrorKind::Invalid, "a malformed answer"))?;
        let key = link_key(ask.link.public, ask.link.pq.as_deref())?;
        let t = transcript_of(&id, &key, &reveal, &challenge);
        if parsed.contact().0 != identity || parsed.verify(&t).is_err() {
            return Err(refused(ErrorKind::Forbidden, "the answer must be signed by the contact, for this ask"));
        }
        if key.pq.is_some() != parsed.is_hybrid() {
            return Err(refused(ErrorKind::Invalid, "a device that sent an ML-KEM key takes only a hybrid answer"));
        }
        self.ask_step(tenant, id, LinkStep::Answer, answer.to_vec()).await?;
        let detail = serde_json::json!({ "ask": hex(&id), "owner": ask.owner.to_string() });
        self.audit_contacts(tenant, contact, "recovery.contacts.answer", detail).await
    }

    /// Ends an ask (the owner took its answer or gave up, or the contact turned it down).
    pub async fn ask_cancel(&self, tenant: TenantId, account: AccountId, id: [u8; 16]) -> Result<(), CoreError> {
        let (ask, _) = self.ask(tenant, account, id).await?;
        self.store.ask_delete(tenant, id).await?;
        let detail = serde_json::json!({ "ask": hex(&id), "owner": ask.owner.to_string() });
        self.audit_contacts(tenant, account, "recovery.contacts.cancel", detail).await
    }
}
