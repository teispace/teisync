//! Linking a new device from a trusted one (design §7.4), relayed by the server. Every step comes from a session of
//! the account; the server checks what it can without a key: the reveal against the commitment, and the answer's
//! signature against the account's pinned identity. Each step is written once, a link lapses after
//! [`LINK_TTL_MS`], an account has at most [`MAX_OPEN_LINKS`] open, and the request, the answer and a cancel go to
//! the audit log.

use teisync_crypto::delivery::AccountCard;
use teisync_crypto::keys::BoxPublic;
use teisync_crypto::link::{LinkAnswer, commitment, transcript_of};
use teisync_foundation::{AccountId, ErrorKind, TenantId};
use teisync_storage::{AuditEntry, DeviceLink, LinkStep, SyncStore};

use crate::{CoreError, Server};

/// How long a link request lives (5 minutes).
pub const LINK_TTL_MS: i64 = 5 * 60 * 1000;
/// The most link requests an account has open at once.
pub const MAX_OPEN_LINKS: u32 = 3;
/// The largest answer: a sealed root key and a signature.
pub const MAX_LINK_ANSWER_BYTES: usize = 512;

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

impl<S: SyncStore> Server<S> {
    fn now(&self) -> i64 {
        i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX)
    }

    async fn audit_link(
        &self,
        tenant: TenantId,
        account: AccountId,
        action: &str,
        id: &[u8; 16],
    ) -> Result<(), CoreError> {
        let entry = AuditEntry {
            at_ms: self.now(),
            tenant: Some(tenant),
            action: action.to_owned(),
            target: account.to_string(),
            request_id: None,
            detail: serde_json::json!({ "link": hex(id) }).to_string(),
        };
        self.store.audit_append(entry).await?;
        Ok(())
    }

    /// Opens a link request from a new device of `account`: its id, box public key and commitment.
    pub async fn link_open(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
        public: [u8; 32],
        commit: [u8; 32],
    ) -> Result<DeviceLink, CoreError> {
        if self.store.account_card(tenant, account).await?.is_none() {
            return Err(refused(ErrorKind::NotFound, "the account has no device to link from"));
        }
        let now = self.now();
        let link = DeviceLink {
            id,
            public,
            commitment: commit,
            created_ms: now,
            expires_ms: now.saturating_add(LINK_TTL_MS),
            challenge: None,
            reveal: None,
            answer: None,
        };
        if !self.store.link_create(tenant, account, link.clone(), MAX_OPEN_LINKS, now).await? {
            let why = format!("an account has at most {MAX_OPEN_LINKS} link requests open");
            return Err(CoreError::Refused(ErrorKind::Quota, why));
        }
        self.audit_link(tenant, account, "device.link.request", &id).await?;
        Ok(link)
    }

    /// `account`'s open link requests, oldest first.
    pub async fn links(&self, tenant: TenantId, account: AccountId) -> Result<Vec<DeviceLink>, CoreError> {
        Ok(self.store.links(tenant, account, self.now()).await?)
    }

    /// One open link request.
    pub async fn link(&self, tenant: TenantId, account: AccountId, id: [u8; 16]) -> Result<DeviceLink, CoreError> {
        self.store
            .link(tenant, account, id, self.now())
            .await?
            .ok_or_else(|| refused(ErrorKind::NotFound, "no such link request (it may have lapsed)"))
    }

    async fn step(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
        step: LinkStep,
        value: Vec<u8>,
    ) -> Result<(), CoreError> {
        if self.store.link_step(tenant, account, id, step, value, self.now()).await? {
            Ok(())
        } else {
            Err(refused(ErrorKind::Conflict, "that step was taken already, or out of order"))
        }
    }

    /// A trusted device's nonce. Only the first one counts.
    pub async fn link_challenge(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
        nonce: [u8; 32],
    ) -> Result<(), CoreError> {
        self.link(tenant, account, id).await?;
        self.step(tenant, account, id, LinkStep::Challenge, nonce.to_vec()).await
    }

    /// The new device's nonce, which must match its commitment; a wrong one ends the request.
    pub async fn link_reveal(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
        nonce: [u8; 32],
    ) -> Result<(), CoreError> {
        let link = self.link(tenant, account, id).await?;
        if commitment(&id, &BoxPublic(link.public), &nonce) != link.commitment {
            self.store.link_delete(tenant, account, id).await?;
            self.audit_link(tenant, account, "device.link.cancel", &id).await?;
            return Err(refused(ErrorKind::Invalid, "the nonce doesn't match the commitment"));
        }
        self.step(tenant, account, id, LinkStep::Reveal, nonce.to_vec()).await
    }

    /// The trusted device's answer: signed by the account's identity, for this request's transcript.
    pub async fn link_answer(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
        answer: &[u8],
    ) -> Result<(), CoreError> {
        if answer.len() > MAX_LINK_ANSWER_BYTES {
            return Err(refused(ErrorKind::TooLarge, "a link answer is at most 512 bytes"));
        }
        let link = self.link(tenant, account, id).await?;
        let (Some(challenge), Some(reveal)) = (link.challenge, link.reveal) else {
            return Err(refused(ErrorKind::Conflict, "the new device hasn't revealed its nonce yet"));
        };
        let card = self
            .store
            .account_card(tenant, account)
            .await?
            .ok_or_else(|| refused(ErrorKind::NotFound, "the account has no device to link from"))?;
        let identity = AccountCard::from_bytes(&card)
            .map_err(|_| refused(ErrorKind::Internal, "the account's stored card doesn't read"))?
            .identity();
        let parsed = LinkAnswer::from_bytes(answer).map_err(|_| refused(ErrorKind::Invalid, "a malformed answer"))?;
        let t = transcript_of(&id, &BoxPublic(link.public), &reveal, &challenge);
        if parsed.identity() != identity || parsed.verify(&t).is_err() {
            return Err(refused(ErrorKind::Forbidden, "the answer must be signed by the account, for this request"));
        }
        self.step(tenant, account, id, LinkStep::Answer, answer.to_vec()).await?;
        self.audit_link(tenant, account, "device.link.approve", &id).await
    }

    /// Ends a link request (the new device took its answer, or a device of the account turned it down).
    pub async fn link_cancel(&self, tenant: TenantId, account: AccountId, id: [u8; 16]) -> Result<(), CoreError> {
        if !self.store.link_delete(tenant, account, id).await? {
            return Err(refused(ErrorKind::NotFound, "no such link request"));
        }
        self.audit_link(tenant, account, "device.link.cancel", &id).await
    }
}
