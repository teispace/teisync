//! `teisync-server repair-members [--dry-run] [config.toml]`: re-maps memberships the admin API added by subject
//! for a `subject_is_account` issuer before it named accounts the way tokens do.
//!
//! Until then the admin API derived an account id from the issuer and subject (`AccountId::derived`) even when the
//! issuer's subjects are account ids, so such a member pointed at an account nobody signs in as. The derivation is
//! a one-way hash, so a wrong id is recognised by deriving it forward from every account the server knows, in the
//! forms a backend writes an id in, and comparing:
//!
//! - the known accounts are those with a pinned identity and those that are members of any space (a personal space
//!   created at sign-in makes every account that signed in known);
//! - a membership is suspect when its account has no identity; it is re-mapped only when its id is the derivation
//!   of exactly one known account's id, so nothing is guessed;
//! - the right account gets the wrong one's role and state, unless it already has a membership of that space (that
//!   one is kept); the wrong one is removed. Both go in one write, with `member.changed` events and an audit entry.
//!   A space that counts toward the wrong id for account limits (a migration gave it its only active admin) counts
//!   toward the right account from then on, with what it holds.
//!
//! Removed memberships are left alone, so a second run changes nothing. Suspects that match no known account are
//! reported, not touched: most are accounts that never registered a device key; one that is wrong can be fixed by
//! setting the member again by subject. Devices of a re-mapped account see the space at their next connection
//! (with a shared bus, open connections are told at once).
//!
//! It writes one JSON line per membership it re-maps (or would, with `--dry-run`) and a summary line.

use std::collections::{HashMap, HashSet};

use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{AccountId, SpaceId, TenantId};
use teisync_server_core::Actor;
use teisync_storage::{Member, MemberState, StoreError, SyncStore};

use crate::admin::Admin;

/// Rows read per page.
const PAGE: u32 = 1000;

/// What a run found and did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Report {
    /// Spaces read.
    pub spaces: u64,
    /// Active and invited memberships read.
    pub members: u64,
    /// Those whose account has no identity.
    pub suspect: u64,
    /// Those re-mapped (or that would be, in a dry run).
    pub remapped: u64,
    /// Suspects that match no known account (left alone).
    pub unmatched: u64,
}

/// The forms a backend may have written an account id in as a subject.
fn subject_forms(a: AccountId) -> [String; 4] {
    let hyphenated = a.to_string();
    let simple = hyphenated.replace('-', "");
    [hyphenated.to_uppercase(), simple.to_uppercase(), simple, hyphenated]
}

/// One page of a tenant's spaces at a time; `f` is called with each space's active and invited members.
async fn each_space<S: SyncStore>(
    store: &S,
    tenant: TenantId,
    mut f: impl FnMut(SpaceId, Vec<Member>),
) -> Result<(), StoreError> {
    let mut after = None;
    loop {
        let spaces = store.spaces_page(tenant, after, PAGE).await?;
        for s in &spaces {
            let mut members = Vec::new();
            let mut from = None;
            loop {
                let page = store.members_page(tenant, s.id, from, PAGE).await?;
                from = page.last().map(|m| m.account);
                let full = page.len() == PAGE as usize;
                members.extend(page.into_iter().filter(|m| m.state != MemberState::Removed));
                if !full {
                    break;
                }
            }
            f(s.id, members);
        }
        match spaces.last() {
            Some(s) if spaces.len() == PAGE as usize => after = Some(s.id),
            _ => return Ok(()),
        }
    }
}

impl<S: SyncStore, A: Authenticator, B: Bus> Admin<S, A, B> {
    /// Repairs every tenant in `tenants` whose issuer has `subject_is_account`; see the module docs. `out` gets one
    /// JSON line per re-mapped membership.
    pub(crate) async fn repair_members(
        &self,
        tenants: &[TenantId],
        dry_run: bool,
        out: &mut impl std::io::Write,
    ) -> Result<Report, Box<dyn std::error::Error + Send + Sync>> {
        let mut report = Report::default();
        for &tenant in tenants {
            let Some(issuer) = self.issuers.get(&tenant).and_then(|l| l.iter().find(|i| i.subject_is_account)) else {
                continue;
            };
            let mut identities = HashSet::new();
            let mut after = None;
            loop {
                let page = self.store.identities_page(tenant, after, PAGE).await?;
                after = page.last().copied();
                let full = page.len() == PAGE as usize;
                identities.extend(page);
                if !full {
                    break;
                }
            }
            // Every known account's wrong id, derived forward; ids two accounts derive to are dropped.
            let mut known = identities.clone();
            let mut memberships = Vec::new();
            each_space(&*self.store, tenant, |space, members| {
                report.spaces += 1;
                known.extend(members.iter().map(|m| m.account));
                memberships.extend(members.into_iter().map(|m| (space, m)));
            })
            .await?;
            let mut wrong: HashMap<AccountId, Option<AccountId>> = HashMap::new();
            for &a in &known {
                for form in subject_forms(a) {
                    let id = teisync_auth::account_id(tenant, &issuer.name, &form);
                    wrong.entry(id).and_modify(|e| *e = e.filter(|b| *b == a)).or_insert(Some(a));
                }
            }
            report.members += memberships.len() as u64;
            for (space, m) in memberships {
                if identities.contains(&m.account) {
                    continue;
                }
                report.suspect += 1;
                let Some(&Some(right)) = wrong.get(&m.account) else {
                    report.unmatched += 1;
                    continue;
                };
                // Read again: an earlier fix in this run, or a write since the scan, may have changed it.
                let Some(now) = self.store.own_membership(tenant, space, m.account).await? else { continue };
                if now.state == MemberState::Removed {
                    continue;
                }
                let kept = self.store.own_membership(tenant, space, right).await?;
                let billed = self.store.space(tenant, space).await?.is_some_and(|i| i.account == Some(m.account));
                let mut changes = vec![Member { state: MemberState::Removed, ..now }];
                if kept.is_none() {
                    changes.push(Member { account: right, ..now });
                }
                let line = serde_json::json!({
                    "tenant": tenant.to_string(),
                    "space": space.to_string(),
                    "from": m.account.to_string(),
                    "to": right.to_string(),
                    "role": now.role,
                    "state": crate::admin::state_name(now.state),
                    "kept": kept.map(|k| crate::admin::member_json(&k)),
                    "account_moved": billed,
                    "applied": !dry_run,
                });
                writeln!(out, "{line}")?;
                if !dry_run {
                    self.write_members(tenant, space, &changes, Actor::admin()).await?;
                    if billed {
                        self.store.set_space_account(tenant, space, Some(right)).await?;
                    }
                    let detail = serde_json::json!({
                        "from": m.account.to_string(),
                        "to": right.to_string(),
                        "account_moved": billed,
                    });
                    self.audit(None, Some(tenant), "members.repair", space, detail).await;
                }
                report.remapped += 1;
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects_are_tried_in_every_form_a_backend_writes() {
        let a = AccountId::from_bytes([0xab; 16]);
        assert_eq!(
            subject_forms(a),
            [
                "ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB",
                "ABABABABABABABABABABABABABABABAB",
                "abababababababababababababababab",
                "abababab-abab-abab-abab-abababababab",
            ]
        );
    }
}
