// SPDX-License-Identifier: Apache-2.0
//! Copy an explicitly reviewed Local selection to the open Account without an archive.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use scoplen_model::{
    FieldPath, Object, ObjectType,
    cbor::Value,
    portable::{Entry, SecretMode},
};
use serde::Serialize;
use specta::Type;
use uuid::Uuid;

use super::{Context, context, remap, revision, trust_fields, unsupported, wipe, wipe_fields};
use crate::{
    personal_inventory::{
        PersonalInventoryCategory, PersonalInventoryError as Error, selection, summary,
    },
    portable_archive::{ImportProblem, ImportTrustPreview},
    profiles::{AccountProfile, AccountProfiles, ProfileLease},
    store::{self, NewObject, Store},
};

/// A non-selectable row. Existing copies are never replaced by this flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum LocalSyncIssue {
    /// An identical receipt-owned copy exists.
    AlreadyCopied,
    /// Unsupported or organization-only data stays local.
    Unsupported,
    /// A required object is missing or cannot be copied.
    MissingDependency,
    /// The SSH trust record could not be validated.
    TrustReview,
    /// An existing receipt or preference prevents a safe copy.
    Conflict,
}

/// Display metadata only. Secret values, templates and key handles stay in Rust.
#[derive(Clone, Debug, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncItem {
    /// Source identity in the independent Local store.
    pub id: String,
    /// Display name, or the host pattern of an SSH trust record.
    pub name: Option<String>,
    /// Human-readable inventory category.
    pub category: PersonalInventoryCategory,
    /// A shared credential secret or secret Snippet default would be included.
    pub shared_secret: bool,
    /// Only the public description can move. Device setup is required.
    pub device_bound: bool,
    /// A transferable private key.
    pub software_key: bool,
    /// Additional rows that must be explicitly included.
    pub requires: Vec<String>,
    /// A reason this row cannot be copied.
    pub issue: Option<LocalSyncIssue>,
    /// A host-key decision requiring independent, explicit consent.
    pub trust: Option<ImportTrustPreview>,
}

/// Review returned for the current verified Personal Account only.
#[derive(Debug, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncReview {
    /// Single-use handle. Neither source data nor hashes leave Rust.
    pub token: String,
    /// The exact destination server.
    pub origin: String,
    /// The target account on that server.
    pub account_id: String,
    /// Live Local data, including rows that need attention.
    pub items: Vec<LocalSyncItem>,
}

struct Mapping {
    kind: i64,
    target: Uuid,
    existing: bool,
}

struct Ticket {
    token: String,
    created: Instant,
    target: Weak<Store>,
    revisions: (String, String),
    mapping: BTreeMap<Uuid, Mapping>,
    eligible: Eligible,
}

/// Process-local, generation-bound approval state. Does not retain decrypted object content.
#[derive(Default)]
pub struct LocalSyncReviews(Mutex<Option<Ticket>>);

impl LocalSyncReviews {
    /// Preview the Local source and its dependencies without queuing uploads.
    ///
    /// # Errors
    /// Rejects a stale or non-Account context and unreadable source or destination data.
    pub fn review(
        &self,
        profiles: &AccountProfiles,
        lease: &ProfileLease,
    ) -> Result<LocalSyncReview, Error> {
        let mut slot = self.0.lock().map_err(storage)?;
        *slot = None;
        profiles
            .with_local_sync_target(lease, |root, store, account| {
                let source = root.conn();
                let source = source.unchecked_transaction().map_err(storage)?;
                let destination = store.conn();
                let destination = destination.unchecked_transaction().map_err(storage)?;
                let (ctx, revisions) = validate(&source, root, &destination, account, lease)?;
                let mapping = mappings(&source, &destination, &ctx)?;
                let (items, eligible) = inspect(&source, &destination, account, &mapping)?;
                let token = scoplen_model::new_uuid_v7().map_err(|_| Error::Clock)?.to_string();
                *slot = Some(Ticket {
                    token: token.clone(),
                    created: Instant::now(),
                    target: Arc::downgrade(store),
                    revisions,
                    mapping,
                    eligible,
                });
                Ok(LocalSyncReview {
                    token,
                    origin: account.origin.clone(),
                    account_id: account.account_id.to_string(),
                    items,
                })
            })
            .map_err(|_| Error::NotConfigured)?
    }

    /// Copy the authorized rows and queue their initial writes in a single SQLCipher commit.
    /// Returns the local committed count only. The background owner confirms uploads later.
    ///
    /// # Errors
    /// Rejects stale reviews, missing dependencies, unapproved secrets or host keys, and storage errors.
    pub fn apply(
        &self,
        profiles: &AccountProfiles,
        lease: &ProfileLease,
        token: &str,
        ids: &[String],
        trust_ids: &[String],
        secret_ids: &[String],
    ) -> Result<u32, Error> {
        let ticket = self
            .0
            .lock()
            .map_err(storage)?
            .take_if(|ticket| ticket.token == token)
            .filter(|ticket| {
                ticket.created.elapsed() <= Duration::from_secs(300)
                    && ticket.target.ptr_eq(&Arc::downgrade(&lease.store))
            })
            .ok_or(Error::PreviewExpired)?;
        let selected: BTreeSet<_> = selection(ids)?.into_iter().collect();
        let trust: BTreeSet<_> = selection(trust_ids)?.into_iter().collect();
        let secrets: BTreeSet<_> = selection(secret_ids)?.into_iter().collect();
        if selected.is_empty() || !trust.is_subset(&selected) || !secrets.is_subset(&selected) {
            return Err(Error::Selection);
        }
        for id in &selected {
            let rule = ticket.eligible.get(id).ok_or(Error::Selection)?;
            if rule.requires.iter().any(|dependency| !selected.contains(dependency))
                || secrets.contains(id) != rule.sensitive
                || trust.contains(id)
                    != (ticket.mapping[id].kind == ObjectType::TRUST_RECORD.to_wire() as i64)
            {
                return Err(Error::Selection);
            }
        }
        let changes = profiles.with_local_sync_target(lease, |root, store, account| {
            // Reserve Local first. A second process cannot replace the selected profile or
            // alter the reviewed source between revalidation and the Account commit.
            let mut source = root.conn();
            let source = source.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
            let mut destination = store.conn();
            destination.pragma_update(None, "synchronous", "FULL").map_err(storage)?;
            let tx = destination.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
            let (ctx, revisions) = validate(&source, root, &tx, account, lease)?;
            if revisions != ticket.revisions {
                return Err(Error::PreviewExpired);
            }
            let vault = account.personal_vault_id;
            store::sync::prepare_personal_queue(&tx, vault).map_err(storage)?;
            let mut changes = Vec::with_capacity(selected.len());
            for id in selected {
                let mut object = read(&source, id)?;
                let projected = project(&object.0, &ticket.mapping, account, None)
                    .map_err(|_| Error::PreviewExpired)?;
                let mapping = &ticket.mapping[&id];
                let create = NewObject {
                    id: mapping.target,
                    object_type: object.0.object_type,
                    fields: projected.fields.into_iter().collect(),
                };
                // A new identity is mandatory. Never overwrite even on an id collision.
                object = Wiped(store::apply_create(&tx, account.device_id, create, Some(vault))
                    .map_err(|error| match error {
                        store::StoreError::VaultFull => Error::ResourceLimit,
                        _ => Error::Storage,
                    })?);
                store::sync::enqueue_personal_object(&tx, vault, mapping.target).map_err(storage)?;
                tx.execute(
                    "INSERT INTO portable_import_receipts(context,source_id,object_id,object_type)
                     VALUES(?1,?2,?3,?4)",
                    params![ctx.key, id.as_bytes().as_slice(), mapping.target.as_bytes().as_slice(), mapping.kind],
                ).map_err(storage)?;
                changes.push((object.0.object_type, mapping.target));
            }
            tx.commit().map_err(storage)?;
            Ok(changes)
        }).map_err(|_| Error::PreviewExpired)??;
        let count = changes.len() as u32;
        for change in store::grouped_changes_from_pairs(changes) {
            lease.store.notify(&change);
        }
        lease.store.personal_changed();
        Ok(count)
    }
}

fn storage(_: impl std::fmt::Display) -> Error {
    Error::Storage
}

fn validate(
    source: &Connection,
    root: &Store,
    destination: &Connection,
    account: &AccountProfile,
    lease: &ProfileLease,
) -> Result<(Context, (String, String)), Error> {
    let local = context(source, root.device_id()).map_err(|_| Error::NotConfigured)?;
    let target = context(destination, account.device_id).map_err(|_| Error::NotConfigured)?;
    let selected: bool = source
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM profile_selection s JOIN account_profiles a
         ON s.profile_id=a.profile_id WHERE s.singleton=1 AND s.generation=?1
         AND a.profile_id=?2 AND a.origin=?3 AND a.account_id=?4 AND a.vault_id=?5
         AND a.device_id=?6 AND a.ready=1)",
            params![
                lease.generation() as i64,
                account.id.as_bytes().as_slice(),
                account.origin,
                account.account_id.as_bytes().as_slice(),
                account.personal_vault_id.as_bytes().as_slice(),
                account.device_id.as_bytes().as_slice()
            ],
            |row| row.get(0),
        )
        .map_err(storage)?;
    let bound: bool = destination
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM account_profile_binding b JOIN personal_admission a
         ON b.singleton=a.singleton AND b.device_id=a.device_id
         WHERE b.profile_id=?1 AND b.origin=?2 AND b.device_id=?3)",
            params![
                account.id.as_bytes().as_slice(),
                account.origin,
                account.device_id.as_bytes().as_slice()
            ],
            |row| row.get(0),
        )
        .map_err(storage)?;
    if !selected
        || !bound
        || local.vault.is_some()
        || target.account != Some(account.account_id)
        || target.vault != Some(account.personal_vault_id)
    {
        return Err(Error::NotConfigured);
    }
    let revisions = (
        revision(source, &local).map_err(storage)?,
        revision(destination, &target).map_err(storage)?,
    );
    Ok((target, revisions))
}

struct Wiped(Object);

impl Drop for Wiped {
    fn drop(&mut self) {
        for field in self.0.fields.values_mut() {
            wipe(&mut field.value);
        }
    }
}

fn read(conn: &Connection, id: Uuid) -> Result<Wiped, Error> {
    let bytes = zeroize::Zeroizing::new(
        conn.query_row(
            "SELECT envelope FROM objects WHERE id=?1 AND deleted=0",
            params![id.as_bytes().as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .map_err(storage)?,
    );
    store::decode(id.as_bytes(), &bytes).map(Wiped).map_err(storage)
}

fn mappings(
    source: &Connection,
    destination: &Connection,
    ctx: &Context,
) -> Result<BTreeMap<Uuid, Mapping>, Error> {
    let mut map = BTreeMap::new();
    let mut query = source
        .prepare("SELECT id,type FROM objects WHERE vault IS NULL AND deleted=0")
        .map_err(storage)?;
    let mut rows = query.query([]).map_err(storage)?;
    let mut receipts = destination
        .prepare("SELECT object_id FROM portable_import_receipts WHERE context=?1 AND source_id=?2")
        .map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let bytes: Vec<u8> = row.get(0).map_err(storage)?;
        let id = Uuid::from_slice(&bytes).map_err(storage)?;
        let kind = row.get(1).map_err(storage)?;
        let receipt = receipts
            .query_row(params![ctx.key, bytes], |row| row.get::<_, Vec<u8>>(0))
            .optional()
            .map_err(storage)?;
        let target = match &receipt {
            Some(bytes) => Uuid::from_slice(bytes).map_err(storage)?,
            None => scoplen_model::new_uuid_v7().map_err(|_| Error::Clock)?,
        };
        map.insert(id, Mapping { kind, target, existing: receipt.is_some() });
        if map.len() > store::MAX_OBJECTS_PER_VAULT as usize {
            return Err(Error::ResourceLimit);
        }
    }
    Ok(map)
}

struct Projection {
    fields: BTreeMap<FieldPath, Value>,
    requires: BTreeSet<Uuid>,
    trust: Option<ImportTrustPreview>,
}

fn project(
    object: &Object,
    mapping: &BTreeMap<Uuid, Mapping>,
    account: &AccountProfile,
    existing: Option<&Object>,
) -> Result<Projection, LocalSyncIssue> {
    let kind = object.object_type;
    let entry = Entry::from_object(object, SecretMode::Included)
        .ok()
        .flatten()
        .ok_or(LocalSyncIssue::Unsupported)?;
    if unsupported(kind, entry.fields()) {
        return Err(LocalSyncIssue::Unsupported);
    }
    let mut fields = entry.fields().clone();
    let mut requires = BTreeSet::new();
    // Use the same typed paths as portable import, including group defaults and jump lists.
    remap(kind, &mut fields, |bytes, expected| {
        let id = Uuid::from_slice(bytes).map_err(|_| ImportProblem::MissingReference)?;
        let target = mapping
            .get(&id)
            .filter(|row| row.kind == expected.to_wire() as i64)
            .ok_or(ImportProblem::MissingReference)?;
        requires.insert(id);
        Ok(target.target)
    })
    .map_err(|_| LocalSyncIssue::MissingDependency)?;
    let trust = if kind == ObjectType::TRUST_RECORD {
        Some(
            trust_fields(&mut fields, existing, account.device_id, Some(account.account_id))
                .map_err(|_| LocalSyncIssue::TrustReview)?,
        )
    } else {
        None
    };
    Ok(Projection { fields, requires, trust })
}

struct SelectionRule {
    requires: Vec<Uuid>,
    sensitive: bool,
}

type Eligible = BTreeMap<Uuid, SelectionRule>;

fn inspect(
    source: &Connection,
    destination: &Connection,
    account: &AccountProfile,
    mapping: &BTreeMap<Uuid, Mapping>,
) -> Result<(Vec<LocalSyncItem>, Eligible), Error> {
    let mut items = BTreeMap::new();
    let mut dependencies = Eligible::new();
    let mut preferences = BTreeMap::new();
    let mut target_keys = BTreeSet::new();
    for preference in store::list_objects(destination, ObjectType::PREFERENCE).map_err(storage)? {
        if store::sync::object_vault(destination, preference.id).map_err(storage)?
            == Some(account.personal_vault_id)
        {
            target_keys.insert(preference.required_text(1).map_err(storage)?.to_owned());
        }
    }
    for (&id, mapping_row) in mapping {
        let original = read(source, id)?;
        let object = &original.0;
        let kind = object.object_type;
        if kind.to_wire() as i64 != mapping_row.kind || object.id != id {
            return Err(Error::Storage);
        }
        let display = summary(object, false, false);
        let shared_secret = display.shared_secret
            || (kind == ObjectType::SNIPPET
                && Entry::from_object(object, SecretMode::Omitted)
                    .ok()
                    .flatten()
                    .is_some_and(|entry| !entry.omitted_secrets().is_empty()));
        let mut row = LocalSyncItem {
            id: display.id,
            name: display.name,
            category: display.category,
            shared_secret,
            device_bound: kind == ObjectType::CREDENTIAL && object.required_uint(3).ok() == Some(2),
            software_key: kind == ObjectType::CREDENTIAL
                && shared_secret
                && object.required_uint(2).ok() == Some(2),
            requires: Vec::new(),
            issue: None,
            trust: None,
        };
        if kind == ObjectType::TRUST_RECORD {
            row.name = object.required_text(2).ok().map(str::to_owned);
        }
        let existing = if mapping_row.existing {
            let valid: bool = destination.query_row(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE id=?1 AND type=?2 AND vault=?3 AND deleted=0)",
                params![mapping_row.target.as_bytes().as_slice(),mapping_row.kind, account.personal_vault_id.as_bytes().as_slice()],
                |row| row.get(0),
            ).map_err(storage)?;
            valid.then(|| read(destination, mapping_row.target)).transpose()?
        } else {
            None
        };
        match project(object, mapping, account, existing.as_ref().map(|o| &o.0)) {
            Err(problem) => row.issue = Some(problem),
            Ok(mut projected) => {
                row.trust = projected.trust;
                if mapping_row.existing {
                    row.issue = Some(
                        if existing.as_ref().is_some_and(|target| {
                            let mut current = super::live_fields(&target.0);
                            let same = current == projected.fields;
                            wipe_fields(&mut current);
                            same
                        }) {
                            LocalSyncIssue::AlreadyCopied
                        } else {
                            LocalSyncIssue::Conflict
                        },
                    );
                } else if kind == ObjectType::PREFERENCE {
                    let key = object.required_text(1).map_err(storage)?.to_owned();
                    if target_keys.contains(&key) {
                        row.issue = Some(LocalSyncIssue::Conflict);
                    }
                    preferences.entry(key).or_insert_with(Vec::new).push(id);
                }
                dependencies.insert(
                    id,
                    SelectionRule {
                        requires: projected.requires.into_iter().collect(),
                        sensitive: row.shared_secret || row.software_key,
                    },
                );
                wipe_fields(&mut projected.fields);
            }
        }
        items.insert(id, row);
    }
    for ids in preferences.into_values().filter(|ids| ids.len() > 1) {
        for id in ids {
            items.get_mut(&id).ok_or(Error::Storage)?.issue = Some(LocalSyncIssue::Conflict);
        }
    }
    // Propagate only blocked rows. Cycles between a host and its default login are normal.
    let mut dependents: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
    for (&id, rule) in &dependencies {
        if items[&id].trust.is_some()
            && items[&id].name.is_none()
            && let [host] = rule.requires.as_slice()
        {
            let name = items[host].name.clone();
            items.get_mut(&id).ok_or(Error::Storage)?.name = name;
        }
        for &reference in &rule.requires {
            dependents.entry(reference).or_default().push(id);
        }
    }
    let mut blocked: Vec<_> = items
        .iter()
        .filter_map(|(&id, row)| {
            (row.issue.is_some() && row.issue != Some(LocalSyncIssue::AlreadyCopied)).then_some(id)
        })
        .collect();
    while let Some(id) = blocked.pop() {
        for dependent in dependents.remove(&id).unwrap_or_default() {
            let row = items.get_mut(&dependent).ok_or(Error::Storage)?;
            if row.issue.is_none() || row.issue == Some(LocalSyncIssue::AlreadyCopied) {
                row.issue = Some(LocalSyncIssue::MissingDependency);
                blocked.push(dependent);
            }
        }
    }
    dependencies.retain(|id, rule| {
        rule.requires.retain(|reference| !mapping[reference].existing);
        items[id].issue.is_none()
    });
    for (id, rule) in &dependencies {
        items.get_mut(id).ok_or(Error::Storage)?.requires =
            rule.requires.iter().map(Uuid::to_string).collect();
    }
    Ok((items.into_values().collect(), dependencies))
}
