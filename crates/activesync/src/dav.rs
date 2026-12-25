/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Calendars, contacts, tasks and notes through the DAV bridge: their
//! folders in FolderSync, and Sync, GetItemEstimate and Ping for them
//! (docs/activesync.md, "the DAV bridge").
//!
//! Each cloud collection the account can write becomes a folder: a
//! calendar holding events a calendar folder, one holding to-dos a task
//! folder (a Nextcloud calendar holding both is both), one holding
//! journals a notes folder, an address book a contacts folder. The first of
//! each kind, in the order the cloud lists them, is the default one the
//! device shows (Hearth lists its defaults first). When no calendar holds
//! to-dos or journals, the class has no folder: Hearth decides what a
//! sign-in sees, and the bridge makes nothing there.
//!
//! A folder's state on a device is a [`DavFolder`]: the collection's
//! sync token (RFC 6578), the items the device holds (a short server id
//! for each href, with the ETag it has), and the items still to send.
//! Changes come from `sync-collection` since the token; items are read
//! with one multiget per window and converted by
//! [`activesync_proto::items`]. Writes from the device are `PUT` with
//! `If-Match` (or `If-None-Match: *` for new ones), so a change made in the
//! cloud meanwhile is never overwritten blindly: the device's change is
//! refused (status 7, conflict) and the cloud's version comes down, also
//! when the cloud refused without changing its copy (Hearth does for a note
//! that holds more than text): the item is queued in
//! [`DavFolder::resend`], since no change report will name it.

use crate::{
    Ctx, bridge,
    error::{Error, Result},
    folders::{Class, ROOT, kind},
    jmap::Call,
    mail::item::{BodyOptions, body_type},
    state::FolderEntry,
};
use activesync_proto::{
    items::{self, BodyPreference, BodyType, Context, Omitted},
    wbxml::{
        Element, Tag,
        codepages::{airsync as sync, airsyncbase as base},
    },
};
use dav_client::{Collection, CollectionKind, Condition, DavClient, DavError, Url};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

/// A cloud folder as one device has it.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct DavFolder {
    /// The collection's sync token; empty before the first listing.
    pub token: String,
    pub primed: bool,
    /// Items on the device: server id -> (href, ETag). An empty ETag is an
    /// item that has its id but is still to be added (an invitation just
    /// accepted, [`DavFolder::answered`]).
    pub have: BTreeMap<String, (String, String)>,
    /// Items still to add, by href.
    pub pending: Vec<String>,
    /// Items the device holds whose cloud copy must be sent to it again,
    /// by server id: a change of the device's that the cloud refused, and
    /// cloud changes that did not fit the last window. (`default`: state
    /// written before this field reads as none.)
    #[serde(default)]
    pub resend: Vec<String>,
    /// The last server id handed out.
    pub next_id: u64,
    pub body: BodyOptions,
    /// The `Supported` elements the device named on its first Sync (14.1),
    /// as (code page, token).
    pub supported: Option<Vec<(u8, u8)>>,
}

impl DavFolder {
    fn id_of(&self, href: &str) -> Option<&String> {
        self.have
            .iter()
            .find(|(_, (h, _))| h == href)
            .map(|(id, _)| id)
    }

    fn new_id(&mut self) -> String {
        self.next_id += 1;
        self.next_id.to_string()
    }

    /// Queues the cloud's copy of item `id` for the device: its own change
    /// was refused, so what it shows is no longer what the cloud has.
    pub(crate) fn queue_resend(&mut self, id: &str) {
        if !self.resend.iter().any(|queued| queued == id) {
            self.resend.push(id.to_string());
        }
    }

    /// An invitation was answered and is in the cloud at `href`: gives it an
    /// id, or finds the one it has, and queues it, so the device's next Sync
    /// of the calendar brings the event ([MS-ASCMD] 4.17: that Sync adds it,
    /// under the id the answer named).
    pub(crate) fn answered(&mut self, href: &str) -> String {
        let id = match self.id_of(href) {
            Some(id) => id.clone(),
            None => {
                let id = self.new_id();
                self.have
                    .insert(id.clone(), (href.to_string(), String::new()));
                id
            }
        };
        self.pending.retain(|pending| pending != href);
        self.queue_resend(&id);
        id
    }

    /// The items to send as changed in this window of at most `room`: the
    /// cloud's `changed` ones and the queued ones the device still holds,
    /// each once. What doesn't fit stays queued for the next window (it
    /// used to be dropped: the sync token had moved on, so a change past
    /// the window never reached the device).
    fn take_changed(&mut self, changed: Vec<String>, room: usize) -> Vec<(String, String)> {
        let mut ids = std::mem::take(&mut self.resend);
        for id in changed {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        ids.retain(|id| self.have.contains_key(id));
        self.resend = ids.split_off(room.min(ids.len()));
        ids.into_iter()
            .filter_map(|id| {
                let href = self.have.get(&id)?.0.clone();
                Some((id, href))
            })
            .collect()
    }

    /// Whether this Sync asks the cloud what changed. Not while items of
    /// an earlier report still wait to be sent: a device's first sync of a
    /// large folder comes in many windows, and a change report before
    /// each of them doubled its requests to the cloud for nothing (2,000
    /// events: 42 requests, now 22). What changed meanwhile is asked for
    /// once the backlog is out.
    fn needs_report(&self) -> bool {
        !self.primed || self.pending.is_empty()
    }

    /// Whether anything waits to be sent without asking the cloud.
    fn has_queued(&self) -> bool {
        !self.pending.is_empty() || !self.resend.is_empty()
    }
}

/// What a cloud folder needs to send the device.
#[derive(Default)]
pub struct DavChanges {
    pub deleted: Vec<String>,
    /// Server ids whose item changed in the cloud.
    pub changed: Vec<String>,
}

/// A short, stable folder id for a collection: a class letter and a hash
/// of the href (FNV-1a), so the id survives a rename.
fn folder_id(class: Class, href: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in href.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let letter = match class {
        Class::Calendar => 'c',
        Class::Tasks => 't',
        Class::Notes => 'n',
        Class::Contacts => 'k',
        Class::Email => 'm',
    };
    format!("{letter}{:012x}", hash & 0xffff_ffff_ffff)
}

/// Whether a folder id is a cloud folder's.
pub fn is_dav_folder(id: &str) -> bool {
    matches!(id.chars().next(), Some('c' | 't' | 'n' | 'k')) && id.len() == 13
}

impl Ctx<'_> {
    /// A client for the cloud, or `None` when this device has no way in.
    /// It acts for the phone: its requests carry the phone's address
    /// (`DavClient::for_client`), so Hearth counts and records the phone,
    /// not this server.
    pub async fn dav_client(&self) -> Result<Option<DavClient>> {
        Ok(
            bridge::client(self.basic.as_ref().map(|(u, p)| (u.as_str(), p.as_str())))
                .map(|client| client.for_client(self.session.remote_ip)),
        )
    }

    /// The cloud's folders, added to `folders`. When the cloud can't be
    /// reached (logged), the ones the device has (`known`) stay as they
    /// are: left out, the device would delete its calendars and contacts
    /// and fetch them all again. Mail goes on either way.
    pub async fn dav_folders(
        &self,
        known: &BTreeMap<String, FolderEntry>,
        folders: &mut BTreeMap<String, FolderEntry>,
    ) -> Result<()> {
        let Some(client) = self.dav_client().await? else {
            return Ok(());
        };
        match list(&client).await {
            Ok(collections) => {
                for (id, entry) in collections {
                    folders.insert(id, entry);
                }
            }
            Err(err) => {
                self.dav_failed("Listing the cloud's folders failed", &err);
                folders.extend(cloud_folders(known));
            }
        }
        Ok(())
    }

    fn dav_failed(&self, what: &str, err: &DavError) {
        log_failure(self.session.session_id, what, err);
    }

    /// The conversion context for this account and request.
    pub async fn item_context(
        &self,
        body: &BodyOptions,
    ) -> Result<(Vec<String>, Option<String>, BodyPreference)> {
        let answers = self
            .jmap(vec![Call::new("Identity/get", "i", json!({}))])
            .await?;
        let identities = answers.get("i")?["list"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let addresses: Vec<String> = identities
            .iter()
            .filter_map(|identity| identity["email"].as_str().map(str::to_lowercase))
            .collect();
        let name = identities
            .first()
            .and_then(|identity| identity["name"].as_str())
            .filter(|name| !name.is_empty())
            .map(str::to_string);
        let preference = body
            .preferences
            .iter()
            .find(|p| p.kind == body_type::PLAIN || p.kind == body_type::HTML)
            .map(|p| BodyPreference {
                kind: if p.kind == body_type::HTML {
                    BodyType::Html
                } else {
                    BodyType::Plain
                },
                truncation: p.truncation,
            })
            .unwrap_or_default();
        Ok((addresses, name, preference))
    }
}

fn log_failure(session_id: u64, what: &str, err: &DavError) {
    trc::event!(
        Http(trc::HttpEvent::Error),
        SpanId = session_id,
        Details = what.to_string(),
        Reason = err.to_string(),
    );
}

/// The cloud's folders among the ones a device has.
fn cloud_folders(
    known: &BTreeMap<String, FolderEntry>,
) -> impl Iterator<Item = (String, FolderEntry)> + '_ {
    known
        .iter()
        .filter(|(_, entry)| entry.href.is_some())
        .map(|(id, entry)| (id.clone(), entry.clone()))
}

/// The writable collections as folders, in the cloud's order. Nothing is
/// ever made there.
async fn list(client: &DavClient) -> std::result::Result<Vec<(String, FolderEntry)>, DavError> {
    let homes = client.discover().await?;
    let mut collections: Vec<Collection> = Vec::new();
    if let Some(home) = &homes.calendar_home {
        collections.extend(client.list_collections(home).await?);
    }
    if let Some(home) = &homes.addressbook_home {
        collections.extend(client.list_collections(home).await?);
    }
    Ok(folders_of(&collections))
}

/// The folders a device gets for `collections`: one per class a writable
/// collection holds. The first of each class, in the order given (the
/// cloud's own: never sorted here), is that class's default folder.
fn folders_of(collections: &[Collection]) -> Vec<(String, FolderEntry)> {
    let mut out = Vec::new();
    let mut seen_default = [false; 4];
    for collection in collections.iter().filter(|c| c.writable != Some(false)) {
        let href = collection.href.as_str();
        let name = collection
            .display_name
            .clone()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| {
                href.trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .to_string()
            });
        let mut add = |class: Class, default: u8, user: u8, slot: usize| {
            let kind = if seen_default[slot] { user } else { default };
            seen_default[slot] = true;
            out.push((
                folder_id(class, href),
                FolderEntry {
                    parent: ROOT.to_string(),
                    name: name.clone(),
                    kind,
                    href: Some(href.to_string()),
                },
            ));
        };
        match collection.kind {
            CollectionKind::AddressBook => {
                add(Class::Contacts, kind::CONTACTS, kind::USER_CONTACTS, 0)
            }
            CollectionKind::Calendar => {
                if collection.components.event {
                    add(Class::Calendar, kind::CALENDAR, kind::USER_CALENDAR, 1);
                }
                if collection.components.todo {
                    add(Class::Tasks, kind::TASKS, kind::USER_TASKS, 2);
                }
                if collection.components.journal {
                    add(Class::Notes, kind::NOTES, kind::USER_NOTES, 3);
                }
            }
        }
    }
    out
}

/// Whether a resource's text holds items of `class` (a calendar shared by
/// events and to-dos lists both in each folder's collection).
fn holds(class: Class, text: &str) -> bool {
    match class {
        Class::Calendar => text.contains("BEGIN:VEVENT"),
        Class::Tasks => text.contains("BEGIN:VTODO"),
        Class::Notes => text.contains("BEGIN:VJOURNAL"),
        _ => true,
    }
}

fn collection_kind(class: Class) -> CollectionKind {
    match class {
        Class::Contacts => CollectionKind::AddressBook,
        _ => CollectionKind::Calendar,
    }
}

/// The device's item as iCalendar or vCard text.
fn to_text(
    class: Class,
    data: &Element,
    existing: Option<&str>,
    omitted: Omitted<'_>,
    ctx: &Context<'_>,
) -> items::Result<String> {
    match class {
        Class::Calendar => items::calendar::to_ical(data, existing, omitted, ctx),
        Class::Tasks => items::task::to_ical(data, existing, omitted, ctx),
        Class::Notes => items::note::to_ical(data, existing, omitted, ctx),
        Class::Contacts => items::contact::to_vcard(data, existing, omitted, ctx),
        Class::Email => Err(items::ItemError::Unreadable("mail isn't a cloud item")),
    }
}

/// A cloud item as `ApplicationData`.
fn from_text(class: Class, text: &str, ctx: &Context<'_>) -> items::Result<Element> {
    match class {
        Class::Calendar => items::calendar::from_ical(text, ctx),
        Class::Tasks => items::task::from_ical(text, ctx),
        Class::Notes => items::note::from_ical(text, ctx),
        Class::Contacts => items::contact::from_vcard(text, ctx),
        Class::Email => Err(items::ItemError::Unreadable("mail isn't a cloud item")),
    }
}

/// The name in the cloud of an item the device adds: the same each time the
/// device sends this `Add` (it lost the answer, or the Sync failed after
/// the item was written), so the item is not made twice. The whole `Add` is
/// part of it, the item's fields with the device's id for it: keys and such
/// ids start again when a folder is synced anew, and then mean another item.
fn added_name(account_id: u32, device: &str, folder: &str, key: &str, add: &Element) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for part in [
        account_id.to_string().as_bytes(),
        device.as_bytes(),
        folder.as_bytes(),
        key.as_bytes(),
        &activesync_proto::wbxml::encode(add),
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether the cloud's refusal is final: sending the same again gets the
/// same answer. Anything else (the cloud is away, busy or restarting) is
/// tried again by the device.
fn is_final(err: &DavError) -> bool {
    match err {
        DavError::Status(408 | 423 | 425 | 429) => false,
        DavError::Status(status) => (400..500).contains(status),
        DavError::PreconditionFailed | DavError::NotFound | DavError::UidConflict { .. } => true,
        _ => false,
    }
}

/// Sync status codes used here ([MS-ASCMD] 2.2.3.177.17).
mod status {
    pub const OK: &str = "1";
    pub const CONVERSION: &str = "6";
    pub const CONFLICT: &str = "7";
    pub const NOT_FOUND: &str = "8";
}

/// One cloud folder's part of a Sync: the device's commands applied, then
/// up to `window` changes from the cloud. Returns the Commands and
/// Responses elements' children and whether more wait.
pub struct DavSyncResult {
    pub commands: Vec<Element>,
    pub responses: Vec<Element>,
    pub more: bool,
}

/// Runs one Sync step for a cloud folder whose state is `folder`.
#[allow(clippy::too_many_arguments)]
pub async fn sync_folder(
    ctx: &Ctx<'_>,
    client: &DavClient,
    class: Class,
    href: &str,
    folder: &mut DavFolder,
    (folder_id, key): (&str, &str),
    commands: Option<&Element>,
    get_changes: bool,
    window: usize,
) -> Result<DavSyncResult> {
    let collection = Url::parse(href).map_err(|err| Error::Internal(err.to_string()))?;
    let (addresses, name, body) = ctx.item_context(&folder.body).await?;
    let conv = Context {
        version: ctx.version,
        zone: chrono_tz::UTC,
        now: chrono::Utc::now(),
        addresses: &addresses,
        name: name.as_deref(),
        body,
    };
    let mut result = DavSyncResult {
        commands: Vec::new(),
        responses: Vec::new(),
        more: false,
    };
    if let Some(commands) = commands {
        for command in commands.children() {
            let name = (command.tag == sync::ADD).then(|| {
                added_name(
                    ctx.account_id(),
                    &ctx.line.device_id,
                    folder_id,
                    key,
                    command,
                )
            });
            if let Some(response) = apply(
                ctx.session.session_id,
                client,
                class,
                &collection,
                folder,
                command,
                name,
                &conv,
            )
            .await?
            {
                result.responses.push(response);
            }
        }
    }
    if !get_changes {
        return Ok(result);
    }
    let changes = if folder.needs_report() {
        match changes(client, &collection, folder).await {
            Ok(changes) => changes,
            Err(err) => {
                ctx.dav_failed("Reading the cloud's changes failed", &err);
                return Ok(result);
            }
        }
    } else {
        DavChanges::default()
    };
    let mut room = window;
    for id in changes.deleted {
        result
            .commands
            .push(Element::new(sync::DELETE).with(Element::text(sync::SERVER_ID, id)));
        room = room.saturating_sub(1);
    }
    // Changed and new items, read in one multiget.
    let changed = folder.take_changed(changes.changed, room);
    room = room.saturating_sub(changed.len());
    let take = room.min(folder.pending.len());
    let added: Vec<String> = folder.pending.drain(..take).collect();
    let hrefs: Vec<Url> = changed
        .iter()
        .map(|(_, href)| href.as_str())
        .chain(added.iter().map(String::as_str))
        .filter_map(|href| Url::parse(href).ok())
        .collect();
    if !hrefs.is_empty() {
        let read = client
            .multiget(&collection, collection_kind(class), &hrefs)
            .await
            .map_err(|err| Error::Internal(err.to_string()))?;
        for resource in read.found {
            let href = resource.href.to_string();
            if !holds(class, &resource.data) {
                continue;
            }
            let data = match from_text(class, &resource.data, &conv) {
                Ok(data) => data,
                // An item the conversion can't read is left out, logged.
                Err(err) => {
                    trc::event!(
                        Http(trc::HttpEvent::Error),
                        SpanId = ctx.session.session_id,
                        Details = "A cloud item couldn't be converted",
                        Url = href.clone(),
                        Reason = err.to_string(),
                    );
                    continue;
                }
            };
            let etag = resource.etag.clone().unwrap_or_default();
            let (tag, id) = match folder.id_of(&href).cloned() {
                Some(id)
                    if folder
                        .have
                        .get(&id)
                        .is_some_and(|(_, etag)| etag.is_empty()) =>
                {
                    (sync::ADD, id)
                }
                Some(id) => (sync::CHANGE, id),
                None => (sync::ADD, folder.new_id()),
            };
            folder.have.insert(id.clone(), (href, etag));
            result.commands.push(
                Element::new(tag)
                    .with(Element::text(sync::SERVER_ID, id))
                    .with(data),
            );
        }
    }
    result.more = folder.has_queued();
    Ok(result)
}

/// The cloud's changes since the folder's token; the folder's token and
/// pending list are brought up to date.
pub(crate) async fn changes(
    client: &DavClient,
    collection: &Url,
    folder: &mut DavFolder,
) -> std::result::Result<DavChanges, DavError> {
    let token = if folder.primed {
        folder.token.clone()
    } else {
        String::new()
    };
    let (sync, full) = match client.sync_collection(collection, &token).await {
        Ok(sync) => (sync, token.is_empty()),
        Err(DavError::InvalidSyncToken) => (client.sync_collection(collection, "").await?, true),
        Err(err) => return Err(err),
    };
    let mut result = DavChanges::default();
    let mut listed = std::collections::HashSet::new();
    for member in &sync.changed {
        let href = member.href.to_string();
        listed.insert(href.clone());
        let etag = member.etag.clone().unwrap_or_default();
        match folder.id_of(&href).cloned() {
            Some(id) => {
                if folder.have.get(&id).map(|(_, e)| e.as_str()) != Some(etag.as_str()) {
                    result.changed.push(id);
                }
            }
            None => {
                if !folder.pending.contains(&href) {
                    folder.pending.push(href);
                }
            }
        }
    }
    let removed: Vec<String> = if full {
        // A full listing: what isn't listed is gone.
        folder
            .have
            .iter()
            .filter(|(_, (href, _))| !listed.contains(href))
            .map(|(_, (href, _))| href.clone())
            .collect()
    } else {
        sync.removed.iter().map(Url::to_string).collect()
    };
    for href in removed {
        if let Some(id) = folder.id_of(&href).cloned() {
            folder.have.remove(&id);
            folder.resend.retain(|queued| *queued != id);
            result.deleted.push(id);
        }
        folder.pending.retain(|pending| *pending != href);
    }
    folder.token = sync.token;
    folder.primed = true;
    Ok(result)
}

/// What a `Change` means by a field it leaves out: 16.1's calendar keeps it;
/// calendars in 14.1 and contacts in both follow the `Supported` list of the
/// folder's first Sync ([MS-ASCMD] 2.2.3.179); without one it is cleared.
fn omitted<'x>(
    class: Class,
    is_16: bool,
    has_supported: bool,
    supported: &'x [Tag],
) -> Omitted<'x> {
    match class {
        Class::Calendar if is_16 => Omitted::Kept,
        Class::Calendar | Class::Contacts if !supported.is_empty() => Omitted::Supported(supported),
        Class::Calendar | Class::Contacts if has_supported => Omitted::Kept,
        _ => Omitted::Cleared,
    }
}

/// Applies one device command; returns its response element, if any. `name`
/// is the new item's name in the cloud ([`added_name`]).
#[allow(clippy::too_many_arguments)]
async fn apply(
    session_id: u64,
    client: &DavClient,
    class: Class,
    collection: &Url,
    folder: &mut DavFolder,
    command: &Element,
    name: Option<String>,
    conv: &Context<'_>,
) -> Result<Option<Element>> {
    let server_id = command
        .child_str(sync::SERVER_ID)
        .unwrap_or_default()
        .to_string();
    let supported: Vec<Tag> = folder
        .supported
        .iter()
        .flatten()
        .map(|(page, token)| Tag::new(*page, *token))
        .collect();
    match command.tag {
        sync::ADD => {
            let client_id = command
                .child_str(sync::CLIENT_ID)
                .unwrap_or_default()
                .to_string();
            let empty = Element::new(sync::APPLICATION_DATA);
            let data = command.child(sync::APPLICATION_DATA).unwrap_or(&empty);
            let reply = |code: &str, id: Option<String>| {
                Element::new(sync::ADD)
                    .with(Element::text(sync::CLIENT_ID, client_id.as_str()))
                    .with_opt(id.map(|id| Element::text(sync::SERVER_ID, id)))
                    .with(Element::text(sync::STATUS, code))
            };
            let Ok(text) = to_text(class, data, None, Omitted::Cleared, conv) else {
                return Ok(Some(reply(status::CONVERSION, None)));
            };
            let extension = if class == Class::Contacts {
                "vcf"
            } else {
                "ics"
            };
            let href = collection
                .join(&format!("{}.{extension}", name.unwrap_or_default()))
                .map_err(|err| Error::Internal(err.to_string()))?;
            match client
                .put(&href, collection_kind(class), text, Condition::Create)
                .await
            {
                Ok(etag) => {
                    let id = folder.new_id();
                    folder.have.insert(id.clone(), (href.to_string(), etag));
                    Ok(Some(reply(status::OK, Some(id))))
                }
                // There already: this is the device's second try, and the
                // first one made the item.
                Err(err)
                    if matches!(&err, DavError::PreconditionFailed)
                        || matches!(&err, DavError::UidConflict { existing: Some(at) } if *at == href) =>
                {
                    let etag = client
                        .get(&href)
                        .await
                        .map_err(|err| Error::Internal(err.to_string()))?
                        .etag
                        .unwrap_or_default();
                    let id = folder.new_id();
                    folder.have.insert(id.clone(), (href.to_string(), etag));
                    Ok(Some(reply(status::OK, Some(id))))
                }
                Err(err) if is_final(&err) => {
                    log_failure(session_id, "Adding a cloud item failed", &err);
                    Ok(Some(reply(status::CONVERSION, None)))
                }
                // Told "failed", the device would drop what the person
                // wrote; this way it sends it again.
                Err(err) => Err(Error::Internal(err.to_string())),
            }
        }
        sync::CHANGE => {
            let Some((href, etag)) = folder.have.get(&server_id).cloned() else {
                return Ok(Some(failed(sync::CHANGE, &server_id, status::NOT_FOUND)));
            };
            let empty = Element::new(sync::APPLICATION_DATA);
            let data = command.child(sync::APPLICATION_DATA).unwrap_or(&empty);
            let url = Url::parse(&href).map_err(|err| Error::Internal(err.to_string()))?;
            let existing = match client.get(&url).await {
                Ok(resource) => resource,
                Err(DavError::NotFound) => {
                    return Ok(Some(failed(sync::CHANGE, &server_id, status::NOT_FOUND)));
                }
                Err(err) => return Err(Error::Internal(err.to_string())),
            };
            // The cloud changed it since the device saw it: the cloud wins.
            if existing
                .etag
                .as_deref()
                .is_some_and(|current| current != etag)
            {
                folder.queue_resend(&server_id);
                return Ok(Some(failed(sync::CHANGE, &server_id, status::CONFLICT)));
            }
            let omitted = omitted(
                class,
                conv.version.is_16(),
                folder.supported.is_some(),
                &supported,
            );
            let text = match (class, command.child_str(base::INSTANCE_ID)) {
                // One occurrence of a series (16.1), never the whole of it
                (Class::Calendar, Some(instance)) => {
                    items::calendar::change_instance(&existing.data, instance, data, conv)
                }
                _ => to_text(class, data, Some(&existing.data), omitted, conv),
            };
            let Ok(text) = text else {
                return Ok(Some(failed(sync::CHANGE, &server_id, status::CONVERSION)));
            };
            match client
                .put(&url, collection_kind(class), text, Condition::Update(&etag))
                .await
            {
                Ok(new_etag) => {
                    folder.have.insert(server_id, (href, new_etag));
                    Ok(None)
                }
                // Refused: the cloud's copy wins and goes to the device
                // again. Queued here because the cloud may have refused
                // without changing anything (Hearth, for a note that holds
                // more than text: same ETag, so no change report names it).
                Err(DavError::PreconditionFailed) => {
                    folder.queue_resend(&server_id);
                    Ok(Some(failed(sync::CHANGE, &server_id, status::CONFLICT)))
                }
                // Refused for good: answered once, or the device would send
                // it for ever and nothing else of this folder would sync.
                Err(err) if is_final(&err) => {
                    log_failure(session_id, "Changing a cloud item failed", &err);
                    folder.queue_resend(&server_id);
                    Ok(Some(failed(sync::CHANGE, &server_id, status::CONVERSION)))
                }
                Err(err) => Err(Error::Internal(err.to_string())),
            }
        }
        // One occurrence of a series (16.1, [MS-ASCMD] 2.2.3.42.2): the rest
        // of the series stays.
        sync::DELETE
            if class == Class::Calendar && command.child_str(base::INSTANCE_ID).is_some() =>
        {
            let Some((href, etag)) = folder.have.get(&server_id).cloned() else {
                return Ok(Some(failed(sync::DELETE, &server_id, status::NOT_FOUND)));
            };
            let instance = command.child_str(base::INSTANCE_ID).unwrap_or_default();
            let url = Url::parse(&href).map_err(|err| Error::Internal(err.to_string()))?;
            let existing = match client.get(&url).await {
                Ok(resource) => resource,
                Err(DavError::NotFound) => {
                    return Ok(Some(failed(sync::DELETE, &server_id, status::NOT_FOUND)));
                }
                Err(err) => return Err(Error::Internal(err.to_string())),
            };
            // As for a change: the cloud's newer copy goes down first.
            if existing.etag.as_deref().is_some_and(|now| now != etag) {
                folder.queue_resend(&server_id);
                return Ok(Some(failed(sync::DELETE, &server_id, status::CONFLICT)));
            }
            let Ok(text) = items::calendar::delete_instance(&existing.data, instance, conv) else {
                folder.queue_resend(&server_id);
                return Ok(Some(failed(sync::DELETE, &server_id, status::CONVERSION)));
            };
            match client
                .put(&url, collection_kind(class), text, Condition::Update(&etag))
                .await
            {
                Ok(new_etag) => {
                    folder.have.insert(server_id, (href, new_etag));
                    Ok(None)
                }
                Err(err) if is_final(&err) => {
                    log_failure(session_id, "Deleting one occurrence failed", &err);
                    folder.queue_resend(&server_id);
                    Ok(Some(failed(sync::DELETE, &server_id, status::CONFLICT)))
                }
                Err(err) => Err(Error::Internal(err.to_string())),
            }
        }
        sync::DELETE => {
            let Some((href, etag)) = folder.have.remove(&server_id) else {
                return Ok(Some(failed(sync::DELETE, &server_id, status::NOT_FOUND)));
            };
            folder.resend.retain(|queued| *queued != server_id);
            let url = Url::parse(&href).map_err(|err| Error::Internal(err.to_string()))?;
            match client.delete(&url, Some(&etag)).await {
                Ok(()) | Err(DavError::NotFound) => Ok(None),
                // Changed in the cloud meanwhile: it comes back down.
                Err(DavError::PreconditionFailed) => {
                    folder.pending.push(href);
                    Ok(None)
                }
                // Not allowed: the cloud keeps it, so it comes back down.
                Err(err) if is_final(&err) => {
                    log_failure(session_id, "Deleting a cloud item failed", &err);
                    folder.pending.push(href);
                    Ok(None)
                }
                Err(err) => Err(Error::Internal(err.to_string())),
            }
        }
        sync::FETCH => {
            let Some((href, _)) = folder.have.get(&server_id).cloned() else {
                return Ok(Some(failed(sync::FETCH, &server_id, status::NOT_FOUND)));
            };
            let url = Url::parse(&href).map_err(|err| Error::Internal(err.to_string()))?;
            let resource = match client.get(&url).await {
                Ok(resource) => resource,
                Err(_) => return Ok(Some(failed(sync::FETCH, &server_id, status::NOT_FOUND))),
            };
            Ok(Some(match from_text(class, &resource.data, conv) {
                Ok(data) => Element::new(sync::FETCH)
                    .with(Element::text(sync::SERVER_ID, server_id))
                    .with(Element::text(sync::STATUS, status::OK))
                    .with(data),
                Err(_) => failed(sync::FETCH, &server_id, status::CONVERSION),
            }))
        }
        _ => Ok(None),
    }
}

fn failed(tag: Tag, id: &str, code: &str) -> Element {
    Element::new(tag)
        .with(Element::text(sync::SERVER_ID, id))
        .with(Element::text(sync::STATUS, code))
}

/// Whether the cloud collection changed since the folder's token (one
/// small PROPFIND), for Ping and GetItemEstimate.
pub async fn has_changes(client: &DavClient, href: &str, folder: &DavFolder) -> bool {
    if folder.has_queued() {
        return true;
    }
    let Ok(url) = Url::parse(href) else {
        return false;
    };
    match client.change_markers(&url).await {
        Ok(markers) => markers
            .sync_token
            .as_deref()
            .is_some_and(|token| token != folder.token),
        Err(_) => false,
    }
}

/// How many changes a Sync from `folder` would bring (GetItemEstimate),
/// counted on a copy.
pub async fn estimate(client: &DavClient, href: &str, folder: &DavFolder) -> Option<usize> {
    let url = Url::parse(href).ok()?;
    let mut copy = folder.clone();
    let changes = changes(client, &url, &mut copy).await.ok()?;
    let queued = copy.take_changed(changes.changed, usize::MAX).len();
    Some(changes.deleted.len() + queued + copy.pending.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dav_client::Components;

    #[test]
    fn folder_ids_are_short_and_stable() {
        let a = folder_id(
            Class::Calendar,
            "https://c.example/remote.php/dav/calendars/ann/personal/",
        );
        assert_eq!(a.len(), 13);
        assert!(a.starts_with('c') && is_dav_folder(&a));
        assert_eq!(
            a,
            folder_id(
                Class::Calendar,
                "https://c.example/remote.php/dav/calendars/ann/personal/"
            )
        );
        assert_ne!(
            a,
            folder_id(
                Class::Tasks,
                "https://c.example/remote.php/dav/calendars/ann/personal/"
            )
        );
        assert!(!is_dav_folder("mabc"));
    }

    fn collection(
        path: &str,
        name: &str,
        kind: CollectionKind,
        components: Components,
    ) -> Collection {
        Collection {
            href: Url::parse(&format!("http://hearth:8080/remote.php/dav/{path}")).unwrap(),
            kind,
            display_name: Some(name.to_string()),
            components,
            ctag: None,
            sync_token: None,
            color: None,
            writable: Some(true),
        }
    }

    /// A new Hearth account, in the order Hearth lists it.
    fn hearth_account() -> Vec<Collection> {
        let todo = Components {
            todo: true,
            ..Components::NONE
        };
        let both = Components {
            event: true,
            todo: true,
            journal: false,
        };
        vec![
            collection(
                "calendars/ann/tasks-inbox/",
                "Inbox",
                CollectionKind::Calendar,
                todo,
            ),
            collection(
                "calendars/ann/personal/",
                "Personal",
                CollectionKind::Calendar,
                both,
            ),
            collection(
                "calendars/ann/~notes/",
                "Notes",
                CollectionKind::Calendar,
                Components::JOURNAL,
            ),
            collection(
                "addressbooks/users/ann/contacts/",
                "Contacts",
                CollectionKind::AddressBook,
                Components::NONE,
            ),
        ]
    }

    #[test]
    fn the_first_listed_of_each_class_is_the_default() {
        let folders: Vec<(String, u8)> = folders_of(&hearth_account())
            .into_iter()
            .map(|(_, entry)| (entry.name, entry.kind))
            .collect();
        assert_eq!(
            folders,
            [
                ("Inbox".to_string(), kind::TASKS),
                ("Personal".to_string(), kind::CALENDAR),
                ("Personal".to_string(), kind::USER_TASKS),
                ("Notes".to_string(), kind::NOTES),
                ("Contacts".to_string(), kind::CONTACTS),
            ]
        );
        // A read-only collection is no folder, and no default.
        let mut shared = hearth_account();
        shared[1].writable = Some(false);
        assert!(
            folders_of(&shared)
                .iter()
                .all(|(_, entry)| entry.kind != kind::CALENDAR)
        );
    }

    fn folder_with(items: &[&str]) -> DavFolder {
        let mut folder = DavFolder::default();
        for id in items {
            folder.have.insert(
                id.to_string(),
                (format!("http://c/{id}.ics"), "\"e\"".into()),
            );
        }
        folder
    }

    #[test]
    fn a_refused_change_is_sent_down_again_once() {
        // The device changed item 2 and the cloud refused without changing
        // its copy: no change report names it, so the queue must.
        let mut folder = folder_with(&["1", "2"]);
        assert!(!folder.has_queued());
        folder.queue_resend("2");
        folder.queue_resend("2");
        assert!(folder.has_queued());
        let sent = folder.take_changed(Vec::new(), 10);
        assert_eq!(sent, [("2".to_string(), "http://c/2.ics".to_string())]);
        assert!(!folder.has_queued());
        // Named by the cloud's report as well: still once.
        folder.queue_resend("2");
        assert_eq!(
            folder.take_changed(vec!["2".into(), "1".into()], 10).len(),
            2
        );
        // An item deleted meanwhile is not sent.
        folder.queue_resend("9");
        assert!(folder.take_changed(Vec::new(), 10).is_empty());
    }

    #[test]
    fn changes_past_the_window_wait_for_the_next() {
        let mut folder = folder_with(&["1", "2", "3"]);
        let first = folder.take_changed(vec!["1".into(), "2".into(), "3".into()], 2);
        assert_eq!(first.len(), 2);
        assert!(folder.has_queued());
        let second = folder.take_changed(Vec::new(), 2);
        assert_eq!(second, [("3".to_string(), "http://c/3.ics".to_string())]);
        assert!(!folder.has_queued());
    }

    #[test]
    fn no_change_report_while_a_backlog_waits() {
        let mut folder = folder_with(&["1"]);
        // Never listed: the first report is always asked for.
        assert!(folder.needs_report());
        folder.primed = true;
        assert!(folder.needs_report());
        folder.pending.push("http://c/2.ics".into());
        assert!(!folder.needs_report());
        // A refused change alone still asks: the cloud may have made
        // something of it (Hearth's "(phone)" page) that should come too.
        folder.pending.clear();
        folder.queue_resend("1");
        assert!(folder.needs_report());
    }

    const DIR: &str = "/remote.php/dav/calendars/ann/personal/";

    /// A weekly event, as the cloud keeps it.
    const WEEKLY: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\n\
        BEGIN:VEVENT\r\nUID:weekly@example.org\r\nDTSTAMP:20261123T100000Z\r\n\
        DTSTART:20261202T090000Z\r\nDTEND:20261202T100000Z\r\nSUMMARY:Rounds\r\n\
        RRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    /// Applies one command of a 16.1 phone to a calendar holding item 1.
    async fn command(
        server: &crate::dav_stand_in::StandIn,
        folder: &mut DavFolder,
        xml: &str,
    ) -> Result<Option<Element>> {
        let client = DavClient::new(
            &server.url("/remote.php/dav"),
            dav_client::Credentials {
                user: "ann@example.com".into(),
                password: "app password".into(),
            },
            dav_client::Limits::default(),
        )
        .expect("a client");
        let addresses = ["ann@example.com".to_string()];
        let conv = Context {
            version: activesync_proto::request::Version::V16_1,
            zone: chrono_tz::UTC,
            now: chrono::Utc::now(),
            addresses: &addresses,
            name: Some("Ann"),
            body: Default::default(),
        };
        let command = activesync_proto::wbxml::from_xml(xml).expect("parses");
        let name = added_name(7, "phone", "c1", "4", &command);
        let collection = Url::parse(&server.url(DIR)).expect("a URL");
        apply(
            0,
            &client,
            Class::Calendar,
            &collection,
            folder,
            &command,
            Some(name),
            &conv,
        )
        .await
    }

    fn weekly_folder(server: &crate::dav_stand_in::StandIn) -> DavFolder {
        let mut folder = DavFolder::default();
        folder.have.insert(
            "1".into(),
            (server.url(&format!("{DIR}weekly.ics")), "\"e1\"".into()),
        );
        folder
    }

    #[tokio::test]
    async fn deleting_or_moving_one_occurrence_keeps_the_series() {
        use crate::dav_stand_in::{Answer, StandIn};
        for (xml, expected) in [
            (
                r#"<Delete xmlns="AirSync:" xmlns:b="AirSyncBase:"><ServerId>1</ServerId>
                   <b:InstanceId>20261209T090000Z</b:InstanceId></Delete>"#,
                "EXDATE:20261209T090000Z",
            ),
            (
                r#"<Change xmlns="AirSync:" xmlns:b="AirSyncBase:" xmlns:c="Calendar:">
                   <ServerId>1</ServerId><b:InstanceId>20261209T090000Z</b:InstanceId>
                   <ApplicationData><c:Subject>Rounds, late</c:Subject></ApplicationData></Change>"#,
                "RECURRENCE-ID:20261209T090000Z",
            ),
        ] {
            let server = StandIn::start(|request| match request.method.as_str() {
                "GET" => Answer::new(200, WEEKLY).header("ETag", "\"e1\""),
                "PUT" => Answer::new(204, "").header("ETag", "\"e2\""),
                _ => Answer::new(500, ""),
            })
            .await;
            let mut folder = weekly_folder(&server);
            let answer = command(&server, &mut folder, xml).await.expect("applied");
            assert!(answer.is_none(), "{answer:?}");
            let requests = server.requests();
            let methods: Vec<&str> = requests.iter().map(|r| r.method.as_str()).collect();
            assert_eq!(methods, ["GET", "PUT"], "the series was not only edited");
            assert!(requests[1].body.contains(expected), "{}", requests[1].body);
            assert!(requests[1].body.contains("RRULE:FREQ=WEEKLY"));
            assert!(requests[1].body.contains("SUMMARY:Rounds\r\n"));
            assert_eq!(folder.have["1"].1, "\"e2\"");
        }
    }

    const ADD: &str = r#"<Add xmlns="AirSync:" xmlns:c="Calendar:"><ClientId>n1</ClientId>
        <ApplicationData><c:Subject>Lunch</c:Subject><c:StartTime>20261201T120000Z</c:StartTime>
        <c:EndTime>20261201T130000Z</c:EndTime></ApplicationData></Add>"#;

    #[tokio::test]
    async fn an_item_added_again_after_a_lost_answer_is_made_once() {
        use crate::dav_stand_in::{Answer, StandIn};
        let made = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cloud = made.clone();
        let server = StandIn::start(move |request| {
            let mut made = cloud.lock().unwrap();
            match request.method.as_str() {
                "PUT" if made.contains(&request.path) => Answer::new(412, ""),
                "PUT" => {
                    made.push(request.path.clone());
                    Answer::new(201, "").header("ETag", "\"n\"")
                }
                "GET" => Answer::new(200, "").header("ETag", "\"n\""),
                _ => Answer::new(500, ""),
            }
        })
        .await;
        // Both tries start from the state of the key the device sent.
        for _ in 0..2 {
            let mut folder = DavFolder::default();
            let answer = command(&server, &mut folder, ADD)
                .await
                .expect("applied")
                .expect("an answer");
            assert_eq!(answer.child_str(sync::STATUS), Some(status::OK));
            assert_eq!(answer.child_str(sync::SERVER_ID), Some("1"));
            assert_eq!(folder.have["1"].1, "\"n\"");
        }
        assert_eq!(made.lock().unwrap().len(), 1, "the event was made twice");
    }

    #[tokio::test]
    async fn a_cloud_that_is_away_is_tried_again_and_a_refusal_is_answered() {
        use crate::dav_stand_in::{Answer, StandIn};
        let change = r#"<Change xmlns="AirSync:" xmlns:c="Calendar:"><ServerId>1</ServerId>
            <ApplicationData><c:Subject>New</c:Subject></ApplicationData></Change>"#;
        let delete = r#"<Delete xmlns="AirSync:"><ServerId>1</ServerId></Delete>"#;
        for (code, tried_again) in [(503, true), (429, true), (403, false), (422, false)] {
            let server = StandIn::start(move |request| match request.method.as_str() {
                "GET" => Answer::new(200, WEEKLY).header("ETag", "\"e1\""),
                _ => Answer::new(code, ""),
            })
            .await;
            for xml in [ADD, change, delete] {
                let mut folder = weekly_folder(&server);
                let answer = command(&server, &mut folder, xml).await;
                // An error fails the whole request: the device sends it again.
                assert_eq!(answer.is_err(), tried_again, "{code}: {answer:?}");
                if !tried_again && xml != ADD {
                    assert!(folder.has_queued(), "{code}: the cloud's copy comes back");
                }
            }
        }
    }

    #[test]
    fn an_answered_invitation_is_added_under_its_id() {
        let mut folder = folder_with(&["1"]);
        folder.next_id = 1;
        folder.pending.push("http://c/new.ics".into());
        let id = folder.answered("http://c/new.ics");
        assert_eq!(id, "2");
        assert!(folder.pending.is_empty());
        assert_eq!(folder.have[&id].1, "", "sent as an Add");
        assert_eq!(folder.take_changed(Vec::new(), 5).len(), 1);
        // One the calendar has already keeps its id and is sent as changed.
        assert_eq!(folder.answered("http://c/1.ics"), "1");
        assert_eq!(folder.have["1"].1, "\"e\"");
        assert!(folder.has_queued());
    }

    #[test]
    fn fields_a_phone_does_not_know_stay() {
        let known = [Tag::new(1, 9)];
        for is_16 in [false, true] {
            assert!(matches!(
                omitted(Class::Contacts, is_16, true, &known),
                Omitted::Supported(_)
            ));
            assert!(matches!(
                omitted(Class::Contacts, is_16, true, &[]),
                Omitted::Kept
            ));
            assert!(matches!(
                omitted(Class::Contacts, is_16, false, &[]),
                Omitted::Cleared
            ));
        }
        assert!(matches!(
            omitted(Class::Calendar, true, false, &[]),
            Omitted::Kept
        ));
        assert!(matches!(
            omitted(Class::Tasks, true, false, &[]),
            Omitted::Cleared
        ));
    }

    #[test]
    fn the_devices_cloud_folders_stay_while_the_cloud_is_away() {
        let entry = |href: Option<&str>| FolderEntry {
            parent: ROOT.into(),
            name: "x".into(),
            kind: kind::CALENDAR,
            href: href.map(str::to_string),
        };
        let known: BTreeMap<String, FolderEntry> = [
            ("c1".to_string(), entry(Some("http://c/"))),
            ("ma".to_string(), entry(None)),
        ]
        .into();
        let kept: Vec<String> = cloud_folders(&known).map(|(id, _)| id).collect();
        assert_eq!(kept, ["c1"]);
    }

    #[test]
    fn state_written_before_the_queue_still_reads() {
        let old = r#"{"token":"t","primed":true,"have":{},"pending":[],"next_id":3,"body":{"preferences":[],"mime_support":0},"supported":null}"#;
        let folder: DavFolder = serde_json::from_str(old).expect("the old state reads");
        assert!(folder.resend.is_empty());
    }

    #[test]
    fn components_filter_shared_calendars() {
        assert!(holds(Class::Tasks, "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\n"));
        assert!(!holds(
            Class::Calendar,
            "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\n"
        ));
    }
}
