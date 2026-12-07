/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! MeetingResponse ([MS-ASCMD] 2.2.1.11): accept, tentatively accept or
//! decline an invitation, from its mail or from the calendar.
//!
//! The event goes into the account's default calendar in the cloud with the
//! account's answer (its `PARTSTAT`), through the DAV bridge. When the
//! cloud already keeps the invitation under a name of its own (Hearth and
//! Nextcloud file an invitation from one of their own people themselves),
//! that copy is the one answered: [`store_answer`].
//!
//! Who tells the organizer is `HEARTH_MAIL_DAV_SCHEDULING`
//! ([`common::dav_bridge::Scheduling`]). With `server` the cloud does, on seeing
//! the answer written, and nothing is sent from here. With `client`, in
//! 16.x and when the device asks (`SendResponse`), the server sends the
//! iTIP REPLY (RFC 5546) itself; in 14.1 the device sends its own, as the
//! specification has it. An invitation answered from the mail goes to
//! Deleted Items, as Exchange does.

use super::send;
use crate::{
    Ctx, Reply,
    dav::DavFolder,
    error::{Error, Result},
    folders::{self, kind},
    jmap::Call,
};
use activesync_proto::{
    items::{Context, meeting},
    wbxml::{Element, codepages::meetingresponse as mr},
};
use common::dav_bridge::{DavSettings, Scheduling};
use dav_client::{CollectionKind, Condition, DavClient, DavError, Resource, Url};
use jmap::blob::download::BlobDownload;
use serde_json::json;
use types::blob::BlobId;

/// MeetingResponse status codes ([MS-ASCMD] 2.2.3.177.10).
mod status {
    pub const OK: &str = "1";
    pub const INVALID: &str = "2";
    pub const MAILBOX: &str = "3";
    pub const SERVER: &str = "4";
}

pub async fn meeting_response(ctx: &Ctx<'_>, request: Element) -> Result<Reply> {
    let mut answer = Element::new(mr::MEETING_RESPONSE);
    for item in request.children_of(mr::REQUEST) {
        let request_id = item
            .child_str(mr::REQUEST_ID)
            .unwrap_or_default()
            .to_string();
        let (code, calendar_id) = match respond_one(ctx, item).await {
            Ok(result) => result,
            Err(err) => {
                trc::event!(
                    Http(trc::HttpEvent::Error),
                    SpanId = ctx.session.session_id,
                    Details = "MeetingResponse failed",
                    Reason = err.to_string(),
                );
                (status::SERVER, None)
            }
        };
        answer.push(
            Element::new(mr::RESULT)
                .with(Element::text(mr::REQUEST_ID, request_id))
                .with(Element::text(mr::STATUS, code))
                .with_opt(calendar_id.map(|id| Element::text(mr::CALENDAR_ID, id))),
        );
    }
    Ok(Reply::Wbxml(answer))
}

async fn respond_one(ctx: &Ctx<'_>, item: &Element) -> Result<(&'static str, Option<String>)> {
    let response = match item
        .child_u64(mr::USER_RESPONSE)
        .and_then(|answer| meeting::Response::from_user_response(answer as u8))
    {
        Some(response) => response,
        None => return Ok((status::INVALID, None)),
    };
    let folder_id = item.child_str(mr::COLLECTION_ID).unwrap_or_default();
    let request_id = item.child_str(mr::REQUEST_ID).unwrap_or_default();
    let instance = item.child_str(mr::INSTANCE_ID);
    let device = ctx.device().await?;

    // The default calendar, which takes the answered event.
    let Some(calendar_href) = device
        .hierarchy
        .folders
        .values()
        .find(|entry| entry.kind == kind::CALENDAR)
        .and_then(|entry| entry.href.clone())
    else {
        return Ok((status::MAILBOX, None));
    };
    let Some(client) = ctx.dav_client().await? else {
        return Ok((status::MAILBOX, None));
    };
    let (addresses, name, body) = ctx.item_context(&Default::default()).await?;
    let conv = Context {
        version: ctx.version,
        zone: chrono_tz::UTC,
        now: chrono::Utc::now(),
        addresses: &addresses,
        name: name.as_deref(),
        body,
    };

    // The invitation: from the mail, or the calendar's copy.
    let from_mail = folders::mailbox_of(folder_id).is_some();
    let invitation = if from_mail {
        match invitation_of(ctx, request_id).await? {
            Some(text) => text,
            None => return Ok((status::INVALID, None)),
        }
    } else {
        let Some((href, _)) = ctx
            .collection::<DavFolder>(folder_id)
            .await?
            .and_then(|c| c.data.have.get(request_id).cloned())
        else {
            return Ok((status::INVALID, None));
        };
        let url = Url::parse(&href).map_err(|err| Error::Internal(err.to_string()))?;
        client
            .get(&url)
            .await
            .map_err(|err| Error::Internal(err.to_string()))?
            .data
    };

    // Into the calendar with the answer.
    let uid = activesync_proto::items::calendar::uid(&invitation)
        .ok()
        .flatten()
        .ok_or_else(|| Error::Internal("the invitation has no UID".into()))?;
    let collection = Url::parse(&calendar_href).map_err(|err| Error::Internal(err.to_string()))?;
    let stored = store_answer(
        &client,
        &collection,
        &uid,
        &invitation,
        response,
        instance,
        &conv,
    )
    .await?;

    // Tell the device's calendar folder it already has the event, under the
    // id the answer names. The folder is the one the copy is in: the
    // default calendar, unless the cloud keeps it in another.
    let href = stored.href.to_string();
    let holder = device
        .hierarchy
        .folders
        .iter()
        .filter(|(_, entry)| matches!(entry.kind, kind::CALENDAR | kind::USER_CALENDAR))
        .find(|(_, entry)| {
            entry
                .href
                .as_deref()
                .is_some_and(|folder| href.starts_with(folder))
        })
        .map(|(id, _)| id.clone());
    let mut calendar_id = None;
    if response != meeting::Response::Declined
        && let Some(holder) = holder
        && let Some(mut state) = ctx.collection::<DavFolder>(&holder).await?
    {
        let id = match state.data.have.iter().find(|(_, (h, _))| *h == href) {
            Some((id, _)) => id.clone(),
            None => {
                state.data.next_id += 1;
                state.data.next_id.to_string()
            }
        };
        state
            .data
            .have
            .insert(id.clone(), (href.clone(), stored.etag));
        state.data.pending.retain(|pending| *pending != href);
        ctx.save_collection(&holder, &state).await?;
        calendar_id = Some(id);
    }

    // The answer to the organizer, when it is this server's to send.
    let scheduling = DavSettings::get().map(|settings| settings.scheduling);
    if scheduling.is_some_and(|scheduling| {
        bridge_sends_reply(
            scheduling,
            ctx.version.is_16(),
            item.child(mr::SEND_RESPONSE).is_some(),
        )
    }) {
        let reply = meeting::reply(&invitation, response, instance, None, &conv)
            .map_err(|err| Error::Internal(err.to_string()))?;
        if let Some(mime) = reply_message(&reply, addresses.first(), response) {
            send::submit_message(ctx, &mime, true).await?;
        }
    }

    if from_mail {
        move_to_trash(ctx, folder_id, request_id).await?;
    }
    Ok((status::OK, calendar_id))
}

/// Whether this server sends the iTIP REPLY for an answer. Never when the
/// cloud schedules: it sends one REPLY on seeing the answer written, and a
/// second from here would reach the organizer too. Otherwise only for a
/// 16.x device that asked: a 14.1 device sends its own.
fn bridge_sends_reply(scheduling: Scheduling, is_16: bool, asked: bool) -> bool {
    scheduling == Scheduling::Client && is_16 && asked
}

/// The name the bridge gives an answered invitation that the calendar
/// doesn't hold yet: its UID, with what a path can't carry replaced.
fn answer_name(uid: &str) -> String {
    let name: String = uid
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{name}.ics")
}

/// Where the answered event is in the cloud.
#[derive(Debug)]
struct Stored {
    href: Url,
    etag: String,
}

/// Writes the account's copy of the event with its answer and says where
/// it is.
///
/// The copy is looked for at the bridge's own name for it
/// ([`answer_name`]): found, it is answered there (`If-Match`). Not found,
/// the invitation is put there with the answer. The cloud may refuse that
/// because it already keeps the event under another name: an invitation
/// from one of its own people, which it filed itself (Hearth: 403
/// `no-uid-conflict` naming the copy; Nextcloud: 400, naming nothing). Then
/// that copy is the one answered, at the address the refusal gives or, when
/// it gives none, found by its UID. Answering the cloud's own copy is also
/// what makes a scheduling cloud tell the organizer.
async fn store_answer(
    client: &DavClient,
    calendar: &Url,
    uid: &str,
    invitation: &str,
    response: meeting::Response,
    instance: Option<&str>,
    conv: &Context<'_>,
) -> Result<Stored> {
    let internal = |err: DavError| Error::Internal(err.to_string());
    let href = calendar
        .join(&answer_name(uid))
        .map_err(|err| Error::Internal(err.to_string()))?;
    match client.get(&href).await {
        Ok(copy) => return answer_copy(client, copy, response, instance, conv).await,
        Err(DavError::NotFound) => {}
        Err(err) => return Err(internal(err)),
    }
    let text = meeting::respond(invitation, response, instance, conv)
        .map_err(|err| Error::Internal(err.to_string()))?;
    let refusal = match client
        .put(&href, CollectionKind::Calendar, text, Condition::Create)
        .await
    {
        Ok(etag) => return Ok(Stored { href, etag }),
        Err(err) => err,
    };
    let copy = match &refusal {
        DavError::UidConflict {
            existing: Some(existing),
        } => Some(client.get(existing).await.map_err(internal)?),
        // A refusal that may mean the same without saying where.
        DavError::UidConflict { existing: None } | DavError::Status(400 | 403 | 409) => client
            .events_by_uid(calendar, uid)
            .await
            .map_err(internal)?
            .into_iter()
            .find(|found| {
                activesync_proto::items::calendar::uid(&found.data)
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some(uid)
            }),
        _ => None,
    };
    match copy {
        Some(copy) => answer_copy(client, copy, response, instance, conv).await,
        // Refused for another reason: that reason is the error.
        None => Err(internal(refusal)),
    }
}

/// Answers the copy the cloud holds, keeping everything else it has.
async fn answer_copy(
    client: &DavClient,
    copy: Resource,
    response: meeting::Response,
    instance: Option<&str>,
    conv: &Context<'_>,
) -> Result<Stored> {
    let text = meeting::respond(&copy.data, response, instance, conv)
        .map_err(|err| Error::Internal(err.to_string()))?;
    // Without an ETag there is no telling whether the copy changed since
    // it was read; it is not overwritten blindly.
    let etag = copy
        .etag
        .as_deref()
        .ok_or_else(|| Error::Internal("the cloud's copy of the event has no ETag".into()))?;
    let etag = client
        .put(
            &copy.href,
            CollectionKind::Calendar,
            text,
            Condition::Update(etag),
        )
        .await
        .map_err(|err| Error::Internal(err.to_string()))?;
    Ok(Stored {
        href: copy.href,
        etag,
    })
}

/// The `text/calendar` part of an invitation mail.
async fn invitation_of(ctx: &Ctx<'_>, email_id: &str) -> Result<Option<String>> {
    let answers = ctx
        .jmap(vec![Call::new(
            "Email/get",
            "g",
            json!({ "ids": [email_id], "properties": ["bodyStructure"],
                    "bodyProperties": ["type", "blobId", "subParts"] }),
        )])
        .await?;
    let Some(structure) = answers.get("g")?["list"]
        .as_array()
        .and_then(|list| list.first())
        .map(|email| email["bodyStructure"].clone())
    else {
        return Ok(None);
    };
    let Some(blob) = find_calendar_part(&structure).and_then(BlobId::from_base32) else {
        return Ok(None);
    };
    Ok(ctx
        .server
        .blob_download(&blob, ctx.token)
        .await?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
}

/// The blob id of the first `text/calendar` part of a body structure.
fn find_calendar_part(part: &serde_json::Value) -> Option<&str> {
    if part["type"]
        .as_str()
        .is_some_and(|t| t.eq_ignore_ascii_case("text/calendar"))
    {
        return part["blobId"].as_str();
    }
    part["subParts"]
        .as_array()?
        .iter()
        .find_map(find_calendar_part)
}

/// The organizer's address in an iTIP text.
fn organizer(itip: &str) -> Option<String> {
    itip.lines()
        .find(|line| line.to_ascii_uppercase().starts_with("ORGANIZER"))
        .and_then(|line| {
            let lower = line.to_ascii_lowercase();
            let at = lower.find("mailto:")?;
            Some(line[at + 7..].trim().to_string())
        })
}

/// A mail carrying an iTIP REPLY to the organizer.
fn reply_message(
    reply: &str,
    from: Option<&String>,
    response: meeting::Response,
) -> Option<Vec<u8>> {
    let to = organizer(reply)?;
    let from = from?.clone();
    let summary = reply
        .lines()
        .find_map(|line| line.strip_prefix("SUMMARY:"))
        .unwrap_or("Meeting")
        .trim()
        .to_string();
    let verb = match response {
        meeting::Response::Accepted => "Accepted",
        meeting::Response::Tentative => "Tentative",
        meeting::Response::Declined => "Declined",
    };
    mail_builder::MessageBuilder::new()
        .from(from)
        .to(to)
        .subject(format!("{verb}: {summary}"))
        .text_body(format!("{verb}: {summary}"))
        .attachment(
            "text/calendar; method=REPLY; charset=utf-8",
            "invite.ics",
            reply.as_bytes().to_vec(),
        )
        .write_to_vec()
        .ok()
}

async fn move_to_trash(ctx: &Ctx<'_>, folder_id: &str, email_id: &str) -> Result<()> {
    let (Some(mailbox), Some(trash)) = (
        folders::mailbox_of(folder_id),
        super::sync::trash_mailbox(ctx).await?,
    ) else {
        return Ok(());
    };
    if mailbox == trash {
        return Ok(());
    }
    let mut patch = serde_json::Map::new();
    patch.insert(format!("mailboxIds/{mailbox}"), serde_json::Value::Null);
    patch.insert(format!("mailboxIds/{trash}"), serde_json::Value::Bool(true));
    ctx.jmap(vec![Call::new(
        "Email/set",
        "t",
        json!({ "update": { email_id: patch } }),
    )])
    .await?;
    // The device moved it itself: keep its Inbox state in step.
    if let Some(mut state) = ctx.collection::<super::sync::MailFolder>(folder_id).await? {
        state.data.mail.have.remove(email_id);
        ctx.save_collection(folder_id, &state).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dav_stand_in::{Answer, StandIn};
    use activesync_proto::request::Version;
    use dav_client::{Credentials, Limits};

    #[test]
    fn organizer_and_calendar_part() {
        assert_eq!(
            organizer("BEGIN:VEVENT\r\nORGANIZER;CN=Ann:mailto:ann@example.org\r\n").as_deref(),
            Some("ann@example.org")
        );
        let structure = json!({ "type": "multipart/mixed", "subParts": [
            { "type": "text/plain", "blobId": "a" },
            { "type": "multipart/alternative", "subParts": [{ "type": "text/calendar", "blobId": "c" }] }
        ]});
        assert_eq!(find_calendar_part(&structure), Some("c"));
    }

    #[test]
    fn only_a_cloud_that_does_not_schedule_gets_the_bridges_reply() {
        // The cloud schedules: never, whatever the device asks.
        for (is_16, asked) in [(true, true), (true, false), (false, true), (false, false)] {
            assert!(!bridge_sends_reply(Scheduling::Server, is_16, asked));
        }
        // The cloud only stores: for a 16.x device that asked.
        assert!(bridge_sends_reply(Scheduling::Client, true, true));
        assert!(!bridge_sends_reply(Scheduling::Client, true, false));
        assert!(!bridge_sends_reply(Scheduling::Client, false, true));
    }

    const UID: &str = "team-sync@example.org";
    const CALENDAR: &str = "/remote.php/dav/calendars/ann/personal/";
    /// Where the bridge itself would put the answered invitation.
    const OWN: &str = "/remote.php/dav/calendars/ann/personal/team-sync_example_org.ics";
    /// Where the cloud filed it.
    const FILED: &str = "/remote.php/dav/calendars/ann/personal/0a1b2c3d4e5f.ics";

    fn invitation(method: &str, extra: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\n{method}BEGIN:VEVENT\r\n\
             UID:{UID}\r\nDTSTAMP:20261123T100000Z\r\nDTSTART:20261202T090000Z\r\n\
             DTEND:20261202T100000Z\r\nSUMMARY:Team sync\r\n{extra}\
             ORGANIZER;CN=Bob:mailto:bob@example.com\r\n\
             ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:ann@example.com\r\n\
             SEQUENCE:0\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    /// Answers the invitation against `server` as ann, accepting.
    async fn accept(server: &StandIn) -> Result<Stored> {
        let client = DavClient::new(
            &server.url("/remote.php/dav"),
            Credentials {
                user: "ann@example.com".into(),
                password: "app password".into(),
            },
            Limits::default(),
        )
        .expect("a client");
        let addresses = ["ann@example.com".to_string()];
        let conv = Context {
            version: Version::V16_1,
            zone: chrono_tz::UTC,
            now: chrono::Utc::now(),
            addresses: &addresses,
            name: Some("Ann"),
            body: Default::default(),
        };
        let calendar = Url::parse(&server.url(CALENDAR)).expect("a URL");
        store_answer(
            &client,
            &calendar,
            UID,
            &invitation("METHOD:REQUEST\r\n", ""),
            meeting::Response::Accepted,
            None,
            &conv,
        )
        .await
    }

    fn sent(server: &StandIn) -> Vec<String> {
        server
            .requests()
            .iter()
            .map(|request| format!("{} {}", request.method, request.path))
            .collect()
    }

    /// The copy the cloud filed, as it stores it (a field of its own kept).
    fn filed_copy() -> Answer {
        Answer::new(200, &invitation("", "X-CLOUD-FIELD:kept\r\n")).header("ETag", "\"filed-1\"")
    }

    #[tokio::test]
    async fn an_invitation_the_cloud_does_not_hold_is_put_under_its_uid() {
        let server = StandIn::start(|request| match request.method.as_str() {
            "GET" => Answer::new(404, ""),
            "PUT" => Answer::new(201, "").header("ETag", "\"new\""),
            _ => Answer::new(405, ""),
        })
        .await;
        let stored = accept(&server).await.expect("stored");
        assert_eq!(stored.href.path(), OWN);
        assert_eq!(stored.etag, "\"new\"");
        assert_eq!(sent(&server), [format!("GET {OWN}"), format!("PUT {OWN}")]);
        let put = &server.requests()[1];
        assert_eq!(put.header("if-none-match"), Some("*"));
        assert!(put.body.contains("PARTSTAT=ACCEPTED"), "{}", put.body);
        // A calendar object has no METHOD, and the bridge never claims the
        // scheduling for itself: the cloud is free to send the REPLY.
        assert!(!put.body.contains("METHOD"), "{}", put.body);
        assert!(!put.body.contains("SCHEDULE-AGENT"), "{}", put.body);
    }

    #[tokio::test]
    async fn hearths_own_copy_is_answered_where_the_refusal_says() {
        // Hearth filed the invitation itself: the bridge's name is free,
        // but the UID is taken, and the refusal names the copy.
        let server = StandIn::start(|request| match (request.method.as_str(), request.path.as_str()) {
            ("GET", OWN) => Answer::new(404, ""),
            ("PUT", OWN) => Answer::new(
                403,
                &format!(
                    r#"<d:error xmlns:d="DAV:" xmlns:cal="urn:ietf:params:xml:ns:caldav"><cal:no-uid-conflict><d:href>{FILED}</d:href></cal:no-uid-conflict></d:error>"#
                ),
            ),
            ("GET", FILED) => filed_copy(),
            ("PUT", FILED) if request.header("if-match") == Some("\"filed-1\"") => {
                Answer::new(204, "").header("ETag", "\"filed-2\"")
            }
            _ => Answer::new(500, ""),
        })
        .await;
        let stored = accept(&server).await.expect("the copy is answered");
        assert_eq!(stored.href.path(), FILED);
        assert_eq!(stored.etag, "\"filed-2\"");
        assert_eq!(
            sent(&server),
            [
                format!("GET {OWN}"),
                format!("PUT {OWN}"),
                format!("GET {FILED}"),
                format!("PUT {FILED}")
            ]
        );
        let put = &server.requests()[3];
        assert!(put.body.contains("PARTSTAT=ACCEPTED"), "{}", put.body);
        // The cloud's copy is what is written back, not the mail's.
        assert!(put.body.contains("X-CLOUD-FIELD:kept"), "{}", put.body);
    }

    #[tokio::test]
    async fn nextclouds_own_copy_is_found_by_its_uid() {
        // Nextcloud refuses with 400 and names nothing; its copy is found
        // with one calendar-query (another event's UID merely contains
        // this one and is passed over).
        let server = StandIn::start(|request| match (request.method.as_str(), request.path.as_str()) {
            ("GET", OWN) => Answer::new(404, ""),
            ("PUT", OWN) => Answer::new(
                400,
                r#"<d:error xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns"><s:exception>Sabre\DAV\Exception\BadRequest</s:exception><s:message>Calendar object with uid already exists in this calendar collection.</s:message></d:error>"#,
            ),
            ("REPORT", CALENDAR) => {
                let other = invitation("", "").replace(UID, &format!("x-{UID}"));
                Answer::multistatus(&format!(
                    r#"<d:multistatus xmlns:d="DAV:" xmlns:cal="urn:ietf:params:xml:ns:caldav"><d:response><d:href>{CALENDAR}other.ics</d:href><d:propstat><d:prop><d:getetag>"o"</d:getetag><cal:calendar-data>{other}</cal:calendar-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>{FILED}</d:href><d:propstat><d:prop><d:getetag>"filed-1"</d:getetag><cal:calendar-data>{}</cal:calendar-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#,
                    invitation("", "X-CLOUD-FIELD:kept\r\n")
                ))
            }
            ("PUT", FILED) if request.header("if-match") == Some("\"filed-1\"") => {
                Answer::new(204, "").header("ETag", "\"filed-2\"")
            }
            _ => Answer::new(500, ""),
        })
        .await;
        let stored = accept(&server).await.expect("the copy is answered");
        assert_eq!(stored.href.path(), FILED);
        assert_eq!(
            sent(&server),
            [
                format!("GET {OWN}"),
                format!("PUT {OWN}"),
                format!("REPORT {CALENDAR}"),
                format!("PUT {FILED}")
            ]
        );
        let query = &server.requests()[2];
        assert!(query.body.contains("calendar-query") && query.body.contains(UID));
        assert!(server.requests()[3].body.contains("X-CLOUD-FIELD:kept"));
    }

    #[tokio::test]
    async fn a_refusal_for_another_reason_stays_an_error() {
        let server = StandIn::start(|request| match request.method.as_str() {
            "GET" => Answer::new(404, ""),
            "PUT" => Answer::new(
                403,
                r#"<d:error xmlns:d="DAV:"><d:need-privileges/></d:error>"#,
            ),
            // No event with that UID.
            "REPORT" => Answer::multistatus(r#"<d:multistatus xmlns:d="DAV:"/>"#),
            _ => Answer::new(500, ""),
        })
        .await;
        let err = accept(&server).await.expect_err("refused");
        assert!(err.to_string().contains("403"), "{err}");
    }
}
