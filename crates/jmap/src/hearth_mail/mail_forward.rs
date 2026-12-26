/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! `hearth-mail:MailForward`: where an account's mail goes on to, set by an
//! administrator (Hearth's Administration, Mailboxes). The id is the
//! account's. `/get` lists the accounts that forward, `/set` update sets one
//! (`to`, `keepCopy`), destroy ends it. The delivery itself is in
//! `email::message::delivery`.

use common::{Server, auth::AccessToken};
use hearth_mail_features::forward::{self, Forward};
use jmap_proto::{
    error::set::SetError,
    method::{
        get::{GetRequest, GetResponse},
        set::{SetRequest, SetResponse},
    },
    object::hearth_mail_mail_forward::{MailForward, MailForwardProperty as P, MailForwardValue},
    request::IntoValid,
};
use jmap_tools::{Key, Map, Value};
use types::id::Id;

const ALL: &[P] = &[P::Id, P::To, P::KeepCopy];

fn to_value(
    account_id: u32,
    forward: &Forward,
    properties: &[P],
) -> Value<'static, P, MailForwardValue> {
    let mut out = Map::with_capacity(properties.len());
    for property in properties {
        let value = match property {
            P::Id => Value::Element(MailForwardValue::Id(Id::from(account_id))),
            P::To => Value::Str(forward.to.clone().into()),
            P::KeepCopy => Value::Bool(forward.keep_copy),
        };
        out.insert_unchecked(Key::Property(property.clone()), value);
    }
    Value::Object(out)
}

/// Whether the caller manages the account: any at server level, the
/// tenant's own inside one.
async fn in_reach(server: &Server, access_token: &AccessToken, account_id: u32) -> bool {
    server.account(account_id).await.is_ok_and(|account| {
        access_token
            .tenant_id()
            .is_none_or(|tenant_id| account.id_tenant == Some(tenant_id))
    })
}

/// `hearth-mail:MailForward/get`.
pub async fn get(
    server: &Server,
    access_token: &AccessToken,
    mut request: GetRequest<MailForward>,
) -> trc::Result<GetResponse<MailForward>> {
    let properties = request.unwrap_properties(ALL);
    let (ids, not_found) = request.unwrap_ids(server.core.jmap.get_max_objects)?;
    let mut response = GetResponse {
        account_id: request.account_id.into(),
        state: None,
        list: Vec::new(),
        not_found,
    };
    match ids {
        None => {
            for (account_id, forward) in forward::all(server.store()).await? {
                if in_reach(server, access_token, account_id).await {
                    response
                        .list
                        .push(to_value(account_id, &forward, &properties));
                }
            }
        }
        Some(ids) => {
            for id in ids {
                let account_id = id.document_id();
                match forward::get(server.store(), account_id).await? {
                    Some(forward) if in_reach(server, access_token, account_id).await => {
                        response
                            .list
                            .push(to_value(account_id, &forward, &properties));
                    }
                    _ => response.push_not_found(id),
                }
            }
        }
    }
    Ok(response)
}

/// `hearth-mail:MailForward/set`.
pub async fn set(
    server: &Server,
    access_token: &AccessToken,
    mut request: SetRequest<'_, MailForward>,
) -> trc::Result<SetResponse<MailForward>> {
    let mut response = SetResponse::from_request(&request, server.core.jmap.set_max_objects)?;
    let data = server.store();
    for (client_id, _) in request.unwrap_create() {
        response.not_created.append(
            client_id,
            SetError::forbidden().with_description("Update the account's id instead."),
        );
    }
    for (id, value) in request.unwrap_update().into_valid() {
        let account_id = id.document_id();
        if !in_reach(server, access_token, account_id).await {
            response.not_updated.append(id, SetError::not_found());
            continue;
        }
        let mut forward = forward::get(data, account_id).await?.unwrap_or_default();
        let mut wrong = None;
        for (key, value) in value.into_expanded_object() {
            match (&key, value) {
                (Key::Property(P::To), Value::Str(to)) => {
                    forward.to = to.trim().to_lowercase();
                }
                (Key::Property(P::KeepCopy), Value::Bool(keep)) => forward.keep_copy = keep,
                _ => {
                    wrong = Some(SetError::invalid_properties().with_property(key.into_owned()));
                    break;
                }
            }
        }
        if wrong.is_none() {
            let why = if !forward::is_address(&forward.to) {
                Some("Enter one address.")
            } else if server
                .account_id_from_email(&forward.to, false)
                .await?
                .is_some_and(|to| to == account_id)
            {
                Some("That is this mailbox's own address.")
            } else {
                None
            };
            wrong = why.map(|why| {
                SetError::invalid_properties()
                    .with_property(P::To)
                    .with_description(why)
            });
        }
        match wrong {
            Some(error) => response.not_updated.append(id, error),
            None => {
                forward::put(data, account_id, &forward).await?;
                response.updated.append(id, None);
            }
        }
    }
    for id in request.unwrap_destroy().into_valid() {
        let account_id = id.document_id();
        if !in_reach(server, access_token, account_id).await
            || forward::get(data, account_id).await?.is_none()
        {
            response.not_destroyed.append(id, SetError::not_found());
        } else {
            forward::clear(data, account_id).await?;
            response.destroyed.push(id);
        }
    }
    Ok(response)
}
