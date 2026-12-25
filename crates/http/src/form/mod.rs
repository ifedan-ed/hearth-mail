/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use chrono::Utc;
use common::{
    KV_RATE_LIMIT_CONTACT, Server,
    config::network::{ContactForm, FieldOrDefault},
    network::ip_rate_key,
    psl,
};
use email::message::delivery::{
    IngestMessage, IngestRecipient, LocalDeliveryStatus, MailDelivery, VerifiedSender,
};
use http_proto::*;
use http_proto::{HttpRequest, request::fetch_body};
use hyper::StatusCode;
use hyper::header::CONTENT_TYPE;
use mail_auth::common::cache::NoCache;
use mail_builder::{
    MessageBuilder,
    headers::{
        HeaderType,
        address::{Address, EmailAddress},
    },
    mime::make_boundary,
};
use serde_json::json;
use std::{borrow::Cow, fmt::Write, future::Future};
use store::write::BatchBuilder;
use trc::AddContext;
use utils::map::vec_map::VecMap;

pub trait FormHandler: Sync + Send {
    fn handle_contact_form(
        &self,
        session: &HttpSessionData,
        form: &ContactForm,
        form_data: FormData,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;
}

impl FormHandler for Server {
    async fn handle_contact_form(
        &self,
        session: &HttpSessionData,
        form: &ContactForm,
        form_data: FormData,
    ) -> trc::Result<HttpResponse> {
        // Validate rate
        if let Some(rate) = &form.rate
            && !session.remote_ip.is_loopback()
            && self
                .in_memory_store()
                .is_rate_allowed(
                    KV_RATE_LIMIT_CONTACT,
                    &ip_rate_key(&session.remote_ip),
                    rate,
                    false,
                )
                .await
                .caused_by(trc::location!())?
                .is_some()
        {
            return Err(trc::LimitEvent::TooManyRequests.into_err());
        }

        // Validate honeypot
        if form
            .field_honey_pot
            .as_ref()
            .is_some_and(|field| form_data.has_field(field))
        {
            return Err(trc::ResourceEvent::BadParameters
                .into_err()
                .details("Honey pot field present"));
        }

        // Obtain fields
        let from_email = form_data
            .get_or_default(&form.from_email)
            .trim()
            .to_lowercase();
        let from_subject = one_line(form_data.get_or_default(&form.from_subject));
        let from_name = one_line(form_data.get_or_default(&form.from_name));

        // Validate email
        let mut failure = None;
        let mut has_success = false;
        if !is_header_safe(&from_email) {
            failure = Some(Cow::Borrowed("Please enter a valid email address."));
        } else if form.validate_domain && from_email != form.from_email.default {
            if let Some(domain) = from_email.rsplit_once('@').and_then(|(local, domain)| {
                if !local.is_empty()
                    && domain.contains('.')
                    && psl::domain(domain.as_bytes()).is_some_and(|d| d.suffix().typ().is_some())
                {
                    Some(domain)
                } else {
                    None
                }
            }) {
                if self
                    .core
                    .smtp
                    .resolvers
                    .dns
                    .mx_lookup(domain, None::<&NoCache<_, _>>)
                    .await
                    .is_err()
                {
                    failure = Some(format!("No MX records found for domain {domain:?}. Please enter a valid email address.", ).into());
                }
            } else {
                failure = Some(Cow::Borrowed("Please enter a valid email address."));
            }
        }

        // Discard empty forms
        if failure.is_none() && form_data.fields().all(|(_, value)| value.trim().is_empty()) {
            failure = Some(Cow::Borrowed("Empty form"));
        }

        if failure.is_none() {
            // Build body
            let mut body = String::with_capacity(1024);
            for (field, value) in form_data.fields() {
                if !value.is_empty() {
                    body.push_str(field);
                    body.push_str(": ");
                    body.push_str(value);
                    body.push_str("\r\n");
                }
            }
            let _ = write!(
                &mut body,
                "Date: {}\r\n",
                Utc::now().format("%a, %d %b %Y %T %z")
            );
            let _ = write!(
                &mut body,
                "IP: {}:{}\r\n",
                session.remote_ip, session.remote_port
            );

            // Build message
            let message = MessageBuilder::new()
                .from((from_name.as_str(), from_email.as_str()))
                .header(
                    "To",
                    HeaderType::Address(Address::List(
                        form.rcpt_to
                            .iter()
                            .map(|rcpt| {
                                Address::Address(EmailAddress {
                                    name: None,
                                    email: rcpt.into(),
                                })
                            })
                            .collect(),
                    )),
                )
                .header("Auto-Submitted", HeaderType::Text("auto-generated".into()))
                .message_id(format!(
                    "{}@{}",
                    make_boundary("."),
                    self.core.network.server_name
                ))
                .subject(from_subject.as_str())
                .text_body(body)
                .write_to_vec()
                .unwrap_or_default();

            // Reserve and write blob
            let (message_blob, blob_hold) = self
                .put_temporary_blob(u32::MAX, &message, 60)
                .await
                .caused_by(trc::location!())?;

            for result in self
                .deliver_message(IngestMessage {
                    sender_address: from_email,
                    verified_sender: VerifiedSender::None,
                    return_path_verified: false,
                    recipients: form
                        .rcpt_to
                        .iter()
                        .map(|address| IngestRecipient {
                            address: address.clone(),
                            orcpt: None,
                            spam_percentage: None,
                        })
                        .collect(),
                    message_blob,
                    message_size: message.len() as u64,
                    session_id: session.session_id,
                })
                .await
                .status
            {
                match result {
                    LocalDeliveryStatus::Success => {
                        has_success = true;
                    }
                    LocalDeliveryStatus::TemporaryFailure { reason }
                    | LocalDeliveryStatus::PermanentFailure { reason, .. } => {
                        failure = Some(reason)
                    }
                }
            }

            // Remove blob hold
            let mut batch = BatchBuilder::new();
            batch.clear(blob_hold);
            self.store()
                .write(batch.build_all())
                .await
                .caused_by(trc::location!())?;

            // Suppress errors if there is at least one success
            if has_success {
                failure = None;
            }
        }

        Ok(JsonResponse::with_status(
            if has_success {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            },
            json!({
                "data": {
                    "success": has_success,
                    "details": failure,
                },
            }),
        )
        .into_http_response())
    }
}

/// Hearth Mail: a visitor's text as one header line: a line break in it would
/// start a header of the visitor's own.
fn one_line(text: &str) -> String {
    text.replace(|ch: char| ch.is_control(), " ")
        .trim()
        .to_string()
}

/// Hearth Mail: whether an address can stand between angle brackets in a header.
fn is_header_safe(address: &str) -> bool {
    !address
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '<' | '>'))
}

impl FormData {
    pub fn get_or_default<'x>(&'x self, field: &'x FieldOrDefault) -> &'x str {
        if let Some(field_name) = &field.field {
            self.get(field_name)
                .filter(|f| !f.is_empty())
                .unwrap_or(field.default.as_str())
        } else {
            field.default.as_str()
        }
    }
}

/// A posted form's fields, from a multipart or a URL-encoded body.
#[derive(Debug)]
pub struct FormData {
    fields: VecMap<String, String>,
}

impl FormData {
    pub async fn from_request(
        req: &mut HttpRequest,
        max_len: usize,
        session_id: u64,
    ) -> trc::Result<Self> {
        match (
            req.headers()
                .get(CONTENT_TYPE)
                .and_then(|h| h.to_str().ok())
                .and_then(|val| val.parse::<mime::Mime>().ok()),
            fetch_body(req, max_len, session_id).await,
        ) {
            (Some(content_type), Some(body)) => {
                let mut fields = VecMap::new();
                if let Some(boundary) = content_type.get_param(mime::BOUNDARY) {
                    for mut field in
                        form_data::FormData::new(&body[..], boundary.as_str()).flatten()
                    {
                        let value = String::from_utf8_lossy(&field.bytes().unwrap_or_default())
                            .into_owned();
                        fields.append(field.name, value);
                    }
                } else {
                    for (key, value) in http_proto::form_urlencoded::parse(&body) {
                        fields.append(key.into_owned(), value.into_owned());
                    }
                }
                Ok(FormData { fields })
            }
            _ => Err(trc::ResourceEvent::BadParameters
                .into_err()
                .details("Invalid post request")),
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(|v| v.as_str())
    }

    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.fields.remove(key)
    }

    pub fn has_field(&self, key: &str) -> bool {
        self.fields.get(key).is_some_and(|v| !v.is_empty())
    }

    pub fn fields(&self) -> impl Iterator<Item = (&String, &String)> {
        self.fields.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::{is_header_safe, one_line};

    #[test]
    fn a_visitor_adds_no_headers() {
        assert_eq!(
            one_line(" Hello\r\nFrom: boss@example.org\n"),
            "Hello  From: boss@example.org"
        );
        assert!(is_header_safe("ann.o'neil+shop@example.org"));
        assert!(!is_header_safe("a>\r\nfrom: <boss@example.org"));
        assert!(!is_header_safe("a\nx@example.org"));
    }
}
