/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::{
    Email, Recipient, SpamFilterContext, SpamFilterInput, SpamFilterOutput, SpamFilterResult,
    TextPart,
};
use common::{Server, config::mailstore::spamfilter::Location};
use mail_parser::{Header, parsers::MessageStream};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    hash::{Hash, Hasher},
};

pub mod classifier;
pub mod date;
pub mod dmarc;
pub mod domain;
pub mod ehlo;
pub mod from;
pub mod headers;
pub mod html;
pub mod init;
pub mod ip;
pub mod llm; // Hearth Mail: AI spam classification
pub mod messageid;
pub mod mime;
mod mime_types;
pub mod pyzor;
pub mod qr; // Hearth Mail: #401, links in QR codes
pub mod received;
pub mod recipient;
pub mod replyto;
pub mod rules;
pub mod score;
pub mod subject;
pub mod url;

impl SpamFilterInput<'_> {
    pub fn header_as_address(&self, header: &Header<'_>) -> Option<Cow<'_, str>> {
        self.message
            .raw_message()
            .get(header.offset_start as usize..header.offset_end as usize)
            .map(|bytes| MessageStream::new(bytes).parse_address())
            .and_then(|addr| addr.into_address())
            .and_then(|addr| addr.into_list().into_iter().next())
            .and_then(|addr| addr.address)
    }
}

impl SpamFilterOutput<'_> {
    pub fn all_recipients(&self) -> impl Iterator<Item = &Recipient> {
        self.recipients_to
            .iter()
            .chain(self.recipients_cc.iter())
            .chain(self.recipients_bcc.iter())
    }

    // Hearth Mail: the recipients' addresses as a set, for a check that asks about
    // each address of the text
    pub(crate) fn recipient_emails(&self) -> HashSet<&Email> {
        self.all_recipients().map(|rcpt| &rcpt.email).collect()
    }

    // Hearth Mail: the recipients' registrable domains, for a check that asks
    // about each link of the text
    pub(crate) fn recipient_domains(&self) -> HashSet<&str> {
        self.all_recipients()
            .map(|rcpt| rcpt.email.domain_part.sld_or_default())
            .collect()
    }
}

impl SpamFilterContext<'_> {
    pub fn text_body(&self) -> Option<&str> {
        self.input
            .message
            .text_body
            .first()
            .or_else(|| self.input.message.html_body.first())
            .and_then(|idx| self.output.text_parts.get(*idx as usize))
            .and_then(|part| match part {
                TextPart::Plain { text_body, .. } => Some(*text_body),
                TextPart::Html { text_body, .. } => Some(text_body.as_str()),
                TextPart::None => None,
            })
    }
}

impl SpamFilterResult {
    pub fn add_tag(&mut self, tag: impl Into<String>) {
        self.tags.insert(tag.into());
    }

    pub fn has_tag(&self, tag: impl AsRef<str>) -> bool {
        self.tags.contains(tag.as_ref())
    }
}

#[derive(Debug)]
pub struct ElementLocation<T> {
    pub element: T,
    pub location: Location,
}

impl<T: Hash> Hash for ElementLocation<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.element.hash(state);
    }
}

impl<T: PartialEq> PartialEq for ElementLocation<T> {
    fn eq(&self, other: &Self) -> bool {
        self.element.eq(&other.element)
    }
}

impl<T: Eq> Eq for ElementLocation<T> {}

impl<T> ElementLocation<T> {
    pub fn new(element: T, location: impl Into<Location>) -> Self {
        Self {
            element,
            location: location.into(),
        }
    }
}

// Hearth Mail: the most distinct names one check has looked up as local or trusted.
// Each is a lookup-store probe and up to two registry reads, one after the
// other, and a message may name 100,000 domains. The names past it are
// treated as not trusted, as the links are (url.rs).
const MAX_TRUST_LOOKUPS: usize = 50;

// Hearth Mail: a longer name, in bytes, is no domain and isn't looked up
const MAX_DOMAIN_LEN: usize = 1_024;

// Hearth Mail: whether the names one check asks about are local or trusted, each
// looked up once
#[derive(Default)]
pub(crate) struct TrustLookups {
    answers: HashMap<String, bool>,
}

impl TrustLookups {
    // The answer without a lookup, or None when the name should be looked up
    fn known(&self, domain: &str) -> Option<bool> {
        match self.answers.get(domain) {
            Some(answer) => Some(*answer),
            None => (self.answers.len() >= MAX_TRUST_LOOKUPS || domain.len() > MAX_DOMAIN_LEN)
                .then_some(false),
        }
    }

    pub(crate) async fn is_trusted(&mut self, server: &Server, domain: &str, span_id: u64) -> bool {
        match self.known(domain) {
            Some(answer) => answer,
            None => {
                let answer = is_trusted_domain(server, domain, span_id).await;
                self.answers.insert(domain.to_string(), answer);
                answer
            }
        }
    }
}

// Hearth Mail: the order in which a message's names are looked up: the sender's
// own first, so that names in the text can't use the lookups up
pub(crate) fn lookup_order(location: Location) -> u8 {
    match location {
        Location::HeaderReceived | Location::HeaderMid => 1,
        Location::BodyText | Location::BodyHtml | Location::Attachment | Location::QrCode => 2,
        _ => 0,
    }
}

pub(crate) async fn is_trusted_domain(server: &Server, domain: &str, span_id: u64) -> bool {
    if let Some(store) = server.get_lookup_store("trusted-domains") {
        match store.key_exists(domain).await {
            Ok(true) => return true,
            Ok(false) => (),
            Err(err) => {
                trc::error!(err.span_id(span_id).caused_by(trc::location!()));
            }
        }
    }

    match server.domain(domain).await {
        Ok(result) => result.is_some(),
        Err(err) => {
            trc::error!(err.span_id(span_id).caused_by(trc::location!()));
            false
        }
    }
}

pub(crate) async fn is_url_redirector(server: &Server, url: &str, span_id: u64) -> bool {
    if let Some(store) = server.get_lookup_store("url-redirectors") {
        match store.key_exists(url).await {
            Ok(result) => result,
            Err(err) => {
                trc::error!(err.span_id(span_id).caused_by(trc::location!()));
                false
            }
        }
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_DOMAIN_LEN, MAX_TRUST_LOOKUPS, TrustLookups, lookup_order};
    use common::config::mailstore::spamfilter::Location;

    #[test]
    fn trust_lookups_are_capped() {
        let mut trust = TrustLookups::default();
        let mut lookups = 0;
        for i in 0..100_000 {
            let domain = format!("d{}.com", i / 2);
            if trust.known(&domain).is_none() {
                lookups += 1;
                trust.answers.insert(domain, i == 0);
            }
        }
        assert_eq!(lookups, MAX_TRUST_LOOKUPS);
        assert_eq!(trust.known("d0.com"), Some(true));
        assert_eq!(trust.known("d1.com"), Some(false));
        assert_eq!(trust.known("d99.com"), Some(false));

        let trust = TrustLookups::default();
        assert_eq!(trust.known("d0.com"), None);
        assert_eq!(trust.known(&"d".repeat(MAX_DOMAIN_LEN + 1)), Some(false));
    }

    #[test]
    fn the_senders_names_are_looked_up_first() {
        assert!(lookup_order(Location::HeaderFrom) < lookup_order(Location::HeaderReceived));
        assert!(lookup_order(Location::HeaderReceived) < lookup_order(Location::BodyText));
    }
}
