/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What went wrong at a DNS provider, and what a DNS task does about it.
//!
//! A publish or a removal asks the provider once per record set. Each
//! failure is sorted into a [`Cause`], which answers three questions:
//!
//! - does the run stop here? Refused credentials, a zone the provider does
//!   not have, a rate limit and a provider that cannot be reached are the
//!   same for every record, so asking again for the next one only adds
//!   requests (and, for refused credentials, counts as more failed
//!   sign-ins against this server's address at the provider);
//! - is the task tried again later? Only when what failed may pass on its
//!   own. Refused credentials and a missing zone decide that alone: they
//!   stay failed whatever else went wrong in the same run;
//! - what does the administrator read? One short line per distinct cause
//!   with the records it hit ([`RunReport::reason`]). The provider's whole
//!   answer goes to the log, not into the stored reason.

use dns_update::Error as DnsUpdateError;
use std::fmt::Write;

/// Why one record set could not be published or removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cause {
    /// HTTP 401 or 403: the token or key is wrong, expired or lacks the
    /// right. Trying again cannot help until an administrator changes it.
    Credentials,
    /// The provider's account has no zone for the domain.
    ZoneMissing,
    /// HTTP 429. Passes on its own; more requests now make it worse.
    RateLimited,
    /// No answer: the connection failed or timed out.
    Unreachable,
    /// The provider answered that it failed (HTTP 5xx, SERVFAIL). This can
    /// be about one record, so the others are still tried.
    ProviderFailing,
    /// The provider refused this change (a bad value, a name it will not
    /// take). About this record only, and trying again gives the same.
    Refused,
    /// The server itself left the record as it is (say, a publish that
    /// would cut an MX set down to one host).
    Declined,
}

impl Cause {
    /// Whether the rest of the run is skipped.
    pub(super) fn stops_run(self) -> bool {
        matches!(
            self,
            Cause::Credentials | Cause::ZoneMissing | Cause::RateLimited | Cause::Unreachable
        )
    }

    /// Whether the task stays failed however the other records went.
    fn is_final(self) -> bool {
        matches!(self, Cause::Credentials | Cause::ZoneMissing)
    }

    /// Whether the failure may pass on its own.
    fn may_pass(self) -> bool {
        matches!(
            self,
            Cause::RateLimited | Cause::Unreachable | Cause::ProviderFailing
        )
    }

    /// How the stored reason names the cause. Hearth shows these lines to
    /// an administrator, so they are plain and stay the same.
    fn sentence(self) -> &'static str {
        match self {
            Cause::Credentials => "The DNS provider refused the credentials",
            Cause::ZoneMissing => "The DNS provider has no zone for this domain",
            Cause::RateLimited => "The DNS provider is limiting requests",
            Cause::Unreachable => "The DNS provider could not be reached",
            Cause::ProviderFailing => "The DNS provider failed",
            Cause::Refused => "The DNS provider refused the change",
            Cause::Declined => "Left as it is",
        }
    }
}

/// One failed record set: its cause and a short detail for the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Failure {
    pub(super) cause: Cause,
    pub(super) detail: String,
}

impl Failure {
    /// A failure the provider reported.
    pub(super) fn provider(err: &DnsUpdateError) -> Self {
        Failure {
            cause: classify(err),
            detail: short_detail(err),
        }
    }

    /// A record the server chose to leave alone, and why.
    pub(super) fn declined(why: impl Into<String>) -> Self {
        Failure {
            cause: Cause::Declined,
            detail: why.into(),
        }
    }
}

/// Sorts a provider's error into its cause.
pub(super) fn classify(err: &DnsUpdateError) -> Cause {
    match err {
        DnsUpdateError::Unauthorized => Cause::Credentials,
        // The HTTP layer turns every 404 into this. Record lookups answer
        // 200 with an empty list, so a 404 is the zone (or the account).
        DnsUpdateError::NotFound => Cause::ZoneMissing,
        DnsUpdateError::Api(reason) => {
            if reason.starts_with("Failed to send request")
                || reason.starts_with("Failed to read response")
            {
                return Cause::Unreachable;
            }
            match http_status(reason) {
                Some(401 | 403) => Cause::Credentials,
                Some(404) => Cause::ZoneMissing,
                Some(429) => Cause::RateLimited,
                Some(500..=599) => Cause::ProviderFailing,
                Some(_) => Cause::Refused,
                None if names_missing_zone(reason) => Cause::ZoneMissing,
                None => Cause::Refused,
            }
        }
        // RFC 2136: the connection or a timeout
        DnsUpdateError::Client(reason) => {
            if reason.starts_with("io error")
                || reason.contains("timed out")
                || reason.starts_with("no connections available")
                || reason.starts_with("resource too busy")
            {
                Cause::Unreachable
            } else {
                Cause::Refused
            }
        }
        // RFC 2136: the server's response code, as hickory names it
        DnsUpdateError::Response(rcode) => match rcode.as_str() {
            "Server Failure" => Cause::ProviderFailing,
            // NOTAUTH (the server is not authoritative for the zone, or the
            // key is not allowed to update it) and NOTZONE
            "Not authorized" | "Name not in zone" => Cause::ZoneMissing,
            // BADSIG, BADKEY, BADTIME: the TSIG key or the clock
            "TSIG Failure" | "Key not recognized" | "Signature out of time window" => {
                Cause::Credentials
            }
            _ => Cause::Refused,
        },
        _ => Cause::Refused,
    }
}

/// The status of an `HTTP <status>[: body]` error of the provider library.
fn http_status(reason: &str) -> Option<u16> {
    let status = reason.strip_prefix("HTTP ")?;
    status.get(..3)?.parse().ok()
}

/// Whether a provider's own message says it has no zone for the name. The
/// providers find the zone before anything else and each words it its own
/// way ("No Cloudflare zone found for ...", "LuaDNS zone ... not found").
fn names_missing_zone(reason: &str) -> bool {
    let reason = reason.to_ascii_lowercase();
    reason.contains("zone")
        && (reason.contains("not found")
            || reason.contains("zone found for")
            || reason.contains("no matching")
            || reason.contains("zone matches"))
}

/// The longest detail a stored reason carries for one cause.
const MAX_DETAIL: usize = 160;

/// A short form of the provider's error for the stored reason: the HTTP
/// status and the provider's own message when its answer has one, never the
/// whole answer, and no URL beyond its host.
pub(super) fn short_detail(err: &DnsUpdateError) -> String {
    let text = match err {
        DnsUpdateError::Unauthorized => "HTTP 401".to_string(),
        DnsUpdateError::NotFound => "HTTP 404".to_string(),
        DnsUpdateError::BadRequest => "HTTP 400".to_string(),
        DnsUpdateError::Api(reason) => match (http_status(reason), reason.split_once(": ")) {
            (Some(status), Some((_, body))) => {
                let messages = provider_messages(body);
                if messages.is_empty() {
                    format!("HTTP {status}: {body}")
                } else {
                    format!("HTTP {status}: {}", messages.join("; "))
                }
            }
            // Some providers' errors are the status's name and the whole
            // answer ("BadRequest {json}"): the status and the messages
            _ => match named_status(reason) {
                Some((status, body)) => {
                    let messages = provider_messages(body);
                    if messages.is_empty() {
                        status
                    } else {
                        format!("{status}: {}", messages.join("; "))
                    }
                }
                None => reason.clone(),
            },
        },
        other => other.to_string(),
    };
    truncate(&redact_urls(&text), MAX_DETAIL)
}

/// An error written as a status's name and the provider's JSON answer
/// (`BadRequest {"success":false,...}`): the status as `HTTP <code>` when
/// the name is a known one (else the name itself) and the answer.
fn named_status(reason: &str) -> Option<(String, &str)> {
    let (name, body) = reason.split_once(' ')?;
    if !body.trim_start().starts_with('{') || !name.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return None;
    }
    let status = match name {
        "BadRequest" => "HTTP 400".to_string(),
        "Unauthorized" => "HTTP 401".to_string(),
        "Forbidden" => "HTTP 403".to_string(),
        "NotFound" => "HTTP 404".to_string(),
        "TooManyRequests" => "HTTP 429".to_string(),
        name => name.to_string(),
    };
    Some((status, body))
}

/// The values of the `"message"` fields of a provider's JSON answer, each
/// once. The library cuts long answers short, so the text is searched, not
/// parsed.
fn provider_messages(body: &str) -> Vec<String> {
    let mut messages: Vec<String> = Vec::new();
    let mut rest = body;
    while let Some(at) = rest.find("\"message\"") {
        rest = &rest[at + "\"message\"".len()..];
        let Some(value) = rest.trim_start().strip_prefix(':') else {
            continue;
        };
        let Some(value) = value.trim_start().strip_prefix('"') else {
            continue;
        };
        // Up to the closing quote, taking `\"` as part of the text
        let mut message = String::new();
        let mut chars = value.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => break,
                '\\' => message.extend(chars.next()),
                ch => message.push(ch),
            }
        }
        let message = message.trim().to_string();
        if !message.is_empty() && !messages.contains(&message) {
            messages.push(message);
        }
    }
    messages
}

/// Cuts every URL in `text` down to its scheme and host. Some providers
/// carry the token in the path or the query, and the HTTP client names the
/// whole URL in its errors; neither the stored reason nor the log gets it.
pub(super) fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    // The next URL of either scheme, whichever comes first
    let next_url = |text: &str| match (text.find("http://"), text.find("https://")) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    while let Some(at) = next_url(rest) {
        out.push_str(&rest[..at]);
        let url_end = rest[at..]
            .find(|ch: char| ch.is_whitespace() || matches!(ch, ')' | '"' | '\'' | '>' | ','))
            .map_or(rest.len(), |end| at + end);
        let url = &rest[at..url_end];
        let after_scheme = url.find("://").map_or(0, |i| i + 3);
        let host_end = url[after_scheme..]
            .find(['/', '?', '#'])
            .map_or(url.len(), |end| after_scheme + end);
        // "to https://host/path: error" keeps its colon
        let host = &url[..host_end];
        out.push_str(host.trim_end_matches(':'));
        if url.ends_with(':') {
            out.push(':');
        }
        rest = &rest[url_end..];
    }
    out.push_str(rest);
    out
}

/// `text` on one line, cut at `max` characters.
fn truncate(text: &str, max: usize) -> String {
    let mut line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > max {
        line = line.chars().take(max).collect();
        line.push_str("...");
    }
    line
}

/// How many record names one line of the reason lists before it counts
/// the rest.
const MAX_NAMES: usize = 12;

/// Everything that failed in one run, grouped for the reason.
#[derive(Debug, Default)]
pub(super) struct RunReport {
    /// One entry per distinct cause and detail, in the order met, with the
    /// record sets it hit (`name/TYPE`).
    failures: Vec<(Failure, Vec<String>)>,
    /// The record sets a stopped run never asked the provider about.
    not_tried: Vec<String>,
}

impl RunReport {
    /// Notes that `record` (`name/TYPE`) failed. Returns whether the run
    /// stops here.
    pub(super) fn failed(&mut self, record: String, failure: Failure) -> bool {
        let stops = failure.cause.stops_run();
        match self
            .failures
            .iter_mut()
            .find(|(known, _)| *known == failure)
        {
            Some((_, records)) => records.push(record),
            None => self.failures.push((failure, vec![record])),
        }
        stops
    }

    /// Notes the record sets left untried by a run that stopped.
    pub(super) fn not_tried(&mut self, records: impl IntoIterator<Item = String>) {
        self.not_tried.extend(records);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.failures.is_empty()
    }

    /// Whether the task is worth trying again: nothing final went wrong,
    /// and something that did may pass on its own.
    pub(super) fn retry(&self) -> bool {
        let causes = || self.failures.iter().map(|(failure, _)| failure.cause);
        !causes().any(Cause::is_final) && causes().any(Cause::may_pass)
    }

    /// The reason stored with the task: one line per distinct cause with
    /// the records it hit, then what a stopped run did not try.
    pub(super) fn reason(&self) -> String {
        let mut reason = String::new();
        for (failure, records) in &self.failures {
            if !reason.is_empty() {
                reason.push('\n');
            }
            reason.push_str(failure.cause.sentence());
            if !failure.detail.is_empty() {
                let _ = write!(reason, " ({})", failure.detail);
            }
            reason.push_str(": ");
            push_names(&mut reason, records);
        }
        if !self.not_tried.is_empty() {
            let _ = write!(reason, "\nNot tried after that: ");
            push_names(&mut reason, &self.not_tried);
        }
        reason
    }
}

/// Lists up to [`MAX_NAMES`] names and counts the rest.
fn push_names(out: &mut String, names: &[String]) {
    for (i, name) in names.iter().take(MAX_NAMES).enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(name);
    }
    if names.len() > MAX_NAMES {
        let _ = write!(out, " and {} more", names.len() - MAX_NAMES);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api(reason: &str) -> DnsUpdateError {
        DnsUpdateError::Api(reason.to_string())
    }

    /// Cloudflare's answers to a well-formed token it does not know, as the
    /// provider library reports them.
    const CLOUDFLARE_403: &str = r#"HTTP 403: {"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"messages":[],"result":null}"#;
    const CLOUDFLARE_429: &str = r#"HTTP 429: {"success":false,"errors":[{"code":10502,"message":"Too many authentication failures. Please try again later."}],"messages":[],"result":null}"#;

    #[test]
    fn provider_errors_are_sorted_by_cause() {
        for (err, cause) in [
            (DnsUpdateError::Unauthorized, Cause::Credentials),
            (api(CLOUDFLARE_403), Cause::Credentials),
            (api("HTTP 401"), Cause::Credentials),
            (DnsUpdateError::NotFound, Cause::ZoneMissing),
            (api("HTTP 404: no such zone"), Cause::ZoneMissing),
            (
                api("No Cloudflare zone found for example.org"),
                Cause::ZoneMissing,
            ),
            (api("LuaDNS zone example.org not found"), Cause::ZoneMissing),
            (
                api("No matching managed zone for example.org"),
                Cause::ZoneMissing,
            ),
            (
                DnsUpdateError::Response("Name not in zone".into()),
                Cause::ZoneMissing,
            ),
            (api(CLOUDFLARE_429), Cause::RateLimited),
            (api("HTTP 429"), Cause::RateLimited),
            (
                api("Failed to send request to https://dns.test/zones: reset"),
                Cause::Unreachable,
            ),
            (
                api("Failed to read response from https://dns.test/zones: eof"),
                Cause::Unreachable,
            ),
            (
                DnsUpdateError::Client("request timed out".into()),
                Cause::Unreachable,
            ),
            (
                DnsUpdateError::Client("io error: connection refused".into()),
                Cause::Unreachable,
            ),
            (api("HTTP 503: unavailable"), Cause::ProviderFailing),
            (api("HTTP 500"), Cause::ProviderFailing),
            (
                DnsUpdateError::Response("Server Failure".into()),
                Cause::ProviderFailing,
            ),
            (
                DnsUpdateError::Response("TSIG Failure".into()),
                Cause::Credentials,
            ),
            (DnsUpdateError::BadRequest, Cause::Refused),
            (api("BadRequest invalid content"), Cause::Refused),
            (api("HTTP 422: bad value"), Cause::Refused),
            (
                DnsUpdateError::Response("Query Refused".into()),
                Cause::Refused,
            ),
            (
                DnsUpdateError::Client("a.test is not in the DNS zone example.org".into()),
                Cause::Refused,
            ),
        ] {
            assert_eq!(classify(&err), cause, "{err}");
        }
    }

    #[test]
    fn only_what_is_the_same_for_every_record_stops_a_run() {
        for (cause, stops) in [
            (Cause::Credentials, true),
            (Cause::ZoneMissing, true),
            (Cause::RateLimited, true),
            (Cause::Unreachable, true),
            (Cause::ProviderFailing, false),
            (Cause::Refused, false),
            (Cause::Declined, false),
        ] {
            assert_eq!(cause.stops_run(), stops, "{cause:?}");
        }
    }

    fn report(failures: &[(&str, DnsUpdateError)]) -> RunReport {
        let mut report = RunReport::default();
        for (record, err) in failures {
            report.failed(record.to_string(), Failure::provider(err));
        }
        report
    }

    #[test]
    fn refused_credentials_win_over_anything_that_may_pass() {
        // The fault: 403 for the first records, then 429 for the rest, was
        // tried again because of the 429
        let both = report(&[
            ("a.example.org/TXT", api(CLOUDFLARE_403)),
            ("b.example.org/TXT", api(CLOUDFLARE_429)),
        ]);
        assert!(!both.retry(), "{}", both.reason());
        // In either order
        let both = report(&[
            ("a.example.org/TXT", api("HTTP 503")),
            ("b.example.org/TXT", DnsUpdateError::Unauthorized),
        ]);
        assert!(!both.retry(), "{}", both.reason());
        let missing = report(&[
            ("a.example.org/TXT", api("HTTP 503")),
            ("b.example.org/TXT", DnsUpdateError::NotFound),
        ]);
        assert!(!missing.retry(), "{}", missing.reason());
    }

    #[test]
    fn what_may_pass_is_tried_again() {
        assert!(report(&[("a.example.org/TXT", api("HTTP 503"))]).retry());
        assert!(report(&[("a.example.org/TXT", api("HTTP 429"))]).retry());
        // A refused record next to a failing provider: the task is tried
        // again for the one that may pass
        assert!(
            report(&[
                ("a.example.org/TXT", api("HTTP 503")),
                ("b.example.org/TXT", DnsUpdateError::BadRequest),
            ])
            .retry()
        );
        assert!(!report(&[("a.example.org/TXT", DnsUpdateError::BadRequest)]).retry());
        let mut declined = RunReport::default();
        declined.failed("example.org/MX".into(), Failure::declined("kept"));
        assert!(!declined.retry());
    }

    #[test]
    fn the_reason_has_one_short_line_per_cause() {
        let mut report = report(&[
            ("_dmarc.example.org/TXT", api("HTTP 503: upstream")),
            ("example.org/MX", api("HTTP 503: upstream")),
            ("example.org/TXT", api(CLOUDFLARE_403)),
        ]);
        report.not_tried(["mta-sts.example.org/CNAME".to_string()]);
        assert_eq!(
            report.reason(),
            "The DNS provider failed (HTTP 503: upstream): _dmarc.example.org/TXT, example.org/MX\n\
             The DNS provider refused the credentials (HTTP 403: Invalid access token): example.org/TXT\n\
             Not tried after that: mta-sts.example.org/CNAME"
        );
    }

    #[test]
    fn a_long_list_of_records_is_counted() {
        let mut report = RunReport::default();
        for i in 0..15 {
            report.failed(
                format!("r{i}.example.org/TXT"),
                Failure::provider(&api("HTTP 500")),
            );
        }
        let reason = report.reason();
        assert!(
            reason.ends_with("r11.example.org/TXT and 3 more"),
            "{reason}"
        );
        assert_eq!(reason.lines().count(), 1, "{reason}");
    }

    #[test]
    fn the_detail_is_the_providers_message_not_its_whole_answer() {
        assert_eq!(
            short_detail(&api(CLOUDFLARE_403)),
            "HTTP 403: Invalid access token"
        );
        assert_eq!(
            short_detail(&api(CLOUDFLARE_429)),
            "HTTP 429: Too many authentication failures. Please try again later."
        );
        assert_eq!(short_detail(&api("HTTP 502")), "HTTP 502");
        // A status's name and the whole answer, as Cloudflare's refusal of
        // a malformed token comes: the status and the messages only
        assert_eq!(
            short_detail(&api(
                r#"BadRequest {"success":false,"errors":[{"code":6003,"message":"Invalid request headers","error_chain":[{"code":6111,"message":"Invalid format for Authorization header"}]}],"messages":[],"result":null}"#
            )),
            "HTTP 400: Invalid request headers; Invalid format for Authorization header"
        );
        assert_eq!(
            short_detail(&api(r#"BadRequest {"success":false}"#)),
            "HTTP 400"
        );
        assert_eq!(short_detail(&DnsUpdateError::Unauthorized), "HTTP 401");
        // An answer that is not JSON is cut short
        let long = format!("HTTP 500: {}", "x".repeat(400));
        let detail = short_detail(&api(&long));
        assert!(detail.len() < 180 && detail.ends_with("..."), "{detail}");
        // A message cut off by the library is still found
        assert_eq!(
            short_detail(&api(
                r#"HTTP 403: {"errors":[{"message":"No \"edit\" right"},{"mess"#
            )),
            "HTTP 403: No \"edit\" right"
        );
    }

    #[test]
    fn urls_lose_everything_after_the_host() {
        assert_eq!(
            redact_urls(
                "Failed to send request to https://dyn.test/update?token=s3cret&ip=1: error sending request for url (https://dyn.test/update?token=s3cret&ip=1)"
            ),
            "Failed to send request to https://dyn.test: error sending request for url (https://dyn.test)"
        );
        assert_eq!(
            redact_urls("see http://a.test:8080/k/s3cret and https://b.test"),
            "see http://a.test:8080 and https://b.test"
        );
        assert_eq!(redact_urls("no address here"), "no address here");
        let detail = short_detail(&api(
            "Failed to send request to https://dyn.test/update?token=s3cret: timed out",
        ));
        assert!(!detail.contains("s3cret"), "{detail}");
        assert_eq!(
            detail,
            "Failed to send request to https://dyn.test: timed out"
        );
    }
}
