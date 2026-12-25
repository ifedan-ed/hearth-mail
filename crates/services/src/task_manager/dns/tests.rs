/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The publish and removal runs against a stand-in provider: one zone in
//! memory that counts the requests it gets and can be told to fail them.

use super::*;
use dns_update::{MXRecord, SRVRecord};
use published::to_published;
use std::sync::Mutex;

// #292: a CAA record binds every name under the domain to this server's
// ACME account, so it has to be asked for.
#[test]
fn caa_is_off_by_default() {
    let defaults = registry::schema::structs::DnsManagementProperties::default();
    assert!(!defaults.publish_records.contains(&RecordType::Caa));
    assert!(defaults.publish_records.contains(&RecordType::Dkim));
}

fn mx(hosts: &[&str]) -> Vec<DnsRecord> {
    hosts
        .iter()
        .map(|host| {
            DnsRecord::MX(MXRecord {
                exchange: host.to_string(),
                priority: 10,
            })
        })
        .collect()
}

#[test]
fn an_mx_set_isnt_cut_to_one() {
    let three = mx(&["mail.example.com.", "mx2.example.com.", "mx3.example.com."]);
    assert_eq!(shrinks_mx_set(&three, &mx(&["mail.example.com."])), Some(3));
    // The same host twice is one host
    assert_eq!(
        shrinks_mx_set(&mx(&["a.test.", "A.test"]), &mx(&["b.test."])),
        None
    );
    assert_eq!(shrinks_mx_set(&three, &mx(&["a.test.", "b.test."])), None);
    assert_eq!(shrinks_mx_set(&mx(&["a.test."]), &mx(&["b.test."])), None);
    assert_eq!(shrinks_mx_set(&[], &mx(&["a.test."])), None);
}

/// One request a provider got.
struct Request {
    /// Its place in the run, from 0.
    nth: usize,
    /// "list", "replace" or "remove".
    op: &'static str,
    /// The owner name, as the list stores names.
    name: String,
}

/// A DNS provider holding one zone. `fail` is asked about every request
/// and may answer it with an error instead.
struct Provider {
    zone: Mutex<Vec<(String, DnsRecord)>>,
    fail: fn(&Request) -> Option<DnsUpdateError>,
    /// Every request received, as "op name/TYPE".
    requests: Mutex<Vec<String>>,
}

impl Provider {
    fn new(zone: Vec<(&str, DnsRecord)>, fail: fn(&Request) -> Option<DnsUpdateError>) -> Self {
        Provider {
            zone: Mutex::new(
                zone.into_iter()
                    .map(|(name, record)| (stored_name(name), record))
                    .collect(),
            ),
            fail,
            requests: Mutex::new(Vec::new()),
        }
    }

    fn working(zone: Vec<(&str, DnsRecord)>) -> Self {
        Self::new(zone, |_| None)
    }

    /// The same zone at a provider that behaves differently.
    fn now(self, fail: fn(&Request) -> Option<DnsUpdateError>) -> Self {
        Provider {
            zone: self.zone,
            fail,
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Counts the request and says whether it fails.
    fn request(
        &self,
        op: &'static str,
        name: &str,
        record_type: DnsRecordType,
    ) -> dns_update::Result<()> {
        let mut requests = self.requests.lock().unwrap();
        let request = Request {
            nth: requests.len(),
            op,
            name: stored_name(name),
        };
        requests.push(format!("{op} {}", label(name, record_type)));
        match (self.fail)(&request) {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    /// The zone as "name TYPE value" lines, sorted.
    fn zone(&self) -> Vec<String> {
        let mut zone: Vec<String> = self
            .zone
            .lock()
            .unwrap()
            .iter()
            .map(|(name, record)| format!("{name} {} {record}", record.as_type().as_str()))
            .collect();
        zone.sort();
        zone
    }
}

impl RrsetUpdater for Provider {
    fn list(
        &self,
        _origin: &str,
        name: &str,
        record_type: DnsRecordType,
    ) -> impl Future<Output = dns_update::Result<Vec<DnsRecord>>> + Send {
        let result = self.request("list", name, record_type).map(|()| {
            self.zone
                .lock()
                .unwrap()
                .iter()
                .filter(|(at, record)| *at == stored_name(name) && record.as_type() == record_type)
                .map(|(_, record)| record.clone())
                .collect()
        });
        async move { result }
    }

    fn replace(
        &self,
        _origin: &str,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
    ) -> impl Future<Output = dns_update::Result<()>> + Send {
        let result = self.request("replace", name, record_type).map(|()| {
            let name = stored_name(name);
            let mut zone = self.zone.lock().unwrap();
            zone.retain(|(at, record)| !(*at == name && record.as_type() == record_type));
            zone.extend(records.into_iter().map(|record| (name.clone(), record)));
        });
        async move { result }
    }

    fn remove(
        &self,
        _origin: &str,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
    ) -> impl Future<Output = dns_update::Result<()>> + Send {
        let result = self.request("remove", name, record_type).map(|()| {
            let name = stored_name(name);
            self.zone
                .lock()
                .unwrap()
                .retain(|(at, record)| !(*at == name && records.contains(record)));
        });
        async move { result }
    }
}

fn txt(value: &str) -> DnsRecord {
    DnsRecord::TXT(value.to_string())
}

fn cname(target: &str) -> DnsRecord {
    DnsRecord::CNAME(target.to_string())
}

fn srv(port: u16) -> DnsRecord {
    DnsRecord::SRV(SRVRecord {
        target: "mail.example.org.".to_string(),
        priority: 0,
        weight: 1,
        port,
    })
}

fn named(name: &str, record: DnsRecord) -> NamedDnsRecord {
    NamedDnsRecord {
        name: name.to_string(),
        record,
    }
}

/// What a publish of a domain with the default record types writes: 15
/// record sets (the count of the run in which the fault was found).
fn domain_rrsets() -> Vec<Rrset> {
    let rrsets = group_rrsets(vec![
        named("example.org.", mx(&["mail.example.org."]).remove(0)),
        named("example.org.", txt("v=spf1 mx -all")),
        named(
            "k1._domainkey.example.org.",
            txt("v=DKIM1; k=ed25519; p=abc"),
        ),
        named("k2._domainkey.example.org.", txt("v=DKIM1; k=rsa; p=def")),
        named("_dmarc.example.org.", txt("v=DMARC1; p=reject")),
        named(
            "_smtp._tls.example.org.",
            txt("v=TLSRPTv1; rua=mailto:a@example.org"),
        ),
        named("mta-sts.example.org.", cname("mail.example.org.")),
        named("_mta-sts.example.org.", txt("v=STSv1; id=1")),
        named("ua-auto-config.example.org.", cname("mail.example.org.")),
        named(
            "_ua-auto-config.example.org.",
            txt("v=UAAC1; a=sha256; d=x"),
        ),
        named("autoconfig.example.org.", cname("mail.example.org.")),
        named("autodiscover.example.org.", cname("mail.example.org.")),
        named("_jmap._tcp.example.org.", srv(443)),
        named("_imaps._tcp.example.org.", srv(993)),
        named("_submissions._tcp.example.org.", srv(465)),
    ]);
    assert_eq!(rrsets.len(), 15);
    rrsets
}

async fn publish(provider: &Provider, rrsets: Vec<Rrset>) -> PublishOutcome {
    publish_rrsets(provider, "example.org", rrsets, &List::default()).await
}

/// Cloudflare's answers to a well-formed token it does not know.
fn refused_token() -> DnsUpdateError {
    DnsUpdateError::Api(
        r#"HTTP 403: {"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"messages":[],"result":null}"#.into(),
    )
}

fn too_many_failures() -> DnsUpdateError {
    DnsUpdateError::Api(
        r#"HTTP 429: {"success":false,"errors":[{"code":10502,"message":"Too many authentication failures. Please try again later."}],"messages":[],"result":null}"#.into(),
    )
}

// SPEED: what a publish asks of the provider. One write per record set, and
// a read before it for the two sets that share their name with records of
// others (the domain's own TXT and MX), and for the five that say where the
// public web address is, which somebody may have pointed elsewhere by hand.
#[tokio::test]
async fn a_publish_asks_once_per_record_set() {
    let provider = Provider::working(vec![]);
    let outcome = publish(&provider, domain_rrsets()).await;
    assert!(outcome.report.is_empty(), "{}", outcome.report.reason());
    assert_eq!(outcome.written.len(), 15);
    let requests = provider.requests();
    assert_eq!(requests.len(), 22, "{requests:#?}");
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("replace "))
            .count(),
        15
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("list "))
            .collect::<Vec<_>>(),
        vec![
            "list _jmap._tcp.example.org/SRV",
            "list autoconfig.example.org/CNAME",
            "list autodiscover.example.org/CNAME",
            "list example.org/MX",
            "list example.org/TXT",
            "list mta-sts.example.org/CNAME",
            "list ua-auto-config.example.org/CNAME",
        ]
    );
    assert_eq!(provider.zone().len(), 15);
}

// Fault 1: a wrong but well-formed token. The first answer (403) ends the
// run: one request instead of one per record, and the task stays failed
// instead of asking again three more times.
#[tokio::test]
async fn refused_credentials_stop_the_publish_at_once() {
    let provider = Provider::new(vec![], |_| Some(refused_token()));
    let outcome = publish(&provider, domain_rrsets()).await;
    assert_eq!(provider.requests().len(), 1, "{:#?}", provider.requests());
    assert!(outcome.written.is_empty());
    assert!(
        !outcome.report.retry(),
        "refused credentials are tried again"
    );
    assert_eq!(
        failed(&outcome.report, outcome.report.reason()),
        TaskResult::permanent(outcome.report.reason())
    );
    let reason = outcome.report.reason();
    let mut lines = reason.lines();
    assert_eq!(
        lines.next(),
        Some(
            "The DNS provider refused the credentials (HTTP 403: Invalid access token): _dmarc.example.org/TXT"
        )
    );
    // The 14 record sets never asked for are named, not asked for
    let not_tried = lines.next().expect("the record sets not tried");
    assert!(not_tried.starts_with("Not tried after that: "), "{reason}");
    assert!(not_tried.ends_with(" and 2 more"), "{reason}");
    assert_eq!(lines.next(), None, "{reason}");
    assert!(reason.len() < 600, "{} characters: {reason}", reason.len());
}

// As the provider answered in the run that found the fault: 403, then 429
// "Too many authentication failures" for whatever came after.
#[tokio::test]
async fn refused_credentials_then_a_rate_limit_stay_failed() {
    let provider = Provider::new(vec![], |request| {
        Some(if request.nth == 0 {
            refused_token()
        } else {
            too_many_failures()
        })
    });
    let outcome = publish(&provider, domain_rrsets()).await;
    assert_eq!(provider.requests().len(), 1, "the 429 was asked for");
    assert!(!outcome.report.retry(), "{}", outcome.report.reason());
}

#[tokio::test]
async fn a_zone_the_provider_does_not_have_stops_the_publish() {
    for missing in [
        (|_: &Request| Some(DnsUpdateError::NotFound)) as fn(&Request) -> Option<DnsUpdateError>,
        |_| {
            Some(DnsUpdateError::Api(
                "No Cloudflare zone found for example.org".into(),
            ))
        },
    ] {
        let provider = Provider::new(vec![], missing);
        let outcome = publish(&provider, domain_rrsets()).await;
        assert_eq!(provider.requests().len(), 1);
        assert!(!outcome.report.retry(), "{}", outcome.report.reason());
        assert!(
            outcome
                .report
                .reason()
                .starts_with("The DNS provider has no zone for this domain ("),
            "{}",
            outcome.report.reason()
        );
    }
}

#[tokio::test]
async fn a_rate_limit_stops_the_publish_and_is_tried_again() {
    let provider = Provider::new(vec![], |_| Some(DnsUpdateError::Api("HTTP 429".into())));
    let outcome = publish(&provider, domain_rrsets()).await;
    assert_eq!(provider.requests().len(), 1);
    assert!(outcome.report.retry(), "{}", outcome.report.reason());
}

#[tokio::test]
async fn a_provider_that_cannot_be_reached_stops_the_publish_and_is_tried_again() {
    let provider = Provider::new(vec![], |_| {
        Some(DnsUpdateError::Api(
            "Failed to send request to https://dns.test/zones?name=example.org: timed out".into(),
        ))
    });
    let outcome = publish(&provider, domain_rrsets()).await;
    assert_eq!(provider.requests().len(), 1);
    assert!(outcome.report.retry(), "{}", outcome.report.reason());
    assert_eq!(
        outcome.report.reason().lines().next(),
        Some(
            "The DNS provider could not be reached (Failed to send request to https://dns.test: timed out): _dmarc.example.org/TXT"
        )
    );
}

// A failing provider may fail one record and take the next, so every record
// set is still tried, and the task is tried again.
#[tokio::test]
async fn a_failing_provider_is_asked_for_every_record_and_tried_again() {
    let provider = Provider::new(vec![], |_| {
        Some(DnsUpdateError::Api("HTTP 503: unavailable".into()))
    });
    let outcome = publish(&provider, domain_rrsets()).await;
    // The 15 record sets: the two that are read first fail at the read
    assert_eq!(provider.requests().len(), 15, "{:#?}", provider.requests());
    assert!(outcome.written.is_empty());
    assert!(outcome.report.retry(), "{}", outcome.report.reason());
    let reason = outcome.report.reason();
    assert_eq!(reason.lines().count(), 1, "one cause, one line: {reason}");
    assert!(
        reason.starts_with("The DNS provider failed (HTTP 503: unavailable): "),
        "{reason}"
    );
}

#[tokio::test]
async fn records_written_beside_a_failing_one_are_kept_and_the_task_tried_again() {
    let provider = Provider::new(vec![], |request| {
        (request.name == "autoconfig.example.org").then(|| DnsUpdateError::Api("HTTP 500".into()))
    });
    let outcome = publish(&provider, domain_rrsets()).await;
    assert_eq!(outcome.written.len(), 14);
    assert_eq!(provider.zone().len(), 14);
    assert!(outcome.report.retry());
    assert_eq!(
        outcome.report.reason(),
        "The DNS provider failed (HTTP 500): autoconfig.example.org/CNAME"
    );
}

// A change the provider refuses for one record says nothing about the
// others, and asking again gives the same answer.
#[tokio::test]
async fn a_refused_record_fails_the_task_without_stopping_the_others() {
    let provider = Provider::new(vec![], |request| {
        (request.name == "autoconfig.example.org").then_some(DnsUpdateError::BadRequest)
    });
    let outcome = publish(&provider, domain_rrsets()).await;
    assert_eq!(outcome.written.len(), 14);
    assert!(!outcome.report.retry());
    assert_eq!(
        outcome.report.reason(),
        "The DNS provider refused the change (HTTP 400): autoconfig.example.org/CNAME"
    );
}

/// A zone that already holds a site verification record and an old SPF
/// record at the domain's own name.
fn shared_zone() -> Vec<(&'static str, DnsRecord)> {
    vec![
        ("example.org", txt("site-verification=abc")),
        ("example.org", txt("v=spf1 a -all")),
    ]
}

fn spf() -> Vec<Rrset> {
    group_rrsets(vec![named("example.org.", txt("v=spf1 mx -all"))])
}

#[tokio::test]
async fn other_records_at_the_name_are_kept() {
    let provider = Provider::working(shared_zone());
    let outcome = publish(&provider, spf()).await;
    assert!(outcome.report.is_empty(), "{}", outcome.report.reason());
    assert_eq!(
        provider.zone(),
        vec![
            "example.org TXT site-verification=abc",
            "example.org TXT v=spf1 mx -all"
        ]
    );
    // Only the server's own value is noted as written
    assert_eq!(outcome.written.len(), 1);
    assert_eq!(outcome.written[0].records, vec![txt("v=spf1 mx -all")]);
}

#[tokio::test]
async fn a_failed_lookup_leaves_the_name_alone() {
    let before = vec![
        "example.org TXT site-verification=abc",
        "example.org TXT v=spf1 a -all",
    ];

    // A failing provider is tried again
    let provider = Provider::new(shared_zone(), |request| {
        (request.op == "list").then(|| DnsUpdateError::Api("HTTP 502".into()))
    });
    let outcome = publish(&provider, spf()).await;
    assert_eq!(
        provider.zone(),
        before,
        "a failed lookup replaced the RRSet"
    );
    assert_eq!(provider.requests(), vec!["list example.org/TXT"]);
    assert!(outcome.report.retry(), "{}", outcome.report.reason());

    // Refused credentials are not
    let provider = Provider::new(shared_zone(), |request| {
        (request.op == "list").then_some(DnsUpdateError::Unauthorized)
    });
    let outcome = publish(&provider, spf()).await;
    assert_eq!(
        provider.zone(),
        before,
        "a failed lookup replaced the RRSet"
    );
    assert!(!outcome.report.retry(), "{}", outcome.report.reason());

    // A provider that can't list at all still gets the record
    let provider = Provider::new(shared_zone(), |request| {
        (request.op == "list").then(|| DnsUpdateError::Unsupported("no listing".into()))
    });
    let outcome = publish(&provider, spf()).await;
    assert!(outcome.report.is_empty(), "{}", outcome.report.reason());
    assert_eq!(provider.zone(), vec!["example.org TXT v=spf1 mx -all"]);
}

fn three_mx_hosts() -> Vec<(&'static str, DnsRecord)> {
    mx(&["mail.example.org.", "mx2.example.org.", "mx3.example.org."])
        .into_iter()
        .map(|record| ("example.org", record))
        .collect()
}

fn one_mx_host() -> Vec<Rrset> {
    group_rrsets(vec![named(
        "example.org.",
        mx(&["mail.example.org."]).remove(0),
    )])
}

#[tokio::test]
async fn a_failed_mx_lookup_leaves_the_mx_set_alone() {
    let provider = Provider::new(three_mx_hosts(), |request| {
        (request.op == "list").then(|| DnsUpdateError::Client("request timed out".into()))
    });
    let outcome = publish(&provider, one_mx_host()).await;
    assert_eq!(provider.zone().len(), 3, "{}", outcome.report.reason());
    assert!(outcome.report.retry(), "{}", outcome.report.reason());
}

#[tokio::test]
async fn an_mx_set_of_several_hosts_is_left_and_says_so() {
    let provider = Provider::working(three_mx_hosts());
    let outcome = publish(&provider, one_mx_host()).await;
    assert_eq!(provider.zone().len(), 3);
    assert!(outcome.written.is_empty());
    assert!(!outcome.report.retry());
    assert_eq!(
        outcome.report.reason(),
        "Left as it is (publishing would replace their 3 MX hosts with one): example.org/MX"
    );
}

/// Publishes the domain into `zone` and gives back the provider and the
/// list the domain keeps of it.
async fn published(zone: Vec<(&'static str, DnsRecord)>) -> (Provider, Vec<PublishedDnsRecord>) {
    let provider = Provider::working(zone);
    let outcome = publish(&provider, domain_rrsets()).await;
    assert!(outcome.report.is_empty(), "{}", outcome.report.reason());
    let list = merge_published(&List::default(), &outcome.written)
        .expect("a first publish has a list")
        .into_iter()
        .collect::<Vec<_>>();
    assert_eq!(list.len(), 15);
    (provider.now(|_| None), list)
}

async fn remove(provider: &Provider, records: Vec<PublishedDnsRecord>) -> RemoveOutcome {
    remove_rrsets(provider, "example.org", "example.org", records).await
}

// Fault 2: removing a domain takes out what the server published for it,
// and nothing else: the site verification record at the same name stays.
#[tokio::test]
async fn a_removal_deletes_exactly_what_was_published() {
    let (provider, list) = published(vec![
        ("example.org", txt("site-verification=abc")),
        ("www.example.org", cname("web.example.net.")),
    ])
    .await;
    assert_eq!(provider.zone().len(), 17);

    let outcome = remove(&provider, list).await;

    assert!(outcome.report.is_empty(), "{}", outcome.report.reason());
    assert!(outcome.left.is_empty());
    assert_eq!(
        provider.zone(),
        vec![
            "example.org TXT site-verification=abc",
            "www.example.org CNAME web.example.net."
        ]
    );
    // One request per record set, none of them a write of a whole set
    let requests = provider.requests();
    assert_eq!(requests.len(), 15, "{requests:#?}");
    assert!(requests.iter().all(|r| r.starts_with("remove ")));
}

// A record someone changed since the publish is theirs now: it stays, and
// it is not counted as left behind.
#[tokio::test]
async fn a_record_changed_since_the_publish_is_not_deleted() {
    let (provider, list) = published(vec![]).await;
    for (name, record) in provider.zone.lock().unwrap().iter_mut() {
        if name.as_str() == "autoconfig.example.org" {
            *record = cname("elsewhere.example.net.");
        }
        if name.as_str() == "example.org" && record.as_type() == DnsRecordType::TXT {
            *record = txt("v=spf1 include:other.test -all");
        }
    }

    let outcome = remove(&provider, list).await;

    assert!(outcome.left.is_empty(), "{:?}", outcome.left);
    assert_eq!(
        provider.zone(),
        vec![
            "autoconfig.example.org CNAME elsewhere.example.net.",
            "example.org TXT v=spf1 include:other.test -all"
        ]
    );
}

// The provider is down when the domain is removed: nothing is lost. The
// run stops at the first request, every record stays on the task's list,
// the task is tried again, and the next run removes them.
#[tokio::test]
async fn a_removal_with_the_provider_down_is_tried_again_and_reports() {
    let (provider, list) = published(vec![]).await;
    let provider = provider.now(|_| {
        Some(DnsUpdateError::Api(
            "Failed to send request to https://dns.test/zones: connection refused".into(),
        ))
    });

    let outcome = remove(&provider, list.clone()).await;

    assert_eq!(provider.requests().len(), 1);
    assert_eq!(provider.zone().len(), 15);
    assert_eq!(outcome.left.len(), 15);
    assert!(outcome.report.retry(), "{}", outcome.report.reason());
    let reason = outcome.report.reason();
    assert!(
        reason.starts_with("The DNS provider could not be reached ("),
        "{reason}"
    );
    assert!(reason.contains("\nNot tried after that: "), "{reason}");

    // The provider is back: the records left are removed
    let provider = provider.now(|_| None);
    let outcome = remove(&provider, outcome.left).await;
    assert!(outcome.left.is_empty());
    assert!(provider.zone().is_empty(), "{:?}", provider.zone());
}

// One record set the provider fails on stays on the list, alone, and the
// task is tried again for it.
#[tokio::test]
async fn a_removal_keeps_only_what_it_could_not_remove() {
    let (provider, list) = published(vec![]).await;
    let provider = provider.now(|request| {
        (request.name == "k1._domainkey.example.org")
            .then(|| DnsUpdateError::Api("HTTP 500".into()))
    });

    let outcome = remove(&provider, list).await;

    assert_eq!(
        outcome.left,
        vec![PublishedDnsRecord::new(
            "k1._domainkey.example.org",
            "TXT",
            "v=DKIM1; k=ed25519; p=abc"
        )]
    );
    assert_eq!(provider.zone().len(), 1);
    assert!(outcome.report.retry());
    assert_eq!(
        outcome.report.reason(),
        "The DNS provider failed (HTTP 500): k1._domainkey.example.org/TXT"
    );
}

#[tokio::test]
async fn a_removal_with_refused_credentials_stops_and_stays_failed() {
    let (provider, list) = published(vec![]).await;
    let provider = provider.now(|_| Some(refused_token()));

    let outcome = remove(&provider, list).await;

    assert_eq!(provider.requests().len(), 1);
    assert_eq!(outcome.left.len(), 15);
    assert!(!outcome.report.retry(), "{}", outcome.report.reason());
}

// The list is the server's own, but a removal still never asks for a name
// outside the domain it is cleaning up after, or for a value it can't read.
#[tokio::test]
async fn a_removal_never_touches_a_name_outside_the_domain() {
    let provider = Provider::working(vec![
        ("example.net", txt("v=spf1 mx -all")),
        ("notexample.org", txt("v=spf1 mx -all")),
        ("example.org", txt("v=spf1 mx -all")),
    ]);
    let outside = vec![
        PublishedDnsRecord::new("example.net", "TXT", "v=spf1 mx -all"),
        PublishedDnsRecord::new("notexample.org", "TXT", "v=spf1 mx -all"),
        PublishedDnsRecord::new("example.org", "SOA", "ns1.example.org."),
    ];
    let mut records = outside.clone();
    records.push(PublishedDnsRecord::new(
        "example.org",
        "TXT",
        "v=spf1 mx -all",
    ));

    let outcome = remove(&provider, records).await;

    assert_eq!(provider.requests(), vec!["remove example.org/TXT"]);
    assert_eq!(
        provider.zone(),
        vec![
            "example.net TXT v=spf1 mx -all",
            "notexample.org TXT v=spf1 mx -all"
        ]
    );
    let mut left = outcome.left.clone();
    left.sort_by(|a, b| (&a.name, &a.record_type).cmp(&(&b.name, &b.record_type)));
    let mut expected = outside;
    expected.sort_by(|a, b| (&a.name, &a.record_type).cmp(&(&b.name, &b.record_type)));
    assert_eq!(left, expected);
    assert!(!outcome.report.retry());
}

// Hearth Mail: a name that leads to the public web address is moved only when the
// server's own record is there
#[tokio::test]
async fn a_name_pointed_elsewhere_by_hand_stays() {
    let rrsets = || {
        group_rrsets(
            [
                ("autoconfig.example.org.", cname("web.example.org.")),
                ("autodiscover.example.org.", cname("web.example.org.")),
                ("mta-sts.example.org.", cname("web.example.org.")),
            ]
            .into_iter()
            .map(|(name, record)| NamedDnsRecord {
                name: name.to_string(),
                record,
            })
            .collect(),
        )
    };
    let provider = Provider::working(vec![
        // Made by hand, and the server's own from before
        ("autodiscover.example.org.", cname("outlook.example.com.")),
        ("mta-sts.example.org.", cname("Mail.example.org")),
    ]);
    let list = List::from(vec![to_published(
        "mta-sts.example.org.",
        &cname("mail.example.org."),
    )]);
    let outcome = publish_rrsets(&provider, "example.org", rrsets(), &list).await;
    assert!(outcome.report.is_empty(), "{}", outcome.report.reason());
    assert_eq!(
        provider.zone(),
        [
            "autoconfig.example.org CNAME web.example.org.",
            "autodiscover.example.org CNAME outlook.example.com.",
            "mta-sts.example.org CNAME web.example.org.",
        ]
    );
    // What stays by hand is not on the list of what the server may remove
    let list = merge_published(&list, &outcome.written).unwrap();
    assert!(
        list.iter()
            .all(|entry| entry.name != "autodiscover.example.org")
    );
    assert_eq!(list.len(), 2);
}
