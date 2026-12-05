/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The DNS records the server published for a domain: it keeps the list
//! (`publishedRecords` of x:Domain), keeps list and records when the
//! domain's DNS goes back to Manual, and takes exactly those records out of
//! the zone when the domain is removed. Runs against the in-memory DNS
//! provider of the test build and, for a provider that cannot be reached, a
//! TSIG server on a local port nothing listens on. It needs no container,
//! so it is a test of its own beside `automation_tests`.

use crate::utils::server::TestServerBuilder;
use base64::{Engine, engine::general_purpose};
use common::network::dns::update::DNS_RECORDS;
use dns_update::{DnsRecord, NamedDnsRecord};
use registry::{
    schema::{
        enums::{IpProtocol, TsigAlgorithm},
        prelude::{ObjectType, Property},
        structs::{
            CertificateManagement, DkimManagement, DnsManagement, DnsManagementProperties,
            DnsServer, DnsServerCloudflare, DnsServerTsig, Domain, PublishedDnsRecord, SecretKey,
            SecretKeyValue,
        },
    },
    types::duration::Duration,
};
use serde_json::{Value, json};
use types::id::Id;

/// The provider's zone below `domain`, as "name TYPE value" lines, sorted.
fn zone(domain: &str) -> Vec<String> {
    let mut zone: Vec<String> = DNS_RECORDS
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.name.trim_end_matches('.').ends_with(domain))
        .map(|r| {
            format!(
                "{} {} {}",
                r.name.trim_end_matches('.'),
                r.record.as_type().as_str(),
                r.record
            )
        })
        .collect();
    zone.sort();
    zone
}

/// A domain's list of published records, the same way.
fn listed(records: impl IntoIterator<Item = PublishedDnsRecord>) -> Vec<String> {
    let mut list: Vec<String> = records
        .into_iter()
        .map(|r| format!("{} {} {}", r.name, r.record_type, r.value))
        .collect();
    list.sort();
    list
}

fn automatic(dns_server_id: Id) -> Value {
    json!({
        Property::DnsManagement: DnsManagement::Automatic(DnsManagementProperties {
            dns_server_id,
            ..Default::default()
        }),
    })
}

/// Automatic DNS and automatic DKIM keys: the DKIM task then publishes the
/// keys' records itself, not through the DNS task.
fn automatic_with_keys(dns_server_id: Id) -> Value {
    json!({
        Property::DnsManagement: DnsManagement::Automatic(DnsManagementProperties {
            dns_server_id,
            ..Default::default()
        }),
        Property::DkimManagement: DkimManagement::Automatic(Default::default()),
    })
}

fn manual() -> Value {
    json!({
        Property::CertificateManagement: CertificateManagement::Manual,
        Property::DnsManagement: DnsManagement::Manual,
        Property::DkimManagement: DkimManagement::Manual,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_published_records_tests() {
    let mut test = TestServerBuilder::new("dns_published_records_tests")
        .await
        .with_default_listeners()
        .await
        .build()
        .await;
    let account = test.create_admin_account("admin@example.org").await;
    test.insert_account(account);
    let account = test.account("admin@example.org");
    DNS_RECORDS.lock().unwrap().clear();

    let memory = account
        .registry_create_object(DnsServer::Cloudflare(DnsServerCloudflare {
            secret: SecretKey::Value(SecretKeyValue {
                secret: "test@memory.org".into(),
            }),
            description: "In-memory DNS server".to_string(),
            ..Default::default()
        }))
        .await;

    // --- A publish is listed on the domain -----------------------------
    println!("Published records: the list...");
    let removed = account.find_or_create_domain("removed.example.org").await;
    account
        .registry_update_object(ObjectType::Domain, removed, manual())
        .await;
    assert!(
        account
            .registry_get::<Domain>(removed)
            .await
            .published_records
            .is_empty()
    );
    account
        .registry_update_object(ObjectType::Domain, removed, automatic_with_keys(memory))
        .await;
    test.wait_for_tasks_skip_not_due().await;

    let published = zone("removed.example.org");
    // The keys' records, which the DKIM task wrote, are on the list too
    assert!(
        published
            .iter()
            .any(|r| r.contains("._domainkey.removed.example.org TXT v=DKIM1;")),
        "no DKIM record was published: {published:#?}"
    );
    assert!(
        published.len() >= 3
            && published
                .iter()
                .any(|r| r.starts_with("autoconfig.removed.example.org CNAME ")),
        "the publish wrote too little: {published:#?}"
    );
    let domain = account.registry_get::<Domain>(removed).await;
    assert_eq!(
        listed(domain.published_records.clone()),
        published,
        "the domain's list is not what the provider holds"
    );
    // As Hearth reads it: one property of x:Domain
    let as_json = account
        .jmap_get_account(
            account,
            "x:Domain",
            vec!["name", "dnsManagement", "publishedRecords"],
            vec![removed],
        )
        .await
        .list()[0]
        .clone();
    println!("x:Domain/get: {as_json}");
    let first = &as_json["publishedRecords"]["0"];
    assert!(first["name"].is_string(), "{as_json}");
    assert!(first["recordType"].is_string(), "{as_json}");
    assert!(first["value"].is_string(), "{as_json}");

    // Nobody but the server writes the list
    account
        .registry_update_object_expect_err(
            ObjectType::Domain,
            removed,
            json!({ Property::PublishedRecords: {} }),
        )
        .await;

    // --- Manual keeps the records and the list -------------------------
    println!("Published records: switching to Manual...");
    let kept = account.find_or_create_domain("kept.example.org").await;
    account
        .registry_update_object(ObjectType::Domain, kept, manual())
        .await;
    account
        .registry_update_object(ObjectType::Domain, kept, automatic(memory))
        .await;
    test.wait_for_tasks_skip_not_due().await;
    let kept_zone = zone("kept.example.org");
    assert!(!kept_zone.is_empty());

    account
        .registry_update_object(ObjectType::Domain, kept, manual())
        .await;
    test.wait_for_tasks_skip_not_due().await;
    assert_eq!(
        zone("kept.example.org"),
        kept_zone,
        "Manual removed records"
    );
    assert_eq!(
        listed(account.registry_get::<Domain>(kept).await.published_records),
        kept_zone,
        "Manual lost the list"
    );

    // Removed while Manual: there is no provider to remove through, the
    // records stay in the zone and no task is left behind
    assert!(
        account
            .registry_destroy(ObjectType::Domain, [kept])
            .await
            .destroyed()
            .any(|id| id == kept.to_string())
    );
    test.wait_for_tasks_skip_not_due().await;
    assert_eq!(zone("kept.example.org"), kept_zone);
    assert_eq!(dns_tasks(account).await, Vec::<Value>::new());

    // --- Removing a domain removes exactly what was published ----------
    println!("Published records: removing the domain...");
    {
        let mut records = DNS_RECORDS.lock().unwrap();
        // Someone else's value at a name the server also wrote to
        records.push(NamedDnsRecord {
            name: "removed.example.org.".to_string(),
            record: DnsRecord::TXT("site-verification=abc".to_string()),
        });
        // A record of theirs under the domain
        records.push(NamedDnsRecord {
            name: "www.removed.example.org.".to_string(),
            record: DnsRecord::CNAME("web.example.net.".to_string()),
        });
        // And one of the server's, changed since: theirs now
        let changed = records
            .iter_mut()
            .find(|r| r.name == "autoconfig.removed.example.org.")
            .expect("the autoconfig record");
        changed.record = DnsRecord::CNAME("elsewhere.example.net.".to_string());
    }
    assert!(
        account
            .registry_destroy(ObjectType::Domain, [removed])
            .await
            .destroyed()
            .any(|id| id == removed.to_string())
    );
    test.wait_for_tasks_skip_not_due().await;
    assert_eq!(
        zone("removed.example.org"),
        vec![
            "autoconfig.removed.example.org CNAME elsewhere.example.net.",
            "removed.example.org TXT site-verification=abc",
            "www.removed.example.org CNAME web.example.net.",
        ]
    );
    assert_eq!(dns_tasks(account).await, Vec::<Value>::new());

    // --- A provider that cannot be reached: the domain goes, the task
    // --- keeps the list, is tried again and says what is left ----------
    println!("Published records: removing with the provider down...");
    let down = account.find_or_create_domain("down.example.org").await;
    account
        .registry_update_object(ObjectType::Domain, down, manual())
        .await;
    account
        .registry_update_object(ObjectType::Domain, down, automatic(memory))
        .await;
    test.wait_for_tasks_skip_not_due().await;
    let down_zone = zone("down.example.org");
    assert!(!down_zone.is_empty());

    // The same record types through another account: nothing is published
    // again, the domain's provider is now one nothing answers for
    let unreachable = account
        .registry_create_object(DnsServer::Tsig(DnsServerTsig {
            host: "127.0.0.1".parse().unwrap(),
            port: 5399,
            key_name: "nobody-listens".to_string(),
            key: SecretKey::Value(SecretKeyValue {
                // Made here: no key-shaped text is kept in the repository
                secret: general_purpose::STANDARD.encode(b"a key for a server that is not there"),
            }),
            protocol: IpProtocol::Tcp,
            tsig_algorithm: TsigAlgorithm::HmacSha256,
            description: "A DNS server that is down".to_string(),
            member_tenant_id: None,
            timeout: Duration::from_millis(2_000),
            ttl: Duration::from_millis(60_000),
            polling_interval: Duration::from_millis(100),
            propagation_timeout: Duration::from_millis(2_000),
            propagation_delay: None,
        }))
        .await;
    account
        .registry_update_object(ObjectType::Domain, down, automatic(unreachable))
        .await;
    test.wait_for_tasks_skip_not_due().await;
    assert_eq!(zone("down.example.org"), down_zone);

    assert!(
        account
            .registry_destroy(ObjectType::Domain, [down])
            .await
            .destroyed()
            .any(|id| id == down.to_string()),
        "an unreachable provider held the removal up"
    );
    test.wait_for_tasks_skip_not_due().await;
    assert_eq!(zone("down.example.org"), down_zone);

    let tasks = dns_tasks(account).await;
    assert_eq!(tasks.len(), 1, "{tasks:#?}");
    let task = &tasks[0];
    println!("x:Task/get: {task}");
    assert_eq!(task["@type"], "DnsManagement");
    assert_eq!(task["domainId"], down.to_string());
    assert_eq!(task["domainName"], "down.example.org");
    assert_eq!(task["dnsServerId"], unreachable.to_string());
    let left: Vec<PublishedDnsRecord> = task["removeRecords"]
        .as_object()
        .expect("removeRecords")
        .values()
        .map(|record| serde_json::from_value(record.clone()).unwrap())
        .collect();
    assert_eq!(listed(left), down_zone, "the task lost records to remove");
    assert_eq!(task["status"]["@type"], "Retry", "{task}");
    let reason = task["status"]["failureReason"].as_str().unwrap_or_default();
    assert!(
        reason.starts_with(&format!(
            "{} DNS records of down.example.org were left in the zone\nThe DNS provider could not be reached (",
            down_zone.len()
        )),
        "{reason}"
    );
    assert!(reason.contains("\nNot tried after that: "), "{reason}");

    // An administrator may have the removal run again at once (say, after
    // the provider's token was fixed) by setting the task pending
    let task_id: Id = task["id"].as_str().expect("the task's id").parse().unwrap();
    account
        .registry_update_object(
            ObjectType::Task,
            task_id,
            json!({ "status": { "@type": "Pending", "due": "2026-01-01T00:00:00Z" } }),
        )
        .await;
    test.wait_for_tasks_skip_not_due().await;
    let tasks = dns_tasks(account).await;
    assert_eq!(tasks.len(), 1, "{tasks:#?}");
    assert_eq!(tasks[0]["id"], task["id"]);
    assert_eq!(tasks[0]["status"]["@type"], "Retry", "{}", tasks[0]);
    assert_eq!(tasks[0]["removeRecords"], task["removeRecords"]);

    // Cleanup
    account.registry_destroy_all(ObjectType::Task).await;
    account.registry_destroy_all(ObjectType::DnsServer).await;
    DNS_RECORDS.lock().unwrap().clear();
}

/// The DnsManagement tasks in the queue, as x:Task/get gives them.
async fn dns_tasks(account: &crate::utils::account::Account) -> Vec<Value> {
    account
        .jmap_get_account(account, "x:Task", Vec::<&str>::new(), Vec::<Id>::new())
        .await
        .list()
        .iter()
        .filter(|task| task["@type"] == "DnsManagement")
        .cloned()
        .collect()
}
