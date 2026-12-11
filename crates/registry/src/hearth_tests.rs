/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Stored formats Hearth Mail changed: the list of DNS records the server
//! published for a domain (Domain, version 5) and what a task that cleans
//! up after a removed domain carries (Task, version 1). Both are stored
//! after everything the version before stores, which is what lets the
//! build before (Hearth Mail, the rollback) still read them: its reader takes
//! the fields it knows and never looks at what follows.

use crate::{
    pickle::{Pickle, PickledStream},
    schema::{
        enums::DnsRecordType,
        prelude::{ObjectImpl, ObjectInner, ObjectType},
        structs::{Domain, PublishedDnsRecord, Task, TaskDnsManagement, TaskStatus},
    },
    types::{list::List, map::Map},
};
use types::id::Id;

fn records() -> List<PublishedDnsRecord> {
    List::from(vec![
        PublishedDnsRecord::new("example.org", "MX", "10 mail.example.org."),
        PublishedDnsRecord::new("example.org", "TXT", "v=spf1 mx -all"),
    ])
}

fn read_domain(bytes: &[u8]) -> Domain {
    match ObjectInner::unpickle(ObjectType::Domain, &mut PickledStream::new(bytes).unwrap()) {
        Some(ObjectInner::Domain(domain)) => domain,
        other => panic!("not a domain: {other:?}"),
    }
}

fn read_task(bytes: &[u8]) -> Task {
    Task::unpickle(&mut PickledStream::new(bytes).unwrap()).unwrap()
}

/// What follows the last field the version before stored.
fn tail_of(fields: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut tail = Vec::new();
    fields(&mut tail);
    tail
}

#[test]
fn a_domain_keeps_the_records_published_for_it() {
    let domain = Domain {
        name: "example.org".to_string(),
        published_records: records(),
        ..Default::default()
    };
    let bytes = domain.to_pickled_vec();
    // 6 since hearthAuthOnly, stored after the list (hearth_mail_tests.rs)
    assert_eq!(bytes[0], 6, "the stored version");
    assert_eq!(read_domain(&bytes), domain);
}

#[test]
fn a_domain_saved_before_the_list_reads_back_without_one() {
    let domain = Domain {
        name: "example.org".to_string(),
        aliases: Map::new(vec!["example.net".to_string()]),
        verification_token: Some("abc".to_string()),
        ..Default::default()
    };
    // Version 4 is today's bytes without the (empty) list and the
    // hearthAuthOnly switch after it (always on: every sign-in goes
    // through Hearth, and a domain read from before is on too)
    let mut bytes = domain.to_pickled_vec();
    let tail = tail_of(|out| {
        List::<PublishedDnsRecord>::default().pickle(out);
        true.pickle(out);
    });
    assert!(bytes.ends_with(&tail));
    bytes.truncate(bytes.len() - tail.len());
    bytes[0] = 4;
    assert_eq!(read_domain(&bytes), domain);
}

// The way back: a version 4 reader is today's reader told the bytes are
// version 4. It must read every field it knows from version 5 bytes and
// not mind the list that follows.
#[test]
fn the_build_before_reads_a_domain_saved_now() {
    let domain = Domain {
        name: "example.org".to_string(),
        verification_token: Some("abc".to_string()),
        published_records: records(),
        ..Default::default()
    };
    let mut bytes = domain.to_pickled_vec();
    bytes[0] = 4;
    assert_eq!(
        read_domain(&bytes),
        Domain {
            published_records: Default::default(),
            ..domain
        }
    );
}

fn removal() -> TaskDnsManagement {
    TaskDnsManagement {
        domain_id: Id::from(7u64),
        status: TaskStatus::now(),
        remove_records: records(),
        domain_name: Some("example.org".to_string()),
        dns_server_id: Some(Id::from(3u64)),
        origin: Some("example.org".to_string()),
        ..Default::default()
    }
}

#[test]
fn a_removal_task_keeps_what_it_has_to_remove() {
    let task = Task::DnsManagement(removal());
    let bytes = task.to_pickled_vec();
    assert_eq!(bytes[0], 1, "the stored version");
    assert_eq!(read_task(&bytes), task);
}

#[test]
fn a_task_queued_before_reads_back_as_a_publish() {
    let task = Task::DnsManagement(TaskDnsManagement {
        domain_id: Id::from(7u64),
        update_records: Map::new(vec![DnsRecordType::Mx, DnsRecordType::Spf]),
        on_success_renew_certificate: true,
        status: TaskStatus::now(),
        ..Default::default()
    });
    let mut bytes = task.to_pickled_vec();
    let tail = tail_of(|out| {
        List::<PublishedDnsRecord>::default().pickle(out);
        None::<String>.pickle(out);
        None::<Id>.pickle(out);
        None::<String>.pickle(out);
    });
    assert!(bytes.ends_with(&tail));
    bytes.truncate(bytes.len() - tail.len());
    bytes[0] = 0;
    assert_eq!(read_task(&bytes), task);
}

// The way back for tasks: read as version 0, a removal is a publish with
// nothing to publish for a domain that is gone, which the build before
// drops without touching DNS.
#[test]
fn the_build_before_reads_a_removal_task_as_an_empty_publish() {
    let mut bytes = Task::DnsManagement(removal()).to_pickled_vec();
    bytes[0] = 0;
    let Task::DnsManagement(task) = read_task(&bytes) else {
        panic!("not a DNS task");
    };
    assert_eq!(task.domain_id, Id::from(7u64));
    assert!(task.update_records.is_empty());
    assert!(task.remove_records.is_empty());
    assert_eq!(task.domain_name, None);
}

#[test]
fn the_lists_are_set_by_the_server_alone() {
    use crate::{
        jmap::{JsonPointerPatch, RegistryJsonPatch},
        schema::prelude::Property,
    };
    use jmap_tools::{JsonPointer, Value};

    let ptr = JsonPointer::<Property>::parse("publishedRecords");
    let mut domain = Domain::default();
    assert!(
        domain
            .patch(JsonPointerPatch::new(&ptr), Value::Null)
            .is_err()
    );
    for property in ["removeRecords", "domainName", "dnsServerId", "origin"] {
        let ptr = JsonPointer::<Property>::parse(property);
        let mut task = TaskDnsManagement::default();
        assert!(
            task.patch(JsonPointerPatch::new(&ptr), Value::Null)
                .is_err(),
            "{property} can be set from outside"
        );
    }
}

// The daily sending limit (docs/decisions.md, 2026-12-05): the server's
// default on x:Email (version 1) and an account's own in its quotas

fn read_email(bytes: &[u8]) -> crate::schema::structs::Email {
    match ObjectInner::unpickle(ObjectType::Email, &mut PickledStream::new(bytes).unwrap()) {
        Some(ObjectInner::Email(email)) => email,
        other => panic!("not the email settings: {other:?}"),
    }
}

#[test]
fn email_settings_saved_before_the_limit_get_500() {
    use crate::schema::structs::Email;

    let email = Email {
        max_daily_recipients: 2_000,
        ..Default::default()
    };
    assert_eq!(Email::default().max_daily_recipients, 500);
    let saved = email.to_pickled_vec();
    assert_eq!(saved[0], 1, "the stored version");
    assert_eq!(read_email(&saved), email);

    // Saved by a build before the limit (version 0, as inbuxa 27.1-rc.39
    // wrote it): every other setting as it was, the limit at its default
    let tail = tail_of(|out| 2_000u64.pickle(out));
    let mut before = saved.clone();
    assert!(before.ends_with(&tail));
    before.truncate(before.len() - tail.len());
    before[0] = 0;
    assert_eq!(
        read_email(&before),
        Email {
            max_daily_recipients: 500,
            ..email.clone()
        }
    );

    // The way back: a build that knows only version 0 reads the fields it
    // knows and stops before the limit (its reader is this one without the
    // last step, which version 0 skips)
    let mut as_version_0 = saved;
    as_version_0[0] = 0;
    assert_eq!(read_email(&as_version_0).max_messages, email.max_messages);
}

#[test]
fn the_limit_stays_within_its_range() {
    use crate::{
        schema::{
            enums::StorageQuota,
            structs::{Account, Email, UserAccount},
        },
        types::error::ValidationError,
    };
    use utils::map::vec_map::VecMap;

    let valid = |email: Email| {
        let mut errors = Vec::new();
        email.validate(&mut errors)
    };
    assert!(valid(Email::default()));
    for (value, ok) in [(0, false), (1, true), (1_000_000, true), (1_000_001, false)] {
        assert_eq!(
            valid(Email {
                max_daily_recipients: value,
                ..Default::default()
            }),
            ok,
            "server default {value}"
        );
        let account = Account::User(UserAccount {
            name: "jane".to_string(),
            domain_id: Id::new(1),
            quotas: VecMap::from_iter([(StorageQuota::MaxDailyRecipients, value)]),
            ..Default::default()
        });
        // Only the quota's own error counts here: the other fields of this
        // bare account are not what is tested
        let mut errors = Vec::new();
        account.validate(&mut errors);
        let refused = errors.iter().any(|error| {
            matches!(
                error,
                ValidationError::MinValue {
                    property: crate::schema::prelude::Property::Quotas,
                    ..
                } | ValidationError::MaxValue {
                    property: crate::schema::prelude::Property::Quotas,
                    ..
                }
            )
        });
        assert_eq!(!refused, ok, "account's own {value}");
    }
}

#[test]
fn an_accounts_own_limit_is_stored_in_its_quotas() {
    use crate::schema::{
        enums::StorageQuota,
        structs::{Account, UserAccount},
    };
    use utils::map::vec_map::VecMap;

    let account = Account::User(UserAccount {
        name: "jane".to_string(),
        domain_id: Id::new(1),
        quotas: VecMap::from_iter([
            (StorageQuota::MaxDailyRecipients, 50),
            (StorageQuota::MaxDiskQuota, 1 << 30),
        ]),
        ..Default::default()
    });
    let saved = account.to_pickled_vec();
    match ObjectInner::unpickle(
        ObjectType::Account,
        &mut PickledStream::new(&saved).unwrap(),
    ) {
        Some(ObjectInner::Account(read)) => assert_eq!(read, account),
        other => panic!("not an account: {other:?}"),
    }
    // Its id is new and fixed (19): stored ids never change
    assert_eq!(StorageQuota::MaxDailyRecipients as u16, 19);
}
