/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

//! The DNS management task: publishes a domain's DNS records at its
//! provider, keeps the list of what it published, and takes those records
//! out again after the domain is removed. `failure` sorts what goes wrong
//! at the provider; `published` is the stored list.

mod failure;
mod published;

use crate::task_manager::TaskResult;
use common::{
    Server,
    network::dns::update::{DnsUpdater, name_in_zone},
};
use dns_update::{
    CAARecord, DnsRecord, DnsRecordType, Error as DnsUpdateError, KeyValue, NamedDnsRecord,
};
use failure::{Failure, RunReport, redact_urls};
use published::{WrittenRrset, merge_published, parse_record, parse_type, stored_name};
use registry::{
    schema::{
        enums::DnsRecordType as RecordType,
        prelude::{ObjectInner, ObjectType, Property},
        structs::{
            DnsManagement, Domain, PublishedDnsRecord, Task, TaskDnsManagement,
            TaskDomainManagement, TaskStatus,
        },
    },
    types::{EnumImpl, id::ObjectId, list::List, map::Map},
};
use store::{
    ahash::AHashMap,
    registry::{
        RegistryQuery,
        write::{RegistryWrite, RegistryWriteResult},
    },
    write::BatchBuilder,
};
use trc::{AddContext, DnsEvent, TaskManagerEvent};
use types::id::Id;

/// Queues the MX and SPF records again for every domain whose DNS is
/// published and names them, when what the relays put in them changed
/// (relay spec, RL-25). Returns how many domains.
pub(crate) async fn queue_relay_dns(server: &Server) -> trc::Result<usize> {
    let domain_ids = server
        .registry()
        .query::<Vec<Id>>(RegistryQuery::new(ObjectType::Domain))
        .await
        .caused_by(trc::location!())?;
    let mut batch = BatchBuilder::new();
    let mut total = 0;
    for domain_id in domain_ids {
        let Some(domain) = server
            .registry()
            .object::<Domain>(domain_id)
            .await
            .caused_by(trc::location!())?
        else {
            continue;
        };
        let DnsManagement::Automatic(props) = &domain.dns_management else {
            continue;
        };
        let records: Vec<RecordType> = props
            .publish_records
            .iter()
            .filter(|r| matches!(r, RecordType::Mx | RecordType::Spf))
            .copied()
            .collect();
        if records.is_empty() {
            continue;
        }
        let task = Task::DnsManagement(TaskDnsManagement {
            domain_id,
            update_records: Map::new(records),
            on_success_renew_certificate: false,
            status: TaskStatus::now(),
            ..Default::default()
        });
        trc::event!(
            TaskManager(TaskManagerEvent::TaskQueued),
            Type = task.object_type().as_str(),
            Domain = domain.name.clone(),
            Details = "The relays in its MX or SPF records changed",
        );
        batch.schedule_task(task);
        total += 1;
    }
    if !batch.is_empty() {
        server
            .store()
            .write(batch.build_all())
            .await
            .caused_by(trc::location!())?;
        server.notify_task_queue();
    }
    Ok(total)
}

pub(crate) trait DnsManagementTask: Sync + Send {
    fn dns_management(
        &self,
        task: &mut TaskDnsManagement,
    ) -> impl Future<Output = TaskResult> + Send;
}

impl DnsManagementTask for Server {
    async fn dns_management(&self, task: &mut TaskDnsManagement) -> TaskResult {
        match dns_management(self, task).await {
            Ok(result) => result,
            Err(err) => {
                let result = TaskResult::temporary(err.to_string());
                trc::error!(
                    err.caused_by(trc::location!())
                        .details("Failed to run DNS management task")
                );
                result
            }
        }
    }
}

async fn dns_management(server: &Server, task: &mut TaskDnsManagement) -> trc::Result<TaskResult> {
    // hearth: the task that cleans up after a removed domain has no domain
    // to read: it carries what it needs itself
    if !task.remove_records.is_empty() {
        return remove_published(server, task).await;
    }
    // Hearth Mail: a task that renews afterwards can have an empty list: the
    // DNS-PERSIST-01 record is published whichever types are asked for (#290)
    if task.update_records.is_empty() && !task.on_success_renew_certificate {
        return Ok(TaskResult::permanent(
            "No DNS records to update".to_string(),
        ));
    }
    // Hearth Mail: a domain that's gone, or no longer publishes its own records,
    // has nothing for this task to do: it goes quietly instead of failing (#327)
    let Some(domain) = server.registry().object::<Domain>(task.domain_id).await? else {
        return Ok(TaskResult::Ignored);
    };
    let DnsManagement::Automatic(props) = &domain.dns_management else {
        return Ok(TaskResult::Ignored);
    };
    let dns_updater = match server.build_dns_updater(props.dns_server_id).await? {
        Ok(updater) => updater,
        Err(err) => {
            return Ok(TaskResult::permanent(format!(
                "Failed to build DNS updater: {}",
                err
            )));
        }
    };
    let origin = props.origin.as_deref().unwrap_or(&domain.name);
    let records = server
        .build_dns_records(task.domain_id, &domain, task.update_records.as_slice())
        .await?;

    let outcome = publish_rrsets(
        &dns_updater,
        origin,
        group_rrsets(records),
        &domain.published_records,
    )
    .await;

    // hearth: what was written is the server's to remove one day, whatever
    // else failed in this run. A list that can't be saved fails the task, so
    // the publish runs again (it changes nothing at the provider) and the
    // list is saved then.
    if !outcome.written.is_empty()
        && let Err(reason) = save_published(server, task.domain_id, &outcome.written).await?
    {
        return Ok(TaskResult::temporary(format!(
            "The records were published, but the list of them could not be saved: {reason}"
        )));
    }

    if outcome.report.is_empty() {
        if task.on_success_renew_certificate {
            Ok(TaskResult::Success(vec![Task::AcmeRenewal(
                TaskDomainManagement {
                    domain_id: task.domain_id,
                    status: TaskStatus::now(),
                },
            )]))
        } else {
            Ok(TaskResult::Success(vec![]))
        }
    } else {
        Ok(failed(&outcome.report, outcome.report.reason()))
    }
}

/// The task's result for a run in which something failed: tried again only
/// when the report says that may help.
fn failed(report: &RunReport, reason: String) -> TaskResult {
    if report.retry() {
        TaskResult::temporary(reason)
    } else {
        TaskResult::permanent(reason)
    }
}

/// hearth: brings the domain's list of published records in step with the
/// record sets written (one written with no records was removed). `Err` is
/// why the list could not be saved. A domain removed while its publish ran
/// has no list to keep.
async fn save_published(
    server: &Server,
    domain_id: Id,
    written: &[WrittenRrset],
) -> trc::Result<Result<(), String>> {
    // An administrator may save the domain between the read and the write;
    // the write then fails its check and the merge is done again
    for _ in 0..SAVE_ATTEMPTS {
        let Some(object) = server
            .registry()
            .get(ObjectId::new(ObjectType::Domain, domain_id))
            .await?
        else {
            return Ok(Ok(()));
        };
        let ObjectInner::Domain(domain) = &object.inner else {
            return Ok(Ok(()));
        };
        let Some(published_records) = merge_published(&domain.published_records, written) else {
            return Ok(Ok(()));
        };
        let updated = Domain {
            published_records,
            ..domain.clone()
        };
        match server
            .registry()
            .write(RegistryWrite::update(domain_id, &updated.into(), &object))
            .await
        {
            Ok(RegistryWriteResult::Success(_)) => return Ok(Ok(())),
            Ok(refused) => return Ok(Err(refused.to_string())),
            Err(err) if err.is_assertion_failure() => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(Err("the domain kept changing".to_string()))
}

/// hearth: keeps a domain's list of published records in step with a
/// record set another task wrote for it at the provider (the DKIM task
/// publishes its keys itself) or, given no records, removed there. `Err` is
/// why the list could not be saved.
pub(crate) async fn note_dns_change(
    server: &Server,
    domain_id: Id,
    name: &str,
    record_type: DnsRecordType,
    records: Vec<DnsRecord>,
) -> trc::Result<Result<(), String>> {
    save_published(
        server,
        domain_id,
        &[WrittenRrset {
            name: name.to_string(),
            record_type,
            records,
        }],
    )
    .await
}

/// How often saving the list is tried against a domain being changed.
const SAVE_ATTEMPTS: usize = 3;

/// hearth: takes the records the server published for a removed domain out
/// of its zone (docs/decisions.md, 2026-12-05). The task carries the
/// records, the domain's name, its provider account and its zone, because
/// the domain is gone. What could not be removed stays in the task: a run
/// that may pass is tried again for those records only, and a task that
/// ends failed shows them (`removeRecords`) with the reason.
async fn remove_published(
    server: &Server,
    task: &mut TaskDnsManagement,
) -> trc::Result<TaskResult> {
    let (Some(domain_name), Some(dns_server_id)) = (task.domain_name.clone(), task.dns_server_id)
    else {
        return Ok(TaskResult::permanent(
            "The removal names no domain or no DNS provider account".to_string(),
        ));
    };
    // A domain added again under the name needs the records: the same
    // values are what its own publish writes. They are left to it.
    for index in [Property::Name, Property::Aliases] {
        if server
            .registry()
            .primary_key(
                ObjectType::Domain.into(),
                index,
                domain_name.as_bytes().to_vec(),
            )
            .await?
            .is_some()
        {
            trc::event!(
                TaskManager(TaskManagerEvent::TaskIgnored),
                Domain = domain_name,
                Details = "The domain is on this server again; its published DNS records were left in the zone",
            );
            return Ok(TaskResult::Ignored);
        }
    }
    let dns_updater = match server.build_dns_updater(dns_server_id).await? {
        Ok(updater) => updater,
        Err(err) => {
            return Ok(TaskResult::permanent(format!(
                "{}\nFailed to build DNS updater: {err}",
                left_behind(task.remove_records.len(), &domain_name)
            )));
        }
    };
    let origin = task.origin.clone().unwrap_or_else(|| domain_name.clone());
    let records = task.remove_records.iter().cloned().collect();

    let outcome = remove_rrsets(&dns_updater, &origin, &domain_name, records).await;

    task.remove_records = List::from(outcome.left);
    if task.remove_records.is_empty() {
        Ok(TaskResult::Success(vec![]))
    } else {
        Ok(failed(
            &outcome.report,
            format!(
                "{}\n{}",
                left_behind(task.remove_records.len(), &domain_name),
                outcome.report.reason()
            ),
        ))
    }
}

/// The first line of a removal's reason: how much is still in the zone.
fn left_behind(records: usize, domain_name: &str) -> String {
    format!("{records} DNS records of {domain_name} were left in the zone")
}

/// What the task asks of a DNS provider, a trait so the tests can stand in
/// a provider that fails.
trait RrsetUpdater: Sync {
    fn list(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
    ) -> impl Future<Output = dns_update::Result<Vec<DnsRecord>>> + Send;
    fn replace(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
    ) -> impl Future<Output = dns_update::Result<()>> + Send;
    /// Takes exactly these values out of a record set, leaving the others.
    fn remove(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
    ) -> impl Future<Output = dns_update::Result<()>> + Send;
}

impl RrsetUpdater for DnsUpdater {
    fn list(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
    ) -> impl Future<Output = dns_update::Result<Vec<DnsRecord>>> + Send {
        self.list_rrset(origin, name, record_type)
    }

    fn replace(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
    ) -> impl Future<Output = dns_update::Result<()>> + Send {
        self.replace_rrset(origin, name, record_type, records)
    }

    fn remove(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
    ) -> impl Future<Output = dns_update::Result<()>> + Send {
        self.remove_rrset_values(origin, name, record_type, records)
    }
}

/// One record set to publish: its owner name, its type and the server's
/// values for it.
type Rrset = (String, DnsRecordType, Vec<DnsRecord>);

/// How a failure names a record set: `name/TYPE`, the name without its
/// trailing dot.
fn label(name: &str, record_type: DnsRecordType) -> String {
    format!("{}/{}", name.trim_end_matches('.'), record_type.as_str())
}

/// Groups records by name and type, so each record set is published in one
/// call, in name order: a run then always meets the provider with the same
/// requests in the same order.
fn group_rrsets(records: Vec<NamedDnsRecord>) -> Vec<Rrset> {
    let mut by_owner: AHashMap<(String, DnsRecordType), Vec<DnsRecord>> = AHashMap::new();
    for record in records {
        by_owner
            .entry((record.name, record.record.as_type()))
            .or_default()
            .push(record.record);
    }
    let mut rrsets: Vec<Rrset> = by_owner
        .into_iter()
        .map(|((name, record_type), records)| (name, record_type, records))
        .collect();
    rrsets.sort_by(|a, b| (&a.0, a.1.as_str()).cmp(&(&b.0, b.1.as_str())));
    rrsets
}

/// What a publish did: the record sets written, and what failed.
#[derive(Debug, Default)]
struct PublishOutcome {
    written: Vec<WrittenRrset>,
    report: RunReport,
}

/// Publishes each record set. A failure that is the same for every record
/// (refused credentials, no zone, a rate limit, no answer) ends the run at
/// once: the rest is not asked for.
async fn publish_rrsets(
    dns_updater: &impl RrsetUpdater,
    origin: &str,
    rrsets: Vec<Rrset>,
    published: &List<PublishedDnsRecord>,
) -> PublishOutcome {
    let mut outcome = PublishOutcome::default();
    let mut rrsets = rrsets.into_iter();
    while let Some((name, record_type, records)) = rrsets.next() {
        let result = publish_rrset(
            dns_updater,
            origin,
            &name,
            record_type,
            records.clone(),
            published,
        )
        .await;
        match result {
            Ok(true) => outcome.written.push(WrittenRrset {
                name,
                record_type,
                records,
            }),
            Ok(false) => {}
            Err(failure) => {
                if outcome.report.failed(label(&name, record_type), failure) {
                    outcome
                        .report
                        .not_tried(rrsets.map(|(name, record_type, _)| label(&name, record_type)));
                    break;
                }
            }
        }
    }
    outcome
}

/// Publishes one record set: the server's values, beside the unrelated
/// ones already at the name where the name is shared. `false` when the
/// record there was made by somebody else and stays.
async fn publish_rrset(
    dns_updater: &impl RrsetUpdater,
    origin: &str,
    name: &str,
    record_type: DnsRecordType,
    mut recs: Vec<DnsRecord>,
    published: &List<PublishedDnsRecord>,
) -> Result<bool, Failure> {
    // Hearth Mail: where a name points is changed only when the server wrote
    // it: one made by hand may lead to another server on purpose
    if points_at_the_web_address(name, record_type) {
        match dns_updater.list(origin, name, record_type).await {
            Ok(existing) => {
                if let Some(other) = made_by_hand(name, &existing, &recs, published) {
                    trc::event!(
                        TaskManager(TaskManagerEvent::TaskIgnored),
                        Hostname = name.to_string(),
                        Type = record_type.as_str(),
                        Details = "A record this server didn't make is there and was left as it is. Remove it to have the server's own published",
                        Contents = other,
                    );
                    return Ok(false);
                }
            }
            Err(DnsUpdateError::Unsupported(_)) => {}
            Err(err) => return Err(lookup_failed(origin, name, record_type, &err)),
        }
    }

    let preserve_unrelated = match record_type {
        DnsRecordType::TXT => !is_owned_txt_name(name),
        DnsRecordType::CAA => true,
        _ => false,
    };
    if preserve_unrelated {
        match dns_updater.list(origin, name, record_type).await {
            Ok(existing) => {
                for existing_rec in existing {
                    if !recs.iter().any(|new| same_rrset_family(new, &existing_rec)) {
                        recs.push(existing_rec);
                    }
                }
            }
            Err(DnsUpdateError::Unsupported(reason)) => {
                trc::event!(
                    Dns(DnsEvent::RecordLookupFailed),
                    Hostname = name.to_string(),
                    Details = origin.to_string(),
                    Type = record_type.as_str(),
                    Reason = format!(
                        "DNS provider cannot list RRSet, unrelated records at this name may be overwritten: {reason}"
                    ),
                );
            }
            // Hearth Mail: without the list, writing ours would replace the
            // other records at this name, so it waits
            Err(err) => return Err(lookup_failed(origin, name, record_type, &err)),
        }
    }

    // Hearth Mail: a publish never cuts a domain's MX set down to one host
    // (relay spec, RL-25), and doesn't guess when the set can't be read
    if record_type == DnsRecordType::MX {
        match dns_updater.list(origin, name, record_type).await {
            Ok(existing) => {
                if let Some(hosts) = shrinks_mx_set(&existing, &recs) {
                    return Err(Failure::declined(format!(
                        "publishing would replace their {hosts} MX hosts with one"
                    )));
                }
            }
            Err(DnsUpdateError::Unsupported(_)) => {}
            Err(err) => return Err(lookup_failed(origin, name, record_type, &err)),
        }
    }

    dns_updater
        .replace(origin, name, record_type, recs)
        .await
        .map_err(|err| {
            // The whole of the provider's answer is kept here; the stored
            // reason gets the short form
            trc::event!(
                Dns(DnsEvent::RecordCreationFailed),
                Hostname = name.to_string(),
                Details = origin.to_string(),
                Type = record_type.as_str(),
                Reason = redact_urls(&err.to_string()),
            );
            Failure::provider(&err)
        })
        .map(|()| true)
}

/// Hearth Mail: the record sets that say where the public web address is
/// (autoconfig, autodiscover, mta-sts and ua-auto-config, and JMAP's).
fn points_at_the_web_address(name: &str, record_type: DnsRecordType) -> bool {
    record_type == DnsRecordType::CNAME
        || (record_type == DnsRecordType::SRV
            && stored_name(name).starts_with("_jmap._tcp."))
}

/// Hearth Mail: the first of the records at `name` that is neither what is about
/// to be written nor on the domain's list of what the server published.
fn made_by_hand(
    name: &str,
    existing: &[DnsRecord],
    new: &[DnsRecord],
    published: &List<PublishedDnsRecord>,
) -> Option<String> {
    let value = |text: &str| text.trim_end_matches('.').to_ascii_lowercase();
    let name = stored_name(name);
    existing
        .iter()
        .map(|record| (record.as_type().as_str(), record.to_string()))
        .find(|(record_type, text)| {
            let text = value(text);
            new.iter().all(|new| value(&new.to_string()) != text)
                && published.iter().all(|entry| {
                    entry.name != name
                        || entry.record_type != *record_type
                        || value(&entry.value) != text
                })
        })
        .map(|(_, text)| text)
}

/// Logs a record set that could not be read, with the provider's whole
/// answer, and gives the failure for the report.
fn lookup_failed(
    origin: &str,
    name: &str,
    record_type: DnsRecordType,
    err: &DnsUpdateError,
) -> Failure {
    trc::event!(
        Dns(DnsEvent::RecordLookupFailed),
        Hostname = name.to_string(),
        Details = origin.to_string(),
        Type = record_type.as_str(),
        Reason = format!(
            "DNS provider failed to list RRSet, so it was left as it is: {}",
            redact_urls(&err.to_string())
        ),
    );
    Failure::provider(err)
}

/// What a removal did: the records still in the zone, and why.
#[derive(Debug, Default)]
struct RemoveOutcome {
    left: Vec<PublishedDnsRecord>,
    report: RunReport,
}

/// Takes published records out of a zone, one request per record set, each
/// naming exactly the values the server wrote: another value at the same
/// name stays, and so does a value someone changed since (it is no longer
/// the server's). A record outside the domain is never asked for. The same
/// failures end the run as for a publish.
async fn remove_rrsets(
    dns_updater: &impl RrsetUpdater,
    origin: &str,
    domain_name: &str,
    mut records: Vec<PublishedDnsRecord>,
) -> RemoveOutcome {
    let mut outcome = RemoveOutcome::default();
    // Record sets in name order, as for a publish
    records.sort_by(|a, b| (&a.name, &a.record_type).cmp(&(&b.name, &b.record_type)));
    let mut records = records.into_iter().peekable();
    while let Some(first) = records.next() {
        let mut rrset = vec![first];
        while let Some(next) = records
            .next_if(|next| next.name == rrset[0].name && next.record_type == rrset[0].record_type)
        {
            rrset.push(next);
        }
        let record = format!("{}/{}", rrset[0].name, rrset[0].record_type);
        if let Err(failure) = remove_rrset(dns_updater, origin, domain_name, &rrset).await {
            outcome.left.extend(rrset);
            if outcome.report.failed(record, failure) {
                let mut not_tried = Vec::new();
                for record in records {
                    let record_set = format!("{}/{}", record.name, record.record_type);
                    if not_tried.last() != Some(&record_set) {
                        not_tried.push(record_set);
                    }
                    outcome.left.push(record);
                }
                outcome.report.not_tried(not_tried);
                break;
            }
        }
    }
    outcome
}

/// Removes the stored values of one record set.
async fn remove_rrset(
    dns_updater: &impl RrsetUpdater,
    origin: &str,
    domain_name: &str,
    rrset: &[PublishedDnsRecord],
) -> Result<(), Failure> {
    let name = rrset[0].name.as_str();
    if !name_in_zone(name, domain_name) {
        return Err(Failure::declined("the name is outside the domain"));
    }
    // Every value must be nameable again, or the request would not say
    // exactly what to remove
    let record_type = parse_type(&rrset[0].record_type);
    let values = record_type.and_then(|record_type| {
        rrset
            .iter()
            .map(|record| parse_record(record_type, &record.value))
            .collect::<Option<Vec<_>>>()
    });
    let (Some(record_type), Some(values)) = (record_type, values) else {
        return Err(Failure::declined("the stored value could not be read"));
    };
    dns_updater
        .remove(origin, name, record_type, values)
        .await
        .map_err(|err| {
            trc::event!(
                Dns(DnsEvent::RecordDeletionFailed),
                Hostname = name.to_string(),
                Details = origin.to_string(),
                Type = record_type.as_str(),
                Reason = redact_urls(&err.to_string()),
            );
            Failure::provider(&err)
        })
}

/// How many hosts a published MX set has, when `new` would replace them
/// with one.
fn shrinks_mx_set(existing: &[DnsRecord], new: &[DnsRecord]) -> Option<usize> {
    let hosts = |records: &[DnsRecord]| {
        let mut hosts: Vec<String> = records
            .iter()
            .filter_map(|r| match r {
                DnsRecord::MX(mx) => Some(mx.exchange.trim_end_matches('.').to_ascii_lowercase()),
                _ => None,
            })
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts.len()
    };
    let (before, after) = (hosts(existing), hosts(new));
    (before > 1 && after == 1).then_some(before)
}

fn same_rrset_family(a: &DnsRecord, b: &DnsRecord) -> bool {
    match (a, b) {
        (DnsRecord::TXT(_), DnsRecord::TXT(_)) => same_txt_family(a, b),
        (DnsRecord::CAA(_), DnsRecord::CAA(_)) => same_caa_family(a, b),
        _ => false,
    }
}

fn same_txt_family(a: &DnsRecord, b: &DnsRecord) -> bool {
    match (a, b) {
        (DnsRecord::TXT(va), DnsRecord::TXT(vb)) => match (txt_family(va), txt_family(vb)) {
            (Some(fa), Some(fb)) => fa.eq_ignore_ascii_case(fb),
            _ => false,
        },
        _ => false,
    }
}

fn same_caa_family(a: &DnsRecord, b: &DnsRecord) -> bool {
    match (a, b) {
        (DnsRecord::CAA(ca), DnsRecord::CAA(cb)) => match (ca, cb) {
            (CAARecord::Issue { options: oa, .. }, CAARecord::Issue { options: ob, .. })
            | (
                CAARecord::IssueWild { options: oa, .. },
                CAARecord::IssueWild { options: ob, .. },
            ) => match (caa_account_uri(oa), caa_account_uri(ob)) {
                (Some(ua), Some(ub)) => ua.eq_ignore_ascii_case(ub),
                _ => false,
            },
            (CAARecord::Iodef { url: ua, .. }, CAARecord::Iodef { url: ub, .. }) => {
                ua.eq_ignore_ascii_case(ub)
            }
            _ => false,
        },
        _ => false,
    }
}

fn caa_account_uri(options: &[KeyValue]) -> Option<&str> {
    options
        .iter()
        .find(|kv| kv.key.eq_ignore_ascii_case("accounturi"))
        .map(|kv| kv.value.as_str())
}

fn txt_family(value: &str) -> Option<&str> {
    value.trim_start().strip_prefix("v=").map(|rest| {
        rest.split_once([';', ' '])
            .map_or(rest, |(family, _)| family)
    })
}

fn is_owned_txt_name(name: &str) -> bool {
    name.contains("_dmarc.")
        || name.contains("_smtp._tls.")
        || name.contains("_mta-sts.")
        || name.contains("_ua-auto-config.")
        || name.contains("_validation-persist.")
        || name.contains("._domainkey.")
}

#[cfg(test)]
mod tests;
