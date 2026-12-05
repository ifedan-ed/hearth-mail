/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The list of DNS records the server published for a domain.
//!
//! A publish writes record values at a provider. To take them out again
//! when the domain is removed, and only them, the server keeps what it
//! wrote: the owner name, the type and the value, in the form a zone file
//! shows (so an administrator can read the same list). This module turns a
//! provider record into that stored form and back, and keeps a domain's
//! list in step with what a publish wrote.

use dns_update::{
    CAARecord, DnsRecord, DnsRecordType, KeyValue, MXRecord, SRVRecord, TLSARecord, TlsaCertUsage,
    TlsaMatching, TlsaSelector,
};
use registry::{schema::structs::PublishedDnsRecord, types::list::List};

/// One record set a publish wrote: the owner name, the type, and the
/// server's own values in it (never the unrelated ones it kept beside them).
/// No values at all is a record set the server removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WrittenRrset {
    pub(super) name: String,
    pub(super) record_type: DnsRecordType,
    pub(super) records: Vec<DnsRecord>,
}

/// An owner name as the list stores it: lower case, no trailing dot.
pub(super) fn stored_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// A record as the list stores it.
pub(super) fn to_published(name: &str, record: &DnsRecord) -> PublishedDnsRecord {
    PublishedDnsRecord::new(
        stored_name(name),
        record.as_type().as_str(),
        record.to_string(),
    )
}

/// A domain's list after a publish wrote `written`, or `None` when the
/// list already says so. Each record set written replaces what the list had
/// at that name and type (the provider replaced those values too), so one
/// written empty leaves the list. Every other entry stays: a record under
/// another name is still known to be the server's.
pub(super) fn merge_published(
    existing: &List<PublishedDnsRecord>,
    written: &[WrittenRrset],
) -> Option<List<PublishedDnsRecord>> {
    let rewritten = |entry: &PublishedDnsRecord| {
        written.iter().any(|rrset| {
            entry.record_type == rrset.record_type.as_str()
                && entry.name == stored_name(&rrset.name)
        })
    };
    let mut merged: Vec<PublishedDnsRecord> = existing
        .iter()
        .filter(|entry| !rewritten(entry))
        .cloned()
        .collect();
    for rrset in written {
        for record in &rrset.records {
            let entry = to_published(&rrset.name, record);
            if !merged.contains(&entry) {
                merged.push(entry);
            }
        }
    }
    // A stable order, so the same records always store the same list
    merged.sort_by(|a, b| {
        (&a.name, &a.record_type, &a.value).cmp(&(&b.name, &b.record_type, &b.value))
    });
    let unchanged = merged.len() == existing.len() && merged.iter().eq(existing.iter());
    (!unchanged).then(|| List::from(merged))
}

/// The DNS record type a stored entry names.
pub(super) fn parse_type(record_type: &str) -> Option<DnsRecordType> {
    Some(match record_type {
        "A" => DnsRecordType::A,
        "AAAA" => DnsRecordType::AAAA,
        "CNAME" => DnsRecordType::CNAME,
        "NS" => DnsRecordType::NS,
        "MX" => DnsRecordType::MX,
        "TXT" => DnsRecordType::TXT,
        "SRV" => DnsRecordType::SRV,
        "TLSA" => DnsRecordType::TLSA,
        "CAA" => DnsRecordType::CAA,
        _ => return None,
    })
}

/// The provider record a stored value stands for: the reverse of the
/// record's own zone-file form. `None` for a value that form never gives.
pub(super) fn parse_record(record_type: DnsRecordType, value: &str) -> Option<DnsRecord> {
    let mut fields = value.split(' ');
    let mut number = || fields.next()?.parse::<u16>().ok();
    Some(match record_type {
        DnsRecordType::A => DnsRecord::A(value.parse().ok()?),
        DnsRecordType::AAAA => DnsRecord::AAAA(value.parse().ok()?),
        DnsRecordType::CNAME => DnsRecord::CNAME(value.to_string()),
        DnsRecordType::NS => DnsRecord::NS(value.to_string()),
        DnsRecordType::TXT => DnsRecord::TXT(value.to_string()),
        DnsRecordType::MX => {
            let priority = number()?;
            DnsRecord::MX(MXRecord {
                priority,
                exchange: rest_of(fields)?,
            })
        }
        DnsRecordType::SRV => {
            let (priority, weight, port) = (number()?, number()?, number()?);
            DnsRecord::SRV(SRVRecord {
                priority,
                weight,
                port,
                target: rest_of(fields)?,
            })
        }
        DnsRecordType::TLSA => {
            let (usage, selector, matching) = (number()?, number()?, number()?);
            DnsRecord::TLSA(TLSARecord {
                cert_usage: match usage {
                    0 => TlsaCertUsage::PkixTa,
                    1 => TlsaCertUsage::PkixEe,
                    2 => TlsaCertUsage::DaneTa,
                    3 => TlsaCertUsage::DaneEe,
                    255 => TlsaCertUsage::Private,
                    _ => return None,
                },
                selector: match selector {
                    0 => TlsaSelector::Full,
                    1 => TlsaSelector::Spki,
                    255 => TlsaSelector::Private,
                    _ => return None,
                },
                matching: match matching {
                    0 => TlsaMatching::Raw,
                    1 => TlsaMatching::Sha256,
                    2 => TlsaMatching::Sha512,
                    255 => TlsaMatching::Private,
                    _ => return None,
                },
                cert_data: decode_hex(fields.next().unwrap_or_default())?,
            })
        }
        DnsRecordType::CAA => {
            let issuer_critical = match number()? {
                0 => false,
                128 => true,
                _ => return None,
            };
            let tag = fields.next()?;
            let quoted = rest_of(fields)?;
            let text = quoted.strip_prefix('"')?.strip_suffix('"')?;
            match tag {
                "iodef" => DnsRecord::CAA(CAARecord::Iodef {
                    issuer_critical,
                    url: text.to_string(),
                }),
                "issue" | "issuewild" => {
                    // `name;key=value;key`, the name left out when unset
                    let mut parts = text.split(';');
                    let name = parts
                        .next()
                        .filter(|name| !name.is_empty())
                        .map(str::to_string);
                    let options = parts
                        .map(|option| {
                            let (key, value) = option.split_once('=').unwrap_or((option, ""));
                            KeyValue {
                                key: key.to_string(),
                                value: value.to_string(),
                            }
                        })
                        .collect();
                    DnsRecord::CAA(if tag == "issue" {
                        CAARecord::Issue {
                            issuer_critical,
                            name,
                            options,
                        }
                    } else {
                        CAARecord::IssueWild {
                            issuer_critical,
                            name,
                            options,
                        }
                    })
                }
                _ => return None,
            }
        }
    })
}

/// What is left of a value after its leading fields, which must be
/// something.
fn rest_of<'x>(fields: impl Iterator<Item = &'x str>) -> Option<String> {
    let rest = fields.collect::<Vec<_>>().join(" ");
    (!rest.is_empty()).then_some(rest)
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(key: &str, value: &str) -> KeyValue {
        KeyValue {
            key: key.to_string(),
            value: value.to_string(),
        }
    }

    /// One record of every type and shape the server publishes, and the
    /// rest of what a provider record can be.
    fn every_record() -> Vec<DnsRecord> {
        vec![
            DnsRecord::A("192.0.2.1".parse().unwrap()),
            DnsRecord::AAAA("2001:db8::1".parse().unwrap()),
            DnsRecord::CNAME("mail.example.org.".to_string()),
            DnsRecord::NS("ns1.example.org.".to_string()),
            DnsRecord::MX(MXRecord {
                exchange: "mail.example.org.".to_string(),
                priority: 10,
            }),
            DnsRecord::TXT("v=spf1 mx -all".to_string()),
            DnsRecord::TXT("v=DMARC1; p=reject; rua=mailto:postmaster@example.org".to_string()),
            DnsRecord::SRV(SRVRecord {
                target: "imap.example.org.".to_string(),
                priority: 0,
                weight: 1,
                port: 993,
            }),
            DnsRecord::TLSA(TLSARecord {
                cert_usage: TlsaCertUsage::DaneEe,
                selector: TlsaSelector::Spki,
                matching: TlsaMatching::Sha256,
                cert_data: vec![0x00, 0xab, 0xff, 0x10],
            }),
            DnsRecord::TLSA(TLSARecord {
                cert_usage: TlsaCertUsage::DaneTa,
                selector: TlsaSelector::Full,
                matching: TlsaMatching::Sha512,
                cert_data: vec![],
            }),
            DnsRecord::CAA(CAARecord::Issue {
                issuer_critical: false,
                name: Some("letsencrypt.org".to_string()),
                options: vec![
                    kv("accounturi", "https://acme.test/acct/1"),
                    kv("validationmethods", "dns-01"),
                ],
            }),
            DnsRecord::CAA(CAARecord::Issue {
                issuer_critical: true,
                name: None,
                options: vec![],
            }),
            DnsRecord::CAA(CAARecord::IssueWild {
                issuer_critical: false,
                name: Some("letsencrypt.org".to_string()),
                options: vec![kv("flag", "")],
            }),
            DnsRecord::CAA(CAARecord::Iodef {
                issuer_critical: false,
                url: "mailto:postmaster@example.org".to_string(),
            }),
        ]
    }

    // A removal can only take out what it can name again: every stored
    // value must give back the record it was made from
    #[test]
    fn a_stored_value_gives_back_its_record() {
        for record in every_record() {
            let stored = to_published("Example.ORG.", &record);
            assert_eq!(stored.name, "example.org");
            let record_type = parse_type(&stored.record_type).expect(&stored.record_type);
            assert_eq!(record_type, record.as_type());
            assert_eq!(
                parse_record(record_type, &stored.value),
                Some(record),
                "{} {}",
                stored.record_type,
                stored.value
            );
        }
    }

    #[test]
    fn a_value_no_record_prints_is_not_read() {
        for (record_type, value) in [
            (DnsRecordType::A, "not an address"),
            (DnsRecordType::MX, "mail.example.org."),
            (DnsRecordType::MX, "10"),
            (DnsRecordType::SRV, "0 1 imap.example.org."),
            (DnsRecordType::TLSA, "3 1 9 00"),
            (DnsRecordType::TLSA, "3 1 1 0g"),
            (DnsRecordType::CAA, "0 issue letsencrypt.org"),
            (DnsRecordType::CAA, "0 other \"x\""),
        ] {
            assert_eq!(parse_record(record_type, value), None, "{value}");
        }
        assert_eq!(parse_type("SOA"), None);
    }

    fn txt(value: &str) -> DnsRecord {
        DnsRecord::TXT(value.to_string())
    }

    fn rrset(name: &str, records: Vec<DnsRecord>) -> WrittenRrset {
        WrittenRrset {
            name: name.to_string(),
            record_type: records[0].as_type(),
            records,
        }
    }

    fn list(merged: Option<List<PublishedDnsRecord>>) -> Vec<(String, String, String)> {
        merged
            .expect("the list did not change")
            .iter()
            .map(|r| (r.name.clone(), r.record_type.clone(), r.value.clone()))
            .collect()
    }

    // The DKIM task removes a retired key's record itself: it leaves the
    // list, and removing what was never listed changes nothing
    #[test]
    fn a_record_set_the_server_removed_leaves_the_list() {
        let both = merge_published(
            &List::default(),
            &[
                rrset("k1._domainkey.example.org.", vec![txt("v=DKIM1; p=abc")]),
                rrset("k2._domainkey.example.org.", vec![txt("v=DKIM1; p=def")]),
            ],
        )
        .unwrap();
        let removed = WrittenRrset {
            name: "k1._domainkey.example.org.".to_string(),
            record_type: DnsRecordType::TXT,
            records: vec![],
        };
        assert_eq!(
            list(merge_published(&both, std::slice::from_ref(&removed))),
            vec![(
                "k2._domainkey.example.org".to_string(),
                "TXT".to_string(),
                "v=DKIM1; p=def".to_string()
            )]
        );
        let after = merge_published(&both, std::slice::from_ref(&removed)).unwrap();
        assert_eq!(merge_published(&after, &[removed]), None);
    }

    #[test]
    fn a_publish_is_added_to_the_list() {
        let first = merge_published(
            &List::default(),
            &[
                rrset("example.org.", vec![txt("v=spf1 mx -all")]),
                rrset(
                    "example.org.",
                    vec![DnsRecord::MX(MXRecord {
                        exchange: "mail.example.org.".to_string(),
                        priority: 10,
                    })],
                ),
            ],
        );
        assert_eq!(
            list(first.clone()),
            vec![
                (
                    "example.org".to_string(),
                    "MX".to_string(),
                    "10 mail.example.org.".to_string()
                ),
                (
                    "example.org".to_string(),
                    "TXT".to_string(),
                    "v=spf1 mx -all".to_string()
                ),
            ]
        );
        let first = first.unwrap();

        // The same publish again changes nothing, so nothing is saved
        assert_eq!(
            merge_published(
                &first,
                &[rrset("example.org.", vec![txt("v=spf1 mx -all")])]
            ),
            None
        );

        // A new value at a name replaces the old one there and only there;
        // a record under another name (a rotated key) is added
        let second = merge_published(
            &first,
            &[
                rrset("EXAMPLE.org.", vec![txt("v=spf1 mx a:relay.test -all")]),
                rrset("k2._domainkey.example.org.", vec![txt("v=DKIM1; p=abc")]),
            ],
        );
        assert_eq!(
            list(second),
            vec![
                (
                    "example.org".to_string(),
                    "MX".to_string(),
                    "10 mail.example.org.".to_string()
                ),
                (
                    "example.org".to_string(),
                    "TXT".to_string(),
                    "v=spf1 mx a:relay.test -all".to_string()
                ),
                (
                    "k2._domainkey.example.org".to_string(),
                    "TXT".to_string(),
                    "v=DKIM1; p=abc".to_string()
                ),
            ]
        );
    }
}
