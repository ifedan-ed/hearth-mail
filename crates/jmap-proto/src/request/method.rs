/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::request::capability::Capability;
use registry::{
    schema::prelude::{OBJ_SINGLETON, ObjectType},
    types::EnumImpl,
};
use std::{borrow::Cow, fmt::Display};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodName {
    pub obj: MethodObject,
    pub fnc: MethodFunction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodObject {
    Email,
    Mailbox,
    Core,
    Blob,
    PushSubscription,
    Thread,
    SearchSnippet,
    Identity,
    EmailSubmission,
    VacationResponse,
    SieveScript,
    Principal,
    Quota,
    ShareNotification,
    Registry(ObjectType),
    // Hearth Mail: Fastmail's MaskedEmail
    MaskedEmail,
    // Hearth Mail: deleted accounts (UD-17)
    DeletedAccount,
    // Hearth Mail: AI call limits
    AiLimits,
    LogSettings,
    DlpSettings,
    DataInventory,
    InventorySnapshot,
    // Hearth Mail: "Explain this" with the local model
    Explanation,
    // Hearth Mail: the audit log
    AuditEvent,
    AuditSettings,
    AuditExport,
    AuditVerification,
    // Hearth Mail: account lock with delegation
    AccountLock,
    // Hearth Mail: legal hold
    LegalHold,
    HoldExport,
    ProtocolPolicy,
    // Hearth Mail: DLP and mail flow rules
    MailRule,
    // Hearth Mail: migrations into this server
    Migration,
    // Hearth Mail: checking the store's blobs
    StoreCheck,
    // Hearth Mail: a snapshot of the store
    StoreSnapshot,
    // Hearth Mail: a change of blob store
    BlobStoreChange,
    Relay,
    RelayMessage,
    // Hearth Mail: accepted security to-do items
    SecurityAcceptance,
    // Hearth Mail: passkeys
    Passkey,
    // Hearth Mail: the deliverability check
    DeliverabilityReport,
    DeliverabilitySettings,
    ReportExport,
    ScheduledReport,
    ScheduledReportSettings,
    HeldMessage,
    // Hearth Mail: journaling
    Journal,
    JournalEntry,
    JournalExport,
    JournalVerification,
    TenantProtocolPolicy,
    SharingPolicy,
    FrontEnds,
}

impl MethodObject {
    pub fn capability(&self) -> Capability {
        match self {
            MethodObject::Email
            | MethodObject::Mailbox
            | MethodObject::Thread
            | MethodObject::SearchSnippet => Capability::Mail,
            MethodObject::Core | MethodObject::PushSubscription => Capability::Core,
            MethodObject::Blob => Capability::Blob,
            MethodObject::Identity | MethodObject::EmailSubmission => Capability::Submission,
            MethodObject::VacationResponse => Capability::VacationResponse,
            MethodObject::SieveScript => Capability::Sieve,
            MethodObject::Principal | MethodObject::ShareNotification => Capability::Principals,
            MethodObject::Quota => Capability::Quota,
            MethodObject::Registry(_) => Capability::Stalwart,
            MethodObject::MaskedEmail => Capability::FastmailMaskedEmail,
            MethodObject::DeletedAccount => Capability::HearthMail,
            MethodObject::AiLimits => Capability::HearthMail,
            MethodObject::LogSettings => Capability::HearthMail,
            MethodObject::DlpSettings => Capability::HearthMail,
            MethodObject::DataInventory => Capability::HearthMail,
            MethodObject::InventorySnapshot => Capability::HearthMail,
            MethodObject::Explanation => Capability::HearthMail,
            MethodObject::AuditEvent
            | MethodObject::AuditSettings
            | MethodObject::AuditExport
            | MethodObject::AuditVerification
            | MethodObject::AccountLock
            | MethodObject::LegalHold
            | MethodObject::HoldExport
            | MethodObject::MailRule
            | MethodObject::Migration
            | MethodObject::StoreCheck
            | MethodObject::StoreSnapshot
            | MethodObject::BlobStoreChange
            | MethodObject::Relay
            | MethodObject::RelayMessage
            | MethodObject::SecurityAcceptance
            | MethodObject::Passkey
            | MethodObject::HeldMessage
            | MethodObject::DeliverabilityReport
            | MethodObject::DeliverabilitySettings
            | MethodObject::ReportExport
            | MethodObject::ScheduledReport
            | MethodObject::ScheduledReportSettings
            | MethodObject::Journal
            | MethodObject::JournalEntry
            | MethodObject::JournalExport
            | MethodObject::JournalVerification => Capability::HearthMail,
            MethodObject::ProtocolPolicy => Capability::HearthMail,
            MethodObject::TenantProtocolPolicy => Capability::HearthMail,
            MethodObject::SharingPolicy => Capability::HearthMail,
            MethodObject::FrontEnds => Capability::HearthMail,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodFunction {
    Get,
    Set,
    Changes,
    Query,
    QueryChanges,
    Copy,
    Import,
    Parse,
    Validate,
    Lookup,
    Upload,
    Echo,
}

impl Display for MethodName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str().as_ref())
    }
}

impl MethodName {
    pub fn new(obj: MethodObject, fnc: MethodFunction) -> Self {
        Self { obj, fnc }
    }

    pub fn error() -> Self {
        Self {
            obj: MethodObject::Thread,
            fnc: MethodFunction::Echo,
        }
    }

    pub fn as_str(&self) -> Cow<'static, str> {
        match (self.fnc, self.obj) {
            (MethodFunction::Get, MethodObject::PushSubscription) => "PushSubscription/get",
            (MethodFunction::Set, MethodObject::PushSubscription) => "PushSubscription/set",

            (MethodFunction::Get, MethodObject::Mailbox) => "Mailbox/get",
            (MethodFunction::Changes, MethodObject::Mailbox) => "Mailbox/changes",
            (MethodFunction::Query, MethodObject::Mailbox) => "Mailbox/query",
            (MethodFunction::QueryChanges, MethodObject::Mailbox) => "Mailbox/queryChanges",
            (MethodFunction::Set, MethodObject::Mailbox) => "Mailbox/set",

            (MethodFunction::Get, MethodObject::Thread) => "Thread/get",
            (MethodFunction::Changes, MethodObject::Thread) => "Thread/changes",

            (MethodFunction::Get, MethodObject::Email) => "Email/get",
            (MethodFunction::Changes, MethodObject::Email) => "Email/changes",
            (MethodFunction::Query, MethodObject::Email) => "Email/query",
            (MethodFunction::QueryChanges, MethodObject::Email) => "Email/queryChanges",
            (MethodFunction::Set, MethodObject::Email) => "Email/set",
            (MethodFunction::Copy, MethodObject::Email) => "Email/copy",
            (MethodFunction::Import, MethodObject::Email) => "Email/import",
            (MethodFunction::Parse, MethodObject::Email) => "Email/parse",

            (MethodFunction::Get, MethodObject::SearchSnippet) => "SearchSnippet/get",

            (MethodFunction::Get, MethodObject::Identity) => "Identity/get",
            (MethodFunction::Changes, MethodObject::Identity) => "Identity/changes",
            (MethodFunction::Set, MethodObject::Identity) => "Identity/set",

            (MethodFunction::Get, MethodObject::EmailSubmission) => "EmailSubmission/get",
            (MethodFunction::Changes, MethodObject::EmailSubmission) => "EmailSubmission/changes",
            (MethodFunction::Query, MethodObject::EmailSubmission) => "EmailSubmission/query",
            (MethodFunction::QueryChanges, MethodObject::EmailSubmission) => {
                "EmailSubmission/queryChanges"
            }
            (MethodFunction::Set, MethodObject::EmailSubmission) => "EmailSubmission/set",

            (MethodFunction::Get, MethodObject::VacationResponse) => "VacationResponse/get",
            (MethodFunction::Set, MethodObject::VacationResponse) => "VacationResponse/set",

            (MethodFunction::Get, MethodObject::SieveScript) => "SieveScript/get",
            (MethodFunction::Set, MethodObject::SieveScript) => "SieveScript/set",
            (MethodFunction::Query, MethodObject::SieveScript) => "SieveScript/query",
            (MethodFunction::Validate, MethodObject::SieveScript) => "SieveScript/validate",

            (MethodFunction::Get, MethodObject::Principal) => "Principal/get",
            (MethodFunction::Set, MethodObject::Principal) => "Principal/set",
            (MethodFunction::Query, MethodObject::Principal) => "Principal/query",
            (MethodFunction::Changes, MethodObject::Principal) => "Principal/changes",
            (MethodFunction::QueryChanges, MethodObject::Principal) => "Principal/queryChanges",

            (MethodFunction::Get, MethodObject::Quota) => "Quota/get",
            (MethodFunction::Changes, MethodObject::Quota) => "Quota/changes",
            (MethodFunction::Query, MethodObject::Quota) => "Quota/query",
            (MethodFunction::QueryChanges, MethodObject::Quota) => "Quota/queryChanges",

            (MethodFunction::Get, MethodObject::Blob) => "Blob/get",
            (MethodFunction::Copy, MethodObject::Blob) => "Blob/copy",
            (MethodFunction::Lookup, MethodObject::Blob) => "Blob/lookup",
            (MethodFunction::Upload, MethodObject::Blob) => "Blob/upload",

            (MethodFunction::Get, MethodObject::ShareNotification) => "ShareNotification/get",
            (MethodFunction::Changes, MethodObject::ShareNotification) => {
                "ShareNotification/changes"
            }
            (MethodFunction::Query, MethodObject::ShareNotification) => "ShareNotification/query",
            (MethodFunction::QueryChanges, MethodObject::ShareNotification) => {
                "ShareNotification/queryChanges"
            }
            (MethodFunction::Set, MethodObject::ShareNotification) => "ShareNotification/set",

            (MethodFunction::Echo, MethodObject::Core) => "Core/echo",
            (MethodFunction::Get, MethodObject::MaskedEmail) => "MaskedEmail/get",
            (MethodFunction::Set, MethodObject::MaskedEmail) => "MaskedEmail/set",
            (MethodFunction::Get, MethodObject::DeletedAccount) => "hearth-mail:DeletedAccount/get",
            (MethodFunction::Set, MethodObject::DeletedAccount) => "hearth-mail:DeletedAccount/set",
            (MethodFunction::Get, MethodObject::AiLimits) => "hearth-mail:AiLimits/get",
            (MethodFunction::Set, MethodObject::AiLimits) => "hearth-mail:AiLimits/set",
            (MethodFunction::Get, MethodObject::LogSettings) => "hearth-mail:LogSettings/get",
            (MethodFunction::Get, MethodObject::DlpSettings) => "hearth-mail:DlpSettings/get",
            (MethodFunction::Get, MethodObject::DataInventory) => "hearth-mail:DataInventory/get",
            (MethodFunction::Get, MethodObject::InventorySnapshot) => {
                "hearth-mail:InventorySnapshot/get"
            }
            (MethodFunction::Set, MethodObject::LogSettings) => "hearth-mail:LogSettings/set",
            (MethodFunction::Set, MethodObject::DlpSettings) => "hearth-mail:DlpSettings/set",
            (MethodFunction::Set, MethodObject::Explanation) => "hearth-mail:Explanation/set",
            (MethodFunction::Get, MethodObject::AuditEvent) => "hearth-mail:AuditEvent/get",
            (MethodFunction::Query, MethodObject::AuditEvent) => "hearth-mail:AuditEvent/query",
            (MethodFunction::Get, MethodObject::AuditSettings) => "hearth-mail:AuditSettings/get",
            (MethodFunction::Set, MethodObject::AuditSettings) => "hearth-mail:AuditSettings/set",
            (MethodFunction::Set, MethodObject::AuditExport) => "hearth-mail:AuditExport/set",
            (MethodFunction::Get, MethodObject::AccountLock) => "hearth-mail:AccountLock/get",
            (MethodFunction::Set, MethodObject::AccountLock) => "hearth-mail:AccountLock/set",
            (MethodFunction::Get, MethodObject::LegalHold) => "hearth-mail:LegalHold/get",
            (MethodFunction::Set, MethodObject::LegalHold) => "hearth-mail:LegalHold/set",
            (MethodFunction::Get, MethodObject::MailRule) => "hearth-mail:MailRule/get",
            (MethodFunction::Set, MethodObject::MailRule) => "hearth-mail:MailRule/set",
            (MethodFunction::Get, MethodObject::Migration) => "hearth-mail:Migration/get",
            (MethodFunction::Set, MethodObject::Migration) => "hearth-mail:Migration/set",
            (MethodFunction::Get, MethodObject::StoreCheck) => "hearth-mail:StoreCheck/get",
            (MethodFunction::Set, MethodObject::StoreCheck) => "hearth-mail:StoreCheck/set",
            (MethodFunction::Get, MethodObject::StoreSnapshot) => "hearth-mail:StoreSnapshot/get",
            (MethodFunction::Set, MethodObject::StoreSnapshot) => "hearth-mail:StoreSnapshot/set",
            (MethodFunction::Get, MethodObject::BlobStoreChange) => {
                "hearth-mail:BlobStoreChange/get"
            }
            (MethodFunction::Set, MethodObject::BlobStoreChange) => {
                "hearth-mail:BlobStoreChange/set"
            }
            (MethodFunction::Get, MethodObject::Relay) => "hearth-mail:Relay/get",
            (MethodFunction::Set, MethodObject::Relay) => "hearth-mail:Relay/set",
            (MethodFunction::Get, MethodObject::RelayMessage) => "hearth-mail:RelayMessage/get",
            (MethodFunction::Query, MethodObject::RelayMessage) => "hearth-mail:RelayMessage/query",
            (MethodFunction::Set, MethodObject::RelayMessage) => "hearth-mail:RelayMessage/set",
            (MethodFunction::Get, MethodObject::SecurityAcceptance) => {
                "hearth-mail:SecurityAcceptance/get"
            }
            (MethodFunction::Set, MethodObject::SecurityAcceptance) => {
                "hearth-mail:SecurityAcceptance/set"
            }
            (MethodFunction::Get, MethodObject::Passkey) => "hearth-mail:Passkey/get",
            (MethodFunction::Set, MethodObject::Passkey) => "hearth-mail:Passkey/set",
            (MethodFunction::Get, MethodObject::DeliverabilityReport) => {
                "hearth-mail:DeliverabilityReport/get"
            }
            (MethodFunction::Set, MethodObject::DeliverabilityReport) => {
                "hearth-mail:DeliverabilityReport/set"
            }
            (MethodFunction::Get, MethodObject::DeliverabilitySettings) => {
                "hearth-mail:DeliverabilitySettings/get"
            }
            (MethodFunction::Set, MethodObject::DeliverabilitySettings) => {
                "hearth-mail:DeliverabilitySettings/set"
            }
            (MethodFunction::Get, MethodObject::ReportExport) => "hearth-mail:ReportExport/get",
            (MethodFunction::Set, MethodObject::ReportExport) => "hearth-mail:ReportExport/set",
            (MethodFunction::Get, MethodObject::ScheduledReport) => {
                "hearth-mail:ScheduledReport/get"
            }
            (MethodFunction::Set, MethodObject::ScheduledReport) => {
                "hearth-mail:ScheduledReport/set"
            }
            (MethodFunction::Get, MethodObject::ScheduledReportSettings) => {
                "hearth-mail:ScheduledReportSettings/get"
            }
            (MethodFunction::Set, MethodObject::ScheduledReportSettings) => {
                "hearth-mail:ScheduledReportSettings/set"
            }
            (MethodFunction::Get, MethodObject::Journal) => "hearth-mail:Journal/get",
            (MethodFunction::Set, MethodObject::Journal) => "hearth-mail:Journal/set",
            (MethodFunction::Get, MethodObject::JournalEntry) => "hearth-mail:JournalEntry/get",
            (MethodFunction::Query, MethodObject::JournalEntry) => "hearth-mail:JournalEntry/query",
            (MethodFunction::Set, MethodObject::JournalExport) => "hearth-mail:JournalExport/set",
            (MethodFunction::Set, MethodObject::JournalVerification) => {
                "hearth-mail:JournalVerification/set"
            }
            (MethodFunction::Get, MethodObject::HeldMessage) => "hearth-mail:HeldMessage/get",
            (MethodFunction::Set, MethodObject::HeldMessage) => "hearth-mail:HeldMessage/set",
            (MethodFunction::Get, MethodObject::HoldExport) => "hearth-mail:HoldExport/get",
            (MethodFunction::Set, MethodObject::HoldExport) => "hearth-mail:HoldExport/set",
            (MethodFunction::Set, MethodObject::AuditVerification) => {
                "hearth-mail:AuditVerification/set"
            }
            (MethodFunction::Get, MethodObject::ProtocolPolicy) => "hearth-mail:ProtocolPolicy/get",
            (MethodFunction::Set, MethodObject::ProtocolPolicy) => "hearth-mail:ProtocolPolicy/set",
            (MethodFunction::Get, MethodObject::TenantProtocolPolicy) => {
                "hearth-mail:TenantProtocolPolicy/get"
            }
            (MethodFunction::Set, MethodObject::TenantProtocolPolicy) => {
                "hearth-mail:TenantProtocolPolicy/set"
            }
            (MethodFunction::Get, MethodObject::SharingPolicy) => "hearth-mail:SharingPolicy/get",
            (MethodFunction::Set, MethodObject::SharingPolicy) => "hearth-mail:SharingPolicy/set",
            (MethodFunction::Get, MethodObject::FrontEnds) => "hearth-mail:FrontEnds/get",
            (MethodFunction::Set, MethodObject::FrontEnds) => "hearth-mail:FrontEnds/set",
            (method, MethodObject::Registry(obj)) => {
                return Cow::Owned(format!("x:{}/{}", obj.as_str(), method.as_str()));
            }
            _ => "error",
        }
        .into()
    }

    pub fn parse(s: &str) -> Option<Self> {
        hashify::tiny_map!(s.as_bytes(),
            "PushSubscription/get" => (MethodObject::PushSubscription, MethodFunction::Get),
            "PushSubscription/set" => (MethodObject::PushSubscription, MethodFunction::Set),

            "Mailbox/get" => (MethodObject::Mailbox, MethodFunction::Get),
            "Mailbox/changes" => (MethodObject::Mailbox, MethodFunction::Changes),
            "Mailbox/query" => (MethodObject::Mailbox, MethodFunction::Query),
            "Mailbox/queryChanges" => (MethodObject::Mailbox, MethodFunction::QueryChanges),
            "Mailbox/set" => (MethodObject::Mailbox, MethodFunction::Set),

            "Thread/get" => (MethodObject::Thread, MethodFunction::Get),
            "Thread/changes" => (MethodObject::Thread, MethodFunction::Changes),

            "Email/get" => (MethodObject::Email, MethodFunction::Get),
            "Email/changes" => (MethodObject::Email, MethodFunction::Changes),
            "Email/query" => (MethodObject::Email, MethodFunction::Query),
            "Email/queryChanges" => (MethodObject::Email, MethodFunction::QueryChanges),
            "Email/set" => (MethodObject::Email, MethodFunction::Set),
            "Email/copy" => (MethodObject::Email, MethodFunction::Copy),
            "Email/import" => (MethodObject::Email, MethodFunction::Import),
            "Email/parse" => (MethodObject::Email, MethodFunction::Parse),

            "SearchSnippet/get" => (MethodObject::SearchSnippet, MethodFunction::Get),

            "Identity/get" => (MethodObject::Identity, MethodFunction::Get),
            "Identity/changes" => (MethodObject::Identity, MethodFunction::Changes),
            "Identity/set" => (MethodObject::Identity, MethodFunction::Set),

            "EmailSubmission/get" => (MethodObject::EmailSubmission, MethodFunction::Get),
            "EmailSubmission/changes" => (MethodObject::EmailSubmission, MethodFunction::Changes),
            "EmailSubmission/query" => (MethodObject::EmailSubmission, MethodFunction::Query),
            "EmailSubmission/queryChanges" => (MethodObject::EmailSubmission, MethodFunction::QueryChanges),
            "EmailSubmission/set" => (MethodObject::EmailSubmission, MethodFunction::Set),

            "VacationResponse/get" => (MethodObject::VacationResponse, MethodFunction::Get),
            "VacationResponse/set" => (MethodObject::VacationResponse, MethodFunction::Set),

            "SieveScript/get" => (MethodObject::SieveScript, MethodFunction::Get),
            "SieveScript/set" => (MethodObject::SieveScript, MethodFunction::Set),
            "SieveScript/query" => (MethodObject::SieveScript, MethodFunction::Query),
            "SieveScript/validate" => (MethodObject::SieveScript, MethodFunction::Validate),

            "Principal/get" => (MethodObject::Principal, MethodFunction::Get),
            "Principal/set" => (MethodObject::Principal, MethodFunction::Set),
            "Principal/query" => (MethodObject::Principal, MethodFunction::Query),
            "Principal/changes" => (MethodObject::Principal, MethodFunction::Changes),
            "Principal/queryChanges" => (MethodObject::Principal, MethodFunction::QueryChanges),

            "Quota/get" => (MethodObject::Quota, MethodFunction::Get),
            "Quota/changes" => (MethodObject::Quota, MethodFunction::Changes),
            "Quota/query" => (MethodObject::Quota, MethodFunction::Query),
            "Quota/queryChanges" => (MethodObject::Quota, MethodFunction::QueryChanges),

            "Blob/get" => (MethodObject::Blob, MethodFunction::Get),
            "Blob/copy" => (MethodObject::Blob, MethodFunction::Copy),
            "Blob/lookup" => (MethodObject::Blob, MethodFunction::Lookup),
            "Blob/upload" => (MethodObject::Blob, MethodFunction::Upload),




            "ShareNotification/get" => (MethodObject::ShareNotification, MethodFunction::Get),
            "ShareNotification/changes" => (MethodObject::ShareNotification, MethodFunction::Changes),
            "ShareNotification/set" => (MethodObject::ShareNotification, MethodFunction::Set),
            "ShareNotification/query" => (MethodObject::ShareNotification, MethodFunction::Query),
            "ShareNotification/queryChanges" => (MethodObject::ShareNotification, MethodFunction::QueryChanges),





            "Core/echo" => (MethodObject::Core, MethodFunction::Echo),

            "MaskedEmail/get" => (MethodObject::MaskedEmail, MethodFunction::Get),
            "MaskedEmail/set" => (MethodObject::MaskedEmail, MethodFunction::Set),
            "hearth-mail:DeletedAccount/get" => (MethodObject::DeletedAccount, MethodFunction::Get),
            "hearth-mail:DeletedAccount/set" => (MethodObject::DeletedAccount, MethodFunction::Set),
            "hearth-mail:AiLimits/get" => (MethodObject::AiLimits, MethodFunction::Get),
            "hearth-mail:AiLimits/set" => (MethodObject::AiLimits, MethodFunction::Set),
            "hearth-mail:LogSettings/get" => (MethodObject::LogSettings, MethodFunction::Get),
            "hearth-mail:DlpSettings/get" => (MethodObject::DlpSettings, MethodFunction::Get),
            "hearth-mail:DataInventory/get" => (MethodObject::DataInventory, MethodFunction::Get),
            "hearth-mail:InventorySnapshot/get" => (MethodObject::InventorySnapshot, MethodFunction::Get),
            "hearth-mail:LogSettings/set" => (MethodObject::LogSettings, MethodFunction::Set),
            "hearth-mail:DlpSettings/set" => (MethodObject::DlpSettings, MethodFunction::Set),
            "hearth-mail:Explanation/set" => (MethodObject::Explanation, MethodFunction::Set),
            "hearth-mail:AuditEvent/get" => (MethodObject::AuditEvent, MethodFunction::Get),
            "hearth-mail:AuditEvent/query" => (MethodObject::AuditEvent, MethodFunction::Query),
            "hearth-mail:AuditSettings/get" => (MethodObject::AuditSettings, MethodFunction::Get),
            "hearth-mail:AuditSettings/set" => (MethodObject::AuditSettings, MethodFunction::Set),
            "hearth-mail:AuditExport/set" => (MethodObject::AuditExport, MethodFunction::Set),
            "hearth-mail:AccountLock/get" => (MethodObject::AccountLock, MethodFunction::Get),
            "hearth-mail:AccountLock/set" => (MethodObject::AccountLock, MethodFunction::Set),
            "hearth-mail:LegalHold/get" => (MethodObject::LegalHold, MethodFunction::Get),
            "hearth-mail:LegalHold/set" => (MethodObject::LegalHold, MethodFunction::Set),
            "hearth-mail:MailRule/get" => (MethodObject::MailRule, MethodFunction::Get),
            "hearth-mail:MailRule/set" => (MethodObject::MailRule, MethodFunction::Set),
            "hearth-mail:Migration/get" => (MethodObject::Migration, MethodFunction::Get),
            "hearth-mail:Migration/set" => (MethodObject::Migration, MethodFunction::Set),
            "hearth-mail:StoreCheck/get" => (MethodObject::StoreCheck, MethodFunction::Get),
            "hearth-mail:StoreCheck/set" => (MethodObject::StoreCheck, MethodFunction::Set),
            "hearth-mail:StoreSnapshot/get" => (MethodObject::StoreSnapshot, MethodFunction::Get),
            "hearth-mail:StoreSnapshot/set" => (MethodObject::StoreSnapshot, MethodFunction::Set),
            "hearth-mail:BlobStoreChange/get" => (MethodObject::BlobStoreChange, MethodFunction::Get),
            "hearth-mail:BlobStoreChange/set" => (MethodObject::BlobStoreChange, MethodFunction::Set),
            "hearth-mail:Relay/get" => (MethodObject::Relay, MethodFunction::Get),
            "hearth-mail:Relay/set" => (MethodObject::Relay, MethodFunction::Set),
            "hearth-mail:RelayMessage/get" => (MethodObject::RelayMessage, MethodFunction::Get),
            "hearth-mail:RelayMessage/query" => (MethodObject::RelayMessage, MethodFunction::Query),
            "hearth-mail:RelayMessage/set" => (MethodObject::RelayMessage, MethodFunction::Set),
            "hearth-mail:SecurityAcceptance/get" => (MethodObject::SecurityAcceptance, MethodFunction::Get),
            "hearth-mail:SecurityAcceptance/set" => (MethodObject::SecurityAcceptance, MethodFunction::Set),
            "hearth-mail:Passkey/get" => (MethodObject::Passkey, MethodFunction::Get),
            "hearth-mail:Passkey/set" => (MethodObject::Passkey, MethodFunction::Set),
            "hearth-mail:DeliverabilityReport/get" => (MethodObject::DeliverabilityReport, MethodFunction::Get),
            "hearth-mail:DeliverabilityReport/set" => (MethodObject::DeliverabilityReport, MethodFunction::Set),
            "hearth-mail:DeliverabilitySettings/get" => (MethodObject::DeliverabilitySettings, MethodFunction::Get),
            "hearth-mail:DeliverabilitySettings/set" => (MethodObject::DeliverabilitySettings, MethodFunction::Set),
            "hearth-mail:ReportExport/get" => (MethodObject::ReportExport, MethodFunction::Get),
            "hearth-mail:ReportExport/set" => (MethodObject::ReportExport, MethodFunction::Set),
            "hearth-mail:ScheduledReport/get" => (MethodObject::ScheduledReport, MethodFunction::Get),
            "hearth-mail:ScheduledReport/set" => (MethodObject::ScheduledReport, MethodFunction::Set),
            "hearth-mail:ScheduledReportSettings/get" => (MethodObject::ScheduledReportSettings, MethodFunction::Get),
            "hearth-mail:ScheduledReportSettings/set" => (MethodObject::ScheduledReportSettings, MethodFunction::Set),
            "hearth-mail:Journal/get" => (MethodObject::Journal, MethodFunction::Get),
            "hearth-mail:Journal/set" => (MethodObject::Journal, MethodFunction::Set),
            "hearth-mail:JournalEntry/get" => (MethodObject::JournalEntry, MethodFunction::Get),
            "hearth-mail:JournalEntry/query" => (MethodObject::JournalEntry, MethodFunction::Query),
            "hearth-mail:JournalExport/set" => (MethodObject::JournalExport, MethodFunction::Set),
            "hearth-mail:JournalVerification/set" => (MethodObject::JournalVerification, MethodFunction::Set),
            "hearth-mail:HeldMessage/get" => (MethodObject::HeldMessage, MethodFunction::Get),
            "hearth-mail:HeldMessage/set" => (MethodObject::HeldMessage, MethodFunction::Set),
            "hearth-mail:HoldExport/get" => (MethodObject::HoldExport, MethodFunction::Get),
            "hearth-mail:HoldExport/set" => (MethodObject::HoldExport, MethodFunction::Set),
            "hearth-mail:AuditVerification/set" => (MethodObject::AuditVerification, MethodFunction::Set),
            "hearth-mail:ProtocolPolicy/get" => (MethodObject::ProtocolPolicy, MethodFunction::Get),
            "hearth-mail:ProtocolPolicy/set" => (MethodObject::ProtocolPolicy, MethodFunction::Set),
            "hearth-mail:TenantProtocolPolicy/get" => (MethodObject::TenantProtocolPolicy, MethodFunction::Get),
            "hearth-mail:TenantProtocolPolicy/set" => (MethodObject::TenantProtocolPolicy, MethodFunction::Set),
            "hearth-mail:SharingPolicy/get" => (MethodObject::SharingPolicy, MethodFunction::Get),
            "hearth-mail:SharingPolicy/set" => (MethodObject::SharingPolicy, MethodFunction::Set),
            "hearth-mail:FrontEnds/get" => (MethodObject::FrontEnds, MethodFunction::Get),
            "hearth-mail:FrontEnds/set" => (MethodObject::FrontEnds, MethodFunction::Set),

        ).or_else(|| {
            let (obj, fnc) = s.strip_prefix("x:")?.split_once('/')?;
            let obj = ObjectType::parse(obj)?;
            let fnc = hashify::tiny_map!(fnc.as_bytes(),
                "get" => MethodFunction::Get,
                "set" => MethodFunction::Set,
                "query" => MethodFunction::Query,
                "changes" => MethodFunction::Changes,
            )?;
            // Hearth Mail: only masked email and undelete have /changes (fork additions)
            if fnc == MethodFunction::Changes
                && !matches!(obj, ObjectType::MaskedEmail | ObjectType::ArchivedItem)
            {
                return None;
            }

            if obj.flags() & OBJ_SINGLETON == 0 || fnc != MethodFunction::Query {
                (MethodObject::Registry(obj), fnc).into()
            } else {
                None
            }
        }).map(|(obj, fnc)| MethodName { obj, fnc })
    }
}

impl Display for MethodObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            MethodObject::Blob => "Blob",
            MethodObject::EmailSubmission => "EmailSubmission",
            MethodObject::SearchSnippet => "SearchSnippet",
            MethodObject::Identity => "Identity",
            MethodObject::VacationResponse => "VacationResponse",
            MethodObject::PushSubscription => "PushSubscription",
            MethodObject::SieveScript => "SieveScript",
            MethodObject::Principal => "Principal",
            MethodObject::Core => "Core",
            MethodObject::Mailbox => "Mailbox",
            MethodObject::Thread => "Thread",
            MethodObject::Email => "Email",
            MethodObject::Quota => "Quota",
            MethodObject::ShareNotification => "ShareNotification",
            MethodObject::MaskedEmail => "MaskedEmail",
            MethodObject::DeletedAccount => "hearth-mail:DeletedAccount",
            MethodObject::AiLimits => "hearth-mail:AiLimits",
            MethodObject::LogSettings => "hearth-mail:LogSettings",
            MethodObject::DlpSettings => "hearth-mail:DlpSettings",
            MethodObject::DataInventory => "hearth-mail:DataInventory",
            MethodObject::InventorySnapshot => "hearth-mail:InventorySnapshot",
            MethodObject::Explanation => "hearth-mail:Explanation",
            MethodObject::AuditEvent => "hearth-mail:AuditEvent",
            MethodObject::AuditSettings => "hearth-mail:AuditSettings",
            MethodObject::AuditExport => "hearth-mail:AuditExport",
            MethodObject::AuditVerification => "hearth-mail:AuditVerification",
            MethodObject::AccountLock => "hearth-mail:AccountLock",
            MethodObject::LegalHold => "hearth-mail:LegalHold",
            MethodObject::MailRule => "hearth-mail:MailRule",
            MethodObject::Migration => "hearth-mail:Migration",
            MethodObject::StoreCheck => "hearth-mail:StoreCheck",
            MethodObject::StoreSnapshot => "hearth-mail:StoreSnapshot",
            MethodObject::BlobStoreChange => "hearth-mail:BlobStoreChange",
            MethodObject::Relay => "hearth-mail:Relay",
            MethodObject::RelayMessage => "hearth-mail:RelayMessage",
            MethodObject::SecurityAcceptance => "hearth-mail:SecurityAcceptance",
            MethodObject::Passkey => "hearth-mail:Passkey",
            MethodObject::DeliverabilityReport => "hearth-mail:DeliverabilityReport",
            MethodObject::DeliverabilitySettings => "hearth-mail:DeliverabilitySettings",
            MethodObject::ReportExport => "hearth-mail:ReportExport",
            MethodObject::ScheduledReport => "hearth-mail:ScheduledReport",
            MethodObject::ScheduledReportSettings => "hearth-mail:ScheduledReportSettings",
            MethodObject::Journal => "hearth-mail:Journal",
            MethodObject::JournalEntry => "hearth-mail:JournalEntry",
            MethodObject::JournalExport => "hearth-mail:JournalExport",
            MethodObject::JournalVerification => "hearth-mail:JournalVerification",
            MethodObject::HeldMessage => "hearth-mail:HeldMessage",
            MethodObject::HoldExport => "hearth-mail:HoldExport",
            MethodObject::ProtocolPolicy => "hearth-mail:ProtocolPolicy",
            MethodObject::TenantProtocolPolicy => "hearth-mail:TenantProtocolPolicy",
            MethodObject::SharingPolicy => "hearth-mail:SharingPolicy",
            MethodObject::FrontEnds => "hearth-mail:FrontEnds",
            MethodObject::Registry(obj) => {
                f.write_str("x:")?;
                return f.write_str(obj.as_str());
            }
        })
    }
}

impl MethodFunction {
    pub fn as_str(&self) -> &'static str {
        match self {
            MethodFunction::Get => "get",
            MethodFunction::Set => "set",
            MethodFunction::Changes => "changes",
            MethodFunction::Query => "query",
            MethodFunction::QueryChanges => "queryChanges",
            MethodFunction::Copy => "copy",
            MethodFunction::Import => "import",
            MethodFunction::Parse => "parse",
            MethodFunction::Validate => "validate",
            MethodFunction::Lookup => "lookup",
            MethodFunction::Upload => "upload",
            MethodFunction::Echo => "echo",
        }
    }
}

impl MethodObject {
    pub fn unwrap_registry(self) -> ObjectType {
        match self {
            MethodObject::Registry(obj) => obj,
            _ => panic!("Not a registry method object"),
        }
    }
}

impl<'de> serde::Deserialize<'de> for MethodName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = <Cow<str>>::deserialize(deserializer)?;

        MethodName::parse(value.as_ref())
            .ok_or_else(|| serde::de::Error::custom(format!("Invalid method name: {:?}", value)))
    }
}

impl serde::Serialize for MethodName {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str().as_ref())
    }
}
