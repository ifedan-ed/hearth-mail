/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! `hearth-mail:MailForward/get` and `/set` under `urn:hearth-mail:jmap`:
//! where an account's mail is forwarded to, set by an administrator. Its id
//! is the account's; an update sets it, a destroy ends it.

use crate::object::{AnyId, JmapObject, JmapObjectId};
use jmap_tools::{Element, Key, Property};
use std::{borrow::Cow, str::FromStr};
use types::id::Id;

#[derive(Debug, Clone, Default)]
pub struct MailForward;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MailForwardProperty {
    Id,
    To,
    KeepCopy,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MailForwardValue {
    Id(Id),
}

impl Property for MailForwardProperty {
    fn try_parse(parent: Option<&Key<'_, Self>>, value: &str) -> Option<Self> {
        match parent {
            None => MailForwardProperty::parse(value),
            Some(_) => None,
        }
    }

    fn to_cow(&self) -> Cow<'static, str> {
        match self {
            MailForwardProperty::Id => "id",
            MailForwardProperty::To => "to",
            MailForwardProperty::KeepCopy => "keepCopy",
        }
        .into()
    }
}

impl MailForwardProperty {
    fn parse(value: &str) -> Option<Self> {
        hashify::tiny_map!(value.as_bytes(),
            b"id" => MailForwardProperty::Id,
            b"to" => MailForwardProperty::To,
            b"keepCopy" => MailForwardProperty::KeepCopy,
        )
    }
}

impl FromStr for MailForwardProperty {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        MailForwardProperty::parse(s).ok_or(())
    }
}

impl Element for MailForwardValue {
    type Property = MailForwardProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        match key {
            Key::Property(MailForwardProperty::Id) => {
                Id::from_str(value).ok().map(MailForwardValue::Id)
            }
            _ => None,
        }
    }

    fn to_cow(&self) -> Cow<'static, str> {
        match self {
            MailForwardValue::Id(id) => id.to_string().into(),
        }
    }
}

impl JmapObject for MailForward {
    type Property = MailForwardProperty;

    type Element = MailForwardValue;

    type Id = Id;

    type Filter = ();

    type Comparator = ();

    type GetArguments = ();

    type SetArguments<'de> = ();

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = MailForwardProperty::Id;
}

impl From<Id> for MailForwardValue {
    fn from(id: Id) -> Self {
        MailForwardValue::Id(id)
    }
}

impl JmapObjectId for MailForwardValue {
    fn as_id(&self) -> Option<Id> {
        match self {
            MailForwardValue::Id(id) => Some(*id),
        }
    }

    fn as_any_id(&self) -> Option<AnyId> {
        match self {
            MailForwardValue::Id(id) => Some(AnyId::Id(*id)),
        }
    }

    fn as_id_ref(&self) -> Option<&str> {
        None
    }

    fn try_set_id(&mut self, new_id: AnyId) -> bool {
        if let AnyId::Id(id) = new_id {
            *self = MailForwardValue::Id(id);
            true
        } else {
            false
        }
    }
}

impl JmapObjectId for MailForwardProperty {
    fn as_id(&self) -> Option<Id> {
        None
    }

    fn as_any_id(&self) -> Option<AnyId> {
        None
    }

    fn as_id_ref(&self) -> Option<&str> {
        None
    }

    fn try_set_id(&mut self, _: AnyId) -> bool {
        false
    }
}
