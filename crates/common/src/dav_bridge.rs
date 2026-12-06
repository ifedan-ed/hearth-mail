/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The DAV bridge's settings: where the cloud is, how Hearth Mail signs
//! in there, who sends meeting mail, and what happens to a folder class
//! the cloud has no collection for (docs/activesync.md, "Calendars,
//! contacts, tasks, notes: the DAV bridge"). The bridge itself lives in
//! the activesync crate; its settings live here, in common, because the
//! registry and the start-up rules read them too: a domain switched to
//! Hearth checking (`hearthAuthOnly`) needs the bridge set for Hearth
//! ([`check_for_hearth`]).
//!
//! The settings, all from the environment. Without `HEARTH_MAIL_DAV_URL` the
//! bridge is off and devices get mail only; with it, every setting marked
//! required must be there too. A missing or unreadable one stops the
//! server at start with the reason ([`DavSettings::check_at_start`]): the
//! bridge never falls back to a value nobody chose.
//!
//! - `HEARTH_MAIL_DAV_URL`: the cloud's DAV root. `https`, or `http` only with
//!   `HEARTH_MAIL_DAV_PRIVATE_NETWORK=true`.
//! - `HEARTH_MAIL_DAV_AUTH` (required): `passthrough` (the credentials the
//!   device signed in with are used for the cloud too, for a cloud on the
//!   same sign-in: Hearth, or a Nextcloud on the same directory; a device
//!   signed in with a token gets mail only) or `app-password` (each person
//!   links the cloud once on `/setup`; the app password Nextcloud hands
//!   over is kept in the key-value store, can be revoked in Nextcloud at
//!   any time, and unlinking removes it here).
//! - `HEARTH_MAIL_DAV_SCHEDULING` (required): who sends meeting mail,
//!   [`Scheduling`].
//! - `HEARTH_MAIL_DAV_MISSING_FOLDERS` (required): what happens when the cloud
//!   lists no collection for tasks or for notes, [`MissingFolders`].
//! - `HEARTH_MAIL_DAV_PRIVATE_NETWORK` (`true` or `false`; unset is `false`):
//!   the cloud is on a private network with the mail server. Only then is
//!   an `http` address taken, and then the bridge connects to private
//!   addresses only ([`dav_client::Limits::private_only`]), so the
//!   passwords it sends cannot leave that network in clear.

use dav_client::{Url, check_private_host};
use std::sync::OnceLock;

/// How Hearth Mail signs in to the cloud.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DavAuth {
    Passthrough,
    AppPassword,
}

/// Who sends the mail a meeting needs (iTIP, RFC 5546): the answer to the
/// organizer when a device accepts or declines, the invitations when a
/// device makes a meeting. Exactly one side must, or people get two
/// answers or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheduling {
    /// The cloud schedules (RFC 6638), as Hearth and Nextcloud do: a
    /// MeetingResponse writes the attendee's answer into the calendar and
    /// the cloud sends the REPLY; a meeting made on a device is written as
    /// it is and the cloud sends the REQUESTs. The bridge sends nothing.
    Server,
    /// The cloud only stores. The bridge sends the REPLY itself when a
    /// 16.x device asks it to (a 14.1 device sends its own).
    Client,
}

/// What the bridge does when the cloud lists no calendar for tasks, or
/// none for notes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingFolders {
    /// Makes a "Tasks" or "Notes" calendar (MKCALENDAR). For Nextcloud,
    /// whose own calendars hold events only.
    Create,
    /// Makes nothing: the device has no folder of that class. For Hearth,
    /// which decides itself what a sign-in sees (its Notes are pages of
    /// Hearth Notes, shown to a mail app's password only) and must never
    /// get a second, stored notes calendar beside them.
    Leave,
}

/// The bridge's settings, read once at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DavSettings {
    /// The cloud's DAV root, e.g. `https://cloud.example.org/remote.php/dav`.
    pub url: String,
    pub auth: DavAuth,
    pub scheduling: Scheduling,
    pub missing_folders: MissingFolders,
    /// The cloud is reached on a private network only.
    pub private_network: bool,
}

/// The settings as the environment has them, before they are checked.
#[derive(Debug, Default, Clone, Copy)]
pub struct RawSettings<'x> {
    pub url: Option<&'x str>,
    pub auth: Option<&'x str>,
    pub scheduling: Option<&'x str>,
    pub missing_folders: Option<&'x str>,
    pub private_network: Option<&'x str>,
}

static SETTINGS: OnceLock<Option<DavSettings>> = OnceLock::new();

impl DavSettings {
    /// Reads and checks the settings in the environment: `Ok(None)` when
    /// the bridge is off, `Err` with the reason when they don't add up.
    pub fn from_env() -> Result<Option<DavSettings>, String> {
        let var = |name: &str| types::branding::env_var(name).ok();
        let (url, auth, scheduling, missing_folders, private_network) = (
            var("DAV_URL"),
            var("DAV_AUTH"),
            var("DAV_SCHEDULING"),
            var("DAV_MISSING_FOLDERS"),
            var("DAV_PRIVATE_NETWORK"),
        );
        parse(RawSettings {
            url: url.as_deref(),
            auth: auth.as_deref(),
            scheduling: scheduling.as_deref(),
            missing_folders: missing_folders.as_deref(),
            private_network: private_network.as_deref(),
        })
    }

    /// Settles the settings before anything listens. The server's start
    /// (`BootManager::init`, before the registry opens: the start-up rule
    /// for hearthAuthOnly domains reads them) calls it and stops on `Err`,
    /// so a mistake is never a bridge that is silently off, or on with a
    /// value nobody chose.
    pub fn check_at_start() -> Result<(), String> {
        let settings = Self::from_env()?;
        // A second call (there is none in the server) keeps the first.
        let _ = SETTINGS.set(settings);
        Ok(())
    }

    /// The settings, or `None` when the bridge is off.
    ///
    /// The server has them from [`DavSettings::check_at_start`]. A process
    /// that never called it (the test suites start servers their own way)
    /// reads the environment here, and stops on settings the start would
    /// have refused rather than run with the bridge quietly off.
    pub fn get() -> Option<&'static DavSettings> {
        SETTINGS
            .get_or_init(|| match Self::from_env() {
                Ok(settings) => settings,
                Err(reason) => panic!("The DAV bridge's settings: {reason}"),
            })
            .as_ref()
    }

    /// The cloud's own root for Login Flow v2: the DAV URL before
    /// `/remote.php` (Nextcloud's layout). `None` for a cloud laid out
    /// otherwise, which then can't be linked from the setup page.
    pub fn login_root(&self) -> Option<Url> {
        let (root, _) = self.url.split_once("/remote.php")?;
        Url::parse(&format!("{root}/")).ok()
    }

    /// The address phones can use for the cloud's own CalDAV and CardDAV
    /// (the Apple profile's accounts): the DAV root when it is a public
    /// `https` one. A cloud reached on a private network has an address
    /// only the mail server can use, which must not go into a profile.
    pub fn public_url(&self) -> Option<&str> {
        (!self.private_network && self.url.starts_with("https://")).then_some(self.url.as_str())
    }
}

/// One setting with a fixed set of values: the value's meaning, or the
/// error that names the setting and what it takes.
fn choice<T: Copy>(name: &str, value: Option<&str>, values: &[(&str, T)]) -> Result<T, String> {
    let takes = values
        .iter()
        .map(|(word, _)| *word)
        .collect::<Vec<_>>()
        .join(" or ");
    match value {
        None | Some("") => Err(format!(
            "HEARTH_MAIL_DAV_URL is set, so {name} must be set too ({takes})"
        )),
        Some(value) => values
            .iter()
            .find(|(word, _)| *word == value)
            .map(|(_, meaning)| *meaning)
            .ok_or_else(|| format!("{name} is {value:?}; it takes {takes}")),
    }
}

/// Checks the settings against each other (the module's rules).
pub fn parse(raw: RawSettings<'_>) -> Result<Option<DavSettings>, String> {
    fn trimmed(value: Option<&str>) -> Option<&str> {
        value.map(str::trim)
    }
    let raw = RawSettings {
        url: trimmed(raw.url),
        auth: trimmed(raw.auth),
        scheduling: trimmed(raw.scheduling),
        missing_folders: trimmed(raw.missing_folders),
        private_network: trimmed(raw.private_network),
    };
    let Some(url) = raw.url.filter(|url| !url.is_empty()) else {
        // Off. A setting of the bridge without its address is a mistake
        // (a misspelt HEARTH_MAIL_DAV_URL, most likely), not "off".
        for (name, value) in [
            ("HEARTH_MAIL_DAV_AUTH", raw.auth),
            ("HEARTH_MAIL_DAV_SCHEDULING", raw.scheduling),
            ("HEARTH_MAIL_DAV_MISSING_FOLDERS", raw.missing_folders),
            ("HEARTH_MAIL_DAV_PRIVATE_NETWORK", raw.private_network),
        ] {
            if value.is_some_and(|value| !value.is_empty()) {
                return Err(format!("{name} is set without HEARTH_MAIL_DAV_URL"));
            }
        }
        return Ok(None);
    };
    let auth = choice(
        "HEARTH_MAIL_DAV_AUTH",
        raw.auth,
        &[
            ("passthrough", DavAuth::Passthrough),
            ("app-password", DavAuth::AppPassword),
        ],
    )?;
    let scheduling = choice(
        "HEARTH_MAIL_DAV_SCHEDULING",
        raw.scheduling,
        &[
            ("server", Scheduling::Server),
            ("client", Scheduling::Client),
        ],
    )?;
    let missing_folders = choice(
        "HEARTH_MAIL_DAV_MISSING_FOLDERS",
        raw.missing_folders,
        &[
            ("create", MissingFolders::Create),
            ("leave", MissingFolders::Leave),
        ],
    )?;
    let private_network = match raw.private_network {
        None | Some("") | Some("false") => false,
        Some("true") => true,
        Some(other) => {
            return Err(format!(
                "HEARTH_MAIL_DAV_PRIVATE_NETWORK is {other:?}; it takes true or false"
            ));
        }
    };
    let parsed = Url::parse(url).map_err(|err| format!("HEARTH_MAIL_DAV_URL: {err}"))?;
    match (parsed.scheme(), private_network) {
        ("https", _) | ("http", true) => {}
        ("http", false) => {
            return Err(
                "HEARTH_MAIL_DAV_URL is an http address: passwords would travel in clear. Use https, \
                 or, when the cloud is on a private network with this server, say so with \
                 HEARTH_MAIL_DAV_PRIVATE_NETWORK=true"
                    .into(),
            );
        }
        _ => return Err("HEARTH_MAIL_DAV_URL must be an https (or private http) URL".into()),
    }
    if private_network {
        check_private_host(&parsed).map_err(|err| {
            format!("HEARTH_MAIL_DAV_URL with HEARTH_MAIL_DAV_PRIVATE_NETWORK=true: {err}")
        })?;
    }
    Ok(Some(DavSettings {
        url: url.trim_end_matches('/').to_string(),
        auth,
        scheduling,
        missing_folders,
        private_network,
    }))
}

/// What a domain switched to Hearth checking (`hearthAuthOnly`) needs
/// from the bridge, against what it has: `Err` lists each setting that is
/// missing or has another value, in the words an operator sets them.
///
/// Why the switch needs the bridge at all: a phone on such a domain signs
/// in with a Hearth app password and gets an Exchange account. Without
/// the bridge that account has mail only, so the phone shows calendars
/// and contacts that stay empty, with nothing to say why. And why this
/// shape: the cloud is Hearth, which takes the same app password
/// (`passthrough`), sends meeting mail itself (`server`; `client` would
/// send each answer twice) and decides itself which task and notes
/// folders a sign-in sees (`leave`; `create` would make a stored "Notes"
/// calendar beside Hearth's own Notes). The address is not checked here:
/// only the operator knows where Hearth is.
///
/// One rule, used by the registry when the switch is turned on and by the
/// start for domains that already have it (crate::hearth).
pub fn check_for_hearth(settings: Option<&DavSettings>) -> Result<(), String> {
    let Some(settings) = settings else {
        return Err(
            "HEARTH_MAIL_DAV_URL (Hearth's DAV address), HEARTH_MAIL_DAV_AUTH=passthrough, \
                    HEARTH_MAIL_DAV_SCHEDULING=server and HEARTH_MAIL_DAV_MISSING_FOLDERS=leave"
                .into(),
        );
    };
    let mut wrong = Vec::new();
    if settings.auth != DavAuth::Passthrough {
        wrong.push("HEARTH_MAIL_DAV_AUTH=passthrough");
    }
    if settings.scheduling != Scheduling::Server {
        wrong.push("HEARTH_MAIL_DAV_SCHEDULING=server");
    }
    if settings.missing_folders != MissingFolders::Leave {
        wrong.push("HEARTH_MAIL_DAV_MISSING_FOLDERS=leave");
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Settings for a cloud at `url`, complete and valid but for what a
    /// test changes.
    fn raw(url: &str) -> RawSettings<'_> {
        RawSettings {
            url: Some(url),
            auth: Some("passthrough"),
            scheduling: Some("server"),
            missing_folders: Some("leave"),
            private_network: None,
        }
    }

    #[test]
    fn off_without_an_address_and_nothing_else_alone() {
        assert_eq!(parse(RawSettings::default()), Ok(None));
        assert_eq!(
            parse(RawSettings {
                url: Some(" "),
                ..RawSettings::default()
            }),
            Ok(None)
        );
        for alone in [
            RawSettings {
                auth: Some("passthrough"),
                ..RawSettings::default()
            },
            RawSettings {
                scheduling: Some("server"),
                ..RawSettings::default()
            },
            RawSettings {
                missing_folders: Some("leave"),
                ..RawSettings::default()
            },
            RawSettings {
                private_network: Some("true"),
                ..RawSettings::default()
            },
        ] {
            let reason = parse(alone).expect_err("a setting without the address");
            assert!(reason.contains("without HEARTH_MAIL_DAV_URL"), "{reason}");
        }
    }

    #[test]
    fn every_choice_is_required_and_exact() {
        let url = "https://cloud.example.org/remote.php/dav/";
        let settings = parse(RawSettings {
            auth: Some("app-password"),
            scheduling: Some("client"),
            missing_folders: Some("create"),
            ..raw(url)
        })
        .expect("ok")
        .expect("on");
        assert_eq!(settings.url, "https://cloud.example.org/remote.php/dav");
        assert_eq!(settings.auth, DavAuth::AppPassword);
        assert_eq!(settings.scheduling, Scheduling::Client);
        assert_eq!(settings.missing_folders, MissingFolders::Create);
        assert!(!settings.private_network);
        assert_eq!(
            settings.login_root().map(|url| url.to_string()).as_deref(),
            Some("https://cloud.example.org/")
        );

        // Each of the three has no default: leaving it out stops the start
        // and the reason names it.
        for (name, without) in [
            (
                "HEARTH_MAIL_DAV_AUTH",
                RawSettings {
                    auth: None,
                    ..raw(url)
                },
            ),
            (
                "HEARTH_MAIL_DAV_SCHEDULING",
                RawSettings {
                    scheduling: None,
                    ..raw(url)
                },
            ),
            (
                "HEARTH_MAIL_DAV_MISSING_FOLDERS",
                RawSettings {
                    missing_folders: Some(""),
                    ..raw(url)
                },
            ),
        ] {
            let reason = parse(without).expect_err(name);
            assert!(
                reason.contains(name) && reason.contains("must be set"),
                "{reason}"
            );
        }
        // And no other spelling is taken for one of the values.
        for wrong in [
            RawSettings {
                auth: Some("both"),
                ..raw(url)
            },
            RawSettings {
                scheduling: Some("Server"),
                ..raw(url)
            },
            RawSettings {
                scheduling: Some("cloud"),
                ..raw(url)
            },
            RawSettings {
                missing_folders: Some("yes"),
                ..raw(url)
            },
            RawSettings {
                private_network: Some("yes"),
                ..raw(url)
            },
        ] {
            let reason = parse(wrong).expect_err("an unknown value");
            assert!(reason.contains("it takes"), "{reason}");
        }
        assert!(parse(raw("ftp://x")).is_err());
        assert!(parse(raw("not a url")).is_err());
    }

    #[test]
    fn http_only_on_a_private_network() {
        // The plan's address between two containers.
        let hearth = "http://hearth:8080/remote.php/dav";
        let reason = parse(raw(hearth)).expect_err("plain http, nothing said");
        assert!(
            reason.contains("HEARTH_MAIL_DAV_PRIVATE_NETWORK=true"),
            "{reason}"
        );
        assert!(
            parse(RawSettings {
                private_network: Some("false"),
                ..raw(hearth)
            })
            .is_err()
        );
        let private = |url| {
            parse(RawSettings {
                private_network: Some("true"),
                ..raw(url)
            })
        };
        let settings = private(hearth).expect("ok").expect("on");
        assert!(settings.private_network);
        assert_eq!(settings.url, hearth);
        // An address only the mail server can use never goes to phones.
        assert_eq!(settings.public_url(), None);
        assert!(private("http://10.0.0.5:8080/dav").is_ok());
        assert!(private("http://[fd00::5]:8080/dav").is_ok());
        // "Private" with a public address in digits is a contradiction.
        for public in ["http://203.0.113.9/dav", "https://[2001:db8::1]/dav"] {
            let reason = private(public).expect_err(public);
            assert!(reason.contains("private network"), "{reason}");
        }
        // https needs nothing said, and is what phones may be given.
        let cloud = parse(raw("https://hearth.example.org/remote.php/dav"))
            .expect("ok")
            .expect("on");
        assert_eq!(
            cloud.public_url(),
            Some("https://hearth.example.org/remote.php/dav")
        );
        assert_eq!(
            parse(raw("https://hearth.example.org/dav"))
                .expect("ok")
                .expect("on")
                .login_root(),
            None
        );
    }

    /// A hearthAuthOnly domain needs the bridge set for Hearth: none at
    /// all names every setting; a bridge set for another cloud names each
    /// value that differs; the deployment's own settings pass.
    #[test]
    fn hearth_checking_needs_the_bridge_set_for_hearth() {
        let reason = check_for_hearth(None).expect_err("no bridge");
        for name in [
            "HEARTH_MAIL_DAV_URL",
            "HEARTH_MAIL_DAV_AUTH=passthrough",
            "HEARTH_MAIL_DAV_SCHEDULING=server",
            "HEARTH_MAIL_DAV_MISSING_FOLDERS=leave",
        ] {
            assert!(reason.contains(name), "{reason}");
        }

        // The five settings the deployment gives Hearth Mail beside Hearth
        let hearth = parse(RawSettings {
            private_network: Some("true"),
            ..raw("http://hearth:8080/remote.php/dav")
        })
        .expect("ok")
        .expect("on");
        assert_eq!(check_for_hearth(Some(&hearth)), Ok(()));

        // A bridge set for a Nextcloud: every value that differs is named,
        // and only those
        let nextcloud = parse(RawSettings {
            auth: Some("app-password"),
            scheduling: Some("client"),
            missing_folders: Some("create"),
            ..raw("https://cloud.example.org/remote.php/dav")
        })
        .expect("ok")
        .expect("on");
        assert_eq!(
            check_for_hearth(Some(&nextcloud)),
            Err(
                "HEARTH_MAIL_DAV_AUTH=passthrough, HEARTH_MAIL_DAV_SCHEDULING=server, \
                 HEARTH_MAIL_DAV_MISSING_FOLDERS=leave"
                    .into()
            )
        );
        let app_password = parse(RawSettings {
            auth: Some("app-password"),
            ..raw("https://cloud.example.org/remote.php/dav")
        })
        .expect("ok")
        .expect("on");
        assert_eq!(
            check_for_hearth(Some(&app_password)),
            Err("HEARTH_MAIL_DAV_AUTH=passthrough".into())
        );
    }
}
