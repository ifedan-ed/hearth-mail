/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The DAV bridge's settings: where Hearth's DAV root is, and whether it is
//! reached on a private network (docs/activesync.md, "Calendars, contacts,
//! tasks: the DAV bridge"). The bridge itself lives in the activesync
//! crate; its settings live here, in common, because the start reads them.
//!
//! The cloud is Hearth, so its shape is fixed (decisions.md, 2026-12-10,
//! "One mode"): the device's own credentials (a Hearth app password) sign
//! in there too, Hearth sends meeting mail itself, and Hearth decides which
//! task folders a sign-in sees, so the bridge makes none. The settings that
//! chose otherwise for Nextcloud (`HEARTH_MAIL_DAV_AUTH`,
//! `HEARTH_MAIL_DAV_SCHEDULING`, `HEARTH_MAIL_DAV_MISSING_FOLDERS`) are refused
//! at start: a server that still sets one says which to remove.
//!
//! The settings, from the environment. Without `HEARTH_MAIL_DAV_URL` the
//! bridge is off and devices get mail only. A bad one stops the server at
//! start with the reason ([`DavSettings::check_at_start`]).
//!
//! - `HEARTH_MAIL_DAV_URL`: Hearth's DAV root. `https`, or `http` only with
//!   `HEARTH_MAIL_DAV_PRIVATE_NETWORK=true`.
//! - `HEARTH_MAIL_DAV_PRIVATE_NETWORK` (`true` or `false`; unset is `false`):
//!   Hearth is on a private network with the mail server. Only then is an
//!   `http` address taken, and then the bridge connects to private
//!   addresses only ([`dav_client::Limits::private_only`]), so the
//!   passwords it sends cannot leave that network in clear.

use dav_client::{Url, check_private_host};
use std::sync::OnceLock;

/// The bridge's settings, read once at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DavSettings {
    /// Hearth's DAV root, e.g. `https://cloud.example.org/remote.php/dav`.
    pub url: String,
    /// Hearth is reached on a private network only.
    pub private_network: bool,
}

/// The settings as the environment has them, before they are checked.
#[derive(Debug, Default, Clone, Copy)]
pub struct RawSettings<'x> {
    pub url: Option<&'x str>,
    pub private_network: Option<&'x str>,
}

/// The settings that chose a Nextcloud's way, refused since 2026-12-10.
const REMOVED: &[&str] = &["DAV_AUTH", "DAV_SCHEDULING", "DAV_MISSING_FOLDERS"];

static SETTINGS: OnceLock<Option<DavSettings>> = OnceLock::new();

impl DavSettings {
    /// Reads and checks the settings in the environment: `Ok(None)` when
    /// the bridge is off, `Err` with the reason when they don't add up.
    pub fn from_env() -> Result<Option<DavSettings>, String> {
        let var = |name: &str| types::branding::env_var(name).ok();
        if let Some(name) = REMOVED
            .iter()
            .find(|name| var(name).is_some_and(|value| !value.trim().is_empty()))
        {
            return Err(format!(
                "HEARTH_MAIL_{name} is set, but it was removed: the bridge always signs in to \
                 Hearth with the device's own app password, lets Hearth send meeting mail and \
                 makes no folders there. Remove it and start again."
            ));
        }
        let (url, private_network) = (var("DAV_URL"), var("DAV_PRIVATE_NETWORK"));
        parse(RawSettings {
            url: url.as_deref(),
            private_network: private_network.as_deref(),
        })
    }

    /// Settles the settings before anything listens. The server's start
    /// (`BootManager::init`) calls it and stops on `Err`, so a mistake is
    /// never a bridge that is silently off.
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
}

/// Checks the settings against each other (the module's rules).
pub fn parse(raw: RawSettings<'_>) -> Result<Option<DavSettings>, String> {
    let private_network = raw.private_network.map(str::trim);
    let Some(url) = raw.url.map(str::trim).filter(|url| !url.is_empty()) else {
        // Off. The private-network setting without the address is a
        // mistake (a misspelt HEARTH_MAIL_DAV_URL, most likely), not "off".
        if private_network.is_some_and(|value| !value.is_empty()) {
            return Err(
                "HEARTH_MAIL_DAV_PRIVATE_NETWORK is set without HEARTH_MAIL_DAV_URL".into(),
            );
        }
        return Ok(None);
    };
    let private_network = match private_network {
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
                 or, when Hearth is on a private network with this server, say so with \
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
        private_network,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(url: &str) -> RawSettings<'_> {
        RawSettings {
            url: Some(url),
            private_network: None,
        }
    }

    #[test]
    fn off_without_an_address_and_nothing_else_alone() {
        assert_eq!(parse(RawSettings::default()), Ok(None));
        assert_eq!(parse(raw(" ")), Ok(None));
        let reason = parse(RawSettings {
            private_network: Some("true"),
            ..RawSettings::default()
        })
        .expect_err("a setting without the address");
        assert!(reason.contains("without HEARTH_MAIL_DAV_URL"), "{reason}");
    }

    #[test]
    fn the_address_and_its_network() {
        let settings = parse(raw("https://cloud.example.org/remote.php/dav/"))
            .expect("ok")
            .expect("on");
        assert_eq!(settings.url, "https://cloud.example.org/remote.php/dav");
        assert!(!settings.private_network);
        let reason = parse(RawSettings {
            private_network: Some("yes"),
            ..raw("https://cloud.example.org/dav")
        })
        .expect_err("an unknown value");
        assert!(reason.contains("it takes"), "{reason}");
        assert!(parse(raw("ftp://x")).is_err());
        assert!(parse(raw("not a url")).is_err());
    }

    #[test]
    fn http_only_on_a_private_network() {
        // The deployment's address between two containers.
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
        assert!(private("http://10.0.0.5:8080/dav").is_ok());
        assert!(private("http://[fd00::5]:8080/dav").is_ok());
        // "Private" with a public address in digits is a contradiction.
        for public in ["http://203.0.113.9/dav", "https://[2001:db8::1]/dav"] {
            let reason = private(public).expect_err(public);
            assert!(reason.contains("private network"), "{reason}");
        }
    }
}
