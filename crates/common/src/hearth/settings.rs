/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The two settings of the channel to Hearth, read once as the server
//! starts: `HEARTH_MAIL_HEARTH_URL` (Hearth's internal listener, for example
//! `http://hearth:8081`) and `HEARTH_MAIL_HEARTH_KEY_FILE` (a file holding the
//! key both sides share).
//!
//! There is one way to say each thing and no guessing: both settings or
//! neither, a base URL without a path, a key of at least
//! [`MIN_KEY_LENGTH`] characters. Anything else is an error the caller
//! stops the start with, so a half-configured channel is found at once and
//! not when the first sign-in or delivery quietly goes without it.

use reqwest::Url;

/// The shortest key accepted, as Hearth's side requires.
pub const MIN_KEY_LENGTH: usize = 32;

/// The settings the channel replaced (the lookup that asked Nextcloud's
/// Tidings app). They are refused, not read: an installation that still
/// sets one would otherwise run without the contacts lookup it expects.
const REPLACED: &[&str] = &[
    "CONTACTS_LOOKUP_URL",
    "CONTACTS_LOOKUP_SECRET",
    "CONTACTS_LOOKUP_SECRET_FILE",
];

/// Where Hearth's internal API is and the key that opens it.
pub struct HearthSettings {
    /// The base, ending in `/`, that endpoint paths are joined to.
    pub base: Url,
    pub key: String,
}

impl std::fmt::Debug for HearthSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key
        f.debug_struct("HearthSettings")
            .field("base", &self.base.as_str())
            .finish_non_exhaustive()
    }
}

impl HearthSettings {
    /// The settings from the server's environment: `Ok(None)` when the
    /// channel isn't configured, `Err` with the reason when what is set
    /// can't be used.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::read(
            |name| match types::branding::env_var(name) {
                Ok(value) => Ok(Some(value)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(std::env::VarError::NotUnicode(_)) => {
                    Err(format!("HEARTH_MAIL_{name} isn't valid UTF-8"))
                }
            },
            |path| std::fs::read_to_string(path),
        )
    }

    /// As [`Self::from_env`], with the environment and the file system
    /// passed in, so every refusal can be tested without touching either.
    /// `var` takes a setting's name without the `HEARTH_MAIL_` prefix. A
    /// setting that is empty counts as not set, as a Compose file's
    /// `${NAME:-}` leaves it.
    pub(crate) fn read(
        var: impl Fn(&str) -> Result<Option<String>, String>,
        read_file: impl Fn(&str) -> std::io::Result<String>,
    ) -> Result<Option<Self>, String> {
        let set = |name: &str| -> Result<Option<String>, String> {
            Ok(var(name)?
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()))
        };

        for old in REPLACED {
            if set(old)?.is_some() {
                return Err(format!(
                    "HEARTH_MAIL_{old} is set, but it was replaced by HEARTH_MAIL_HEARTH_URL and \
                     HEARTH_MAIL_HEARTH_KEY_FILE (the channel to Hearth, which now answers the \
                     contacts lookup). Remove it and start again."
                ));
            }
        }

        let (url, key_file) = match (set("HEARTH_URL")?, set("HEARTH_KEY_FILE")?) {
            (None, None) => return Ok(None),
            (Some(url), Some(key_file)) => (url, key_file),
            (Some(_), None) => {
                return Err(
                    "HEARTH_MAIL_HEARTH_URL is set without HEARTH_MAIL_HEARTH_KEY_FILE: set both, or \
                     neither."
                        .into(),
                );
            }
            (None, Some(_)) => {
                return Err(
                    "HEARTH_MAIL_HEARTH_KEY_FILE is set without HEARTH_MAIL_HEARTH_URL: set both, or \
                     neither."
                        .into(),
                );
            }
        };

        let base = parse_base(&url)?;
        let contents = read_file(&key_file)
            .map_err(|err| format!("HEARTH_MAIL_HEARTH_KEY_FILE: can't read {key_file}: {err}"))?;
        // Hearth trims its copy the same way, so a trailing newline in one
        // of the two files doesn't make the keys differ
        let key = contents.trim();
        if key.chars().count() < MIN_KEY_LENGTH {
            return Err(format!(
                "HEARTH_MAIL_HEARTH_KEY_FILE: the key in {key_file} is shorter than \
                 {MIN_KEY_LENGTH} characters"
            ));
        }
        // It travels in a header: anything a header can't hold would only
        // fail later, on every request
        if !key.chars().all(|ch| ch.is_ascii_graphic()) {
            return Err(format!(
                "HEARTH_MAIL_HEARTH_KEY_FILE: the key in {key_file} must be one line of printable \
                 ASCII without spaces"
            ));
        }

        Ok(Some(Self {
            base,
            key: key.to_string(),
        }))
    }
}

/// The base URL: `http` or `https`, a host, and nothing after it, because
/// the endpoint paths are fixed and added here. Plain `http` is allowed:
/// the channel runs on a private network.
fn parse_base(url: &str) -> Result<Url, String> {
    let parsed = Url::parse(url).map_err(|err| format!("HEARTH_MAIL_HEARTH_URL: {err}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("HEARTH_MAIL_HEARTH_URL must start with http:// or https://".into());
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("HEARTH_MAIL_HEARTH_URL has no host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("HEARTH_MAIL_HEARTH_URL must not carry a user name or password".into());
    }
    if !matches!(parsed.path(), "" | "/") || parsed.query().is_some() || parsed.fragment().is_some()
    {
        return Err(
            "HEARTH_MAIL_HEARTH_URL is the base only, such as http://hearth:8081, without a path"
                .into(),
        );
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    /// Reads the settings from `vars`, with every key file holding
    /// `file`.
    fn read(vars: &[(&str, &str)], file: &'static str) -> Result<Option<HearthSettings>, String> {
        HearthSettings::read(
            |name| {
                Ok(vars
                    .iter()
                    .find(|(var, _)| *var == name)
                    .map(|(_, value)| value.to_string()))
            },
            move |_| Ok(file.to_string()),
        )
    }

    #[test]
    fn neither_setting_is_no_channel() {
        assert!(read(&[], KEY).unwrap().is_none());
        // Empty counts as not set
        assert!(
            read(&[("HEARTH_URL", " "), ("HEARTH_KEY_FILE", "")], KEY)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn both_settings_make_the_channel() {
        let settings = read(
            &[
                ("HEARTH_URL", "http://hearth:8081"),
                ("HEARTH_KEY_FILE", "/run/secrets/hearth-key"),
            ],
            "0123456789abcdef0123456789abcdef\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(settings.base.as_str(), "http://hearth:8081/");
        // The file's trailing newline isn't part of the key
        assert_eq!(settings.key, KEY);
        // Debug never shows the key
        assert!(!format!("{settings:?}").contains(KEY));
    }

    #[test]
    fn one_of_the_pair_refuses_the_start() {
        let err = read(&[("HEARTH_URL", "http://hearth:8081")], KEY).unwrap_err();
        assert!(
            err.contains("HEARTH_MAIL_HEARTH_URL is set without HEARTH_MAIL_HEARTH_KEY_FILE"),
            "{err}"
        );
        let err = read(&[("HEARTH_KEY_FILE", "/run/secrets/hearth-key")], KEY).unwrap_err();
        assert!(
            err.contains("HEARTH_MAIL_HEARTH_KEY_FILE is set without HEARTH_MAIL_HEARTH_URL"),
            "{err}"
        );
    }

    #[test]
    fn the_replaced_settings_refuse_the_start() {
        for old in [
            "CONTACTS_LOOKUP_URL",
            "CONTACTS_LOOKUP_SECRET",
            "CONTACTS_LOOKUP_SECRET_FILE",
        ] {
            // Alone, and beside a complete new pair: never an alias
            for extra in [
                &[][..],
                &[
                    ("HEARTH_URL", "http://hearth:8081"),
                    ("HEARTH_KEY_FILE", "/run/secrets/hearth-key"),
                ][..],
            ] {
                let mut vars = vec![(old, "x")];
                vars.extend_from_slice(extra);
                let err = read(&vars, KEY).unwrap_err();
                assert!(
                    err.starts_with(&format!("HEARTH_MAIL_{old} is set"))
                        && err.contains(
                            "replaced by HEARTH_MAIL_HEARTH_URL and HEARTH_MAIL_HEARTH_KEY_FILE"
                        ),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn a_bad_url_or_key_refuses_the_start_without_showing_the_key() {
        let with_url =
            |url: &'static str| read(&[("HEARTH_URL", url), ("HEARTH_KEY_FILE", "/k")], KEY);
        for url in [
            "hearth:8081",
            "ftp://hearth",
            "http://hearth:8081/internal/mail",
            "http://hearth:8081/?a=b",
            "http://user:pass@hearth:8081",
            "not a url",
        ] {
            let err = with_url(url).unwrap_err();
            assert!(err.starts_with("HEARTH_MAIL_HEARTH_URL"), "{url}: {err}");
        }
        // A trailing slash is the same base
        assert_eq!(
            with_url("https://hearth.example.org/")
                .unwrap()
                .unwrap()
                .base
                .as_str(),
            "https://hearth.example.org/"
        );

        let vars = [
            ("HEARTH_URL", "http://hearth:8081"),
            ("HEARTH_KEY_FILE", "/k"),
        ];
        let short = "short-key-of-31-characters-----";
        let err = read(&vars, short).unwrap_err();
        assert!(err.contains("shorter than 32 characters"), "{err}");
        assert!(!err.contains(short), "{err}");
        let spaced = "0123456789abcdef 0123456789abcdef";
        let err = read(&vars, spaced).unwrap_err();
        assert!(err.contains("printable ASCII"), "{err}");
        assert!(!err.contains(spaced), "{err}");

        let err = HearthSettings::read(
            |name| {
                Ok(vars
                    .iter()
                    .find(|(var, _)| *var == name)
                    .map(|(_, value)| value.to_string()))
            },
            |path| std::fs::read_to_string(path),
        )
        .unwrap_err();
        assert!(
            err.starts_with("HEARTH_MAIL_HEARTH_KEY_FILE: can't read /k: "),
            "{err}"
        );
    }
}
