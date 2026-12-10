/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::Credentials;

impl Credentials {
    pub fn decode_sasl_challenge_plain(challenge: &[u8]) -> Option<Self> {
        let mut username = Vec::new();
        let mut secret = Vec::new();
        let mut arg_num = 0;
        for &ch in challenge {
            if ch != 0 {
                if arg_num == 1 {
                    username.push(ch);
                } else if arg_num == 2 {
                    secret.push(ch);
                }
            } else {
                arg_num += 1;
            }
        }

        match (String::from_utf8(username), String::from_utf8(secret)) {
            (Ok(username), Ok(secret)) if !username.is_empty() && !secret.is_empty() => {
                Some(Credentials::Basic {
                    username,
                    secret,
                })
            }
            _ => None,
        }
    }
}
