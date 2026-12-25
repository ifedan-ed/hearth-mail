/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified for Hearth Mail.
 *
 * Modified by Hearth Mail in 2026: the ActiveSync protocol.
 */

//! Autodiscover in its JSON dialect (`/autodiscover/autodiscover.json`),
//! which Outlook asks first: `Protocol=AutodiscoverV1` points at the POX
//! endpoint, `Protocol=ActiveSync` gives the ActiveSync address for
//! domains this server serves (docs/activesync.md).

use crate::{Server, manager::resource::Resource};
use utils::url_params::UrlParams;

impl Server {
    pub async fn handle_autodiscover_v2_request(
        &self,
        query: Option<&str>,
        path_email: Option<&str>,
    ) -> trc::Result<Result<Resource<Vec<u8>>, String>> {
        // Parse query parameters
        let params = UrlParams::new(query);
        let emailaddress = path_email
            .filter(|email| !email.is_empty())
            .or_else(|| params.get("Email"))
            .unwrap_or_default()
            .to_lowercase();
        let protocol = params.get("Protocol").unwrap_or_default();

        // Validate email address
        let Some((_, domain)) = emailaddress.rsplit_once('@') else {
            return Err(trc::ResourceEvent::BadParameters
                .into_err()
                .details("Missing domain in email address"));
        };

        if domain.is_empty() {
            return Err(trc::ResourceEvent::BadParameters
                .into_err()
                .details("Missing domain in email address"));
        }

        if protocol.eq_ignore_ascii_case("activesync") {
            // With ActiveSync turned off (HEARTH_MAIL_ACTIVESYNC=off) no address
            // is served by it
            if !crate::manager::store_support::activesync_enabled()
                || self.domain(domain).await?.is_none()
            {
                return Ok(Err("{\"ErrorCode\":\"MailboxNotFound\",\
                     \"ErrorMessage\":\"This address isn't served here.\"}"
                    .to_string()));
            }
            let body = format!(
                "{{\"Protocol\":\"ActiveSync\",\"Url\":\"{}\"}}",
                super::autodiscover::activesync_url(&self.core.network.server_name)
            );
            Ok(Ok(Resource::new(
                "application/json; charset=utf-8",
                body.into_bytes(),
            )))
        } else if protocol.eq_ignore_ascii_case("autodiscoverv1") {
            let server_name = &self.core.network.server_name;
            let body = format!(
                "{{\"Protocol\":\"AutodiscoverV1\",\
                     \"Url\":\"https://{server_name}/autodiscover/autodiscover.xml\"}}"
            );
            Ok(Ok(Resource::new(
                "application/json; charset=utf-8",
                body.into_bytes(),
            )))
        } else {
            let safe_protocol: String = protocol
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(32)
                .collect();
            let err = format!(
                "{{\"ErrorCode\":\"InvalidProtocol\",\
                     \"ErrorMessage\":\"The given protocol value \
                     '{safe_protocol}' is invalid. \
                     Supported values are 'AutodiscoverV1' and 'ActiveSync'\"}}"
            );
            Ok(Err(err))
        }
    }
}
