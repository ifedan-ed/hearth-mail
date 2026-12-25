/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::MAX_ADDRESS_LEN;
use crate::{Server, manager::resource::Resource};
use quick_xml::escape::escape;
use registry::schema::enums::ServiceProtocol;
use std::fmt::Write;
use utils::url_params::UrlParams;

impl Server {
    pub async fn handle_autoconfig_request(
        &self,
        uri: Option<&str>,
    ) -> trc::Result<Resource<Vec<u8>>> {
        // Obtain parameters
        let params = UrlParams::new(uri);
        let emailaddress_param = params
            .get("emailaddress")
            .unwrap_or_default()
            .to_lowercase();
        if emailaddress_param.len() > MAX_ADDRESS_LEN {
            return Err(trc::ResourceEvent::BadParameters
                .into_err()
                .details("The email address is too long"));
        }
        let default_host = &self.core.network.server_name;
        let (emailaddress, domain) = if let Some((_, domain)) = emailaddress_param.rsplit_once('@')
        {
            (emailaddress_param.as_str(), domain)
        } else {
            ("%EMAILADDRESS%", default_host.as_str())
        };

        // Hearth Mail: legacy-protocols LP-7, LP-14a
        let legacy_off = self.legacy_off_for(domain).await?;

        // Both come from the query string
        let emailaddress = escape(emailaddress);
        let domain = escape(domain);

        // Build XML response
        let mut config = String::with_capacity(1024);
        config.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        config.push_str("<clientConfig version=\"1.1\">\n");
        let _ = writeln!(&mut config, "\t<emailProvider id=\"{domain}\">");
        let _ = writeln!(&mut config, "\t\t<domain>{domain}</domain>");
        let _ = writeln!(&mut config, "\t\t<displayName>{emailaddress}</displayName>");
        let _ = writeln!(
            &mut config,
            "\t\t<displayShortName>{domain}</displayShortName>"
        );
        for (protocol, service) in &self.core.network.info.services {
            if legacy_off.service(protocol) {
                continue;
            }
            let (protocol, tag, ports) = match protocol {
                ServiceProtocol::Smtp => ("smtp", "outgoingServer", [587, 465]),
                ServiceProtocol::Imap => ("imap", "incomingServer", [143, 993]),
                ServiceProtocol::Pop3 => ("pop3", "incomingServer", [110, 995]),
                _ => continue,
            };
            for (is_tls, port) in ports.into_iter().enumerate() {
                if is_tls == 1 || service.cleartext {
                    let server_name = service.hostname.as_deref().unwrap_or(default_host);
                    let _ = writeln!(&mut config, "\t\t<{tag} type=\"{protocol}\">");
                    let _ = writeln!(&mut config, "\t\t\t<hostname>{server_name}</hostname>");
                    let _ = writeln!(&mut config, "\t\t\t<port>{port}</port>");
                    let _ = writeln!(
                        &mut config,
                        "\t\t\t<socketType>{}</socketType>",
                        if is_tls == 1 { "SSL" } else { "STARTTLS" }
                    );
                    let _ = writeln!(&mut config, "\t\t\t<username>{emailaddress}</username>");
                    let _ = writeln!(
                        &mut config,
                        "\t\t\t<authentication>password-cleartext</authentication>"
                    );
                    let _ = writeln!(&mut config, "\t\t</{tag}>");
                }
            }
        }

        config.push_str("\t</emailProvider>\n");

        // Calendars, address books and file shares are not offered here:
        // Hearth Mail serves mail only (docs/integration.md covers pointing
        // clients at Nextcloud or Hearth for those).

        let _ = writeln!(
            &mut config,
            "\t<clientConfigUpdate url=\"https://autoconfig.{domain}/mail/config-v1.1.xml\"></clientConfigUpdate>"
        );
        config.push_str("</clientConfig>\n");

        Ok(Resource::new(
            "application/xml; charset=utf-8",
            config.into_bytes(),
        ))
    }
}
