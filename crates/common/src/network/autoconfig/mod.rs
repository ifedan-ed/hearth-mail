/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified for Hearth Mail.
 */

pub mod autodiscover;
pub mod autodiscover_soap;
pub mod autodiscover_v2;
pub mod legacy_autoconfig;
pub mod pacc;

/// The longest address read, in bytes: 64 before the at sign and 255 after it
/// (RFC 5321 4.5.3.1). These answers are for anyone who asks and repeat the
/// address, so without a limit a small request makes a large answer.
pub(crate) const MAX_ADDRESS_LEN: usize = 320;
