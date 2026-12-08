// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of
// this file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent
// versions as allowed by the RPL, and You may not copy or use this file in either source code
// or executable form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT
// WARRANTY OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH
// WARRANTIES, INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
// PARTICULAR PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language
// governing rights and limitations under the RPL.

//! The `cidr` modifier.

use std::net::IpAddr;
use std::str::FromStr;

use cidr_utils::cidr::IpCidr;
use cidr_utils::cidr::errors::NetworkParseError;

/// `|cidr`: true when the event value parses as an IP address inside the rule's CIDR range.
pub(super) fn is_match(
    ip_result: &Result<IpCidr, NetworkParseError>,
    event_value: Option<&String>,
) -> bool {
    match ip_result {
        Ok(matcher_ip) => {
            let val = String::default();
            let event_value_str = event_value.unwrap_or(&val);
            match IpAddr::from_str(event_value_str) {
                Ok(target_ip) => matcher_ip.contains(&target_ip),
                Err(_) => false, // The event value is not an IP address.
            }
        }
        Err(_) => false, // The rule's cidr value is not a valid CIDR range.
    }
}
