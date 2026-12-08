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

//! The numeric comparison modifiers `gt` / `lt` / `gte` / `lte`.

use super::PipeElement;

/// `|gt` / `|lt` / `|gte` / `|lte`: compares the event value numerically against the rule's
/// threshold. Returns false when the event value is not a base-10 `usize`.
pub(super) fn is_match(pipe: &PipeElement, event_value: Option<&String>) -> bool {
    let val = String::default();
    let event_val_str = event_value.unwrap_or(&val);
    match event_val_str.parse::<usize>() {
        Ok(event_val) => match pipe {
            PipeElement::Gt(n) => event_val > *n,
            PipeElement::Lt(n) => event_val < *n,
            PipeElement::Gte(n) => event_val >= *n,
            PipeElement::Lte(n) => event_val <= *n,
            _ => false,
        },
        Err(_) => false, // The event value is not numeric.
    }
}
