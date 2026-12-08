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

//! The inline-flag regex modifiers `re|i` / `re|m` / `re|s`.

use super::PipeElement;

/// Prepends the inline regex flag corresponding to the `re|i` / `re|m` / `re|s` modifier
/// (`(?i)` / `(?m)` / `(?s)`). Any other modifier returns the pattern unchanged.
pub(in crate::detections::rule::matchers) fn add_flag(
    pipe: &PipeElement,
    pattern: String,
) -> String {
    match pipe {
        PipeElement::ReIgnoreCase => "(?i)".to_string() + pattern.as_str(),
        PipeElement::ReMultiLine => "(?m)".to_string() + pattern.as_str(),
        PipeElement::ReSingleLine => "(?s)".to_string() + pattern.as_str(),
        _ => pattern,
    }
}
