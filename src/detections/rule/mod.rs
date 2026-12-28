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

mod aggregation_parser;
mod base64_match;
mod condition_parser;
pub mod correlation_parser;
pub(crate) mod count;
mod fast_match;
pub mod gate;
mod matchers;
mod rulenode;
pub(crate) mod sacl;
mod selectionnodes;

pub use count::AggResult;
pub(crate) use fast_match::{fold_key, fold_key_into};
pub use gate::{RuleGate, extract_rule_gate};
pub use rulenode::*;
