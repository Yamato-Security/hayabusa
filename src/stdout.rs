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

//! Stdout belongs to a single CLI invocation. Keep its first failure separate from
//! stderr, requested exports and input errors, even for best-effort status messages.

use std::fmt::Display;
use std::io::{self, Write};
use std::sync::OnceLock;

pub enum Failure {
    Closed,
    Write(String),
}

static FAILURE: OnceLock<Failure> = OnceLock::new();

pub fn failure() -> Option<&'static Failure> {
    FAILURE.get()
}

/// Observe errors without changing the result returned to fallible writers such as search.
pub fn record(error: &io::Error) {
    FAILURE.get_or_init(|| {
        if error.kind() == io::ErrorKind::BrokenPipe {
            Failure::Closed
        } else {
            Failure::Write(error.to_string())
        }
    });
}

/// Unlike println!, a reader closing the pipe cannot panic here.
pub fn line(text: impl Display) {
    if failure().is_none() {
        writeln!(io::stdout().lock(), "{text}")
            .inspect_err(record)
            .ok();
    }
}

pub fn newline() {
    line("");
}
