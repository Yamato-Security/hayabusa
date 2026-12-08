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

use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Give the CLI its own package directory without opening the executable for writing.
/// Copying a binary immediately before launching it can produce ETXTBSY in parallel tests.
pub fn isolated_package() -> (TempDir, PathBuf) {
    let source = Path::new(env!("CARGO_BIN_EXE_hayabusa"));
    // Keep the link on the same filesystem even when TMPDIR is on another volume.
    let temp = tempfile::tempdir_in(source.parent().unwrap()).unwrap();
    let package = temp.path().join("package");
    fs::create_dir_all(package.join("config")).unwrap();
    let binary = package.join(source.file_name().unwrap());
    fs::hard_link(source, &binary).unwrap();
    (temp, binary)
}
