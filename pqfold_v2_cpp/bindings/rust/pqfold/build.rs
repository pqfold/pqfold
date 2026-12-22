// SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=DEP_PQFOLD_V2_RPATH");
    if env::var("CARGO_CFG_TARGET_FAMILY").as_deref() != Ok("unix") {
        return;
    }
    if let Ok(dirs) = env::var("DEP_PQFOLD_V2_RPATH") {
        for dir in dirs.split(':').filter(|dir| !dir.is_empty()) {
            println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
        }
    }
}
