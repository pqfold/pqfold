// SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=PQFOLD_LIB_DIR");
    println!("cargo:rerun-if-env-changed=PQFOLD_INCLUDE_DIR");
    println!("cargo:rerun-if-env-changed=PQFOLD_OQS_LIB_DIR");

    if let Ok(dir) = env::var("PQFOLD_LIB_DIR") {
        println!("cargo:rustc-link-search=native={}", dir);
        println!("cargo:rustc-link-arg=-Wl,-rpath,{}", dir);
    }
    if let Ok(dir) = env::var("PQFOLD_OQS_LIB_DIR") {
        println!("cargo:rustc-link-search=native={}", dir);
        println!("cargo:rustc-link-arg=-Wl,-rpath,{}", dir);
    }
    println!("cargo:rustc-link-lib=dylib=pqfold_v2");
    println!("cargo:rustc-link-lib=dylib=oqs");

    let include = env::var("PQFOLD_INCLUDE_DIR").unwrap_or_else(|_| {
        if let Ok(prefix) = env::var("PQFOLD_PREFIX") {
            return format!("{}/include", prefix);
        }
        "include".to_string()
    });
    let _ = PathBuf::from(include);
}
