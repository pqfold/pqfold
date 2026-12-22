// SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::env;

fn main() {
    let family = env::var("CARGO_CFG_TARGET_FAMILY").unwrap_or_default();
    let static_link = env::var("PQFOLD_STATIC").as_deref() == Ok("1");
    println!("cargo:rerun-if-env-changed=PQFOLD_STATIC");
    let mut rpath = Vec::new();
    for var in ["PQFOLD_LIB_DIR", "PQFOLD_OQS_LIB_DIR"] {
        println!("cargo:rerun-if-env-changed={var}");
        if let Ok(dir) = env::var(var) {
            println!("cargo:rustc-link-search=native={dir}");
            if family == "unix" && !static_link {
                println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
                rpath.push(dir);
            }
        }
    }
    // Link args do not propagate to dependents; `links` metadata exposes the
    // directories to them as DEP_PQFOLD_V2_RPATH.
    if !rpath.is_empty() {
        println!("cargo:rpath={}", rpath.join(":"));
    }

    if static_link {
        println!("cargo:rustc-link-lib=static=pqfold_v2_gate1a");
        println!("cargo:rustc-link-lib=static=pqfold_monocypher");
        println!("cargo:rustc-link-lib=static=oqs");
        match env::var("CARGO_CFG_TARGET_OS").as_deref() {
            Ok("windows") => {
                if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
                    println!("cargo:rustc-link-lib=dylib=stdc++");
                }
                // MSVC embeds its C++ runtime default-library directives in the objects.
                println!("cargo:rustc-link-lib=dylib=ws2_32");
                println!("cargo:rustc-link-lib=dylib=bcrypt");
            }
            Ok("macos" | "ios" | "freebsd" | "openbsd") => {
                println!("cargo:rustc-link-lib=dylib=c++");
            }
            _ => println!("cargo:rustc-link-lib=dylib=stdc++"),
        }
    } else {
        println!("cargo:rustc-link-lib=dylib=pqfold_v2");
        println!("cargo:rustc-link-lib=dylib=oqs");
    }
}
