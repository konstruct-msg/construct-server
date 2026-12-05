//! `unsafe_code = "forbid"` holds only if every member inherits it, and the one crate exempt from
//! it (this one) never reaches a service binary. Members come from `cargo metadata`, so a new
//! crate is checked without anyone listing it here.

use serde_json::Value;
use std::{path::Path, process::Command};

const EXEMPT: &str = "construct-measure";

fn metadata() -> Value {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .current_dir(&root)
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("cargo metadata JSON")
}

/// True when the manifest has a `[lints]` table containing `workspace = true`.
fn inherits_workspace_lints(manifest: &str) -> bool {
    let mut in_lints = false;
    for line in manifest.lines() {
        let line: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        if line.starts_with('[') {
            in_lints = line == "[lints]";
        } else if in_lints && line == "workspace=true" {
            return true;
        }
    }
    false
}

#[test]
fn the_workspace_forbids_unsafe_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let text = std::fs::read_to_string(&root).expect("workspace Cargo.toml");
    let squeezed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
        squeezed.contains("[workspace.lints.rust]unsafe_code=\"forbid\""),
        "the workspace Cargo.toml must forbid unsafe_code in [workspace.lints.rust]"
    );
}

#[test]
fn every_member_but_the_measurement_crate_inherits_the_lints() {
    let metadata = metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    assert!(
        packages.len() > 20,
        "expected the whole workspace, got {}",
        packages.len()
    );
    let mut missing = Vec::new();
    for package in packages {
        let name = package["name"].as_str().unwrap();
        let path = package["manifest_path"].as_str().unwrap();
        let manifest = std::fs::read_to_string(path).expect("member manifest");
        let inherits = inherits_workspace_lints(&manifest);
        if name == EXEMPT {
            assert!(
                !inherits,
                "{EXEMPT} cannot inherit forbid: its allocator needs unsafe"
            );
        } else if !inherits {
            missing.push(path.to_owned());
        }
    }
    assert!(
        missing.is_empty(),
        "add `[lints]\\nworkspace = true` to: {missing:#?}"
    );
}

#[test]
fn the_measurement_crate_is_only_ever_a_dev_dependency() {
    let metadata = metadata();
    let mut consumers = 0;
    for package in metadata["packages"].as_array().expect("packages") {
        for dependency in package["dependencies"].as_array().unwrap() {
            if dependency["name"] != EXEMPT {
                continue;
            }
            consumers += 1;
            assert_eq!(
                dependency["kind"].as_str(),
                Some("dev"),
                "{} depends on {EXEMPT} outside [dev-dependencies]: its unsafe allocator \
                 would ship in a service binary",
                package["name"]
            );
        }
    }
    assert!(
        consumers > 0,
        "no profile uses {EXEMPT}: remove the crate and its exemption"
    );
}

#[test]
fn the_lints_table_parser_reads_what_cargo_reads() {
    assert!(inherits_workspace_lints(
        "[package]\nname = \"x\"\n\n[lints]\nworkspace = true\n"
    ));
    assert!(!inherits_workspace_lints(
        "[package]\nworkspace = true\n[lints.rust]\nunsafe_code = \"deny\"\n"
    ));
    assert!(!inherits_workspace_lints("[package]\nname = \"x\"\n"));
}
