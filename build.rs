use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect(&p, files);
            } else if p.extension().is_some_and(|x| x == "rs") {
                files.push(p);
            }
        }
    }
}
fn git_path(target: &str) -> Option<PathBuf> {
    let output = std::process::Command::new("git")
        .args(["rev-parse", "--git-path", target])
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let path_str = String::from_utf8(output.stdout).ok()?;
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = PathBuf::from(trimmed);
    if path.is_absolute() {
        Some(path)
    } else {
        std::env::current_dir().ok().map(|cwd| cwd.join(path))
    }
}

fn emit_git_rerun_hints() {
    let Some(head_path) = git_path("HEAD") else {
        return;
    };
    if head_path.exists() {
        println!("cargo:rerun-if-changed={}", head_path.display());
    }
    if let Some(ref_name) = std::fs::read_to_string(&head_path)
        .ok()
        .and_then(|s| s.trim().strip_prefix("ref:").map(|r| r.trim().to_string()))
        .filter(|r| !r.is_empty())
    {
        if let Some(ref_path) = git_path(&ref_name).filter(|p| p.exists()) {
            println!("cargo:rerun-if-changed={}", ref_path.display());
        }
        if let Some(packed_refs) = git_path("packed-refs").filter(|p| p.exists()) {
            println!("cargo:rerun-if-changed={}", packed_refs.display());
        }
    }
}

fn emit_git_sha() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    emit_git_rerun_hints();
    if let Some(sha) = std::env::var("GITHUB_SHA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let short: String = sha.chars().take(7).collect();
        println!("cargo:rustc-env=VEIL_GIT_SHA={short}");
        return;
    }
    let sha = std::process::Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=VEIL_GIT_SHA={sha}");
}

fn main() {
    emit_git_sha();
    for p in ["src", "tests", "Cargo.toml", "Cargo.lock", "build.rs"] {
        println!("cargo:rerun-if-changed={p}");
    }
    let mut files = vec![
        PathBuf::from("Cargo.toml"),
        PathBuf::from("Cargo.lock"),
        PathBuf::from("build.rs"),
    ];
    collect(Path::new("src"), &mut files);
    collect(Path::new("tests"), &mut files);
    files.sort();
    let mut hash = Sha256::new();
    let mut build_environment: Vec<_> = std::env::vars()
        .filter(|(key, _)| {
            key.starts_with("CARGO_FEATURE_")
                || [
                    "TARGET",
                    "HOST",
                    "PROFILE",
                    "OPT_LEVEL",
                    "DEBUG",
                    "CARGO_ENCODED_RUSTFLAGS",
                    "RUSTFLAGS",
                ]
                .contains(&key.as_str())
        })
        .collect();
    build_environment.sort();
    for (key, value) in build_environment {
        hash.update(key.as_bytes());
        hash.update([0]);
        hash.update(value.as_bytes());
        hash.update([0]);
    }
    if let Ok(rustc) = std::env::var("RUSTC")
        && let Ok(output) = std::process::Command::new(rustc)
            .args(["--version", "--verbose"])
            .output()
    {
        hash.update(output.stdout);
    }
    for f in files {
        if let Ok(data) = std::fs::read(&f) {
            hash.update(f.to_string_lossy().as_bytes());
            hash.update([0]);
            hash.update((data.len() as u64).to_be_bytes());
            hash.update(data);
        }
    }
    println!("cargo:rustc-env=VDG_BUILD_ID={:x}", hash.finalize());
}
