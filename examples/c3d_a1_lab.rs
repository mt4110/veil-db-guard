//! Read-only C3-D A1 on the dedicated Linux application GCE.
//!
//! Run `c3d_a1_lab < request.json` as the dedicated root collector operator.
//! The stdin object is defined by Input below. File paths are absolute.
//! The app collector template has one runtime_unix binding with the worker
//! UIDs, socket owner/group/mode and independently pinned witness keys. The
//! runner fills in the launched workers' process/FD selectors. The source
//! registration templates pin the exact supplied collector config bytes.
//! The recovery collector is already installed on its separate registered VM.
//! The app collector's fixed config path must be available for first install.
//! Its old connector route and its control/socket directories must already
//! exist as specified by the two worker configs.
//! The input change is a v2 prepared plan with no observations, previous
//! policy or lifecycle. The four cases are complete RequestedCase objects.
//! run_parent is a persistent, private directory. Its path and the SSH key
//! path use ASCII letters, digits, slash, underscore, hyphen and dot. A trial
//! ID reserves one subdirectory for one attempt. Report exit codes are Pass=0, Fail=2,
//! Unknown=3. The directory contains the SQLite/archive and final report.

#[cfg(target_os = "linux")]
#[path = "c3d_a1_lab/linux.rs"]
mod linux;

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    linux::run().await
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    println!(
        "{{\"evidence_scope\":\"c3d_a1\",\"verdict\":\"Unknown\",\"reason\":\"linux_required\"}}"
    );
    std::process::ExitCode::from(3)
}
