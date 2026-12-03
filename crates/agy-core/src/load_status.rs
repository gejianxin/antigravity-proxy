use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const LOAD_STATUS_FILE_NAME: &str = "load-status.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoadStatus {
    pub v: u32,
    pub identity: String,
    pub success: bool,
    pub pid: u32,
    pub process: String,
    pub time: u64,
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn build_load_status_json(
    identity: &str,
    success: bool,
    pid: u32,
    process: &str,
    time_ms: u64,
) -> String {
    let status = LoadStatus {
        v: 1,
        identity: identity.to_string(),
        success,
        pid,
        process: process.to_string(),
        time: time_ms,
    };
    let mut s = serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string());
    s.push('\n');
    s
}

/// Returns `true` if `existing` already represents a successful load for the
/// exact same `identity`, so secondary child processes preserve the original timestamp.
pub fn is_same_success_status(existing: &str, identity: &str) -> bool {
    let Ok(parsed) = serde_json::from_str::<LoadStatus>(existing) else {
        return false;
    };
    parsed.v == 1 && parsed.success && parsed.identity == identity
}

/// Writes `<log_dir>/load-status.json` atomically-enough for status consumers,
/// skipping rewrite if the same `identity` already succeeded.
pub fn write_load_status(log_dir: &Path, identity: &str, success: bool, pid: u32, process: &str) {
    if let Err(err) = fs::create_dir_all(log_dir) {
        let _ = err;
        return;
    }
    let path = log_dir.join(LOAD_STATUS_FILE_NAME);
    if success {
        if let Ok(existing) = fs::read_to_string(&path) {
            if is_same_success_status(&existing, identity) {
                return;
            }
        }
    }
    let content = build_load_status_json(identity, success, pid, process, now_unix_ms());
    let _ = fs::write(&path, content);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_deduplicates_same_identity() {
        let json = build_load_status_json("v2.6.0-linux-x64", true, 1234, "antigravity", 1700000000000);
        assert!(is_same_success_status(&json, "v2.6.0-linux-x64"));
        assert!(!is_same_success_status(&json, "v2.6.1-linux-x64"));

        let fail_json = build_load_status_json("v2.6.0-linux-x64", false, 1234, "antigravity", 1700000000000);
        assert!(!is_same_success_status(&fail_json, "v2.6.0-linux-x64"));
    }
}
