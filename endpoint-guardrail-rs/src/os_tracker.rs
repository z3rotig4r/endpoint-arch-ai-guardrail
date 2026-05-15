//! OS-level process attribution via `/proc/net/tcp`.
//!
//! Flow (used by Phase 2 TLS proxy):
//!   accept() → peer ephemeral port
//!   → tcp_inode_for_port()   scans /proc/net/tcp[6]
//!   → pid_for_inode()        scans /proc/*/fd/* symlinks
//!   → read_exe_path()        reads /proc/{pid}/exe
//!   → read_uid_username()    reads /proc/{pid}/status + /etc/passwd
//!
//! This produces the host-level audit fields that Architecture B adds over A:
//!   pid, process_name, process_path, os_user

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};

// ─── Public types ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct OsAttribution {
    pub pid: u32,
    /// Absolute path of the executable (e.g. `/usr/local/bin/python3.11`).
    pub process_path: String,
    /// Login name of the process owner (e.g. `alice`).
    pub os_user: String,
}

impl OsAttribution {
    /// Basename of `process_path` — cheap `process_name` equivalent.
    pub fn process_name(&self) -> &str {
        Path::new(&self.process_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&self.process_path)
    }
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Identify the process that owns a TCP socket with the given **local** port.
///
/// In the proxy context, the proxy calls `accept()`, obtains the peer's
/// ephemeral port, then passes it here to attribute the connection.
pub fn lookup_by_local_port(local_port: u16) -> Result<OsAttribution> {
    let inode = tcp_inode_for_port(local_port)
        .with_context(|| format!("no TCP socket found on local port {local_port}"))?;

    let pid = pid_for_inode(inode)
        .with_context(|| format!("no process owns socket inode {inode}"))?;

    let process_path = read_exe_path(pid).unwrap_or_else(|_| format!("[pid/{pid}]"));
    let os_user = read_uid_username(pid).unwrap_or_else(|_| String::from("unknown"));

    Ok(OsAttribution { pid, process_path, os_user })
}

/// Return the `OsAttribution` for the calling process itself.
/// Useful for smoke-testing and for logging the agent's own identity.
pub fn self_attribution() -> OsAttribution {
    let pid = std::process::id();
    let process_path = read_exe_path(pid).unwrap_or_else(|_| format!("[pid/{pid}]"));
    let os_user = read_uid_username(pid).unwrap_or_else(|_| String::from("unknown"));
    OsAttribution { pid, process_path, os_user }
}

// ─── /proc/net/tcp parsing ────────────────────────────────────────────────────

/// Scan `/proc/net/tcp` and `/proc/net/tcp6` for a socket whose local port
/// matches `port`.  Returns the socket inode number on success.
///
/// `/proc/net/tcp` line format (space-separated):
///   sl  local_addr:port  rem_addr:port  st  tx:rx  tr:tm  retrnsmt  uid  timeout  inode  ...
///   0:  0F02000A:0035    00000000:0000  0A  ...                       101        0  12345
fn tcp_inode_for_port(port: u16) -> Result<u64> {
    // Port is stored as uppercase hex, zero-padded to 4 digits.
    let port_hex = format!("{port:04X}");

    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };

        for line in content.lines().skip(1) {
            let fields: Vec<&str> = line.split_ascii_whitespace().collect();
            // fields[1] = "XXXXXXXX:PPPP" (local address:port)
            // fields[9] = inode
            if fields.len() < 10 {
                continue;
            }
            if fields[1].ends_with(&format!(":{port_hex}")) {
                let inode: u64 = fields[9]
                    .parse()
                    .with_context(|| format!("bad inode field: {}", fields[9]))?;
                return Ok(inode);
            }
        }
    }

    bail!("port {port} not found in /proc/net/tcp[6]")
}

// ─── /proc/{pid}/fd/* inode scan ─────────────────────────────────────────────

/// Walk every `/proc/{pid}/fd/` and find which process owns a socket `inode`.
///
/// Each fd symlink for a socket looks like: `socket:[12345]`.
fn pid_for_inode(inode: u64) -> Result<u32> {
    let socket_target = format!("socket:[{inode}]");

    for entry in fs::read_dir("/proc").context("cannot read /proc")?.flatten() {
        // Only numeric directories are PIDs.
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };

        let fd_dir = entry.path().join("fd");
        // Permission errors are expected for other users' processes — skip silently.
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };

        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            if target.to_string_lossy() == socket_target {
                return Ok(pid);
            }
        }
    }

    bail!("no process owns inode {inode}")
}

// ─── Process info helpers ─────────────────────────────────────────────────────

fn read_exe_path(pid: u32) -> Result<String> {
    fs::read_link(format!("/proc/{pid}/exe"))
        .with_context(|| format!("/proc/{pid}/exe unreadable"))
        .map(|p| p.to_string_lossy().into_owned())
}

fn read_uid_username(pid: u32) -> Result<String> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .with_context(|| format!("/proc/{pid}/status unreadable"))?;

    // "Uid:\t<real_uid>\t<effective_uid>\t..."
    let uid = status
        .lines()
        .find(|l| l.starts_with("Uid:\t"))
        .and_then(|l| l.split_ascii_whitespace().nth(1))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(u32::MAX);

    Ok(uid_to_username(uid))
}

/// Map numeric UID → login name via `/etc/passwd`.
/// Falls back to the numeric string if the UID is not found.
fn uid_to_username(uid: u32) -> String {
    let Ok(passwd) = fs::read_to_string("/etc/passwd") else {
        return uid.to_string();
    };

    passwd
        .lines()
        .find_map(|line| {
            // Format: name:passwd:uid:gid:gecos:home:shell
            let mut it = line.splitn(7, ':');
            let name = it.next()?;
            it.next(); // password
            let file_uid: u32 = it.next()?.parse().ok()?;
            (file_uid == uid).then(|| name.to_owned())
        })
        .unwrap_or_else(|| uid.to_string())
}
