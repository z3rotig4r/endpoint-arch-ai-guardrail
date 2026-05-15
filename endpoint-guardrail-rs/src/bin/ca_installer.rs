//! Root CA installer / uninstaller CLI (Phase 3).
//!
//! Registers the guardrail root CA into the OS certificate trust store so that
//! browsers and curl trust the dynamically-issued leaf certs.
//!
//! Usage:
//!   ca_installer install  [--ca <pem-path>]    # default: ./rootCA.pem
//!   ca_installer uninstall
//!   ca_installer status
//!
//! Requires:
//!   Linux  — `update-ca-certificates` (Debian/Ubuntu/Arch with ca-certificates)
//!            Installs to /usr/local/share/ca-certificates/guardrail-ca.crt
//!            Running as root (or via sudo) is required.
//!   macOS  — `security add-trusted-cert` / `security remove-certificate`
//!   Windows — `certutil.exe -addstore Root <pem>`

use std::{
    env,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const CA_FILENAME: &str = "guardrail-ca.crt";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage(&args[0]);
        return ExitCode::FAILURE;
    }

    match args[1].as_str() {
        "install" => {
            let pem_path = find_flag("--ca", &args)
                .unwrap_or_else(|| PathBuf::from("rootCA.pem"));
            install(&pem_path)
        }
        "uninstall" => uninstall(),
        "status" => status(),
        _ => {
            eprintln!("Unknown command `{}`", args[1]);
            print_usage(&args[0]);
            ExitCode::FAILURE
        }
    }
}

// ─── Commands ─────────────────────────────────────────────────────────────────

fn install(pem_path: &Path) -> ExitCode {
    // Validate the source PEM
    let pem_bytes = match fs::read(pem_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Cannot read `{}`: {e}", pem_path.display());
            eprintln!("Hint: start the proxy first — it writes rootCA.pem on launch.");
            return ExitCode::FAILURE;
        }
    };

    if !pem_bytes.starts_with(b"-----BEGIN CERTIFICATE-----") {
        eprintln!("`{}` does not look like a PEM certificate.", pem_path.display());
        return ExitCode::FAILURE;
    }

    #[cfg(target_os = "linux")]
    return install_linux(&pem_bytes);

    #[cfg(target_os = "macos")]
    return install_macos(pem_path);

    #[cfg(target_os = "windows")]
    return install_windows(pem_path);

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        eprintln!("Auto-install not supported on this OS.");
        eprintln!("Manually trust: {}", pem_path.display());
        ExitCode::FAILURE
    }
}

fn uninstall() -> ExitCode {
    #[cfg(target_os = "linux")]
    return uninstall_linux();

    #[cfg(target_os = "macos")]
    return uninstall_macos();

    #[cfg(target_os = "windows")]
    return uninstall_windows();

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        eprintln!("Auto-uninstall not supported on this OS.");
        ExitCode::FAILURE
    }
}

fn status() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        let dest = linux_cert_dest();
        if dest.exists() {
            println!("INSTALLED  {}", dest.display());
        } else {
            println!("NOT INSTALLED  (expected: {})", dest.display());
        }
        return ExitCode::SUCCESS;
    }

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("security")
            .args(["find-certificate", "-c", "Endpoint Guardrail CA"])
            .output();
        match out {
            Ok(o) if o.status.success() => println!("INSTALLED (macOS Keychain)"),
            _ => println!("NOT INSTALLED"),
        }
        return ExitCode::SUCCESS;
    }

    #[cfg(target_os = "windows")]
    {
        let out = Command::new("certutil")
            .args(["-store", "Root", "Endpoint Guardrail CA"])
            .output();
        match out {
            Ok(o) if o.status.success() => println!("INSTALLED (Windows Root store)"),
            _ => println!("NOT INSTALLED"),
        }
        return ExitCode::SUCCESS;
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        println!("Status check not supported on this OS.");
        ExitCode::SUCCESS
    }
}

// ─── Linux ────────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
fn linux_cert_dest() -> PathBuf {
    PathBuf::from("/usr/local/share/ca-certificates").join(CA_FILENAME)
}

#[cfg(target_os = "linux")]
fn install_linux(pem_bytes: &[u8]) -> ExitCode {
    let dest = linux_cert_dest();

    if let Err(e) = fs::write(&dest, pem_bytes) {
        eprintln!("Write to `{}` failed: {e}", dest.display());
        eprintln!("Hint: run as root or prefix with `sudo`.");
        return ExitCode::FAILURE;
    }
    println!("Wrote {}", dest.display());

    let status = Command::new("update-ca-certificates").status();
    match status {
        Ok(s) if s.success() => {
            println!("update-ca-certificates succeeded.");
            println!("CA is now trusted system-wide (curl, wget, OpenSSL).");
            ExitCode::SUCCESS
        }
        Ok(s) => {
            eprintln!("update-ca-certificates exited with {s}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("update-ca-certificates failed to launch: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn uninstall_linux() -> ExitCode {
    let dest = linux_cert_dest();
    if !dest.exists() {
        println!("Certificate not installed at {}", dest.display());
        return ExitCode::SUCCESS;
    }
    if let Err(e) = fs::remove_file(&dest) {
        eprintln!("Remove `{}` failed: {e}", dest.display());
        return ExitCode::FAILURE;
    }
    println!("Removed {}", dest.display());
    let _ = Command::new("update-ca-certificates").status();
    println!("CA removed from system trust store.");
    ExitCode::SUCCESS
}

// ─── macOS ────────────────────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
fn install_macos(pem_path: &Path) -> ExitCode {
    let s = Command::new("security")
        .args([
            "add-trusted-cert",
            "-d",
            "-r", "trustRoot",
            "-k", "/Library/Keychains/System.keychain",
            pem_path.to_str().unwrap_or("rootCA.pem"),
        ])
        .status();
    match s {
        Ok(s) if s.success() => {
            println!("CA added to macOS System Keychain.");
            ExitCode::SUCCESS
        }
        Ok(s) => {
            eprintln!("security exited with {s} — run with sudo.");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("security failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "macos")]
fn uninstall_macos() -> ExitCode {
    let s = Command::new("security")
        .args(["remove-trusted-cert", "-d", "rootCA.pem"])
        .status();
    match s {
        Ok(s) if s.success() => {
            println!("CA removed from macOS System Keychain.");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("security remove failed — run with sudo or remove manually.");
            ExitCode::FAILURE
        }
    }
}

// ─── Windows ──────────────────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
fn install_windows(pem_path: &Path) -> ExitCode {
    let s = Command::new("certutil")
        .args(["-addstore", "Root", pem_path.to_str().unwrap_or("rootCA.pem")])
        .status();
    match s {
        Ok(s) if s.success() => {
            println!("CA added to Windows Root certificate store.");
            ExitCode::SUCCESS
        }
        Ok(s) => {
            eprintln!("certutil exited with {s} — run as Administrator.");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("certutil.exe failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "windows")]
fn uninstall_windows() -> ExitCode {
    let s = Command::new("certutil")
        .args(["-delstore", "Root", "Endpoint Guardrail CA"])
        .status();
    match s {
        Ok(s) if s.success() => {
            println!("CA removed from Windows Root certificate store.");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("certutil delstore failed — run as Administrator.");
            ExitCode::FAILURE
        }
    }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn find_flag(flag: &str, args: &[String]) -> Option<PathBuf> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| PathBuf::from(&w[1]))
}

fn print_usage(prog: &str) {
    eprintln!(
        "Usage:\n  {prog} install [--ca <pem-path>]   # default: ./rootCA.pem\n  {prog} uninstall\n  {prog} status"
    );
}
