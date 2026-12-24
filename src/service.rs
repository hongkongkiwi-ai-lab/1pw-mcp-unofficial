use crate::error::{OpError, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const LAUNCHD_LABEL: &str = "io.hongkongkiwi.password-manager-mcp";
pub const SYSTEMD_UNIT: &str = "password-manager-mcp.service";

/// Configuration for generating a macOS launchd LaunchAgent or Linux systemd user service.
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    pub binary_path: String,
    pub snapshot: PathBuf,
    pub email: String,
    pub policy: Option<PathBuf>,
    pub audit_log: Option<PathBuf>,
    pub revocation_file: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub bind: Option<String>,
    pub allow_vaults: Vec<String>,
    pub use_keychain: bool,
    pub approval_mode: Option<String>,
}

impl ServiceConfig {
    pub fn validate(&self) -> Result<()> {
        let bad = |s: &str| s.contains(['\r', '\n', '\0']);
        if bad(&self.binary_path)
            || bad(&self.snapshot.display().to_string())
            || bad(&self.email)
            || self
                .policy
                .as_ref()
                .is_some_and(|p| bad(&p.display().to_string()))
            || self
                .audit_log
                .as_ref()
                .is_some_and(|p| bad(&p.display().to_string()))
            || self
                .revocation_file
                .as_ref()
                .is_some_and(|p| bad(&p.display().to_string()))
            || self
                .socket
                .as_ref()
                .is_some_and(|p| bad(&p.display().to_string()))
            || self.bind.as_deref().is_some_and(bad)
            || self.allow_vaults.iter().any(|v| bad(v))
            || self.approval_mode.as_deref().is_some_and(bad)
        {
            return Err(OpError::Protocol(
                "service configuration values must not contain CR, LF, or NUL bytes".into(),
            ));
        }
        Ok(())
    }

    pub fn build_args(&self) -> Vec<String> {
        let mut args = vec![
            self.binary_path.clone(),
            "serve".to_string(),
            "--snapshot".to_string(),
            self.snapshot.display().to_string(),
            "--email".to_string(),
            self.email.clone(),
        ];
        if self.use_keychain {
            args.push("--keychain".to_string());
        }
        if let Some(ref p) = self.policy {
            args.push("--policy".to_string());
            args.push(p.display().to_string());
        }
        if let Some(ref a) = self.audit_log {
            args.push("--audit-log".to_string());
            args.push(a.display().to_string());
        }
        if let Some(ref r) = self.revocation_file {
            args.push("--revocation-file".to_string());
            args.push(r.display().to_string());
        }
        if let Some(ref s) = self.socket {
            args.push("--socket".to_string());
            args.push(s.display().to_string());
        } else if let Some(ref b) = self.bind {
            args.push("--bind".to_string());
            args.push(b.clone());
        }
        if !self.allow_vaults.is_empty() {
            args.push("--allow-vaults".to_string());
            args.push(self.allow_vaults.join(","));
        }
        if let Some(ref m) = self.approval_mode {
            args.push("--approval-mode".to_string());
            args.push(m.clone());
        }
        args
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Render a macOS `launchd` LaunchAgent XML plist.
pub fn render_launchd_plist(cfg: &ServiceConfig, log_path: &Path) -> String {
    let args_xml: String = cfg
        .build_args()
        .iter()
        .map(|a| format!("        <string>{}</string>\n", xml_escape(a)))
        .collect();
    let log_str = xml_escape(&log_path.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>Umask</key>
    <integer>63</integer>
    <key>StandardOutPath</key>
    <string>{log_str}</string>
    <key>StandardErrorPath</key>
    <string>{log_str}</string>
</dict>
</plist>
"#
    )
}

/// Render a Linux `systemd --user` service unit.
pub fn render_systemd_unit(cfg: &ServiceConfig) -> String {
    let exec = cfg
        .build_args()
        .iter()
        .map(|a| {
            let escaped = a
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('%', "%%");
            format!("\"{escaped}\"")
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        r#"[Unit]
Description=password-manager-mcp self-hosted secret broker daemon
After=network.target

[Service]
Type=simple
ExecStart={exec}
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true

[Install]
WantedBy=default.target
"#
    )
}

pub fn default_service_path() -> Result<PathBuf> {
    let home = std::env::var("HOME")
        .map(PathBuf::from)
        .map_err(|_| OpError::Protocol("HOME environment variable not set".into()))?;
    #[cfg(target_os = "macos")]
    {
        Ok(home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{LAUNCHD_LABEL}.plist")))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(home
            .join(".config")
            .join("systemd")
            .join("user")
            .join(SYSTEMD_UNIT))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = home;
        Err(OpError::Protocol(
            "service installer is supported on macOS (launchd) and Linux (systemd --user)".into(),
        ))
    }
}

pub fn install_service(cfg: &ServiceConfig, dry_run: bool) -> Result<(PathBuf, String)> {
    cfg.validate()?;
    let path = default_service_path()?;
    let content = {
        #[cfg(target_os = "macos")]
        {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
            let log_path = PathBuf::from(home)
                .join("Library")
                .join("Logs")
                .join("password-manager-mcp.log");
            render_launchd_plist(cfg, &log_path)
        }
        #[cfg(not(target_os = "macos"))]
        {
            render_systemd_unit(cfg)
        }
    };

    if dry_run {
        return Ok((path, content));
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }

    #[cfg(target_os = "macos")]
    {
        let uid = get_uid_string();
        let domain = format!("gui/{uid}");
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &domain, &path.display().to_string()])
            .output();
        let out = Command::new("/bin/launchctl")
            .args(["bootstrap", &domain, &path.display().to_string()])
            .output()?;
        if !out.status.success() {
            return Err(OpError::Protocol(format!(
                "launchctl bootstrap failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        let out = Command::new("/usr/bin/systemctl")
            .args(["--user", "enable", "--now", SYSTEMD_UNIT])
            .output()?;
        if !out.status.success() {
            return Err(OpError::Protocol(format!(
                "systemctl enable --now failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }

    Ok((path, content))
}

pub fn uninstall_service() -> Result<PathBuf> {
    let path = default_service_path()?;
    #[cfg(target_os = "macos")]
    {
        let uid = get_uid_string();
        let domain = format!("gui/{uid}");
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &domain, &path.display().to_string()])
            .output();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "disable", "--now", SYSTEMD_UNIT])
            .output();
    }
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "daemon-reload"])
            .output();
    }
    Ok(path)
}

pub fn service_status() -> Result<serde_json::Value> {
    let path = default_service_path()?;
    let installed = path.exists();
    let (active, detail) = {
        #[cfg(target_os = "macos")]
        {
            let uid = get_uid_string();
            let target = format!("gui/{uid}/{LAUNCHD_LABEL}");
            match Command::new("/bin/launchctl")
                .args(["print", &target])
                .output()
            {
                Ok(o) => (
                    o.status.success(),
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .take(8)
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                Err(e) => (false, e.to_string()),
            }
        }
        #[cfg(target_os = "linux")]
        {
            match Command::new("/usr/bin/systemctl")
                .args(["--user", "is-active", SYSTEMD_UNIT])
                .output()
            {
                Ok(o) => (
                    o.status.success(),
                    String::from_utf8_lossy(&o.stdout).trim().to_string(),
                ),
                Err(e) => (false, e.to_string()),
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            (false, "unsupported OS".to_string())
        }
    };

    Ok(serde_json::json!({
        "installed": installed,
        "active": active,
        "path": path,
        "detail": detail,
    }))
}

#[cfg(target_os = "macos")]
fn get_uid_string() -> String {
    Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "501".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_launchd_and_systemd_configs() {
        let cfg = ServiceConfig {
            binary_path: "/usr/local/bin/password-manager-mcp".into(),
            snapshot: PathBuf::from("/var/lib/1pw/vault.1pw.json"),
            email: "dev@example.com".into(),
            policy: Some(PathBuf::from("/etc/1pw/policy.toml")),
            audit_log: Some(PathBuf::from("/var/log/1pw-audit.jsonl")),
            revocation_file: Some(PathBuf::from("/var/lib/1pw/revoked-jtis.json")),
            socket: Some(PathBuf::from("/tmp/1pw-mcp.sock")),
            bind: None,
            allow_vaults: vec!["Dev-Agents".into()],
            use_keychain: true,
            approval_mode: Some("touchid".into()),
        };
        let plist = render_launchd_plist(&cfg, Path::new("/tmp/1pw-mcp.log"));
        assert!(plist.contains(LAUNCHD_LABEL));
        assert!(plist.contains("--keychain"));
        assert!(plist.contains("/tmp/1pw-mcp.sock"));
        assert!(plist.contains("<integer>63</integer>"));

        let unit = render_systemd_unit(&cfg);
        assert!(unit.contains("ExecStart=\"/usr/local/bin/password-manager-mcp\" \"serve\""));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("NoNewPrivileges=true"));
    }
}
