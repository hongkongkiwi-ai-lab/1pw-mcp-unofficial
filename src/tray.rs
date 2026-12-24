use crate::error::{OpError, Result};

/// Launch a lightweight native macOS menu bar companion (`NSStatusBar`) that polls the running
/// `password-manager-mcp serve` daemon (over HTTP via `URLSession` or Unix Domain Socket via POSIX `AF_UNIX`),
/// displays lock state / active leases / pending approvals with risk scores, and offers one-click
/// Approve, Deny, Revoke Leases, and Kill Switch actions without ever spawning `curl` or exposing
/// tokens in process arguments.
pub fn run_tray(endpoint: &str, token: Option<&str>, poll_secs: u64) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        let swift_src = r#"
import Cocoa
import Darwin
import Foundation

let env = ProcessInfo.processInfo.environment
let endpoint = env["OP1_TRAY_ENDPOINT"] ?? "http://127.0.0.1:8787"
let apiToken = env["OP1_TRAY_TOKEN"] ?? ""
let pollSecs = Double(env["OP1_TRAY_POLL"] ?? "3") ?? 3.0

func parseJson(_ data: Data) -> [String: Any]? {
    if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
        return obj
    }
    if let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
        return ["_array": arr]
    }
    return nil
}

func daemonRequestUds(sockPath: String, method: String, path: String, body: String?) -> [String: Any]? {
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    if fd < 0 { return nil }
    defer { Darwin.close(fd) }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(sockPath.utf8CString)
    if pathBytes.count > MemoryLayout.size(ofValue: addr.sun_path) { return nil }
    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: pathBytes.count) { dst in
            for i in 0..<pathBytes.count { dst[i] = pathBytes[i] }
        }
    }
    let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
    let connected = withUnsafePointer(to: &addr) { ptr -> Int32 in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            Darwin.connect(fd, sa, addrLen)
        }
    }
    if connected != 0 { return nil }

    let bodyData = body?.data(using: .utf8) ?? Data()
    var req = "\(method) \(path) HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
    if !apiToken.isEmpty {
        req += "Authorization: Bearer \(apiToken)\r\n"
    }
    if body != nil {
        req += "Content-Type: application/json\r\nContent-Length: \(bodyData.count)\r\n"
    }
    req += "\r\n"
    var wire = Data(req.utf8)
    wire.append(bodyData)
    wire.withUnsafeBytes { raw in
        if let base = raw.baseAddress {
            _ = Darwin.write(fd, base, wire.count)
        }
    }

    var resp = Data()
    var buf = [UInt8](repeating: 0, count: 4096)
    while true {
        let n = Darwin.read(fd, &buf, buf.count)
        if n <= 0 { break }
        resp.append(buf, count: n)
        if resp.count > 1_048_576 { break }
    }
    guard let sep = resp.range(of: Data("\r\n\r\n".utf8)) else { return nil }
    return parseJson(resp.subdata(in: sep.upperBound..<resp.endIndex))
}

func daemonRequest(method: String, path: String, body: String? = nil) -> [String: Any]? {
    if endpoint.hasPrefix("unix://") || endpoint.hasPrefix("/") {
        let sock = endpoint.hasPrefix("unix://") ? String(endpoint.dropFirst(7)) : endpoint
        return daemonRequestUds(sockPath: sock, method: method, path: path, body: body)
    }
    let base = endpoint.hasSuffix("/") ? String(endpoint.dropLast()) : endpoint
    guard let url = URL(string: "\(base)\(path)") else { return nil }
    var req = URLRequest(url: url, timeoutInterval: 3.0)
    req.httpMethod = method
    if !apiToken.isEmpty {
        req.setValue("Bearer \(apiToken)", forHTTPHeaderField: "Authorization")
    }
    if let b = body {
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = b.data(using: .utf8)
    }
    let sem = DispatchSemaphore(value: 0)
    var outData: Data? = nil
    let task = URLSession.shared.dataTask(with: req) { data, _, _ in
        outData = data
        sem.signal()
    }
    task.resume()
    _ = sem.wait(timeout: .now() + 3.5)
    guard let d = outData else { return nil }
    return parseJson(d)
}

func urlEncodePathSegment(_ s: String) -> String {
    var allowed = CharacterSet.alphanumerics
    allowed.insert(charactersIn: "-._~")
    return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
}

class TrayDelegate: NSObject, NSApplicationDelegate {
    var statusItem: NSStatusItem!
    var timer: Timer?

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.button?.title = "1PW"
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: pollSecs, repeats: true) { _ in
            self.refresh()
        }
    }

    @objc func refresh() {
        let status = daemonRequest(method: "GET", path: "/api/v1/status")
        let approvals = (daemonRequest(method: "GET", path: "/api/v1/approvals")?["_array"] as? [[String: Any]]) ?? []
        let leases = (daemonRequest(method: "GET", path: "/api/v1/leases")?["_array"] as? [[String: Any]]) ?? []

        let menu = NSMenu()
        if let st = status {
            let unlocked = (st["unlocked"] as? Bool) ?? false
            let vaults = (st["vault_count"] as? Int) ?? 0
            let items = (st["item_count"] as? Int) ?? 0
            if !approvals.isEmpty {
                statusItem.button?.title = "⚠️ 1PW (\(approvals.count))"
            } else if unlocked {
                statusItem.button?.title = "🔓 1PW"
            } else {
                statusItem.button?.title = "🔐 1PW"
            }
            let summary = unlocked ? "Unlocked • \(vaults)v / \(items)i • \(leases.count) leases" : "Locked"
            let hdr = NSMenuItem(title: summary, action: nil, keyEquivalent: "")
            hdr.isEnabled = false
            menu.addItem(hdr)
        } else {
            statusItem.button?.title = "⛔ 1PW"
            let hdr = NSMenuItem(title: "Daemon unreachable (\(endpoint))", action: nil, keyEquivalent: "")
            hdr.isEnabled = false
            menu.addItem(hdr)
        }

        if !approvals.isEmpty {
            menu.addItem(NSMenuItem.separator())
            let ahdr = NSMenuItem(title: "Pending Approvals (\(approvals.count))", action: nil, keyEquivalent: "")
            ahdr.isEnabled = false
            menu.addItem(ahdr)
            for ap in approvals {
                let reqId = (ap["req_id"] as? String) ?? ""
                let caller = (ap["caller"] as? String) ?? "agent"
                let mode = (ap["mode"] as? String) ?? ""
                let riskLevel = (ap["risk_level"] as? String) ?? ""
                let riskScore = (ap["risk_score"] as? Int) ?? 0
                let sub = NSMenu()
                let approveItem = NSMenuItem(title: "Approve Session", action: #selector(approveReq(_:)), keyEquivalent: "")
                approveItem.target = self
                approveItem.representedObject = reqId
                sub.addItem(approveItem)
                let denyItem = NSMenuItem(title: "Deny", action: #selector(denyReq(_:)), keyEquivalent: "")
                denyItem.target = self
                denyItem.representedObject = reqId
                sub.addItem(denyItem)
                let riskBadge = riskLevel.isEmpty ? "" : " • risk=\(riskLevel)(\(riskScore))"
                let row = NSMenuItem(title: "\(caller) [\(mode)]\(riskBadge)", action: nil, keyEquivalent: "")
                row.submenu = sub
                menu.addItem(row)
            }
        }

        menu.addItem(NSMenuItem.separator())
        if endpoint.hasPrefix("http://") || endpoint.hasPrefix("https://") {
            let uiItem = NSMenuItem(title: "Open Control Plane UI", action: #selector(openUI), keyEquivalent: "u")
            uiItem.target = self
            menu.addItem(uiItem)
        }
        let revokeItem = NSMenuItem(title: "Revoke All Leases (\(leases.count))", action: #selector(revokeAll), keyEquivalent: "r")
        revokeItem.target = self
        menu.addItem(revokeItem)
        let lockItem = NSMenuItem(title: "Kill Switch (Lock Now)", action: #selector(lockNow), keyEquivalent: "l")
        lockItem.target = self
        menu.addItem(lockItem)
        menu.addItem(NSMenuItem.separator())
        let quitItem = NSMenuItem(title: "Quit Menu Bar", action: #selector(quitTray), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
    }

    @objc func approveReq(_ sender: NSMenuItem) {
        if let reqId = sender.representedObject as? String {
            let enc = urlEncodePathSegment(reqId)
            _ = daemonRequest(method: "POST", path: "/api/v1/approvals/\(enc)/approve", body: "{\"session\":true}")
            refresh()
        }
    }

    @objc func denyReq(_ sender: NSMenuItem) {
        if let reqId = sender.representedObject as? String {
            let enc = urlEncodePathSegment(reqId)
            _ = daemonRequest(method: "POST", path: "/api/v1/approvals/\(enc)/deny")
            refresh()
        }
    }

    @objc func revokeAll() {
        _ = daemonRequest(method: "POST", path: "/api/v1/leases/revoke", body: "{\"all\":true}")
        refresh()
    }

    @objc func lockNow() {
        _ = daemonRequest(method: "POST", path: "/api/v1/lock")
        refresh()
    }

    @objc func openUI() {
        let base = endpoint.hasSuffix("/") ? String(endpoint.dropLast()) : endpoint
        if let url = URL(string: "\(base)/ui") {
            NSWorkspace.shared.open(url)
        }
    }

    @objc func quitTray() {
        NSApplication.shared.terminate(nil)
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = TrayDelegate()
app.delegate = delegate
app.run()
"#;

        let mut cmd = Command::new("/usr/bin/swift");
        for (k, _) in std::env::vars() {
            if k.starts_with("OP1_") {
                cmd.env_remove(&k);
            }
        }
        cmd.arg("-")
            .env("OP1_TRAY_ENDPOINT", endpoint)
            .env("OP1_TRAY_POLL", poll_secs.max(1).to_string());
        if let Some(tok) = token {
            cmd.env("OP1_TRAY_TOKEN", tok);
        }
        use std::io::Write;
        cmd.stdin(std::process::Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| OpError::Protocol(format!("failed to spawn swift menu bar app: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(swift_src.as_bytes())?;
        }
        let status = child.wait()?;
        if !status.success() {
            return Err(OpError::Protocol(format!(
                "tray process exited with status {status}"
            )));
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (endpoint, token, poll_secs);
        Err(OpError::Protocol(
            "native menu bar tray is macOS-only; use the built-in Control Plane Web UI at http://127.0.0.1:8787/ui".into(),
        ))
    }
}
