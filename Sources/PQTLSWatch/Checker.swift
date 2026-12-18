import Foundation

/// One row of the matrix, as printed by `tls-pq-check.sh --worker <host>`.
struct CheckResult: Codable, Equatable {
    static let fields = ["host", "dns", "handshake", "versions", "pqkex", "aes256", "t12", "certKey",
                         "certSig", "pqCert", "days", "chain", "hsts", "verdict", "notes"]

    var values: [String: String]
    var checkedAt: Date

    subscript(_ key: String) -> String { values[key] ?? "" }
    var verdict: String { self["verdict"] }
    var notes: [String] {
        self["notes"].components(separatedBy: ";").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    init(line: String, checkedAt: Date = Date()) {
        let parts = line.components(separatedBy: "|")
        var v: [String: String] = [:]
        for (i, k) in Self.fields.enumerated() { v[k] = i < parts.count ? parts[i] : "" }
        self.values = v
        self.checkedAt = checkedAt
    }

    init(host: String, verdict: String, notes: String) {
        self.values = ["host": host, "verdict": verdict, "notes": notes]
        self.checkedAt = Date()
    }
}

/// Runs the bundled checker script with the bundled OpenSSL.
enum Checker {
    private static let resources = Bundle.main.resourceURL ?? URL(fileURLWithPath: ".")
    static let script = resources.appendingPathComponent("tls-pq-check.sh")
    static let openssl = resources.appendingPathComponent("openssl/bin/openssl")
    static let caFile = resources.appendingPathComponent("openssl/cert.pem")
    private static let hostPattern = try! NSRegularExpression(
        pattern: "^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

    static func isHostname(_ s: String) -> Bool {
        hostPattern.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil
    }

    private static var environment: [String: String] {
        [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": NSHomeDirectory(),
            "OPENSSL": openssl.path,
            "SSL_CERT_FILE": caFile.path,
            "PORT": "443",
            "TIMEOUT_SECS": "8",
            // Without it each probe has no time limit; the 240 s per-host deadline in run() still applies.
            "TO": FileManager.default.isExecutableFile(atPath: "/usr/bin/timeout") ? "/usr/bin/timeout 8" : "",
        ]
    }

    static func opensslVersion() -> String? {
        guard let out = run(openssl.path, ["version"], deadline: 10) else { return nil }
        return out.split(separator: " ").prefix(2).joined(separator: " ")
    }

    static func check(_ host: String) async -> CheckResult {
        guard isHostname(host) else { return CheckResult(host: host, verdict: "ERROR", notes: "not a hostname") }
        return await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let out = run("/bin/bash", [script.path, "--worker", host], deadline: 240) ?? ""
                if let line = out.split(separator: "\n").first(where: { $0.hasPrefix(host + "|") }) {
                    cont.resume(returning: CheckResult(line: String(line)))
                } else {
                    cont.resume(returning: CheckResult(host: host, verdict: "ERROR", notes: "check failed: checker produced no output"))
                }
            }
        }
    }

    /// Runs a program synchronously and returns its stdout, killing it after `deadline` seconds.
    private static func run(_ path: String, _ args: [String], deadline: TimeInterval) -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        p.environment = environment
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        let killer = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + deadline, execute: killer)
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        killer.cancel()
        return String(data: data, encoding: .utf8)
    }
}
