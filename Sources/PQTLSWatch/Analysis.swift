import Foundation

/// A plain-language explanation of one domain's result, with fixes for the server that serves it.
struct Analysis {
    enum Level { case ok, info, warn, bad }

    struct Finding: Identifiable {
        let id = UUID()
        let level: Level
        let title: String
        let detail: String
    }

    struct Fix: Identifiable {
        let id = UUID()
        let title: String
        let detail: String
        var code: String? = nil
    }

    enum Provider {
        case cloudflare, nginx, apache, awsELB, other

        var name: String {
            switch self {
            case .cloudflare: return "Cloudflare"
            case .nginx: return "nginx"
            case .apache: return "Apache"
            case .awsELB: return "AWS load balancer"
            case .other: return "your server"
            }
        }
    }

    let summary: String
    let servedBy: String?
    let findings: [Finding]
    let fixes: [Fix]
    let footnote: String?

    // MARK: building

    static func make(host: String, result r: CheckResult?, details d: [String: String]?) -> Analysis {
        let d = d ?? [:]
        let server = d["server"] ?? ""
        let provider: Provider = {
            let s = server.lowercased()
            if d["cloudflare"] == "1" || s == "cloudflare" { return .cloudflare }
            if s.hasPrefix("nginx") { return .nginx }
            if s.contains("apache") { return .apache }
            if s.hasPrefix("awselb") { return .awsELB }
            return .other
        }()
        let servedBy: String? = {
            var parts: [String] = []
            if provider == .cloudflare { parts.append("Cloudflare") } else if !server.isEmpty { parts.append(server) }
            if let ips = d["ips"], !ips.isEmpty { parts.append(ips.replacingOccurrences(of: ",", with: ", ")) }
            return parts.isEmpty ? nil : parts.joined(separator: " · ")
        }()

        guard let r = r else {
            return Analysis(summary: "This domain hasn't been checked yet. Click Recheck to run the first check.",
                            servedBy: servedBy, findings: [], fixes: [], footnote: nil)
        }

        switch r.verdict {
        case "NO-DNS":
            return Analysis(summary: "The name doesn't resolve in DNS, so there is no server to check.",
                            servedBy: nil,
                            findings: [Finding(level: .bad, title: "No DNS record", detail: "Neither an A nor an AAAA record was found for \(host).")],
                            fixes: [Fix(title: "Create the DNS record or remove the domain",
                                        detail: "If the service was retired, remove the domain from the list. Otherwise add the missing record and recheck.")],
                            footnote: nil)
        case "UNREACHABLE":
            return unreachable(host: host, result: r, provider: provider, servedBy: servedBy)
        case "ERROR":
            return Analysis(summary: "The check itself failed, so there is no result for this domain.",
                            servedBy: servedBy,
                            findings: [Finding(level: .bad, title: "Check failed", detail: r.notes.joined(separator: "; "))],
                            fixes: [Fix(title: "Recheck", detail: "Try again with Recheck. If it keeps failing, the host may be timing out.")],
                            footnote: nil)
        default:
            break
        }

        var findings: [Finding] = []
        var fixes: [Fix] = []
        var problems: [String] = []

        // Protocol versions
        let versions = r["versions"]
        let legacy = [("1.0", d["legacy_tls1"]), ("1.1", d["legacy_tls1_1"])]
        if versions.contains("1.0") || versions.contains("1.1") {
            let enabled = legacy.filter { versions.contains($0.0) }
                .map { v, c in "TLS \(v)" + (c.map { " (negotiates \($0))" } ?? "") }
            findings.append(Finding(level: .bad, title: "Legacy TLS is enabled",
                                    detail: enabled.joined(separator: " and ") + " are accepted. SP 800-52r2 prohibits TLS 1.0 and 1.1, and a client pushed down to them loses the post-quantum key exchange."))
            fixes.append(fixLegacy(provider))
            problems.append("TLS 1.0/1.1 enabled")
        } else if !versions.contains("1.3") {
            findings.append(Finding(level: .bad, title: "TLS 1.3 is not supported",
                                    detail: "Only \(versions) is accepted. SP 800-52r2 requires TLS 1.3 support, and ML-KEM key exchange needs TLS 1.3."))
            fixes.append(fixTLS13(provider))
            problems.append("no TLS 1.3")
        } else {
            findings.append(Finding(level: .ok, title: "Modern protocol versions only",
                                    detail: "Accepts TLS \(versions.replacingOccurrences(of: ",", with: " and ")); TLS 1.0 and 1.1 are off."))
        }

        // Post-quantum key exchange
        let pq = r["pqkex"]
        if pq.hasPrefix("none") {
            let def = pq.components(separatedBy: "default=").last?.dropLast() ?? ""
            findings.append(Finding(level: .bad, title: "No post-quantum key exchange",
                                    detail: "None of the ML-KEM hybrid groups (FIPS 203) is accepted; the server uses \(def). Traffic recorded today could be decrypted once a large quantum computer exists."))
            fixes.append(fixPQ(provider, notDefault: false))
            problems.append("no ML-KEM key exchange")
        } else {
            let groups = pq.components(separatedBy: " (").first ?? pq
            let list = groups.replacingOccurrences(of: "*", with: "").components(separatedBy: ",")
            let missing = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"].filter { !list.contains($0) }
            let extra = missing.isEmpty ? "" : " Not offered: \(missing.joined(separator: ", ")) (optional)."
            if pq.contains("default=") {
                let def = pq.components(separatedBy: "default=").last?.dropLast() ?? ""
                findings.append(Finding(level: .warn, title: "ML-KEM supported but not preferred",
                                        detail: "Accepts \(list.joined(separator: ", ")), but picks \(def) when a client offers both, so most connections stay classical.\(extra)"))
                fixes.append(fixPQ(provider, notDefault: true))
                problems.append("ML-KEM not preferred")
            } else {
                let def = list.first { groups.contains($0 + "*") } ?? list[0]
                findings.append(Finding(level: .ok, title: "Post-quantum key exchange is the default",
                                        detail: "\(def) (ML-KEM hybrid, FIPS 203 / SP 800-227) is negotiated by default, so recorded traffic is protected against later decryption by a quantum computer.\(extra)"))
            }
        }

        // TLS 1.2 ciphers
        let weak = (d["weak12"] ?? "").split(separator: ",").map(String.init)
        let staticRSA = weak.filter { !$0.hasPrefix("ECDHE") && !$0.hasPrefix("DHE") }
        let cbc = weak.filter { !$0.contains("GCM") }
        switch r["t12"] {
        case "NOPFS":
            let list = staticRSA.isEmpty ? "" : " (\(staticRSA.joined(separator: ", ")))"
            let rsaCert = r["certKey"].hasPrefix("EC") ? " The server presents a separate RSA certificate for these." : ""
            findings.append(Finding(level: .bad, title: "TLS 1.2 accepts ciphers without forward secrecy",
                                    detail: "Static-RSA key exchange is accepted\(list). SP 800-52r2 requires forward secrecy; a stolen server key would decrypt past sessions.\(rsaCert)"))
            fixes.append(fixCiphers(provider))
            problems.append("ciphers without forward secrecy")
        case "CBC":
            findings.append(Finding(level: .warn, title: "TLS 1.2 accepts CBC ciphers",
                                    detail: "Non-AEAD ciphers are accepted" + (cbc.isEmpty ? "." : " (\(cbc.joined(separator: ", "))).") + " They're allowed but weaker than AES-GCM or ChaCha20."))
            fixes.append(fixCiphers(provider))
        case "OK":
            findings.append(Finding(level: .ok, title: "TLS 1.2 ciphers are forward-secret and AEAD", detail: "Only ECDHE key exchange with AES-GCM or ChaCha20 is accepted."))
        default: break
        }
        if r["t12"] == "NOPFS", !cbc.filter({ $0.hasPrefix("ECDHE") }).isEmpty {
            findings.append(Finding(level: .warn, title: "CBC ciphers are also accepted",
                                    detail: cbc.filter { $0.hasPrefix("ECDHE") }.joined(separator: ", ") + " use CBC with SHA-1 or SHA-2 MACs; allowed, but weak."))
        }

        if r["aes256"] == "NO" {
            findings.append(Finding(level: .warn, title: "AES-256 isn't offered",
                                    detail: "TLS_AES_256_GCM_SHA384 isn't accepted. CNSA 2.0 prefers 256-bit symmetric keys as a margin against quantum search."))
            fixes.append(Fix(title: "Enable TLS_AES_256_GCM_SHA384",
                             detail: "Allow the AES-256-GCM TLS 1.3 suite in \(provider.name)'s TLS settings."))
        }

        // Certificate
        let issuer = d["issuer"].flatMap { $0.components(separatedBy: "O=").dropFirst().first?.components(separatedBy: ",").first }
        let expires = d["notAfter"].flatMap(formatExpiry).map { " It expires on \($0)" } ?? ""
        let certLine = "\(r["certKey"]) key signed with \(r["certSig"])" + (issuer.map { " by \($0)." } ?? ".") + expires
        if r["pqCert"] == "YES" {
            findings.append(Finding(level: .ok, title: "Post-quantum certificate", detail: certLine))
        } else {
            findings.append(Finding(level: .info, title: "Classical certificate",
                                    detail: certLine + ". This is expected today: public CAs don't issue ML-DSA certificates yet, and NIST IR 8547 deprecates RSA/ECDSA only after 2030."))
        }
        if r["chain"] != "OK" {
            findings.append(Finding(level: .bad, title: "Certificate chain doesn't validate", detail: "OpenSSL reports: \(r["chain"])."))
            fixes.append(Fix(title: "Fix the certificate chain",
                             detail: provider == .cloudflare
                                ? "Check SSL/TLS → Edge Certificates for an active certificate that covers this hostname."
                                : "Install the full chain (leaf plus intermediates) and make sure the certificate covers this hostname."))
            problems.append("invalid certificate chain")
        }
        if let days = Int(r["days"]) {
            if days < 14 {
                findings.append(Finding(level: .bad, title: "Certificate expires in \(days) days", detail: "Renew it now."))
                fixes.append(Fix(title: "Renew the certificate", detail: "Renew now and check that automatic renewal (ACME) is running."))
                problems.append("certificate about to expire")
            } else if days < 30 {
                findings.append(Finding(level: .warn, title: "Certificate expires in \(days) days", detail: "Check that automatic renewal is running."))
            }
        }

        // HSTS
        switch r["hsts"] {
        case "YES":
            findings.append(Finding(level: .ok, title: "HSTS is enabled", detail: d["hsts"].map { "Strict-Transport-Security: \($0)" } ?? "max-age of at least one year."))
        case "SHORT":
            findings.append(Finding(level: .warn, title: "HSTS max-age is short", detail: (d["hsts"].map { "Strict-Transport-Security: \($0). " } ?? "") + "Use at least one year (31536000)."))
            fixes.append(fixHSTS(provider))
        case "NO":
            findings.append(Finding(level: .warn, title: "No HSTS header", detail: "Browsers aren't told to always use HTTPS, so a first visit can be downgraded."))
            fixes.append(fixHSTS(provider))
        default: break
        }

        let summary: String
        switch r.verdict {
        case "FULL-PQ":
            summary = "Fully post-quantum: ML-KEM key exchange and a post-quantum certificate."
        case "PQ-KEX-READY":
            summary = "Meets NIST's post-quantum guidance for key exchange. The only gap is the classical certificate, which no domain can fix yet." + (fixes.isEmpty ? " Nothing to fix." : "")
        case "PARTIAL":
            summary = "Post-quantum key exchange works, but SP 800-52r2 isn't met yet: \(problems.joined(separator: "; "))."
        default:
            summary = "No post-quantum key exchange: " + problems.joined(separator: ", ") + "."
        }
        let footnote = provider == .cloudflare
            ? "These are Cloudflare edge settings, not your own server. Only the connection from visitors to Cloudflare was tested; the connection from Cloudflare to your origin needs post-quantum support of its own."
            : nil
        return Analysis(summary: summary, servedBy: servedBy, findings: findings, fixes: fixes, footnote: footnote)
    }

    /// "Feb  5 03:18:06 2027 GMT" -> "5 Feb 2027" in the user's locale.
    private static func formatExpiry(_ s: String) -> String? {
        let p = DateFormatter()
        p.locale = Locale(identifier: "en_US_POSIX")
        p.timeZone = TimeZone(identifier: "GMT")
        p.dateFormat = "MMM d HH:mm:ss yyyy zzz"
        let collapsed = s.split(separator: " ").joined(separator: " ")
        guard let date = p.date(from: collapsed) else { return s }
        return date.formatted(date: .long, time: .omitted)
    }

    private static func unreachable(host: String, result r: CheckResult, provider: Provider, servedBy: String?) -> Analysis {
        let reason = r.notes.first ?? "handshake failed"
        var fixes = [Fix(title: "Check whether the host is meant to be public",
                         detail: "IP allow-lists, VPN-only access or a firewall reject outside handshakes. Run the check from a network that's allowed in.")]
        if provider == .cloudflare || reason.contains("alert") {
            fixes.insert(Fix(title: "If it's behind Cloudflare, check its edge setup",
                             detail: "A handshake-failure alert from Cloudflare usually means no edge certificate covers this hostname, the hostname isn't configured in the zone, or a firewall or Access rule blocks it. Check SSL/TLS → Edge Certificates and Security → WAF."), at: 0)
        }
        return Analysis(summary: "The TLS handshake was rejected, so nothing could be assessed.",
                        servedBy: servedBy,
                        findings: [Finding(level: .bad, title: "The server rejected the TLS handshake",
                                           detail: "OpenSSL reports: \(reason). A server that rejects every handshake can't be assessed.")],
                        fixes: fixes, footnote: nil)
    }

    // MARK: fixes per provider

    private static let modernCiphers = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"

    private static func fixLegacy(_ p: Provider) -> Fix {
        switch p {
        case .cloudflare: return Fix(title: "Set Minimum TLS Version to 1.2", detail: "Cloudflare dashboard → SSL/TLS → Edge Certificates → Minimum TLS Version → TLS 1.2.")
        case .nginx: return Fix(title: "Disable TLS 1.0 and 1.1", detail: "In the server block:", code: "ssl_protocols TLSv1.2 TLSv1.3;")
        case .apache: return Fix(title: "Disable TLS 1.0 and 1.1", detail: "In the virtual host:", code: "SSLProtocol -all +TLSv1.2 +TLSv1.3")
        case .awsELB: return Fix(title: "Use a TLS 1.2+ security policy", detail: "On the HTTPS listener, choose a policy with “TLS13-1-2” in its name.")
        case .other: return Fix(title: "Disable TLS 1.0 and 1.1", detail: "Allow only TLS 1.2 and 1.3 in the server or load balancer configuration.")
        }
    }

    private static func fixTLS13(_ p: Provider) -> Fix {
        switch p {
        case .cloudflare: return Fix(title: "Turn on TLS 1.3", detail: "Cloudflare dashboard → SSL/TLS → Edge Certificates → TLS 1.3 → On.")
        case .nginx: return Fix(title: "Enable TLS 1.3", detail: "Use OpenSSL 1.1.1 or newer (3.5+ for ML-KEM) and set:", code: "ssl_protocols TLSv1.2 TLSv1.3;")
        case .apache: return Fix(title: "Enable TLS 1.3", detail: "Use OpenSSL 1.1.1 or newer (3.5+ for ML-KEM) and set:", code: "SSLProtocol -all +TLSv1.2 +TLSv1.3")
        case .awsELB: return Fix(title: "Use a TLS 1.3 security policy", detail: "On the HTTPS listener, choose a policy with “TLS13” in its name.")
        case .other: return Fix(title: "Enable TLS 1.3", detail: "Upgrade the TLS library or server so it supports TLS 1.3.")
        }
    }

    private static func fixPQ(_ p: Provider, notDefault: Bool) -> Fix {
        let title = notDefault ? "Prefer ML-KEM over classical groups" : "Enable ML-KEM hybrid key exchange"
        switch p {
        case .cloudflare: return Fix(title: title, detail: "Cloudflare offers X25519MLKEM768 at the edge by default. Check that the hostname is proxied (orange cloud) and not using a custom TLS setup that removes it.")
        case .nginx: return Fix(title: title, detail: "Build nginx against OpenSSL 3.5 or newer and list the hybrid group first:", code: "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;")
        case .apache: return Fix(title: title, detail: "Use OpenSSL 3.5 or newer and list the hybrid group first:", code: "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1")
        case .awsELB: return Fix(title: title, detail: "On the HTTPS listener, choose a post-quantum security policy (one with “PQ” in its name).")
        case .other: return Fix(title: title, detail: "Use a TLS library with ML-KEM (OpenSSL 3.5+, BoringSSL, Go 1.24+) and put X25519MLKEM768 first in the key-exchange group list.")
        }
    }

    private static func fixCiphers(_ p: Provider) -> Fix {
        switch p {
        case .cloudflare: return Fix(title: "Restrict TLS 1.2 cipher suites", detail: "Cloudflare dashboard → SSL/TLS → Edge Certificates → Cipher suites → Modern, or a custom list with only ECDHE plus AES-GCM or ChaCha20. Depending on your plan, custom cipher suites may need Advanced Certificate Manager.")
        case .nginx: return Fix(title: "Allow only forward-secret AEAD ciphers", detail: "In the server block:", code: "ssl_ciphers \(modernCiphers);")
        case .apache: return Fix(title: "Allow only forward-secret AEAD ciphers", detail: "In the virtual host:", code: "SSLCipherSuite \(modernCiphers)")
        case .awsELB: return Fix(title: "Use a stricter security policy", detail: "Choose a policy without RSA key exchange or CBC ciphers, such as a “TLS13-1-2-Res” policy.")
        case .other: return Fix(title: "Allow only forward-secret AEAD ciphers", detail: "Limit TLS 1.2 to ECDHE key exchange with AES-GCM or ChaCha20:", code: modernCiphers)
        }
    }

    private static func fixHSTS(_ p: Provider) -> Fix {
        switch p {
        case .cloudflare: return Fix(title: "Enable HSTS", detail: "Cloudflare dashboard → SSL/TLS → Edge Certificates → HTTP Strict Transport Security → enable, with Max Age of 12 months.")
        case .nginx: return Fix(title: "Enable HSTS", detail: "In the server block:", code: "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;")
        case .apache: return Fix(title: "Enable HSTS", detail: "In the virtual host (needs mod_headers):", code: "Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"")
        case .awsELB, .other: return Fix(title: "Enable HSTS", detail: "Send this header on every HTTPS response from the application or proxy:", code: "Strict-Transport-Security: max-age=31536000; includeSubDomains")
        }
    }

    // MARK: text export

    func plainText(host: String, verdict: String) -> String {
        var lines = ["\(host): \(verdict)", summary]
        if let s = servedBy { lines.append("Served by: \(s)") }
        lines.append("")
        let mark: [Level: String] = [.ok: "✅", .info: "ℹ️", .warn: "⚠️", .bad: "❌"]
        for f in findings { lines.append("\(mark[f.level]!) \(f.title): \(f.detail)") }
        if !fixes.isEmpty {
            lines.append("")
            lines.append("How to fix:")
            for (i, f) in fixes.enumerated() {
                lines.append("\(i + 1). \(f.title): \(f.detail)")
                if let c = f.code { lines.append("   \(c)") }
            }
        }
        if let n = footnote { lines.append(""); lines.append(n) }
        return lines.joined(separator: "\n")
    }
}
