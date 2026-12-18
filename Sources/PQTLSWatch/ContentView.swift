import SwiftUI

enum Tone {
    case good, warn, bad, none

    var color: Color {
        switch self {
        case .good: return .green
        case .warn: return .orange
        case .bad: return .red
        case .none: return .secondary
        }
    }

    static func verdict(_ v: String) -> Tone {
        switch v {
        case "FULL-PQ", "PQ-KEX-READY": return .good
        case "PARTIAL": return .warn
        case "NOT-PQ", "UNREACHABLE", "ERROR": return .bad
        default: return .none
        }
    }

    static func cell(_ key: String, _ v: String) -> Tone {
        if v.isEmpty || v == "-" { return .none }
        switch key {
        case "versions": return (v.contains("1.0") || v.contains("1.1") || !v.contains("1.3")) ? .bad : .good
        case "pqkex": return v.hasPrefix("none") ? .bad : v.contains("default=") ? .warn : .good
        case "t12": return v == "OK" ? .good : v == "CBC" ? .warn : .bad
        case "pqCert", "hsts": return v == "YES" ? .good : .warn
        case "days": guard let n = Int(v) else { return .none }; return n < 14 ? .bad : n < 30 ? .warn : .good
        case "chain": return v == "OK" ? .good : .bad
        case "certKey": return v.range(of: "ML-?DSA|SLH", options: .regularExpression) != nil ? .good : .none
        case "certSig": return .none
        default: return v == "YES" || v == "OK" ? .good : v == "NO" || v == "FAIL" ? .bad : .none
        }
    }
}

private struct Column {
    let title: String
    let key: String
    let width: CGFloat
}

private let columns: [Column] = [
    Column(title: "TLS versions", key: "versions", width: 70),
    Column(title: "PQ key exchange (*=default)", key: "pqkex", width: 150),
    Column(title: "AES-256", key: "aes256", width: 60),
    Column(title: "TLS 1.2 ciphers", key: "t12", width: 70),
    Column(title: "Cert key", key: "certKey", width: 80),
    Column(title: "Cert signature", key: "certSig", width: 130),
    Column(title: "PQ cert", key: "pqCert", width: 55),
    Column(title: "Days left", key: "days", width: 50),
    Column(title: "Chain", key: "chain", width: 50),
    Column(title: "HSTS", key: "hsts", width: 50),
]

/// Unsaved edits to the domain list. A class, since @State needs the full Xcode toolchain on this SDK.
final class DomainEditor: ObservableObject {
    @Published var text = ""
    @Published var message = ""
}

struct ContentView: View {
    @EnvironmentObject var store: Store
    @AppStorage("domainsExpanded") private var domainsExpanded = false
    @StateObject private var editor = DomainEditor()

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                header
                if let m = store.message { banner(m) }
                counts
                domainsPanel
                matrix
                findings
            }
            .padding(20)
        }
        .frame(minWidth: 1240, minHeight: 600)
        .sheet(isPresented: Binding(get: { store.infoHost != nil }, set: { if !$0 { store.infoHost = nil } })) {
            if let host = store.infoHost { InfoSheet(host: host).environmentObject(store) }
        }
        .onAppear { editor.text = store.domains.joined(separator: "\n") }
    }

    // MARK: header

    private var header: some View {
        HStack(alignment: .bottom) {
            VStack(alignment: .leading, spacing: 4) {
                Text("PQ TLS Watch").font(.system(size: 24, weight: .bold))
                Text("TLS and NIST post-quantum readiness (FIPS 203, SP 800-52r2, IR 8547) for your domains.")
                    .foregroundStyle(.secondary)
                Text(scheduleLine).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
            }
            Spacer()
            Button(store.running ? "Checking \(store.busy.count) left…" : "Recheck all") {
                Task { await store.runChecks(store.domains) }
            }
            .keyboardShortcut("r")
            .controlSize(.large)
            .buttonStyle(.borderedProminent)
        }
    }

    private var scheduleLine: String {
        let f = DateFormatter()
        f.dateStyle = .medium; f.timeStyle = .short
        let last = store.lastRun.map { f.string(from: $0) } ?? "never"
        let next = store.nextRun.formatted(.dateTime.weekday(.abbreviated).hour().minute())
        let ssl = store.opensslVersion.map { " · \($0) (bundled)" } ?? ""
        return "Last check: \(last) · Next automatic check: \(next)\(ssl)"
    }

    private func banner(_ text: String) -> some View {
        HStack {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
            Text(text).textSelection(.enabled)
            Spacer()
            Button("Dismiss") { store.message = nil }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 8).strokeBorder(.red.opacity(0.6)))
    }

    private var counts: some View {
        let order = ["FULL-PQ", "PQ-KEX-READY", "PARTIAL", "NOT-PQ", "UNREACHABLE", "NO-DNS", "ERROR"]
        var c: [String: Int] = [:]
        for d in store.domains { if let v = store.results[d]?.verdict { c[v, default: 0] += 1 } }
        return HStack(spacing: 8) {
            ForEach(order.filter { c[$0] != nil }, id: \.self) { v in
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text("\(c[v]!)").font(.system(size: 15, weight: .semibold).monospacedDigit()).foregroundStyle(Tone.verdict(v).color)
                    Text(v).font(.caption).foregroundStyle(.secondary)
                }
                .padding(.horizontal, 10).padding(.vertical, 5)
                .background(Capsule().fill(.quaternary))
            }
        }
    }

    // MARK: domains

    private var domainsPanel: some View {
        DisclosureGroup(isExpanded: $domainsExpanded) {
            VStack(alignment: .leading, spacing: 8) {
                Text("One hostname per line. Lines starting with # are ignored. Saved on this Mac.")
                    .font(.caption).foregroundStyle(.secondary)
                TextEditor(text: $editor.text)
                    .font(.system(.body, design: .monospaced))
                    .frame(minHeight: 160, maxHeight: 260)
                    .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.quaternary))
                    .onChange(of: editor.text) { text in
                        let (list, bad) = Store.parse(text)
                        editor.message = bad.isEmpty ? "\(list.count) domains" : "Not a hostname: " + bad.prefix(3).joined(separator: ", ")
                    }
                HStack {
                    Text(editor.message).font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("Discard changes") { editor.text = store.domains.joined(separator: "\n"); editor.message = "Changes discarded." }
                    Button("Save and check new") { save() }.buttonStyle(.borderedProminent)
                }
            }
            .padding(.top, 8)
        } label: {
            Text("Domains (\(store.domains.count))").font(.headline)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 8).strokeBorder(.quaternary))
    }

    private func save() {
        let (list, bad) = Store.parse(editor.text)
        guard bad.isEmpty else { editor.message = "Fix these first: " + bad.joined(separator: ", "); return }
        let added = store.setDomains(list)
        editor.text = list.joined(separator: "\n")
        editor.message = "Saved \(list.count) domains" + (added.isEmpty ? "." : ", checking \(added.count) new.")
        if !added.isEmpty { Task { await store.runChecks(added) } }
    }

    // MARK: matrix

    private var matrix: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 10, verticalSpacing: 8) {
            GridRow {
                head("Domain").frame(width: 230, alignment: .leading)
                head("NIST PQ verdict").frame(width: 110, alignment: .leading)
                ForEach(columns, id: \.key) { c in head(c.title).frame(width: c.width, alignment: .leading) }
                head("Checked").frame(width: 70, alignment: .leading)
                Text("")
            }
            Divider().gridCellUnsizedAxes(.horizontal)
            ForEach(store.domains, id: \.self) { host in
                row(host)
                Divider().gridCellUnsizedAxes(.horizontal)
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 8).strokeBorder(.quaternary))
    }

    private func head(_ t: String) -> some View {
        Text(t.uppercased()).font(.system(size: 10, weight: .semibold)).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder
    private func row(_ host: String) -> some View {
        let r = store.results[host]
        let busy = store.busy.contains(host)
        GridRow {
            Text(host).font(.system(.callout, design: .monospaced).weight(.medium)).frame(width: 230, alignment: .leading).textSelection(.enabled)
            Group {
                if busy {
                    HStack(spacing: 6) { ProgressView().controlSize(.small); Text("checking").foregroundStyle(.secondary) }
                } else {
                    let v = r?.verdict ?? "NOT CHECKED"
                    Text(v).font(.system(size: 10, weight: .bold)).foregroundStyle(Tone.verdict(v).color)
                        .padding(.horizontal, 7).padding(.vertical, 3)
                        .background(Capsule().fill(Tone.verdict(v).color.opacity(0.15)))
                        .lineLimit(1)
                }
            }
            .frame(width: 110, alignment: .leading)
            ForEach(columns, id: \.key) { c in
                let v = r?[c.key] ?? ""
                Text(v.isEmpty ? "—" : v)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(Tone.cell(c.key, v).color)
                    .frame(width: c.width, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text(r.map { $0.checkedAt.formatted(.relative(presentation: .numeric)) } ?? "—")
                .font(.caption).foregroundStyle(.secondary).frame(width: 70, alignment: .leading)
                .help(r.map { $0.checkedAt.formatted() } ?? "")
            HStack(spacing: 10) {
                Button { Task { await store.runChecks([host]) } } label: { Image(systemName: "arrow.clockwise") }
                    .disabled(busy)
                    .help("Recheck \(host)")
                Button { store.infoHost = host } label: { Image(systemName: "info.circle") }
                    .help("Explain the result for \(host)")
            }
            .buttonStyle(.borderless)
        }
        .opacity(busy ? 0.6 : 1)
    }

    // MARK: findings

    private var findings: some View {
        var groups: [String: [String]] = [:]
        var order: [String] = []
        for d in store.domains {
            for n in store.results[d]?.notes ?? [] {
                if groups[n] == nil { order.append(n) }
                groups[n, default: []].append(d)
            }
        }
        order.sort { groups[$0]!.count > groups[$1]!.count }
        return VStack(alignment: .leading, spacing: 8) {
            Text("Findings").font(.headline)
            if order.isEmpty { Text("No findings.").foregroundStyle(.secondary) }
            ForEach(order, id: \.self) { note in
                VStack(alignment: .leading, spacing: 3) {
                    Text(note)
                    Text("\(groups[note]!.count) × " + groups[note]!.joined(separator: ", "))
                        .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 8).strokeBorder(.quaternary))
                .textSelection(.enabled)
            }
            Text("PQ-KEX-READY: TLS 1.3 with ML-KEM hybrid key exchange, no TLS 1.0/1.1, forward secrecy only; certificate still RSA/ECDSA (IR 8547 deprecates after 2030). PARTIAL: ML-KEM offered but legacy protocols or non-PFS ciphers remain. NOT-PQ: no post-quantum key exchange. UNREACHABLE / NO-DNS: not assessed.")
                .font(.caption).foregroundStyle(.secondary).padding(.top, 4)
        }
    }
}
