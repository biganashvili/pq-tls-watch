import AppKit
import SwiftUI

/// Loads the live server details shown in the Info sheet.
final class DetailsLoader: ObservableObject {
    @Published var details: [String: String]?
    @Published var copied = false

    func load(_ host: String, full: Bool) {
        Task { @MainActor in
            details = await Checker.details(host, full: full)
        }
    }
}

struct InfoSheet: View {
    let host: String
    @EnvironmentObject var store: Store
    @StateObject private var loader = DetailsLoader()

    private var result: CheckResult? { store.results[host] }
    private var analysis: Analysis { Analysis.make(host: host, result: result, details: loader.details) }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    header
                    Text(analysis.summary).font(.body).fixedSize(horizontal: false, vertical: true)
                    if loader.details == nil {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text("Looking up the server, certificate and accepted ciphers…").foregroundStyle(.secondary)
                        }
                    }
                    findings
                    fixes
                    if let note = analysis.footnote {
                        Text(note).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(24)
                .textSelection(.enabled)
            }
            Divider()
            HStack {
                Button(loader.copied ? "Copied" : "Copy report") { copy() }
                Spacer()
                Button("Close") { store.infoHost = nil }.keyboardShortcut(.cancelAction)
                    .buttonStyle(.borderedProminent)
            }
            .padding(16)
        }
        .frame(width: 680, height: 640)
        .onAppear {
            let v = result?.verdict ?? ""
            loader.load(host, full: !(v.isEmpty || v == "NO-DNS" || v == "UNREACHABLE" || v == "ERROR"))
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Text(host).font(.system(.title2, design: .monospaced).weight(.semibold))
                let v = result?.verdict ?? "NOT CHECKED"
                Text(v).font(.system(size: 11, weight: .bold)).foregroundStyle(Tone.verdict(v).color)
                    .padding(.horizontal, 8).padding(.vertical, 3)
                    .background(Capsule().fill(Tone.verdict(v).color.opacity(0.15)))
            }
            if let served = analysis.servedBy {
                Text("Served by \(served)").foregroundStyle(.secondary)
            }
            if let r = result {
                Text("Checked \(r.checkedAt.formatted(.relative(presentation: .named)))").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var findings: some View {
        if !analysis.findings.isEmpty {
            VStack(alignment: .leading, spacing: 12) {
                Text("Findings").font(.headline)
                ForEach(analysis.findings) { f in
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        icon(f.level).frame(width: 18)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(f.title).fontWeight(.semibold)
                            Text(f.detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var fixes: some View {
        if !analysis.fixes.isEmpty {
            VStack(alignment: .leading, spacing: 12) {
                Text(analysis.findings.contains { $0.level == .bad } ? "How to fix" : "Suggested improvements").font(.headline)
                ForEach(Array(analysis.fixes.enumerated()), id: \.element.id) { i, f in
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text("\(i + 1).").font(.body.monospacedDigit()).foregroundStyle(.secondary).frame(width: 18, alignment: .trailing)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(f.title).fontWeight(.semibold)
                            Text(f.detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            if let code = f.code {
                                Text(code).font(.system(.callout, design: .monospaced))
                                    .padding(8)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(RoundedRectangle(cornerRadius: 6).fill(.quaternary))
                            }
                        }
                    }
                }
            }
        }
    }

    private func icon(_ level: Analysis.Level) -> some View {
        switch level {
        case .ok: return Image(systemName: "checkmark.circle.fill").foregroundStyle(Color.green)
        case .info: return Image(systemName: "info.circle.fill").foregroundStyle(Color.blue)
        case .warn: return Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color.orange)
        case .bad: return Image(systemName: "xmark.octagon.fill").foregroundStyle(Color.red)
        }
    }

    private func copy() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(analysis.plainText(host: host, verdict: result?.verdict ?? "NOT CHECKED"), forType: .string)
        loader.copied = true
    }
}
