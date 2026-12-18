import Foundation
import ServiceManagement
import UserNotifications

/// App state: the domain list, the latest results and the daily schedule. Saved to
/// ~/Library/Application Support/PQ TLS Watch/.
@MainActor
final class Store: ObservableObject {
    static let checkHour = 8
    static let concurrency = 6

    @Published var domains: [String] = []
    @Published var results: [String: CheckResult] = [:]
    @Published var busy: Set<String> = []
    @Published var lastRun: Date?
    @Published var nextRun: Date = Store.nextCheck(after: Date())
    @Published var opensslVersion: String?
    @Published var launchAtLogin = SMAppService.mainApp.status == .enabled
    @Published var message: String?
    /// The domain whose Info sheet is open.
    @Published var infoHost: String?

    var running: Bool { !busy.isEmpty }

    private struct Saved: Codable {
        var domains: [String]
        var results: [String: CheckResult]
        var lastRun: Date?
    }

    private let dir: URL = {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("PQ TLS Watch", isDirectory: true)
    }()
    private var stateFile: URL { dir.appendingPathComponent("state.json") }
    private var timer: Timer?

    init() {
        load()
        opensslVersion = Checker.opensslVersion()
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        // A minute tick survives sleep: if the Mac wakes after 08:00, the missed check runs on wake.
        timer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.tick() }
        }
        Task { await runChecks(domains) } // recheck every time the app opens
    }

    static func nextCheck(after date: Date) -> Date {
        let cal = Calendar.current
        let today = cal.date(bySettingHour: checkHour, minute: 0, second: 0, of: date)!
        return today > date ? today : cal.date(byAdding: .day, value: 1, to: today)!
    }

    private func tick() {
        objectWillChange.send() // refreshes "checked x min ago"
        if Date() >= nextRun {
            nextRun = Store.nextCheck(after: Date())
            Task { await runChecks(domains) }
        }
    }

    // MARK: domains

    static func parse(_ text: String) -> (list: [String], bad: [String]) {
        var list: [String] = [], bad: [String] = []
        let uncommented = text.lowercased().components(separatedBy: .newlines)
            .map { $0.components(separatedBy: "#")[0] }
            .joined(separator: "\n")
        for raw in uncommented.components(separatedBy: CharacterSet(charactersIn: " \t\n\r,;")) {
            let t = raw.trimmingCharacters(in: .whitespaces)
            if t.isEmpty { continue }
            var h = t.replacingOccurrences(of: "^[a-z]+://", with: "", options: .regularExpression)
            h = h.replacingOccurrences(of: "[/?#:].*$", with: "", options: .regularExpression)
            if h.hasSuffix(".") { h.removeLast() }
            if !Checker.isHostname(h) { bad.append(t); continue }
            if !list.contains(h) { list.append(h) }
        }
        return (list, bad)
    }

    /// Saves a new list; returns the hostnames that were added so they can be checked.
    func setDomains(_ list: [String]) -> [String] {
        let added = list.filter { !domains.contains($0) }
        domains = list
        results = results.filter { list.contains($0.key) }
        save()
        return added
    }

    // MARK: checks

    func runChecks(_ hosts: [String]) async {
        let hosts = hosts.filter { !busy.contains($0) }
        guard !hosts.isEmpty else { return }
        guard opensslVersion != nil else {
            message = "The bundled OpenSSL couldn't start, so checks can't run. Rebuild the app on this Mac with ./build.sh."
            return
        }
        let full = hosts.count > 1
        busy.formUnion(hosts)
        var changes: [String] = []
        await withTaskGroup(of: CheckResult.self) { group in
            var queue = hosts.makeIterator()
            for _ in 0..<min(Store.concurrency, hosts.count) {
                if let h = queue.next() { group.addTask { await Checker.check(h) } }
            }
            while let r = await group.next() {
                let host = r["host"]
                if let before = results[host]?.verdict, before != r.verdict { changes.append("\(host): \(before) → \(r.verdict)") }
                results[host] = r
                busy.remove(host)
                if let h = queue.next() { group.addTask { await Checker.check(h) } }
            }
        }
        if full { lastRun = Date() }
        save()
        if !changes.isEmpty { notify("Verdict changed: " + changes.joined(separator: "; ")) }
    }

    private func notify(_ body: String) {
        let content = UNMutableNotificationContent()
        content.title = "PQ TLS Watch"
        content.body = String(body.prefix(300))
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }

    func setLaunchAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
            message = nil
        } catch {
            message = "Couldn't change Open at Login: \(error.localizedDescription). Move the app to Applications and try again."
        }
        launchAtLogin = SMAppService.mainApp.status == .enabled
    }

    // MARK: persistence

    private func load() {
        if let data = try? Data(contentsOf: stateFile), let s = try? JSONDecoder().decode(Saved.self, from: data) {
            domains = s.domains
            results = s.results
            lastRun = s.lastRun
            return
        }
        let defaults = Bundle.main.url(forResource: "default-domains", withExtension: "txt")
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
        domains = Store.parse(defaults).list
    }

    private func save() {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(Saved(domains: domains, results: results, lastRun: lastRun)) {
            try? data.write(to: stateFile, options: .atomic)
        }
        // Plain list, usable with the CLI: Resources/tls-pq-check.sh -f ".../domains.txt"
        try? (domains.joined(separator: "\n") + "\n").write(to: dir.appendingPathComponent("domains.txt"), atomically: true, encoding: .utf8)
    }
}
