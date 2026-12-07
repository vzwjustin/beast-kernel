import AppKit
import Combine
import Foundation

// Process calls for the native Mac app.
// Compiled with swiftc -parse-as-library, so this model is ObservableObject
// rather than the Observation macro, which command-line swiftc does not load reliably.
// The app never opens credential files. Connect and Run only spawn beast.

struct CatalogItem: Identifiable, Hashable {
    let id: String
    let name: String
}

struct SubscriptionRow: Identifiable {
    let id: String
    let name: String
    let installedLabel: String
    let signedInLabel: String?
    let detail: String
    let connectEnabled: Bool
}

struct LocatedBinary {
    var path: String?
    var origin: String
    var checked: [String]
}

@MainActor
final class MissionModel: ObservableObject {
    static let catalog: [CatalogItem] = [
        CatalogItem(id: "claude", name: "Claude"),
        CatalogItem(id: "codex", name: "Codex"),
        CatalogItem(id: "cursor", name: "Cursor"),
        CatalogItem(id: "gemini", name: "Gemini"),
    ]
    static let mockProviderID = "mock"
    static let subscriptionsUnavailableStatus = "subscriptions command unavailable"
    static let workspaceDefaultsKey = "engineering.beast.macos.workspace"

    @Published var workspacePath: String
    @Published var located: LocatedBinary
    @Published var subscriptionStatus = "Subscriptions have not been read yet."
    @Published var subscriptionsUnavailable = false
    @Published var subscriptionOutput = ""
    @Published var sidebarSelection: String?
    @Published var taskText = ""
    @Published var selectedProvider = MissionModel.mockProviderID
    @Published var runOutput = "No run yet. The JSON from beast run --json will show here."
    @Published var connectOutput = "No connect yet. stdout and stderr from beast connect will show here."
    @Published var activity: String?

    var beastPath: String? { located.path }

    @Published private var records: [SubscriptionRecord] = []

    private var started = false
    private var generation = 0
    private var acceptLive = false
    private let processHandle = ProcessHandle()

    init() {
        workspacePath = Self.loadWorkspace()
        located = BeastBinaryLocator.locate()
    }

    func start() {
        guard !started else { return }
        started = true
        guard beastPath != nil else { return }
        loadSubscriptions()
    }

    func checkAgain() {
        located = BeastBinaryLocator.locate()
        guard beastPath != nil else {
            records = []
            subscriptionsUnavailable = false
            subscriptionStatus = "beast is still not on this Mac."
            subscriptionOutput = ""
            return
        }
        loadSubscriptions()
    }

    func openWorkspacePanel() {
        let panel = NSOpenPanel()
        panel.title = "Open Workspace"
        panel.prompt = "Open"
        panel.message = "Choose the project directory. BEAST passes it as --workspace and does not read subscription tokens from it."
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true
        var isDirectory = ObjCBool(false)
        if FileManager.default.fileExists(atPath: workspacePath, isDirectory: &isDirectory), isDirectory.boolValue {
            panel.directoryURL = URL(fileURLWithPath: workspacePath, isDirectory: true)
        }
        panel.begin { [weak self] response in
            guard response == .OK, let url = panel.url else { return }
            let path = url.standardizedFileURL.path
            Task { @MainActor in
                self?.setWorkspace(path)
            }
        }
    }

    func setWorkspace(_ path: String) {
        let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
        workspacePath = standardized
        UserDefaults.standard.set(standardized, forKey: Self.workspaceDefaultsKey)
        guard beastPath != nil else {
            subscriptionStatus = "Workspace saved. Subscriptions wait until the beast binary is available."
            return
        }
        loadSubscriptions()
    }

    func loadSubscriptions() {
        guard let binary = beastPath else { return }
        let token = begin("Reading subscriptions…")
        let workspace = workspacePath
        records = []
        subscriptionsUnavailable = false
        subscriptionOutput = ""
        subscriptionStatus = "Reading subscriptions…"
        Task {
            let output = await BeastProcessRunner.run(
                binary: binary,
                arguments: ["--workspace", workspace, "subscriptions", "--json"],
                workingDirectory: workspace,
                pathPrefixes: Self.pathPrefixes(for: binary),
                handle: self.processHandle
            ) { stdout, stderr in
                Task { @MainActor in
                    guard self.acceptLive, token == self.generation else { return }
                    self.subscriptionOutput = Self.formatStreams(stdout: stdout, stderr: stderr)
                }
            }
            self.finish(token) {
                self.applySubscriptions(output)
            }
        }
    }

    func connect(id: String) {
        if activity != nil { return }
        let name = Self.catalog.first(where: { $0.id == id })?.name ?? id
        guard canConnect(id: id), let binary = beastPath else {
            connectOutput = """
            Connect stays off for \(name). It runs only when beast reports the CLI installed \
            and a non-empty login_command. This app does not read credential files.
            """
            return
        }
        let cli = cliID(for: id)
        let workspace = workspacePath
        let token = begin("Running beast connect…")
        connectOutput = "Waiting for beast output…"
        Task {
            let output = await BeastProcessRunner.run(
                binary: binary,
                arguments: ["--workspace", workspace, "connect", cli],
                workingDirectory: workspace,
                pathPrefixes: Self.pathPrefixes(for: binary),
                handle: self.processHandle
            ) { stdout, stderr in
                Task { @MainActor in
                    guard self.acceptLive, token == self.generation else { return }
                    self.connectOutput = Self.liveText(stdout: stdout, stderr: stderr)
                }
            }
            self.finish(token) {
                self.connectOutput = Self.finalConnectText(output)
            }
        }
    }

    func runTask() {
        guard runBlockReason == nil, let binary = beastPath else { return }
        let task = taskText.trimmingCharacters(in: .whitespacesAndNewlines)
        let provider = cliID(for: selectedProvider)
        let workspace = workspacePath
        let token = begin("Running beast run…")
        runOutput = "Waiting for beast output…"
        Task {
            let output = await BeastProcessRunner.run(
                binary: binary,
                arguments: [
                    "--workspace", workspace,
                    "run",
                    "--task", task,
                    "--provider", provider,
                    "--json",
                ],
                workingDirectory: workspace,
                pathPrefixes: Self.pathPrefixes(for: binary),
                handle: self.processHandle
            ) { stdout, stderr in
                Task { @MainActor in
                    guard self.acceptLive, token == self.generation else { return }
                    self.runOutput = Self.liveText(stdout: stdout, stderr: stderr)
                }
            }
            self.finish(token) {
                self.runOutput = Self.finalRunText(output)
            }
        }
    }

    func cancel() {
        processHandle.terminate()
    }

    func canConnect(id: String) -> Bool {
        guard beastPath != nil, activity == nil else { return false }
        guard let record = record(forCatalogID: id) else { return false }
        return record.installed && !record.loginCommand.isEmpty
    }

    var runIsDisabled: Bool { runBlockReason != nil }

    var runBlockReason: String? {
        if beastPath == nil {
            return "Run needs the beast binary."
        }
        if activity != nil {
            return "A beast process is still running."
        }
        if taskText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Enter a task. Run sends it as --task."
        }
        if selectedProvider == Self.mockProviderID {
            return nil
        }
        guard let record = record(forCatalogID: selectedProvider) else {
            if subscriptionsUnavailable {
                return "Run stays off for \(selectedProvider) until beast reports can_run. Status: \(Self.subscriptionsUnavailableStatus)."
            }
            return "Run stays off for \(selectedProvider) until beast reports can_run."
        }
        if !record.canRun {
            return "Run is off because beast reports can_run false for \(record.name)."
        }
        return nil
    }

    var workspaceNote: String? {
        var isDirectory = ObjCBool(false)
        if FileManager.default.fileExists(atPath: workspacePath, isDirectory: &isDirectory), isDirectory.boolValue {
            return nil
        }
        return "This workspace path is not a directory on disk. beast is still started with --workspace set to it, and the error shows in the result."
    }

    var rows: [SubscriptionRow] {
        Self.catalog.map { item in
            if let record = record(for: item) {
                let signedInLabel: String?
                if let signedIn = record.signedIn {
                    signedInLabel = signedIn ? "Signed in" : "Not signed in"
                } else {
                    signedInLabel = nil
                }
                return SubscriptionRow(
                    id: item.id,
                    name: record.name.isEmpty ? item.name : record.name,
                    installedLabel: record.installed ? "Installed" : "Not installed",
                    signedInLabel: signedInLabel,
                    detail: record.detail.isEmpty ? "No detail from beast." : record.detail,
                    connectEnabled: canConnect(id: item.id)
                )
            }
            return SubscriptionRow(
                id: item.id,
                name: item.name,
                installedLabel: "Install state not reported",
                signedInLabel: nil,
                detail: "No subscription record.",
                connectEnabled: false
            )
        }
    }

    var providerNotes: String {
        if selectedProvider == Self.mockProviderID {
            return "mock is the local scripted provider. Run passes --provider mock. It is not a subscription login, and it does not read subscription tokens."
        }
        guard let record = record(forCatalogID: selectedProvider) else {
            return "No subscription record for \(selectedProvider). Run stays off until beast reports can_run. Connect stays off until beast reports the CLI installed and a non-empty login_command."
        }
        var lines = ["can_run is \(record.canRun ? "true" : "false")."]
        if record.loginCommand.isEmpty {
            lines.append("login_command is empty, so Connect stays off.")
        } else {
            let shown = record.loginCommand.map(Self.shellQuote).joined(separator: " ")
            lines.append("login_command: \(shown)")
            lines.append("Connect runs beast connect. It does not run login_command itself and it does not read credential files.")
        }
        if record.readsTokenFiles {
            lines.append("beast says the official CLI reads token files. This app does not open them.")
        } else {
            lines.append("beast says the official CLI does not read token files. This app does not either.")
        }
        if let binary = record.binary {
            lines.append("binary: \(binary)")
        }
        if let docs = record.docsURL {
            lines.append("docs_url: \(docs)")
        }
        return lines.joined(separator: "\n")
    }

    var runCommandPreview: String {
        let binary = beastPath ?? "beast"
        let task = taskText.trimmingCharacters(in: .whitespacesAndNewlines)
        let shownTask = task.isEmpty ? "<task>" : task
        return Self.shellJoin([
            binary,
            "--workspace", workspacePath,
            "run",
            "--task", shownTask,
            "--provider", cliID(for: selectedProvider),
            "--json",
        ])
    }

    var connectCommandPreview: String {
        guard let target = connectTargetID() else {
            return "Connect is for Claude, Codex, Cursor, and Gemini. mock has no login."
        }
        let binary = beastPath ?? "beast"
        return Self.shellJoin([
            binary,
            "--workspace", workspacePath,
            "connect",
            cliID(for: target),
        ])
    }

    private func connectTargetID() -> String? {
        if let sidebarSelection, Self.catalog.contains(where: { $0.id == sidebarSelection }) {
            return sidebarSelection
        }
        if Self.catalog.contains(where: { $0.id == selectedProvider }) {
            return selectedProvider
        }
        return nil
    }

    private func cliID(for catalogID: String) -> String {
        if catalogID == Self.mockProviderID { return Self.mockProviderID }
        return record(forCatalogID: catalogID)?.id ?? catalogID
    }

    private func record(forCatalogID catalogID: String) -> SubscriptionRecord? {
        guard let item = Self.catalog.first(where: { $0.id == catalogID }) else { return nil }
        return record(for: item)
    }

    private func record(for item: CatalogItem) -> SubscriptionRecord? {
        if let match = records.first(where: { $0.id.caseInsensitiveCompare(item.id) == .orderedSame }) {
            return match
        }
        return records.first(where: { $0.name.caseInsensitiveCompare(item.name) == .orderedSame })
    }

    private func applySubscriptions(_ output: CommandOutput) {
        if let launch = output.launchError {
            records = []
            subscriptionsUnavailable = false
            subscriptionStatus = "beast did not start."
            subscriptionOutput = launch
            return
        }
        if output.cancelled {
            subscriptionsUnavailable = false
            subscriptionStatus = "Cancelled before beast subscriptions finished."
            subscriptionOutput = Self.formatStreams(stdout: output.stdout, stderr: output.stderr)
            return
        }
        if Self.isMissingSubscriptionsCommand(output) {
            records = []
            subscriptionsUnavailable = true
            subscriptionStatus = Self.subscriptionsUnavailableStatus
            subscriptionOutput = Self.formatStreams(stdout: output.stdout, stderr: output.stderr)
            return
        }
        do {
            let parsed = try SubscriptionJSON.parse(stdout: output.stdout)
            records = parsed
            subscriptionsUnavailable = false
            let ids = parsed.map(\.id).joined(separator: ", ")
            if parsed.isEmpty {
                subscriptionStatus = "beast subscriptions returned no records."
                subscriptionOutput = Self.formatStreams(stdout: output.stdout, stderr: output.stderr)
            } else if output.status == 0 {
                subscriptionStatus = "beast subscriptions returned \(parsed.count) records (\(ids))."
                subscriptionOutput = ""
            } else {
                subscriptionStatus = "beast subscriptions exited \(output.status) and returned \(parsed.count) records (\(ids))."
                subscriptionOutput = Self.formatStreams(stdout: "", stderr: output.stderr)
            }
        } catch {
            records = []
            subscriptionsUnavailable = false
            subscriptionStatus = error.localizedDescription
            subscriptionOutput = Self.formatStreams(stdout: output.stdout, stderr: output.stderr)
        }
    }

    @discardableResult
    private func begin(_ label: String) -> Int {
        generation += 1
        acceptLive = true
        processHandle.terminate()
        activity = label
        return generation
    }

    private func finish(_ token: Int, _ apply: () -> Void) {
        guard token == generation else { return }
        acceptLive = false
        apply()
        activity = nil
    }

    private static func loadWorkspace() -> String {
        if let saved = UserDefaults.standard.string(forKey: workspaceDefaultsKey), !saved.isEmpty {
            var isDirectory = ObjCBool(false)
            if FileManager.default.fileExists(atPath: saved, isDirectory: &isDirectory), isDirectory.boolValue {
                return saved
            }
        }
        return FileManager.default.currentDirectoryPath
    }

    private static func pathPrefixes(for binary: String) -> [String] {
        [
            (binary as NSString).deletingLastPathComponent,
            "/opt/homebrew/bin",
            "/usr/local/bin",
        ]
    }

    private static func isMissingSubscriptionsCommand(_ output: CommandOutput) -> Bool {
        if output.launchError != nil || output.cancelled || output.status == 0 { return false }
        let blob = (output.stderr + "\n" + output.stdout).lowercased()
        let markers = [
            "unrecognized subcommand",
            "unrecognized command",
            "unknown command",
            "wasn't recognized",
            "was not recognized",
        ]
        if markers.contains(where: { blob.contains($0) }) {
            return true
        }
        return blob.contains("subscriptions") && blob.contains("unexpected argument")
    }

    private static func formatStreams(stdout: String, stderr: String) -> String {
        let err = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        let out = stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        var parts = ["stderr:", err.isEmpty ? "(empty)" : err]
        if !out.isEmpty {
            parts.append("stdout:")
            parts.append(out)
        }
        return bound(parts.joined(separator: "\n"))
    }

    private static func liveText(stdout: String, stderr: String) -> String {
        var parts: [String] = []
        if !stdout.isEmpty { parts.append(stdout) }
        if !stderr.isEmpty {
            parts.append("stderr")
            parts.append(stderr)
        }
        let text = parts.joined(separator: "\n")
        return bound(text.isEmpty ? "Waiting for beast output…" : text)
    }

    private static func finalRunText(_ output: CommandOutput) -> String {
        if let launch = output.launchError {
            return bound("beast did not start.\n\(launch)")
        }
        if output.cancelled {
            return bound(liveText(stdout: output.stdout, stderr: output.stderr) + "\n\nCancelled.")
        }
        let stdout = output.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let body: String
        if let pretty = prettyJSON(stdout) {
            body = pretty
        } else if stdout.isEmpty {
            body = "(no stdout)"
        } else {
            body = stdout
        }
        var text = "exit \(output.status)\n\n\(body)"
        let err = output.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        if !err.isEmpty {
            text += "\n\nstderr\n\(err)"
        }
        return bound(text)
    }

    private static func finalConnectText(_ output: CommandOutput) -> String {
        bound(finalRunText(output) + "\n\nConnect does not read credential files.")
    }

    private static func prettyJSON(_ text: String) -> String? {
        guard let data = text.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data),
              JSONSerialization.isValidJSONObject(object),
              let pretty = try? JSONSerialization.data(
                withJSONObject: object,
                options: [.prettyPrinted, .sortedKeys]
              ),
              let string = String(data: pretty, encoding: .utf8) else {
            return nil
        }
        return string
    }

    private static func bound(_ text: String) -> String {
        let limit = 512 * 1024
        guard text.count > limit else { return text }
        let end = text.index(text.startIndex, offsetBy: limit)
        return String(text[..<end]) + "\n\nOutput truncated in the window after \(limit) characters."
    }

    private static func shellJoin(_ arguments: [String]) -> String {
        arguments.map(shellQuote).joined(separator: " ")
    }

    private static func shellQuote(_ value: String) -> String {
        if value.range(of: #"^[A-Za-z0-9_./:@%=+-]+$"#, options: .regularExpression) != nil {
            return value
        }
        return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}

private struct SubscriptionRecord: Equatable {
    let id: String
    let name: String
    let installed: Bool
    let signedIn: Bool?
    let detail: String
    let loginCommand: [String]
    let canRun: Bool
    let readsTokenFiles: Bool
    let docsURL: String?
    let binary: String?
}

private struct SubscriptionParseError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

private enum SubscriptionJSON {
    static func parse(stdout: String) throws -> [SubscriptionRecord] {
        var trimmed = stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("\u{feff}") {
            trimmed.removeFirst()
        }
        guard let data = trimmed.data(using: .utf8) else {
            throw SubscriptionParseError("beast subscriptions stdout was not UTF-8.")
        }
        let root: Any
        do {
            root = try JSONSerialization.jsonObject(with: data)
        } catch {
            throw SubscriptionParseError(
                "beast subscriptions --json did not print a JSON array. \(error.localizedDescription)"
            )
        }
        guard let array = root as? [Any] else {
            throw SubscriptionParseError("beast subscriptions --json did not print a JSON array.")
        }
        return try array.enumerated().map { index, item in
            guard let object = item as? [String: Any] else {
                throw SubscriptionParseError("Subscription \(index) was not a JSON object.")
            }
            return try decode(object, index: index)
        }
    }

    private static func decode(_ object: [String: Any], index: Int) throws -> SubscriptionRecord {
        let id = try requireString(object, "id", index)
        let name = try requireString(object, "name", index)
        if id.isEmpty {
            throw SubscriptionParseError("Subscription \(index) has an empty id.")
        }
        return SubscriptionRecord(
            id: id,
            name: name,
            installed: try requireBool(object, "installed", index),
            signedIn: try optionalBool(object, "signed_in", index),
            detail: try requireString(object, "detail", index),
            loginCommand: try requireStringArray(object, "login_command", index),
            canRun: try requireBool(object, "can_run", index),
            readsTokenFiles: try requireBool(object, "reads_token_files", index),
            docsURL: try optionalString(object, "docs_url", index),
            binary: try optionalString(object, "binary", index)
        )
    }

    private static func requireString(_ object: [String: Any], _ key: String, _ index: Int) throws -> String {
        guard let value = object[key] else {
            throw SubscriptionParseError("Subscription \(index) is missing \(key).")
        }
        guard let string = value as? String else {
            throw SubscriptionParseError("Subscription \(index) field \(key) must be a string.")
        }
        return string
    }

    private static func optionalString(_ object: [String: Any], _ key: String, _ index: Int) throws -> String? {
        guard let value = object[key] else { return nil }
        if value is NSNull { return nil }
        guard let string = value as? String else {
            throw SubscriptionParseError("Subscription \(index) field \(key) must be a string or null.")
        }
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private static func requireBool(_ object: [String: Any], _ key: String, _ index: Int) throws -> Bool {
        guard let value = object[key] else {
            throw SubscriptionParseError("Subscription \(index) is missing \(key).")
        }
        guard let bool = jsonBool(value) else {
            throw SubscriptionParseError("Subscription \(index) field \(key) must be a boolean.")
        }
        return bool
    }

    private static func optionalBool(_ object: [String: Any], _ key: String, _ index: Int) throws -> Bool? {
        guard let value = object[key] else { return nil }
        if value is NSNull { return nil }
        guard let bool = jsonBool(value) else {
            throw SubscriptionParseError("Subscription \(index) field \(key) must be a boolean or null.")
        }
        return bool
    }

    private static func requireStringArray(_ object: [String: Any], _ key: String, _ index: Int) throws -> [String] {
        guard let value = object[key] else {
            throw SubscriptionParseError("Subscription \(index) is missing \(key).")
        }
        guard let array = value as? [Any] else {
            throw SubscriptionParseError("Subscription \(index) field \(key) must be an array of strings.")
        }
        var strings: [String] = []
        for (itemIndex, item) in array.enumerated() {
            guard let string = item as? String else {
                throw SubscriptionParseError("Subscription \(index) field \(key)[\(itemIndex)] must be a string.")
            }
            strings.append(string)
        }
        return strings
    }

    /// JSON true/false arrive as CFBoolean. `as? Bool` is also true for 0 and 1, so the CF type is the check.
    private static func jsonBool(_ value: Any) -> Bool? {
        guard let number = value as? NSNumber else { return nil }
        guard CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
        return number.boolValue
    }
}

private enum BeastBinaryLocator {
    static func locate() -> LocatedBinary {
        var checked: [String] = []
        let environment = ProcessInfo.processInfo.environment
        if let raw = environment["BEAST_BIN"]?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            let path = resolve(raw)
            checked.append(path)
            if isExecutableFile(path) {
                return LocatedBinary(path: path, origin: "BEAST_BIN", checked: checked)
            }
        }

        let bundleDirectory = Bundle.main.bundleURL.deletingLastPathComponent().path
        let besideApp = (bundleDirectory as NSString).appendingPathComponent("beast")
        let fixed = [besideApp, "/opt/homebrew/bin/beast", "/usr/local/bin/beast"]
        for candidate in fixed {
            checked.append(candidate)
            if isExecutableFile(candidate) {
                let origin = candidate == besideApp ? "app bundle directory" : candidate
                return LocatedBinary(path: candidate, origin: origin, checked: checked)
            }
        }

        let pathEnv = environment["PATH"] ?? ""
        for directory in pathEnv.split(separator: ":") {
            let dir = String(directory)
            if dir.isEmpty { continue }
            let candidate = (dir as NSString).appendingPathComponent("beast")
            if checked.contains(candidate) { continue }
            checked.append(candidate)
            if isExecutableFile(candidate) {
                return LocatedBinary(path: candidate, origin: "PATH", checked: checked)
            }
        }
        return LocatedBinary(path: nil, origin: "", checked: checked)
    }

    private static func resolve(_ path: String) -> String {
        let expanded = (path as NSString).expandingTildeInPath
        if (expanded as NSString).isAbsolutePath { return expanded }
        return URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent(expanded)
            .path
    }

    private static func isExecutableFile(_ path: String) -> Bool {
        var isDirectory = ObjCBool(false)
        let exists = FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory)
        if !exists || isDirectory.boolValue { return false }
        return FileManager.default.isExecutableFile(atPath: path)
    }
}

private enum ProcessEnd {
    case exit
    case signal
}

private struct CommandOutput {
    var stdout: String
    var stderr: String
    var status: Int32
    var end: ProcessEnd
    var launchError: String?

    var cancelled: Bool {
        launchError == nil && end == .signal && status == SIGTERM
    }
}

/// Reads child stdout and stderr with readabilityHandler so the main thread never
/// waits, and so a full pipe cannot stall the child before Process reports termination.
private enum BeastProcessRunner {
    static func run(
        binary: String,
        arguments: [String],
        workingDirectory: String,
        pathPrefixes: [String],
        handle: ProcessHandle,
        onUpdate: @escaping (String, String) -> Void
    ) async -> CommandOutput {
        await withCheckedContinuation { continuation in
            let once = OnceResume(continuation)
            let process = Process()
            let stdoutPipe = Pipe()
            let stderrPipe = Pipe()
            let stdoutBuffer = ByteBuffer()
            let stderrBuffer = ByteBuffer()
            let ioLock = NSLock()
            let stdoutHandle = stdoutPipe.fileHandleForReading
            let stderrHandle = stderrPipe.fileHandleForReading

            let gate = FinishGate { status, end in
                // Snapshot only. availableData here can block the pipe callback
                // queue if the other pipe is not at EOF yet.
                ioLock.lock()
                stdoutHandle.readabilityHandler = nil
                stderrHandle.readabilityHandler = nil
                let stdout = stdoutBuffer.text()
                let stderr = stderrBuffer.text()
                ioLock.unlock()
                process.terminationHandler = nil
                handle.clear(process)
                once.resume(
                    CommandOutput(
                        stdout: stdout,
                        stderr: stderr,
                        status: status,
                        end: end,
                        launchError: nil
                    )
                )
            }

            process.executableURL = URL(fileURLWithPath: binary)
            process.arguments = arguments
            process.standardOutput = stdoutPipe
            process.standardError = stderrPipe
            process.standardInput = FileHandle.nullDevice
            process.qualityOfService = .userInitiated
            var environment = ProcessInfo.processInfo.environment
            let currentPATH = environment["PATH"] ?? "/usr/bin:/bin:/usr/sbin:/sbin"
            environment["PATH"] = mergedPATH(prefixes: pathPrefixes, current: currentPATH)
            process.environment = environment
            if isDirectory(workingDirectory) {
                process.currentDirectoryURL = URL(fileURLWithPath: workingDirectory, isDirectory: true)
            }

            stdoutHandle.readabilityHandler = { file in
                ioLock.lock()
                let data = file.availableData
                if data.isEmpty {
                    file.readabilityHandler = nil
                } else {
                    stdoutBuffer.append(data)
                }
                ioLock.unlock()
                if data.isEmpty {
                    gate.markStdoutEOF()
                } else {
                    onUpdate(stdoutBuffer.text(), stderrBuffer.text())
                }
            }
            stderrHandle.readabilityHandler = { file in
                ioLock.lock()
                let data = file.availableData
                if data.isEmpty {
                    file.readabilityHandler = nil
                } else {
                    stderrBuffer.append(data)
                }
                ioLock.unlock()
                if data.isEmpty {
                    gate.markStderrEOF()
                } else {
                    onUpdate(stdoutBuffer.text(), stderrBuffer.text())
                }
            }
            process.terminationHandler = { proc in
                let status = proc.terminationStatus
                let end: ProcessEnd = proc.terminationReason == .uncaughtSignal ? .signal : .exit
                gate.markEnded(status: status, end: end)
            }

            do {
                handle.store(process)
                try process.run()
            } catch {
                stdoutHandle.readabilityHandler = nil
                stderrHandle.readabilityHandler = nil
                process.terminationHandler = nil
                handle.clear(process)
                once.resume(
                    CommandOutput(
                        stdout: "",
                        stderr: "",
                        status: 1,
                        end: .exit,
                        launchError: error.localizedDescription
                    )
                )
            }
        }
    }

    private static func mergedPATH(prefixes: [String], current: String) -> String {
        var seen = Set<String>()
        var parts: [String] = []
        let incoming = prefixes + current.split(separator: ":").map(String.init)
        for part in incoming where !part.isEmpty && seen.insert(part).inserted {
            parts.append(part)
        }
        return parts.joined(separator: ":")
    }

    private static func isDirectory(_ path: String) -> Bool {
        var isDirectory = ObjCBool(false)
        return FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory) && isDirectory.boolValue
    }
}

private final class ProcessHandle: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?

    func store(_ process: Process) {
        lock.lock()
        self.process = process
        lock.unlock()
    }

    func clear(_ process: Process) {
        lock.lock()
        if self.process === process {
            self.process = nil
        }
        lock.unlock()
    }

    func terminate() {
        lock.lock()
        let process = self.process
        lock.unlock()
        guard let process, process.isRunning else { return }
        process.terminate()
    }
}

private final class ByteBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()

    func append(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        lock.lock()
        data.append(chunk)
        lock.unlock()
    }

    func text() -> String {
        lock.lock()
        let copy = data
        lock.unlock()
        return String(decoding: copy, as: UTF8.self)
    }
}

private final class OnceResume: @unchecked Sendable {
    private let lock = NSLock()
    private var fired = false
    private let finish: (CommandOutput) -> Void

    init(_ continuation: CheckedContinuation<CommandOutput, Never>) {
        finish = { continuation.resume(returning: $0) }
    }

    func resume(_ output: CommandOutput) {
        lock.lock()
        let go = !fired
        fired = true
        lock.unlock()
        guard go else { return }
        // Resume after withCheckedContinuation's closure returns. A launch
        // error or a very fast exit can otherwise resume synchronously.
        let finish = self.finish
        DispatchQueue.global(qos: .userInitiated).async {
            finish(output)
        }
    }
}

private final class FinishGate: @unchecked Sendable {
    private let lock = NSLock()
    private var stdoutEOF = false
    private var stderrEOF = false
    private var ended = false
    private var status: Int32 = 1
    private var end: ProcessEnd = .exit
    private var fired = false
    private let onFire: (Int32, ProcessEnd) -> Void

    init(onFire: @escaping (Int32, ProcessEnd) -> Void) {
        self.onFire = onFire
    }

    func markStdoutEOF() { update { $0.stdoutEOF = true } }
    func markStderrEOF() { update { $0.stderrEOF = true } }

    func markEnded(status: Int32, end: ProcessEnd) {
        lock.lock()
        self.ended = true
        self.status = status
        self.end = end
        let ready = takeLocked()
        let fireStatus = self.status
        let fireEnd = self.end
        lock.unlock()
        if ready { onFire(fireStatus, fireEnd) }
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.5) { [weak self] in
            self?.force()
        }
    }

    private func update(_ body: (FinishGate) -> Void) {
        lock.lock()
        body(self)
        let ready = takeLocked()
        let status = self.status
        let end = self.end
        lock.unlock()
        if ready { onFire(status, end) }
    }

    private func force() {
        lock.lock()
        stdoutEOF = true
        stderrEOF = true
        let ready = takeLocked()
        let status = self.status
        let end = self.end
        lock.unlock()
        if ready { onFire(status, end) }
    }

    /// Caller holds `lock`.
    private func takeLocked() -> Bool {
        if fired || !stdoutEOF || !stderrEOF || !ended { return false }
        fired = true
        return true
    }
}
