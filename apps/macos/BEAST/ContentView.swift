import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var model: MissionModel

    var body: some View {
        Group {
            if model.beastPath == nil {
                MissingBeastView()
            } else {
                WorkspaceView()
            }
        }
        .frame(minWidth: 960, minHeight: 640)
        .task {
            model.start()
        }
    }
}

private struct MissingBeastView: View {
    @EnvironmentObject private var model: MissionModel

    var body: some View {
        VStack(spacing: 0) {
            ContentUnavailableView {
                Label("beast is not on this Mac yet", systemImage: "terminal")
            } description: {
                VStack(alignment: .leading, spacing: 10) {
                    Text("This native app does not download a CLI, a toolchain, or a model. It looks for an executable named beast and stops when that file is not there.")
                    Text("Search order: BEAST_BIN, the directory that contains this app, /opt/homebrew/bin/beast, /usr/local/bin/beast, then PATH.")
                    Text("From the BEAST repository:")
                    commandLine("cargo build --release")
                    Text("Then put the binary on PATH:")
                    commandLine("export PATH=\"$PWD/target/release:$PATH\"")
                    Text("Or set the file directly:")
                    commandLine("export BEAST_BIN=\"$PWD/target/release/beast\"")
                    Text("A new BEAST_BIN or PATH is read the next time you launch BEAST. Check again only re-reads the filesystem.")
                    Text("When the CLI is present, BEAST calls the official CLI and does not read subscription tokens. The official CLI's own sandbox is outside BEAST's path jail.")
                }
                .frame(maxWidth: 640, alignment: .leading)
            } actions: {
                HStack {
                    Button("Check again") {
                        model.checkAgain()
                    }
                    Button("Open Workspace…") {
                        model.openWorkspacePanel()
                    }
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Checked paths")
                    .font(.headline)
                Text(model.located.checked.joined(separator: "\n"))
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .navigationTitle("BEAST")
    }

    private func commandLine(_ text: String) -> some View {
        Text(text)
            .font(.system(.body, design: .monospaced))
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct WorkspaceView: View {
    @EnvironmentObject private var model: MissionModel

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 280, ideal: 340, max: 460)
        } detail: {
            detail
        }
        .navigationSplitViewStyle(.balanced)
    }

    private var sidebar: some View {
        List(selection: $model.sidebarSelection) {
            Section("Subscriptions") {
                ForEach(model.rows) { row in
                    SubscriptionRowView(row: row) {
                        model.connect(id: row.id)
                    }
                    .tag(row.id as String?)
                }
            }
        }
        .listStyle(.sidebar)
        .navigationTitle("BEAST")
        .safeAreaInset(edge: .bottom) {
            sidebarFooter
        }
        .onChange(of: model.sidebarSelection) { _, newValue in
            guard let newValue, model.selectedProvider != newValue else { return }
            model.selectedProvider = newValue
        }
        .onChange(of: model.selectedProvider) { _, newValue in
            guard MissionModel.catalog.contains(where: { $0.id == newValue }) else { return }
            guard model.sidebarSelection != newValue else { return }
            model.sidebarSelection = newValue
        }
    }

    private var sidebarFooter: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(model.subscriptionStatus)
                .font(model.subscriptionsUnavailable ? .headline : .caption)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            if model.subscriptionsUnavailable || !model.subscriptionOutput.isEmpty {
                TextEditor(text: $model.subscriptionOutput)
                    .font(.system(.caption, design: .monospaced))
                    .frame(minHeight: 88, maxHeight: 160)
            }
            HStack {
                if model.activity != nil {
                    ProgressView()
                        .controlSize(.small)
                }
                Button("Refresh Subscriptions") {
                    model.loadSubscriptions()
                }
                .disabled(model.activity != nil)
            }
        }
        .padding(10)
    }

    private var detail: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("BEAST calls the official CLI and does not read subscription tokens. The official CLI's own sandbox is outside BEAST's path jail.")
                .fixedSize(horizontal: false, vertical: true)
            Text(model.providerNotes)
                .font(.callout)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)

            Form {
                LabeledContent("Workspace") {
                    Text(model.workspacePath)
                        .textSelection(.enabled)
                        .lineLimit(2)
                }
                if let note = model.workspaceNote {
                    Text(note)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                TextField("Task", text: $model.taskText, prompt: Text("Task passed to beast run --task"))
                Picker("Provider", selection: $model.selectedProvider) {
                    ForEach(MissionModel.catalog) { item in
                        Text("\(item.name) (\(item.id))").tag(item.id)
                    }
                    Text("mock (mock)").tag(MissionModel.mockProviderID)
                }
                LabeledContent("Command") {
                    Text(model.runCommandPreview)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            .formStyle(.grouped)
            .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 12) {
                Button("Run") {
                    model.runTask()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(model.runIsDisabled)
                if let reason = model.runBlockReason {
                    Text(reason)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                if let activity = model.activity {
                    ProgressView()
                        .controlSize(.small)
                    Text(activity)
                        .font(.callout)
                    Button("Cancel") {
                        model.cancel()
                    }
                }
            }

            Text("Run result")
                .font(.headline)
            TextEditor(text: $model.runOutput)
                .font(.system(.body, design: .monospaced))
                .frame(minHeight: 140, maxHeight: .infinity)
                .layoutPriority(1)
                .overlay {
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(.separator)
                        .allowsHitTesting(false)
                }

            Text("Connect output")
                .font(.headline)
            Text(model.connectCommandPreview)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            TextEditor(text: $model.connectOutput)
                .font(.system(.body, design: .monospaced))
                .frame(minHeight: 96, maxHeight: 180)
                .overlay {
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(.separator)
                        .allowsHitTesting(false)
                }
            Text("These editors show beast stdout and stderr. Editing them does not send anything back. The next process replaces the text. stdin is not a terminal.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(16)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .navigationTitle("BEAST")
        .navigationSubtitle(model.workspacePath)
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button("Open Workspace…") {
                    model.openWorkspacePanel()
                }
            }
        }
    }
}

private struct SubscriptionRowView: View {
    let row: SubscriptionRow
    let connect: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(row.name)
                    .font(.headline)
                Spacer(minLength: 8)
                Button("Connect", action: connect)
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!row.connectEnabled)
                    .help("Runs beast connect. Does not read credential files.")
            }
            Text(row.installedLabel)
            if let signedIn = row.signedInLabel {
                Text(signedIn)
            }
            Text(row.detail)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .contain)
    }
}
