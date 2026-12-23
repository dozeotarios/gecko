import SwiftUI

/// In-app reference for the optional Gecko HTTP APIs (ports 8080 and 8765).
struct GeckoAPIDocsView: View {
    @ObservedObject private var server = GeckoLocalServer.shared
    @AppStorage("gecko.api.require_auth") private var requireAuth: Bool = false

    private let endpoints: [(String, String)] = [
        ("GET /ping", "Health check: { ok, version, keepalive }"),
        ("GET /status", "Engine, VFS, offsets, quarantine, GPS and container state"),
        ("POST /engine/arm", "Arm full stack (DS + SBX + VFS); optional { wait: true }"),
        ("POST /engine/teardown", "Restore VFS metadata and disarm primitive"),
        ("POST /respring", "Respring SpringBoard; optional { reload_launch_services }"),
        ("GET /targets", "List built-in + custom targets and installed user apps"),
        ("POST /targets", "Add custom target { bundle_id, name }"),
        ("GET /profiles", "List saved per-app profiles"),
        ("DELETE /profiles/<id>", "Delete a saved profile"),
        ("POST /spoof", "Archive state, rotate selected/installed apps, create container"),
        ("GET /containers", "List containers and active container id"),
        ("POST /containers", "Create container { name, profiles }"),
        ("POST /containers/switch", "Auto-arm, switch container { id }, and teardown"),
        ("POST /containers/rename", "Rename { id, name }"),
        ("DELETE /containers/<id>", "Delete one container"),
        ("DELETE /containers/all", "Delete every container"),
        ("GET /ipintel", "Public IP, geo, ISP, ASN, coherence and optional IPQS score"),
        ("GET /ipintel/dns", "Run bash.ws DNS leak probe"),
        ("POST /rotate", "Rotate proxy with { wait_s } and verify IP change")
    ]

    var body: some View {
        List {
            Section {
                LabeledContent("Port", value: "\(server.port)")
                LabeledContent("State", value: server.isRunning ? "Running" : "Stopped")
                Toggle("Require X-Gecko-Token on :8080", isOn: $requireAuth)
                if let error = server.lastError {
                    Text(error).font(.footnote).foregroundStyle(.orange)
                }
                HStack {
                    Button("Start") { server.start() }
                        .buttonStyle(.bordered)
                        .disabled(server.isRunning)
                    Button("Stop", role: .destructive) { server.stop() }
                        .buttonStyle(.bordered)
                        .disabled(!server.isRunning)
                }
            } header: {
                Text("Device API (:8080)")
            } footer: {
                Text("Off by default. Only runs when enabled in System -> Background & Remote.")
            }

            Section("Research API (:8765)") {
                LabeledContent("Port", value: "8765")
                Text("Token-protected via X-Gecko-Token header (except GET /health). See HTTP_ENDPOINT.md for details.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("Endpoints") {
                ForEach(endpoints, id: \.0) { path, description in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(path).font(.system(.footnote, design: .monospaced)).foregroundStyle(GeckoTheme.accent)
                        Text(description).font(.caption).foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                }
            }
        }
        .navigationTitle("HTTP APIs")
    }
}
