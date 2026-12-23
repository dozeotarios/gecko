import SwiftUI
import Foundation

/// Nahual-style System tab (Tab 4): device/offsets info, system actions,
/// on-device tools, logs, and opt-in remote HTTP API controls.
struct GeckoSystemView: View {
    private enum ToolSheet: String, Identifiable {
        case files
        case gestalt
        case logs
        case advanced
        var id: String { rawValue }
    }

    @ObservedObject private var mgr = GeckoManager.shared
    @ObservedObject private var localServer = GeckoLocalServer.shared
    @AppStorage("gecko.http_apis_enabled") private var httpApisEnabled: Bool = false
    @AppStorage("keepalive") private var keepAliveEnabled: Bool = false
    @AppStorage("gecko.unlock_risky_tools") private var unlockRiskyTools: Bool = false

    @State private var showSettings = false
    @State private var activeSheet: ToolSheet?
    @State private var hasOffsets = GeckoManager.hasKernelcacheOffsets()
    @State private var actionStatus: String?

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("Model", value: GeckoDeviceInfo.modelName)
                    LabeledContent("Identifier", value: GeckoDeviceInfo.identifier)
                    LabeledContent("OS", value: GeckoDeviceInfo.iosVersion)
                    LabeledContent("Kernelcache Offsets") {
                        Text(hasOffsets ? "Ready" : "Missing")
                            .foregroundStyle(hasOffsets ? GeckoTheme.accent : GeckoTheme.warning)
                            .fontWeight(.semibold)
                    }
                    LabeledContent("Kernel Base") {
                        Text(mgr.kernbase == 0 ? "offline" : String(format: "0x%llx", mgr.kernbase))
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    LabeledContent("Launchd Quarantine") {
                        Text(RemoteCall.launchdRemoteCallRequiresReboot() ? "Reboot required" : "Clean")
                            .foregroundStyle(RemoteCall.launchdRemoteCallRequiresReboot() ? GeckoTheme.warning : GeckoTheme.accent)
                    }
                } header: {
                    Text("// DEVICE & ENGINE")
                }

                Section {
                    Button {
                        showSettings = true
                    } label: {
                        Label(hasOffsets ? "Settings & Kernelcache" : "Download Kernelcache (Required)",
                              systemImage: hasOffsets ? "slider.horizontal.3" : "arrow.down.circle.fill")
                    }
                    .foregroundStyle(hasOffsets ? .primary : GeckoTheme.warning)

                    Button {
                        mgr.respring()
                    } label: {
                        Label("Respring SpringBoard", systemImage: "arrow.clockwise")
                    }

                    Button {
                        mgr.respring(reloadLaunchServices: true)
                    } label: {
                        Label("Respring + Reload LaunchServices", systemImage: "arrow.triangle.2.circlepath.circle")
                    }

                    if mgr.dsready || mgr.vfsready {
                        Button(role: .destructive) {
                            actionStatus = nil
                            mgr.teardownAppAction { ok, err in
                                actionStatus = ok ? "Stack torn down cleanly." : (err ?? "Teardown incomplete.")
                            }
                        } label: {
                            Label("Teardown Stack (Disarm)", systemImage: "stop.circle.fill")
                        }
                    }

                    if let actionStatus {
                        Text(actionStatus)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("// SYSTEM ACTIONS")
                }

                Section {
                    Button {
                        activeSheet = .logs
                    } label: {
                        Label("Engine Logs", systemImage: "terminal.fill")
                    }
                } header: {
                    Text("// DIAGNOSTICS")
                }

                Section {
                    Toggle("Unlock Risky System Tools", isOn: $unlockRiskyTools)
                        .tint(GeckoTheme.warning)

                    if unlockRiskyTools {
                        Button {
                            activeSheet = .files
                        } label: {
                            Label("File Manager (Full Disk)", systemImage: "folder.fill")
                        }

                        NavigationLink {
                            VarCleanView()
                        } label: {
                            Label("Deep Clean (VarClean)", systemImage: "sparkles.rectangle.stack.fill")
                        }

                        Button {
                            activeSheet = .gestalt
                        } label: {
                            Label("MobileGestalt Editor (Bootloop Risk)", systemImage: "exclamationmark.triangle.fill")
                                .foregroundStyle(GeckoTheme.warning)
                        }

                        Button {
                            activeSheet = .advanced
                        } label: {
                            Label("Advanced Tools (Keychain · TCC · APN · Tweaks)", systemImage: "wrench.and.screwdriver.fill")
                        }
                    }
                } header: {
                    Text("// iOS 18.1.1 SAFE LOCK")
                } footer: {
                    Text("Keep this OFF to protect your iOS 18.1.1 version. Risky system tweaks (MobileGestalt UI flags, Font/Card overwrites, VarClean, File Manager deletes) stay locked out while Containers, Profiles, Network, and Location remain fully usable.")
                }

                Section {
                    Toggle("Keep Alive in Background", isOn: $keepAliveEnabled)
                        .onChange(of: keepAliveEnabled) { enabled in
                            if enabled != kaenabled { toggleka() }
                        }

                    Toggle("Enable Remote HTTP APIs (:8080 / :8765)", isOn: $httpApisEnabled)
                        .onChange(of: httpApisEnabled) { enabled in
                            if enabled {
                                GeckoLocalServer.shared.start()
                                RemoteAPIServer.shared.start()
                            } else {
                                GeckoLocalServer.shared.stop()
                                RemoteAPIServer.shared.stop()
                            }
                        }

                    if httpApisEnabled {
                        NavigationLink {
                            GeckoAPIDocsView()
                        } label: {
                            HStack {
                                Label("HTTP API Status & Docs", systemImage: "server.rack")
                                Spacer()
                                Text(localServer.isRunning ? "ON" : "STARTING")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(localServer.isRunning ? GeckoTheme.accent : .secondary)
                            }
                        }
                    }
                } header: {
                    Text("// BACKGROUND & REMOTE")
                } footer: {
                    Text("Remote HTTP APIs stay off by default so everything runs locally on the phone with no open Wi-Fi listeners.")
                }
            }
            .navigationTitle("System")
            .sheet(isPresented: $showSettings, onDismiss: {
                hasOffsets = GeckoManager.hasKernelcacheOffsets()
            }) {
                SettingsView(mgr: mgr, hasoffsets: $hasOffsets)
            }
            .sheet(item: $activeSheet) { sheet in
                switch sheet {
                case .files:
                    SantanderView(startPath: "/")
                case .gestalt:
                    EditorView()
                case .logs:
                    LogsView(logger: globallogger)
                case .advanced:
                    ContentView()
                }
            }
            .onAppear {
                hasOffsets = GeckoManager.hasKernelcacheOffsets()
            }
        }
    }
}
