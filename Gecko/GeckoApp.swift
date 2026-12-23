//
//  GeckoApp.swift
//  gecko
//
//  Created by ruter on 23.03.26.
//

import SwiftUI
import UniformTypeIdentifiers

let g_isunsupported: Bool = isunsupported()

extension UIDocumentPickerViewController {
    @objc func fix_init(forOpeningContentTypes contentTypes: [UTType], asCopy: Bool) -> UIDocumentPickerViewController {
        return fix_init(forOpeningContentTypes: contentTypes, asCopy: true)
    }
}

@main
struct GeckoApp: App {
    @ObservedObject private var mgr = GeckoManager.shared
    @Environment(\.scenePhase) private var scenePhase
    @State var showunsupported: Bool = false
    @State private var selectedtab: Int = 0
    private let keepalivekey = "keepalive"
    private let httpApisEnabledKey = "gecko.http_apis_enabled"
    @AppStorage("selectedmethod") private var selectedmethod: method = .hybrid

    init() {
        // Fix document picker copy semantics
        let fixMethod = class_getInstanceMethod(UIDocumentPickerViewController.self, #selector(UIDocumentPickerViewController.fix_init(forOpeningContentTypes:asCopy:)))!
        let origMethod = class_getInstanceMethod(UIDocumentPickerViewController.self, #selector(UIDocumentPickerViewController.init(forOpeningContentTypes:asCopy:)))!
        method_exchangeImplementations(origMethod, fixMethod)

        if UserDefaults.standard.string(forKey: "selectedmethod") == nil {
            UserDefaults.standard.set(method.hybrid.rawValue, forKey: "selectedmethod")
        }

        if UserDefaults.standard.object(forKey: keepalivekey) == nil {
            UserDefaults.standard.set(false, forKey: keepalivekey)
        }
        if UserDefaults.standard.object(forKey: httpApisEnabledKey) == nil {
            UserDefaults.standard.set(false, forKey: httpApisEnabledKey)
        }

        if g_isunsupported {
            showunsupported = true
        }

        if UserDefaults.standard.bool(forKey: keepalivekey) {
            if !kaenabled {
                toggleka()
            }
        }

        globallogger.capture()
    }

    var body: some Scene {
        WindowGroup {
            TabView(selection: $selectedtab) {
                GeckoHomeView(selectedTab: $selectedtab)
                    .tabItem {
                        Label("Home", systemImage: "house.fill")
                    }
                    .tag(0)

                GeckoContainersView()
                    .tabItem {
                        Label("Containers", systemImage: "square.stack.3d.up.fill")
                    }
                    .tag(1)

                GeckoLocationToolsView()
                    .tabItem {
                        Label("Location", systemImage: "location.fill")
                    }
                    .tag(2)

                GeckoNetworkToolsView()
                    .tabItem {
                        Label("Network", systemImage: "network")
                    }
                    .tag(3)

                GeckoSystemView()
                    .tabItem {
                        Label("System", systemImage: "gearshape.2.fill")
                    }
                    .tag(4)
            }
            .tint(GeckoTheme.accent)
            .overlay {
                if mgr.showRespringView {
                    respringview()
                        .brightness(-1.0)
                        .ignoresSafeArea()
                }
            }
            .alert("Respring Failed", isPresented: Binding(
                get: { mgr.respringError != nil },
                set: { if !$0 { mgr.respringError = nil } }
            )) {
                Button("Retry IDFV Respring") {
                    mgr.respring(reloadLaunchServices: true)
                }
                Button("OK", role: .cancel) { mgr.respringError = nil }
            } message: {
                Text(mgr.respringError ?? "LaunchServices could not be reloaded.")
            }
            .onAppear {
                if g_isunsupported {
                    showunsupported = true
                }

                init_offsets()
                offsets_init()

                // Remote HTTP APIs stay off by default for self-contained on-device use.
                if UserDefaults.standard.bool(forKey: httpApisEnabledKey) {
                    GeckoLocalServer.shared.start()
                    RemoteAPIServer.shared.start()
                }
            }
            // Buffer remote triggers if the legacy Tools view has not mounted yet.
            .onReceive(NotificationCenter.default.publisher(for: .geckoRemoteNuke)) { note in
                guard !mgr.toolsTabMounted,
                      let app = note.userInfo?["app"] as? String, !app.isEmpty else { return }
                let attest = (note.userInfo?["attest"] as? Bool) ?? false
                mgr.pendingRemoteNuke = (app: app, attest: attest)
                selectedtab = 4
            }
            .onReceive(NotificationCenter.default.publisher(for: .geckoRemoteProcCtl)) { _ in
                guard !mgr.toolsTabMounted else { return }
                mgr.pendingRemoteProcCtl = true
                selectedtab = 4
            }
            .onReceive(NotificationCenter.default.publisher(for: .geckoRemoteHostProbe)) { _ in
                guard !mgr.toolsTabMounted else { return }
                mgr.pendingRemoteHostProbe = true
                selectedtab = 4
            }
            .onChange(of: scenePhase) { phase in
                if phase == .inactive || phase == .background {
                    if mgr.rcready {
                        var bgTask: UIBackgroundTaskIdentifier = .invalid
                        bgTask = UIApplication.shared.beginBackgroundTask(withName: "RemoteCallCleanup") {
                            if bgTask != .invalid {
                                UIApplication.shared.endBackgroundTask(bgTask)
                                bgTask = .invalid
                            }
                        }

                        mgr.rcdestroy {
                            if bgTask != .invalid {
                                UIApplication.shared.endBackgroundTask(bgTask)
                                bgTask = .invalid
                            }
                        }
                    }

                    globallogger.stopcapture()
                } else if phase == .active {
                    globallogger.capture()
                }
            }
            .alert(isPresented: $showunsupported) {
                .init(title: Text("Unsupported"), message: Text("Gecko is currently not supported on this device. Possible reasons:\nYour device is newer than iOS 26.0.1\nYour device is older than iOS 17.0\nYour device has MIE\n\nGecko will probably not work."))
            }
            .preferredColorScheme(.dark)
        }
    }
}
