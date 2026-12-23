import SwiftUI
import Foundation
import Darwin

// MARK: - Gecko visual language

enum GeckoTheme {
    static let background = Color(red: 0.012, green: 0.038, blue: 0.034)
    static let surface = Color(red: 0.031, green: 0.083, blue: 0.069)
    static let surfaceRaised = Color(red: 0.048, green: 0.123, blue: 0.101)
    static let line = Color(red: 0.35, green: 0.95, blue: 0.67).opacity(0.18)
    static let accent = Color(red: 0.38, green: 0.97, blue: 0.66)
    static let cyan = Color(red: 0.20, green: 0.78, blue: 0.88)
    static let text = Color(red: 0.92, green: 0.98, blue: 0.94)
    static let muted = Color(red: 0.49, green: 0.66, blue: 0.59)
    static let warning = Color(red: 1.0, green: 0.73, blue: 0.34)
    static let danger = Color(red: 1.0, green: 0.42, blue: 0.42)
}

enum GeckoDeviceInfo {
    static var identifier: String { devicemachine() }

    static var modelName: String {
        let map: [String: String] = [
            "iPhone11,2": "iPhone XS", "iPhone11,4": "iPhone XS Max", "iPhone11,6": "iPhone XS Max",
            "iPhone11,8": "iPhone XR",
            "iPhone12,1": "iPhone 11", "iPhone12,3": "iPhone 11 Pro", "iPhone12,5": "iPhone 11 Pro Max",
            "iPhone12,8": "iPhone SE (2nd gen)",
            "iPhone13,1": "iPhone 12 mini", "iPhone13,2": "iPhone 12", "iPhone13,3": "iPhone 12 Pro", "iPhone13,4": "iPhone 12 Pro Max",
            "iPhone14,2": "iPhone 13 Pro", "iPhone14,3": "iPhone 13 Pro Max", "iPhone14,4": "iPhone 13 mini", "iPhone14,5": "iPhone 13",
            "iPhone14,6": "iPhone SE (3rd gen)", "iPhone14,7": "iPhone 14", "iPhone14,8": "iPhone 14 Plus",
            "iPhone15,2": "iPhone 14 Pro", "iPhone15,3": "iPhone 14 Pro Max", "iPhone15,4": "iPhone 15", "iPhone15,5": "iPhone 15 Plus",
            "iPhone16,1": "iPhone 15 Pro", "iPhone16,2": "iPhone 15 Pro Max",
            "iPhone17,1": "iPhone 16 Pro", "iPhone17,2": "iPhone 16 Pro Max", "iPhone17,3": "iPhone 16", "iPhone17,4": "iPhone 16 Plus"
        ]
        return map[identifier] ?? identifier
    }

    static var iosVersion: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return v.patchVersion > 0
            ? "iOS \(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
            : "iOS \(v.majorVersion).\(v.minorVersion)"
    }

    static var hasLocationSimulationEntitlement: Bool {
        guard let ents = gecko_entitlements_for_pid(getpid()) else { return false }
        return (ents["com.apple.locationd.simulation"] as? Bool) == true
    }
}

/// Self-contained on-device dashboard modeled after Nahual's Home tab.
struct GeckoHomeView: View {
    @Binding var selectedTab: Int
    @ObservedObject private var mgr = GeckoManager.shared
    @ObservedObject private var profiles = ProfileStore.shared
    @ObservedObject private var containers = GeckoContainerStore.shared
    @ObservedObject private var server = GeckoLocalServer.shared
    @StateObject private var network = GeckoNetworkModel()
    @State private var showSettings = false
    @State private var showNewContainer = false
    @State private var hasOffsets = GeckoManager.hasKernelcacheOffsets()
    @State private var engineMessage: String?
    @State private var mgUUID1: String = "?"
    @State private var mgUUID2: String = "?"

    var body: some View {
        NavigationStack {
            ZStack {
                GeckoTheme.background.ignoresSafeArea()

                Circle()
                    .fill(GeckoTheme.accent.opacity(0.10))
                    .frame(width: 340, height: 340)
                    .blur(radius: 100)
                    .offset(x: 120, y: -300)
                    .allowsHitTesting(false)

                ScrollView(showsIndicators: false) {
                    VStack(alignment: .leading, spacing: 18) {
                        header
                        engineCard
                        quickActionsRow
                        countersRow
                        deviceReadoutCard
                        systemCard
                    }
                    .padding(.horizontal, 18)
                    .padding(.top, 10)
                    .padding(.bottom, 32)
                }
            }
            .toolbar(.hidden, for: .navigationBar)
            .sheet(isPresented: $showSettings, onDismiss: refreshLiveState) {
                SettingsView(mgr: mgr, hasoffsets: $hasOffsets)
            }
            .sheet(isPresented: $showNewContainer, onDismiss: refreshLiveState) {
                GeckoFreshContainerSheet()
            }
            .onAppear(perform: refreshLiveState)
            .onChange(of: mgr.vfsready) { _ in refreshLiveState() }
            .task { await network.refreshIPInfo() }
        }
    }

    private func refreshLiveState() {
        hasOffsets = GeckoManager.hasKernelcacheOffsets()
        let live = ProfileEngine.shared.readGestaltIDs()
        if live.uuid1 != "?" || live.uuid2 != "?" {
            mgUUID1 = live.uuid1
            mgUUID2 = live.uuid2
        } else if let activeProfile = profiles.profiles.first(where: { $0.isActive }) {
            mgUUID1 = activeProfile.mgUUID1 ?? "?"
            mgUUID2 = activeProfile.mgUUID2 ?? "?"
        }
    }

    // MARK: Header

    private var header: some View {
        HStack(spacing: 12) {
            Image("gecko-logo")
                .resizable()
                .scaledToFit()
                .frame(width: 42, height: 42)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(GeckoTheme.accent.opacity(0.35), lineWidth: 1))

            VStack(alignment: .leading, spacing: 1) {
                Text("GECKO")
                    .font(.system(size: 18, weight: .heavy, design: .rounded))
                    .tracking(2.2)
                    .foregroundStyle(GeckoTheme.text)
                Text("\(GeckoDeviceInfo.modelName) · \(GeckoDeviceInfo.iosVersion)")
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundStyle(GeckoTheme.muted)
            }

            Spacer()

            Button {
                showSettings = true
            } label: {
                Image(systemName: "gearshape.fill")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(GeckoTheme.text)
                    .frame(width: 40, height: 40)
                    .background(GeckoTheme.surfaceRaised, in: Circle())
                    .overlay(Circle().stroke(GeckoTheme.line, lineWidth: 1))
            }
            .accessibilityLabel("Settings")
        }
    }

    // MARK: Engine Card (Nahual-style Arm / Teardown toggle)

    private var engineCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(mgr.appActionEnvironmentReady ? "ARMED" : (mgr.dsready ? "PARTIAL" : "STANDBY"))
                        .font(.system(size: 10, weight: .heavy, design: .monospaced))
                        .tracking(1.8)
                        .foregroundStyle(mgr.appActionEnvironmentReady ? GeckoTheme.accent : (mgr.dsready ? GeckoTheme.warning : GeckoTheme.muted))
                    Text(engineTitle)
                        .font(.system(size: 22, weight: .bold, design: .rounded))
                        .foregroundStyle(GeckoTheme.text)
                }
                Spacer()
                Image(systemName: mgr.appActionEnvironmentReady ? "bolt.shield.fill" : "bolt.shield")
                    .font(.system(size: 26, weight: .semibold))
                    .foregroundStyle(mgr.appActionEnvironmentReady ? GeckoTheme.accent : GeckoTheme.muted)
            }

            Text(engineDetail)
                .font(.system(size: 13, weight: .medium, design: .rounded))
                .foregroundStyle(GeckoTheme.muted)

            if mgr.dsrunning || mgr.actionPreparationRunning {
                ProgressView(value: mgr.dsrunning ? max(0, min(1, mgr.dsprogress)) : 0.7)
                    .tint(GeckoTheme.accent)
            }

            if let engineMessage {
                Text(engineMessage)
                    .font(.system(size: 12, weight: .medium, design: .rounded))
                    .foregroundStyle(GeckoTheme.warning)
            }

            HStack(spacing: 10) {
                if !hasOffsets && !mgr.dsready {
                    Button {
                        showSettings = true
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "arrow.down.circle.fill")
                            Text("Download Kernelcache")
                        }
                        .font(.system(size: 14, weight: .bold, design: .rounded))
                        .foregroundStyle(GeckoTheme.background)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 13)
                        .background(GeckoTheme.warning, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }
                } else if mgr.appActionEnvironmentReady {
                    Button {
                        engineMessage = nil
                        mgr.teardownAppAction { success, error in
                            refreshLiveState()
                            if !success { engineMessage = error ?? "Teardown incomplete." }
                        }
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "stop.fill")
                            Text("Tap to Stop (Teardown)")
                        }
                        .font(.system(size: 14, weight: .bold, design: .rounded))
                        .foregroundStyle(GeckoTheme.background)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 13)
                        .background(GeckoTheme.warning, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }
                    .disabled(mgr.actionPreparationRunning)
                } else {
                    Button {
                        engineMessage = nil
                        mgr.prepareForAppAction(acquireLease: false) { success, error in
                            refreshLiveState()
                            if !success { engineMessage = error ?? "Engine arm failed." }
                        }
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: (mgr.dsrunning || mgr.actionPreparationRunning) ? "hourglass" : "play.fill")
                            Text((mgr.dsrunning || mgr.actionPreparationRunning)
                                 ? (mgr.actionPreparationStage.isEmpty ? "Arming…" : mgr.actionPreparationStage)
                                 : "Arm Engine (DS + SBX + VFS)")
                        }
                        .font(.system(size: 14, weight: .bold, design: .rounded))
                        .foregroundStyle(GeckoTheme.background)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 13)
                        .background(
                            LinearGradient(colors: [GeckoTheme.accent, GeckoTheme.cyan],
                                           startPoint: .leading, endPoint: .trailing),
                            in: RoundedRectangle(cornerRadius: 14, style: .continuous)
                        )
                    }
                    .disabled(mgr.dsrunning || mgr.actionPreparationRunning)
                    .opacity((mgr.dsrunning || mgr.actionPreparationRunning) ? 0.6 : 1)
                }

                Button {
                    mgr.respring()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 16, weight: .bold))
                        .foregroundStyle(GeckoTheme.accent)
                        .frame(width: 48, height: 46)
                        .background(GeckoTheme.surfaceRaised, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(GeckoTheme.line, lineWidth: 1))
                }
                .accessibilityLabel("Respring")
            }
        }
        .padding(18)
        .background(
            LinearGradient(colors: [GeckoTheme.surfaceRaised, GeckoTheme.surface],
                           startPoint: .topLeading, endPoint: .bottomTrailing),
            in: RoundedRectangle(cornerRadius: 22, style: .continuous)
        )
        .overlay(RoundedRectangle(cornerRadius: 22, style: .continuous).stroke(GeckoTheme.line, lineWidth: 1))
    }

    // MARK: Quick Actions

    private var quickActionsRow: some View {
        HStack(spacing: 12) {
            Button {
                showNewContainer = true
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "plus.square.fill.on.square.fill")
                    Text("New Container")
                }
                .font(.system(size: 13, weight: .bold, design: .rounded))
                .foregroundStyle(GeckoTheme.text)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 13)
                .background(GeckoTheme.surface, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(GeckoTheme.line, lineWidth: 1))
            }

            Button {
                selectedTab = 1
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.triangle.2.circlepath")
                    Text("Switch")
                }
                .font(.system(size: 13, weight: .bold, design: .rounded))
                .foregroundStyle(GeckoTheme.text)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 13)
                .background(GeckoTheme.surface, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(GeckoTheme.line, lineWidth: 1))
            }
        }
    }

    // MARK: Counters (Nahual 3-column summary)

    private var countersRow: some View {
        HStack(spacing: 10) {
            counterTile(value: "\(containers.containers.count)", label: "CONTAINERS") { selectedTab = 1 }
            counterTile(value: "\(profiles.profiles.count)", label: "PROFILES") { selectedTab = 1 }
            counterTile(value: server.gpsActive ? "ON" : "IDLE", label: "LOCATION") { selectedTab = 2 }
        }
    }

    private func counterTile(value: String, label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 4) {
                Text(value)
                    .font(.system(size: 20, weight: .heavy, design: .monospaced))
                    .foregroundStyle(GeckoTheme.text)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                Text(label)
                    .font(.system(size: 9, weight: .bold, design: .monospaced))
                    .tracking(1.2)
                    .foregroundStyle(GeckoTheme.muted)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 12)
            .background(GeckoTheme.surface, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(GeckoTheme.line, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    // MARK: // DEVICE Identity Readout

    private var deviceReadoutCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("// DEVICE & IDENTITY")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .tracking(1.6)
                    .foregroundStyle(GeckoTheme.accent)
                Spacer()
                Button {
                    refreshLiveState()
                    Task { await network.refreshIPInfo() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(GeckoTheme.muted)
                }
            }

            readoutRow("active_container", containers.activeContainer?.name ?? "none")
            readoutRow("model", GeckoDeviceInfo.modelName)
            readoutRow("identifier", GeckoDeviceInfo.identifier)
            readoutRow("ios_version", GeckoDeviceInfo.iosVersion)
            readoutRow("mg_uuid_1", shortID(mgUUID1))
            readoutRow("mg_uuid_2", shortID(mgUUID2))
            readoutRow("exit_ip", network.publicIP)
            if let info = network.ipInfo {
                let geo = [info.city, info.countryCode].compactMap { $0 }.joined(separator: ", ")
                if !geo.isEmpty { readoutRow("exit_geo", geo) }
                if let isp = info.isp, !isp.isEmpty { readoutRow("exit_isp", isp) }
            }
        }
        .padding(16)
        .background(GeckoTheme.surface, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 18, style: .continuous).stroke(GeckoTheme.line, lineWidth: 1))
    }

    private func readoutRow(_ key: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text("// \(key)")
                .font(.system(size: 11, weight: .medium, design: .monospaced))
                .foregroundStyle(GeckoTheme.muted)
            Spacer()
            Text(value)
                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                .foregroundStyle(GeckoTheme.text)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    private func shortID(_ raw: String) -> String {
        guard raw != "?", raw.count > 18 else { return raw }
        return "\(raw.prefix(8))…\(raw.suffix(6))"
    }

    // MARK: System Readiness

    private var systemCard: some View {
        VStack(alignment: .leading, spacing: 11) {
            Text("// SYSTEM")
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .tracking(1.6)
                .foregroundStyle(GeckoTheme.muted)

            statusRow("Kernelcache Offsets", active: hasOffsets, detail: hasOffsets ? "cached" : "missing")
            statusRow("Kernel R/W", active: mgr.dsready, detail: mgr.kernbase == 0 ? nil : String(format: "0x%llx", mgr.kernbase))
            statusRow("Sandbox Escape", active: mgr.sbxready)
            statusRow("Hybrid VFS", active: mgr.vfsready)
            if RemoteCall.launchdRemoteCallRequiresReboot() {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(GeckoTheme.warning)
                    Text("Launchd quarantine active — reboot device before next identity switch.")
                        .font(.caption)
                        .foregroundStyle(GeckoTheme.warning)
                }
            }
        }
        .padding(16)
        .background(GeckoTheme.surface, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 18, style: .continuous).stroke(GeckoTheme.line, lineWidth: 1))
    }

    private var engineTitle: String {
        if mgr.appActionEnvironmentReady { return "Engine ready" }
        if mgr.actionPreparationRunning || mgr.dsrunning { return "Arming engine" }
        if mgr.dsready { return "Kernel only" }
        if mgr.dsfailed { return "Arm failed" }
        if !hasOffsets { return "Offsets required" }
        return "Engine standby"
    }

    private var engineDetail: String {
        if mgr.appActionEnvironmentReady {
            return "Kernel, sandbox escape, and hybrid VFS are live. Tap to Stop before closing from app switcher."
        }
        if mgr.actionPreparationRunning {
            return mgr.actionPreparationStage.isEmpty ? "Preparing hybrid stack…" : mgr.actionPreparationStage
        }
        if mgr.dsrunning { return "Starting kernel primitive…" }
        if mgr.dsfailed { return "Check System -> Logs for details, then retry." }
        if !hasOffsets { return "Download or import the kernelcache for \(GeckoDeviceInfo.modelName) (\(GeckoDeviceInfo.iosVersion)) first." }
        return "Container & profile actions also auto-arm and teardown automatically when triggered."
    }

    private func statusRow(_ title: String, active: Bool, detail: String? = nil) -> some View {
        HStack(spacing: 9) {
            Circle()
                .fill(active ? GeckoTheme.accent : GeckoTheme.muted.opacity(0.35))
                .frame(width: 7, height: 7)
            Text(title)
                .font(.system(size: 13, weight: .semibold, design: .rounded))
                .foregroundStyle(GeckoTheme.text)
            Spacer()
            if let detail {
                Text(detail)
                    .font(.system(size: 10, weight: .medium, design: .monospaced))
                    .foregroundStyle(GeckoTheme.muted)
            }
            Text(active ? "ready" : "off")
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundStyle(active ? GeckoTheme.accent : GeckoTheme.muted.opacity(0.7))
        }
    }
}
