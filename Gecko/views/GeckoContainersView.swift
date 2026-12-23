import SwiftUI
import Foundation

/// Top-level Containers, App Profiles, and Installed Apps manager (Nahual Tab 1).
struct GeckoContainersView: View {
    private enum Segment: String, CaseIterable, Identifiable {
        case containers = "Containers"
        case profiles = "App Profiles"
        case installed = "Apps"
        var id: String { rawValue }
    }

    @ObservedObject private var containers = GeckoContainerStore.shared
    @ObservedObject private var profiles = ProfileStore.shared
    @ObservedObject private var mgr = GeckoManager.shared

    @State private var segment: Segment = .containers
    @State private var showFreshSheet = false
    @State private var showGroupSheet = false
    @State private var showDiscoverApps = false
    @State private var customTargets: [ProfileTargetDef] = CustomTargetStore.load()

    @State private var busy = false
    @State private var busyLabel = ""
    @State private var status = ""
    @State private var showRespringButton = false
    @State private var switchTarget: GeckoContainer?
    @State private var checkpointTarget: GeckoContainer?
    @State private var renameTarget: GeckoContainer?
    @State private var renameText = ""

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Picker("View", selection: $segment) {
                    ForEach(Segment.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)

                switch segment {
                case .containers:
                    containersList
                case .profiles:
                    appProfilesList
                case .installed:
                    installedAppsList
                }
            }
            .navigationTitle("Containers")
            .overlay {
                if busy {
                    RunningActionOverlay(detail: busyLabel)
                }
            }
            .sheet(isPresented: $showFreshSheet) {
                GeckoFreshContainerSheet()
            }
            .sheet(isPresented: $showGroupSheet) {
                GeckoContainerEditor()
            }
            .sheet(isPresented: $showDiscoverApps) {
                InstalledAppsSheet(
                    knownTargets: ProfileTargets.effective(),
                    onPrivilegedScan: { completion in
                        runPrivilegedAppDiscovery(completion: completion)
                    },
                    onAdd: { added in
                        CustomTargetStore.add(added)
                        customTargets = CustomTargetStore.load()
                    }
                )
            }
            .confirmationDialog("Switch container?", isPresented: Binding(
                get: { switchTarget != nil },
                set: { if !$0 { switchTarget = nil } }
            ), titleVisibility: .visible) {
                if let target = switchTarget {
                    Button("Switch to \(target.name)") { switchTo(target) }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Active profiles are checked in first, then each app in this container is restored and verified.")
            }
            .confirmationDialog("Checkpoint container?", isPresented: Binding(
                get: { checkpointTarget != nil },
                set: { if !$0 { checkpointTarget = nil } }
            ), titleVisibility: .visible) {
                if let target = checkpointTarget {
                    Button("Save live state into \(target.name)") { checkpointContainer(target) }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Updates each saved profile in this container with the app's current live state without wiping the app.")
            }
            .alert("Rename Container", isPresented: Binding(
                get: { renameTarget != nil },
                set: { if !$0 { renameTarget = nil } }
            )) {
                TextField("Container name", text: $renameText)
                Button("Save") {
                    if let target = renameTarget {
                        _ = containers.rename(target.id, to: renameText)
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
            .onAppear {
                customTargets = CustomTargetStore.load()
            }
        }
    }

    // MARK: - Segment 1: Containers

    private var containersList: some View {
        List {
            Section {
                if let active = containers.activeContainer {
                    HStack {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(active.name).font(.headline)
                            Text(active.appLabels.joined(separator: " · "))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text("ACTIVE")
                            .font(.caption2).bold()
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(GeckoTheme.accent.opacity(0.18), in: Capsule())
                            .foregroundStyle(GeckoTheme.accent)
                    }
                    Button {
                        checkpointTarget = active
                    } label: {
                        Label("Checkpoint Active Container", systemImage: "tray.and.arrow.down.fill")
                    }
                    .disabled(busy)
                } else {
                    Text("No active container").foregroundStyle(.secondary)
                }

                if !status.isEmpty {
                    Text(status).font(.footnote).foregroundStyle(.secondary)
                }
                if showRespringButton {
                    Button {
                        mgr.respring()
                    } label: {
                        Label("Respring Now", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(GeckoTheme.accent)
                }
            } header: {
                Text("Active Container")
            }

            Section {
                Button {
                    showFreshSheet = true
                } label: {
                    Label("New Container (Fresh Identity)", systemImage: "sparkles")
                }
                .disabled(busy)

                Button {
                    showGroupSheet = true
                } label: {
                    Label("Group Existing Profiles", systemImage: "plus.circle")
                }
                .disabled(busy || profiles.profiles.isEmpty)
            } header: {
                Text("Create")
            } footer: {
                Text("Fresh Identity archives current app state into a saved container and rotates IDFV, Keychain, MobileGestalt, TCC, and APN tokens in one flow.")
            }

            Section {
                if containers.containers.isEmpty {
                    Text("No containers yet. Tap New Container above to create your first identity group.")
                        .foregroundStyle(.secondary)
                }
                ForEach(containers.containers) { container in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text(container.name).font(.headline)
                            if container.id == containers.activeContainerID {
                                Text("ACTIVE").font(.caption2).bold().foregroundStyle(GeckoTheme.accent)
                            }
                            Spacer()
                        }
                        Text(container.appLabels.joined(separator: " · "))
                            .font(.caption).foregroundStyle(.secondary)
                        HStack(spacing: 10) {
                            Button {
                                switchTarget = container
                            } label: {
                                Label("Switch", systemImage: "arrow.triangle.2.circlepath")
                            }
                            .buttonStyle(.bordered)
                            .tint(GeckoTheme.accent)
                            .disabled(busy || container.id == containers.activeContainerID)

                            Button {
                                renameTarget = container
                                renameText = container.name
                            } label: {
                                Label("Rename", systemImage: "pencil")
                            }
                            .buttonStyle(.bordered)
                            .disabled(busy)

                            Button(role: .destructive) {
                                if !containers.delete(container.id) {
                                    status = "The active container cannot be deleted"
                                }
                            } label: {
                                Label("Delete", systemImage: "trash")
                            }
                            .buttonStyle(.bordered)
                            .disabled(busy || container.id == containers.activeContainerID)
                        }
                        .font(.caption)
                    }
                    .padding(.vertical, 4)
                }
            } header: {
                Text("Saved Containers (\(containers.containers.count))")
            }
        }
    }

    // MARK: - Segment 2: Per-App Profiles

    private var appProfilesList: some View {
        List {
            ForEach(ProfileTargets.effective(), id: \.label) { target in
                NavigationLink {
                    ProfilesView(target: target)
                } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(target.label)
                            if let active = profiles.activeProfile(app: target.label) {
                                Text("Active: \(active.label)")
                                    .font(.caption)
                                    .foregroundStyle(GeckoTheme.accent)
                            }
                        }
                        Spacer()
                        let count = profiles.profilesFor(app: target.label).count
                        if count > 0 {
                            Text("\(count) saved")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Segment 3: Custom Installed Apps

    private var installedAppsList: some View {
        List {
            Section {
                Button {
                    showDiscoverApps = true
                } label: {
                    Label("Discover Installed Apps", systemImage: "plus.app.fill")
                }
                .disabled(busy)
            } footer: {
                Text("Add any App Store or sideloaded app on this iPhone so it can be managed in Containers and App Profiles.")
            }

            Section("Custom App Targets (\(customTargets.count))") {
                if customTargets.isEmpty {
                    Text("No custom apps added yet. Built-in targets (Instagram, TikTok, Snapchat, Hinge, Tinder, Reddit, etc.) are already included.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                ForEach(customTargets, id: \.label) { target in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(target.label).font(.headline)
                            Text(target.keywords.joined(separator: ", "))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            CustomTargetStore.remove(label: target.label)
                            customTargets = CustomTargetStore.load()
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                    }
                }
            }

            Section("Built-In Targets (\(ProfileTargets.all.count))") {
                ForEach(ProfileTargets.all, id: \.label) { target in
                    HStack {
                        Text(target.label)
                        Spacer()
                        Text(target.keywords.first ?? "")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    // MARK: - Container Operations

    private func switchTo(_ container: GeckoContainer) {
        guard !busy else { return }
        let allTargets = ProfileTargets.effective()
        var steps: [(ProfileTargetDef, SavedProfile)] = []
        for app in container.appLabels {
            guard let profileID = container.profiles[app],
                  let target = allTargets.first(where: { $0.label == app }),
                  let profile = profiles.profiles.first(where: { $0.id == profileID }) else {
                status = "Missing saved profile for \(app)"
                return
            }
            steps.append((target, profile))
        }
        guard !steps.isEmpty else {
            status = "This container has no profiles"
            return
        }
        if RemoteCall.launchdRemoteCallRequiresReboot() && !RemoteCall.repairLaunchdResidueIfNeeded() {
            status = "Reboot required before switching (launchd quarantine active)."
            return
        }

        busy = true
        busyLabel = "Preparing hybrid stack…"
        showRespringButton = false
        status = "Preparing hybrid stack…"

        mgr.prepareForAppAction { success, prepError in
            guard success else {
                if mgr.appActionLeaseActive {
                    busy = false
                    status = prepError ?? "Another privileged action is active."
                    return
                }
                mgr.teardownAppAction { _, teardownError in
                    busy = false
                    let detail = [prepError, teardownError].compactMap { $0 }.joined(separator: " ")
                    status = detail.isEmpty ? "Primitive preparation failed." : detail
                }
                return
            }

            guard mgr.reserveIDFVWorkflow() else {
                mgr.teardownAppAction { _, _ in
                    busy = false
                    status = "Another identity operation is active."
                }
                return
            }

            busyLabel = "Switching to \(container.name)…"
            status = "Switching to \(container.name)…"
            DispatchQueue.global(qos: .userInitiated).async {
                guard mgr.beginReservedIDFVWorkflow() else {
                    let teardownErr = teardownSynchronously()
                    DispatchQueue.main.async {
                        busy = false
                        status = teardownErr ?? "Could not start the identity workflow."
                    }
                    return
                }
                defer { mgr.endIDFVWorkflow() }

                var failure: String?
                var rebootRequired = false
                var modifiedAny = false

                for (target, profile) in steps {
                    DispatchQueue.main.async { busyLabel = "Switching \(target.label)…" }
                    let active = DispatchQueue.main.sync { profiles.activeProfile(app: target.label) }
                    let checkInDir = (active != nil && active?.id != profile.id)
                        ? profiles.profileDir(active!.id)
                        : nil

                    let outcome = ProfileEngine.shared.switchToProfile(
                        target: target,
                        dir: profiles.profileDir(profile.id),
                        checkInDir: checkInDir
                    )

                    if outcome.liveStateModified { modifiedAny = true }
                    if outcome.requiresReboot || RemoteCall.launchdRemoteCallRequiresReboot() {
                        rebootRequired = true
                    }

                    DispatchQueue.main.sync {
                        if let active, active.id != profile.id, let checkedIn = outcome.checkedInProfile {
                            profiles.recordCheckpoint(id: active.id, outcome: checkedIn)
                            profiles.save()
                        }
                        if outcome.verified {
                            profiles.setActive(id: profile.id)
                        } else if outcome.liveStateModified && !outcome.rollbackSucceeded {
                            profiles.deactivateAll(app: target.label)
                            profiles.save()
                        }
                    }

                    guard outcome.verified && !rebootRequired else {
                        let detail = outcome.errors.first.map { ": \($0)" } ?? ""
                        failure = "Could not switch \(target.label)\(detail)"
                        break
                    }
                }

                let teardownError = teardownSynchronously()
                DispatchQueue.main.async {
                    busy = false
                    busyLabel = ""
                    showRespringButton = teardownError == nil && !rebootRequired && modifiedAny
                    if let teardownError {
                        status = "Switch finished, but teardown failed: \(teardownError)"
                    } else if rebootRequired {
                        status = "Reboot required to finish switching \(container.name)."
                    } else if let failure {
                        status = failure
                    } else {
                        containers.setActive(container.id)
                        status = "Switched to \(container.name). Tap Respring Now before opening apps."
                    }
                }
            }
        }
    }

    private func checkpointContainer(_ container: GeckoContainer) {
        guard !busy else { return }
        let allTargets = ProfileTargets.effective()
        var steps: [(ProfileTargetDef, SavedProfile)] = []
        for app in container.appLabels {
            guard let profileID = container.profiles[app],
                  let target = allTargets.first(where: { $0.label == app }),
                  let profile = profiles.profiles.first(where: { $0.id == profileID }) else {
                status = "Missing saved profile for \(app)"
                return
            }
            steps.append((target, profile))
        }
        guard !steps.isEmpty else { return }

        busy = true
        busyLabel = "Preparing checkpoint…"
        showRespringButton = false

        mgr.prepareForAppAction { success, prepError in
            guard success else {
                if !mgr.appActionLeaseActive {
                    mgr.teardownAppAction { _, _ in
                        busy = false
                        status = prepError ?? "Preparation failed."
                    }
                } else {
                    busy = false
                    status = prepError ?? "Another action is active."
                }
                return
            }
            guard mgr.reserveIDFVWorkflow() else {
                mgr.teardownAppAction { _, _ in
                    busy = false
                    status = "Another identity operation is active."
                }
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                guard mgr.beginReservedIDFVWorkflow() else {
                    _ = teardownSynchronously()
                    DispatchQueue.main.async {
                        busy = false
                        status = "Could not start identity workflow."
                    }
                    return
                }
                defer { mgr.endIDFVWorkflow() }

                var failure: String?
                for (target, profile) in steps {
                    DispatchQueue.main.async { busyLabel = "Checkpointing \(target.label)…" }
                    let outcome = ProfileEngine.shared.checkpointProfile(
                        target: target,
                        dir: profiles.profileDir(profile.id)
                    )
                    if outcome.archiveVerified && outcome.verified {
                        DispatchQueue.main.sync {
                            profiles.recordCheckpoint(id: profile.id, outcome: outcome)
                            profiles.save()
                        }
                    } else {
                        let detail = outcome.errors.first.map { ": \($0)" } ?? ""
                        failure = "Checkpoint failed for \(target.label)\(detail)"
                        break
                    }
                }

                let teardownError = teardownSynchronously()
                DispatchQueue.main.async {
                    busy = false
                    busyLabel = ""
                    if let teardownError {
                        status = "Checkpoint finished, but teardown failed: \(teardownError)"
                    } else if let failure {
                        status = failure
                    } else {
                        status = "Checkpointed all \(steps.count) app(s) in \(container.name)."
                    }
                }
            }
        }
    }

    private func runPrivilegedAppDiscovery(completion: @escaping ([(bundleID: String, name: String)]) -> Void) {
        mgr.prepareForAppAction { success, _ in
            guard success else {
                if !mgr.appActionLeaseActive {
                    mgr.teardownAppAction { _, _ in completion([]) }
                } else {
                    completion([])
                }
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                let found = ProfileEngine.shared.discoverInstalledAppsPrivileged()
                _ = teardownSynchronously()
                DispatchQueue.main.async { completion(found) }
            }
        }
    }

    private func teardownSynchronously() -> String? {
        precondition(!Thread.isMainThread)
        let done = DispatchSemaphore(value: 0)
        var teardownError: String?
        mgr.teardownAppAction { success, error in
            if !success { teardownError = error ?? "unknown teardown failure" }
            done.signal()
        }
        done.wait()
        return teardownError
    }
}

/// One-tap Nahual-style Fresh Identity container creator: picks apps, archives
/// current state, rotates IDFV/Keychain/MobileGestalt/TCC/APN, creates the
/// container, and tears down cleanly.
struct GeckoFreshContainerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var mgr = GeckoManager.shared
    @ObservedObject private var profiles = ProfileStore.shared
    @State private var name = ""
    @State private var selectedLabels: Set<String> = []
    @State private var busy = false
    @State private var busyLabel = ""
    @State private var resultMessage: String?
    @State private var needsRespring = false

    private var allTargets: [ProfileTargetDef] { ProfileTargets.effective() }

    var body: some View {
        NavigationStack {
            Form {
                Section("Container Name") {
                    TextField("e.g. Account 2", text: $name)
                }

                Section {
                    ForEach(allTargets, id: \.label) { target in
                        Button {
                            if selectedLabels.contains(target.label) {
                                selectedLabels.remove(target.label)
                            } else {
                                selectedLabels.insert(target.label)
                            }
                        } label: {
                            HStack {
                                Text(target.label).foregroundStyle(.primary)
                                Spacer()
                                Image(systemName: selectedLabels.contains(target.label) ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(selectedLabels.contains(target.label) ? GeckoTheme.accent : .secondary)
                            }
                        }
                    }
                } header: {
                    Text("Select Apps (\(selectedLabels.count))")
                } footer: {
                    Text("Each selected app's current state is archived safely before rotating its identity (containers, Keychain, IDFV, MobileGestalt, TCC, APN).")
                }

                if let resultMessage {
                    Section("Result") {
                        Text(resultMessage).font(.footnote)
                        if needsRespring {
                            Button {
                                mgr.respring()
                            } label: {
                                Label("Respring Now", systemImage: "arrow.clockwise")
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(GeckoTheme.accent)
                        }
                    }
                }

                Section {
                    Button {
                        runFreshCreation()
                    } label: {
                        Label(busy ? busyLabel : "Create & Rotate Identity", systemImage: "sparkles")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(GeckoTheme.accent)
                    .disabled(busy || selectedLabels.isEmpty)
                }
            }
            .navigationTitle("New Container")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                        .disabled(busy)
                }
            }
        }
    }

    private func runFreshCreation() {
        let targets = allTargets.filter { selectedLabels.contains($0.label) }
        guard !targets.isEmpty else { return }
        if RemoteCall.launchdRemoteCallRequiresReboot() && !RemoteCall.repairLaunchdResidueIfNeeded() {
            resultMessage = "Reboot required before creating a fresh identity (launchd quarantine active)."
            return
        }

        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let containerName = trimmed.isEmpty ? "Container \(GeckoContainerStore.shared.containers.count + 1)" : trimmed

        busy = true
        busyLabel = "Preparing hybrid stack…"
        resultMessage = nil
        needsRespring = false

        mgr.prepareForAppAction { success, prepError in
            guard success else {
                if !mgr.appActionLeaseActive {
                    mgr.teardownAppAction { _, tErr in
                        busy = false
                        resultMessage = [prepError, tErr].compactMap { $0 }.joined(separator: " ")
                    }
                } else {
                    busy = false
                    resultMessage = prepError ?? "Another action is active."
                }
                return
            }

            guard mgr.reserveIDFVWorkflow() else {
                mgr.teardownAppAction { _, _ in
                    busy = false
                    resultMessage = "Another identity operation is active."
                }
                return
            }

            DispatchQueue.global(qos: .userInitiated).async {
                guard mgr.beginReservedIDFVWorkflow() else {
                    let done = DispatchSemaphore(value: 0)
                    mgr.teardownAppAction { _, _ in done.signal() }
                    done.wait()
                    DispatchQueue.main.async {
                        busy = false
                        resultMessage = "Could not start identity workflow."
                    }
                    return
                }
                defer { mgr.endIDFVWorkflow() }

                var savedMap: [String: String] = [:]
                var failure: String?
                var rebootRequired = false
                var modifiedAny = false

                for target in targets {
                    DispatchQueue.main.async { busyLabel = "Rotating \(target.label)…" }
                    let profileID = UUID().uuidString
                    let dir = profiles.profileDir(profileID)
                    let outcome = ProfileEngine.shared.saveProfile(target: target, dir: dir)

                    if outcome.liveStateModified { modifiedAny = true }
                    if outcome.requiresReboot || RemoteCall.launchdRemoteCallRequiresReboot() {
                        rebootRequired = true
                    }

                    if outcome.archiveVerified {
                        let summary = "kc \(outcome.keychainCaptured) · files \(outcome.containerItems) · sys \(outcome.systemCaptured) · tcc \(outcome.tccCaptured)"
                        let profile = SavedProfile(
                            id: profileID,
                            appLabel: target.label,
                            bundleID: outcome.bundleID,
                            createdAt: Date(),
                            label: containerName,
                            isActive: outcome.rollbackSucceeded,
                            mgUUID1: outcome.mgUUID1,
                            mgUUID2: outcome.mgUUID2,
                            summary: summary
                        )
                        DispatchQueue.main.sync {
                            if outcome.verified || (outcome.liveStateModified && !outcome.rollbackSucceeded) {
                                profiles.deactivateAll(app: target.label)
                            }
                            profiles.profiles.append(profile)
                            profiles.save()
                        }
                        savedMap[target.label] = profileID
                    } else {
                        try? FileManager.default.removeItem(atPath: dir)
                    }

                    guard outcome.verified && !rebootRequired else {
                        let detail = outcome.errors.first.map { ": \($0)" } ?? ""
                        failure = "Failed on \(target.label)\(detail)"
                        break
                    }
                }

                let done = DispatchSemaphore(value: 0)
                var teardownError: String?
                mgr.teardownAppAction { ok, err in
                    if !ok { teardownError = err ?? "teardown failed" }
                    done.signal()
                }
                done.wait()

                DispatchQueue.main.async {
                    busy = false
                    busyLabel = ""
                    if failure == nil && !rebootRequired && !savedMap.isEmpty {
                        _ = GeckoContainerStore.shared.create(name: containerName, profiles: savedMap)
                    }
                    needsRespring = teardownError == nil && !rebootRequired && modifiedAny
                    if let teardownError {
                        resultMessage = "Finished, but teardown failed: \(teardownError)"
                    } else if rebootRequired {
                        resultMessage = "Reboot required to finish rotating identity."
                    } else if let failure {
                        resultMessage = failure
                    } else {
                        resultMessage = "Archived previous state into '\(containerName)' and rotated \(savedMap.count) app(s). Tap Respring Now before opening them."
                    }
                }
            }
        }
    }
}

/// Picker for creating a named container out of already-saved per-app profiles.
struct GeckoContainerEditor: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var profiles = ProfileStore.shared
    @State private var name = ""
    @State private var selections: [String: String] = [:]

    var body: some View {
        NavigationStack {
            Form {
                Section("Name") {
                    TextField("Container name", text: $name)
                }

                Section {
                    Button("Use Currently Active Profiles") {
                        for target in ProfileTargets.effective() {
                            if let active = profiles.activeProfile(app: target.label) {
                                selections[target.label] = active.id
                            }
                        }
                    }
                    .disabled(profiles.profiles.isEmpty)

                    if profiles.profiles.isEmpty {
                        Text("No saved profiles yet. Create app profiles first.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(ProfileTargets.effective(), id: \.label) { target in
                        let available = profiles.profilesFor(app: target.label)
                        if !available.isEmpty {
                            Picker(target.label, selection: selectionBinding(for: target.label)) {
                                Text("None").tag(String?.none)
                                ForEach(available) { profile in
                                    Text(profile.label).tag(Optional(profile.id))
                                }
                            }
                        }
                    }
                } header: {
                    Text("Apps")
                } footer: {
                    Text("Pick one saved profile per app. You can combine several apps in one container and keep several containers for the same app.")
                }

                Section {
                    Button("Create Container") {
                        let containerName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                        _ = GeckoContainerStore.shared.create(
                            name: containerName.isEmpty ? "Container \(GeckoContainerStore.shared.containers.count + 1)" : containerName,
                            profiles: selections
                        )
                        dismiss()
                    }
                    .disabled(selections.isEmpty)
                }
            }
            .navigationTitle("Group Profiles")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }

    private func selectionBinding(for app: String) -> Binding<String?> {
        Binding(
            get: { selections[app] },
            set: { newValue in
                if let newValue {
                    selections[app] = newValue
                } else {
                    selections.removeValue(forKey: app)
                }
            }
        )
    }
}
