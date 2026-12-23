import SwiftUI
import Foundation
import MapKit
import CoreLocation

struct GeckoSavedLocation: Identifiable, Codable, Equatable {
    let id: String
    var name: String
    var latitude: Double
    var longitude: Double
    var source: String
    var savedAt: Date
}

private struct GeckoLocationPin: Identifiable {
    let id = "selected"
    let coordinate: CLLocationCoordinate2D
}

/// Nahual-style on-device Location tab: interactive MapKit picker, city presets,
/// Exit-IP match, persistent bookmarks, recent history, and runtime entitlement check.
struct GeckoLocationToolsView: View {
    var embedInNavigationStack: Bool = true
    @ObservedObject private var server = GeckoLocalServer.shared
    @StateObject private var network = GeckoNetworkModel()

    @State private var latitude = "40.712800"
    @State private var longitude = "-74.006000"
    @State private var status = "LOC-SIM IDLE"
    @State private var region = MKCoordinateRegion(
        center: CLLocationCoordinate2D(latitude: 40.7128, longitude: -74.0060),
        span: MKCoordinateSpan(latitudeDelta: 0.08, longitudeDelta: 0.08)
    )
    @State private var bookmarks: [GeckoSavedLocation] = Self.loadList(key: "gecko.loc.bookmarks")
    @State private var history: [GeckoSavedLocation] = Self.loadList(key: "gecko.loc.history")
    @State private var showBookmarkPrompt = false
    @State private var bookmarkName = ""
    @State private var hasEntitlement = GeckoDeviceInfo.hasLocationSimulationEntitlement

    private let cityPresets: [(name: String, lat: Double, lon: Double)] = [
        ("New York", 40.7128, -74.0060),
        ("Los Angeles", 34.0522, -118.2437),
        ("Miami", 25.7617, -80.1918),
        ("Chicago", 41.8781, -87.6298),
        ("London", 51.5074, -0.1278),
        ("Paris", 48.8566, 2.3522),
        ("Tokyo", 35.6762, 139.6503),
        ("Sydney", -33.8688, 151.2093)
    ]

    private var activePin: [GeckoLocationPin] {
        guard let lat = Double(latitude), let lon = Double(longitude),
              (-90.0...90.0).contains(lat), (-180.0...180.0).contains(lon) else {
            return []
        }
        return [GeckoLocationPin(coordinate: CLLocationCoordinate2D(latitude: lat, longitude: lon))]
    }

    var body: some View {
        if embedInNavigationStack {
            NavigationStack { contentList }
        } else {
            contentList
        }
    }

    private var contentList: some View {
        List {
                Section {
                    HStack {
                        Circle()
                            .fill(server.gpsActive ? GeckoTheme.accent : GeckoTheme.muted)
                            .frame(width: 8, height: 8)
                        Text(server.gpsActive ? "LOC-SIM ACTIVE" : "LOC-SIM IDLE")
                            .font(.system(.caption, design: .monospaced).bold())
                            .foregroundStyle(server.gpsActive ? GeckoTheme.accent : .secondary)
                        Spacer()
                        Text(hasEntitlement ? "Entitled" : "No Entitlement")
                            .font(.system(.caption2, design: .monospaced).bold())
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background((hasEntitlement ? GeckoTheme.accent : GeckoTheme.warning).opacity(0.18), in: Capsule())
                            .foregroundStyle(hasEntitlement ? GeckoTheme.accent : GeckoTheme.warning)
                    }

                    ZStack(alignment: .bottomTrailing) {
                        Map(coordinateRegion: $region, annotationItems: activePin) { pin in
                            MapMarker(coordinate: pin.coordinate, tint: GeckoTheme.accent)
                        }
                        .frame(height: 210)
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

                        Button {
                            selectCoordinates(region.center.latitude, region.center.longitude, label: "Map center")
                        } label: {
                            Label("Use Map Center", systemImage: "scope")
                                .font(.caption.bold())
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(.ultraThinMaterial, in: Capsule())
                        }
                        .padding(10)
                    }
                    .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))

                    if !hasEntitlement {
                        Text("com.apple.locationd.simulation is not present in this binary's active entitlements (standard free/paid sideloading strips it). CLSimulationManager calls may be rejected by locationd on stock iOS 18.")
                            .font(.caption)
                            .foregroundStyle(GeckoTheme.warning)
                    }
                } header: {
                    Text("// MAP & STATUS")
                }

                Section {
                    HStack {
                        Text("Latitude").foregroundStyle(.secondary)
                        TextField("40.7128", text: $latitude)
                            .keyboardType(.numbersAndPunctuation)
                            .multilineTextAlignment(.trailing)
                            .font(.system(.body, design: .monospaced))
                    }
                    HStack {
                        Text("Longitude").foregroundStyle(.secondary)
                        TextField("-74.0060", text: $longitude)
                            .keyboardType(.numbersAndPunctuation)
                            .multilineTextAlignment(.trailing)
                            .font(.system(.body, design: .monospaced))
                    }

                    HStack(spacing: 10) {
                        Button {
                            start(source: "manual")
                        } label: {
                            Label("Spoof Location", systemImage: "location.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(GeckoTheme.accent)

                        Button(role: .destructive) {
                            stop()
                        } label: {
                            Label("Stop", systemImage: "location.slash")
                        }
                        .buttonStyle(.bordered)
                    }

                    HStack(spacing: 10) {
                        Button {
                            Task { await useExitIPLocation() }
                        } label: {
                            Label(network.busy ? "Reading Exit IP…" : "Match Exit IP", systemImage: "location.magnifyingglass")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .disabled(network.busy)

                        Button {
                            bookmarkName = ""
                            showBookmarkPrompt = true
                        } label: {
                            Label("Bookmark", systemImage: "bookmark.fill")
                        }
                        .buttonStyle(.bordered)
                    }

                    Text(status)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } header: {
                    Text("// COORDINATES")
                }

                Section("// CITY PRESETS") {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(cityPresets, id: \.name) { city in
                                Button {
                                    selectCoordinates(city.lat, city.lon, label: city.name)
                                } label: {
                                    Text(city.name)
                                        .font(.caption.bold())
                                        .padding(.horizontal, 12)
                                        .padding(.vertical, 7)
                                        .background(GeckoTheme.surfaceRaised, in: Capsule())
                                        .overlay(Capsule().stroke(GeckoTheme.line, lineWidth: 1))
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                if !bookmarks.isEmpty {
                    Section("// BOOKMARKS") {
                        ForEach(bookmarks) { item in
                            Button {
                                selectCoordinates(item.latitude, item.longitude, label: item.name)
                            } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.name).foregroundStyle(.primary)
                                        Text(String(format: "%.4f, %.4f", item.latitude, item.longitude))
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Image(systemName: "arrow.up.right.circle")
                                        .foregroundStyle(GeckoTheme.accent)
                                }
                            }
                        }
                        .onDelete { idx in
                            bookmarks.remove(atOffsets: idx)
                            Self.saveList(bookmarks, key: "gecko.loc.bookmarks")
                        }
                    }
                }

                if !history.isEmpty {
                    Section("// RECENT HISTORY") {
                        ForEach(history) { item in
                            Button {
                                selectCoordinates(item.latitude, item.longitude, label: item.name)
                            } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.name).foregroundStyle(.primary)
                                        Text(String(format: "%.4f, %.4f · %@", item.latitude, item.longitude, item.source))
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                }
                            }
                        }
                        Button(role: .destructive) {
                            history.removeAll()
                            Self.saveList(history, key: "gecko.loc.history")
                        } label: {
                            Label("Clear History", systemImage: "trash")
                        }
                    }
                }
            }
            .navigationTitle("Location")
            .onAppear {
                hasEntitlement = GeckoDeviceInfo.hasLocationSimulationEntitlement
            }
            .alert("Save Bookmark", isPresented: $showBookmarkPrompt) {
                TextField("Label (e.g. NYC Office)", text: $bookmarkName)
                Button("Save") { saveCurrentBookmark() }
                Button("Cancel", role: .cancel) {}
            }
    }

    private func selectCoordinates(_ lat: Double, _ lon: Double, label: String) {
        latitude = String(format: "%.6f", lat)
        longitude = String(format: "%.6f", lon)
        region.center = CLLocationCoordinate2D(latitude: lat, longitude: lon)
        status = "Selected \(label) (\(String(format: "%.4f, %.4f", lat, lon)))"
    }

    private func start(source: String) {
        guard let lat = Double(latitude), let lon = Double(longitude),
              (-90.0...90.0).contains(lat), (-180.0...180.0).contains(lon) else {
            status = "Latitude must be -90...90, longitude -180...180"
            return
        }
        region.center = CLLocationCoordinate2D(latitude: lat, longitude: lon)
        guard gecko_locationsim_available() else {
            status = "CLSimulationManager unavailable in this process"
            return
        }
        let rc = gecko_locationsim_start(lat, lon)
        if rc == 0 {
            server.gpsActive = true
            status = "Location spoofed to \(String(format: "%.4f, %.4f", lat, lon))"
            recordHistory(lat: lat, lon: lon, source: source)
        } else {
            status = "GPS spoof failed (\(rc)): \(String(cString: gecko_locationsim_last_error()))"
        }
    }

    private func stop() {
        let rc = gecko_locationsim_stop()
        if rc == 0 { server.gpsActive = false }
        status = rc == 0 ? "Simulation stopped" : "Stop failed (\(rc)): \(String(cString: gecko_locationsim_last_error()))"
    }

    private func useExitIPLocation() async {
        await network.refreshIPInfo()
        guard let info = network.ipInfo, let lat = info.latitude, let lon = info.longitude else {
            status = "Could not resolve exit IP coordinates"
            return
        }
        let label = [info.city, info.countryCode].compactMap { $0 }.joined(separator: ", ")
        selectCoordinates(lat, lon, label: label.isEmpty ? "Exit IP" : label)
    }

    private func saveCurrentBookmark() {
        guard let lat = Double(latitude), let lon = Double(longitude) else { return }
        let trimmed = bookmarkName.trimmingCharacters(in: .whitespacesAndNewlines)
        let entry = GeckoSavedLocation(
            id: UUID().uuidString,
            name: trimmed.isEmpty ? String(format: "%.3f, %.3f", lat, lon) : trimmed,
            latitude: lat,
            longitude: lon,
            source: "bookmark",
            savedAt: Date()
        )
        bookmarks.insert(entry, at: 0)
        Self.saveList(bookmarks, key: "gecko.loc.bookmarks")
    }

    private func recordHistory(lat: Double, lon: Double, source: String) {
        let entry = GeckoSavedLocation(
            id: UUID().uuidString,
            name: String(format: "%.4f, %.4f", lat, lon),
            latitude: lat,
            longitude: lon,
            source: source,
            savedAt: Date()
        )
        history.insert(entry, at: 0)
        if history.count > 20 { history = Array(history.prefix(20)) }
        Self.saveList(history, key: "gecko.loc.history")
    }

    private static func loadList(key: String) -> [GeckoSavedLocation] {
        guard let data = UserDefaults.standard.data(forKey: key),
              let decoded = try? JSONDecoder().decode([GeckoSavedLocation].self, from: data) else {
            return []
        }
        return decoded
    }

    private static func saveList(_ list: [GeckoSavedLocation], key: String) {
        if let data = try? JSONEncoder().encode(list) {
            UserDefaults.standard.set(data, forKey: key)
        }
    }
}
