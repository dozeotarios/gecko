import SwiftUI

/// Nahual-style on-device Network / Proxy tab (Tab 3):
/// live egress IP + geolocation, identity country coherence, DNS leak probe,
/// and verified proxy rotation.
struct GeckoNetworkToolsView: View {
    var embedInNavigationStack: Bool = true
    @StateObject private var model = GeckoNetworkModel()
    @State private var rotateWaitSeconds: Double = 2.0

    var body: some View {
        if embedInNavigationStack {
            NavigationStack { contentList }
        } else {
            contentList
        }
    }

    private var contentList: some View {
        List {
                Section("// ACTIVE EGRESS") {
                    HStack {
                        Text("Public IP")
                        Spacer()
                        Text(model.publicIP)
                            .font(.system(.body, design: .monospaced).bold())
                            .foregroundStyle(GeckoTheme.accent)
                            .textSelection(.enabled)
                    }

                    if let info = model.ipInfo {
                        if let country = info.country {
                            LabeledContent("Country", value: country + (info.countryCode.map { " (\($0))" } ?? ""))
                        }
                        if let city = info.city {
                            let place = [city, info.region].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: ", ")
                            if !place.isEmpty { LabeledContent("Location", value: place) }
                        }
                        if let isp = info.isp {
                            LabeledContent("ISP", value: isp)
                        }
                        if let asn = info.asn {
                            LabeledContent("ASN", value: asn)
                        }
                        if let score = info.fraudScore {
                            LabeledContent("IPQS Fraud Score") {
                                Text("\(score)/100")
                                    .foregroundStyle(score >= 75 ? GeckoTheme.danger : (score >= 40 ? GeckoTheme.warning : GeckoTheme.accent))
                                    .fontWeight(.semibold)
                            }
                        }
                        if info.ipqsProxy == true || info.ipqsVPN == true || info.ipqsTor == true || info.ipqsRecentAbuse == true {
                            Text([
                                info.ipqsProxy == true ? "proxy" : nil,
                                info.ipqsVPN == true ? "VPN" : nil,
                                info.ipqsTor == true ? "Tor" : nil,
                                info.ipqsRecentAbuse == true ? "recent abuse" : nil
                            ].compactMap { $0 }.joined(separator: " · "))
                            .font(.caption.bold())
                            .foregroundStyle(GeckoTheme.warning)
                        }
                    }

                    Button {
                        Task { await model.refreshIPInfo() }
                    } label: {
                        Label(model.busy ? "Refreshing…" : "Refresh Egress Intelligence", systemImage: "arrow.clockwise")
                    }
                    .disabled(model.busy)
                }

                Section {
                    TextField("Target country code (e.g. US, GB, DE)", text: $model.expectedCountry)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                    let verdict = model.coherenceVerdict()
                    if verdict == "coherent" || verdict == "mismatch" {
                        HStack {
                            Text("Coherence")
                            Spacer()
                            Text(verdict == "coherent" ? "COHERENT" : "MISMATCH")
                                .font(.caption.monospaced().bold())
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background((verdict == "coherent" ? GeckoTheme.accent : GeckoTheme.warning).opacity(0.18), in: Capsule())
                                .foregroundStyle(verdict == "coherent" ? GeckoTheme.accent : GeckoTheme.warning)
                        }
                    }
                } header: {
                    Text("// IDENTITY COHERENCE")
                } footer: {
                    Text("Checks whether your current exit IP country matches your expected identity country.")
                }

                Section {
                    Button {
                        Task { await model.runDNSLeakTest() }
                    } label: {
                        Label(model.busy ? "Probing DNS…" : "Run DNS Leak Test", systemImage: "network")
                    }
                    .disabled(model.busy)

                    if let report = model.dnsReport {
                        if let conclusion = report.conclusion {
                            let leaking = conclusion.lowercased().contains("leaking") && !conclusion.lowercased().contains("not leaking")
                            HStack {
                                Text(conclusion).font(.subheadline.bold())
                                Spacer()
                                Text(leaking ? "LEAK" : "CLEAN")
                                    .font(.caption2.monospaced().bold())
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background((leaking ? GeckoTheme.danger : GeckoTheme.accent).opacity(0.18), in: Capsule())
                                    .foregroundStyle(leaking ? GeckoTheme.danger : GeckoTheme.accent)
                            }
                        }
                        ForEach(report.resolvers) { resolver in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(resolver.ip).font(.system(.body, design: .monospaced))
                                Text([resolver.org, resolver.countryName].compactMap { $0 }.joined(separator: " · "))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        if report.resolvers.isEmpty {
                            Text("No resolvers reported yet. Try again.")
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text("// DNS LEAK PROBE")
                }

                Section {
                    TextField("https://provider.example/rotate?token=…", text: $model.rotateURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    Stepper(value: $rotateWaitSeconds, in: 0...15, step: 1) {
                        Text("Settle wait: \(Int(rotateWaitSeconds))s")
                    }
                    Button {
                        Task { await model.rotateProxy(waitSeconds: rotateWaitSeconds) }
                    } label: {
                        Label(model.busy ? "Rotating…" : "Rotate Egress Now", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .disabled(model.busy)
                    if !model.rotationStatus.isEmpty {
                        Text(model.rotationStatus)
                            .font(.footnote.monospaced())
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("// PROXY ROTATION")
                } footer: {
                    Text("Calls your proxy provider's rotation webhook, waits for settlement, and verifies the before -> after exit IP.")
                }

                Section {
                    TextField("IPQS API key (optional)", text: $model.ipqsKey)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } header: {
                    Text("// IP REPUTATION (OPTIONAL)")
                } footer: {
                    Text("Stored locally in UserDefaults. Add your own ipqualityscore.com key to fetch fraud score and proxy/VPN/Tor flags.")
                }

                if !model.status.isEmpty {
                    Section { Text(model.status).font(.footnote).foregroundStyle(.secondary) }
                }
            }
            .navigationTitle("Network")
            .task {
                if model.ipInfo == nil {
                    await model.refreshIPInfo()
                }
            }
    }
}
