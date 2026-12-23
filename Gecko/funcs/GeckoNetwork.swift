import Foundation
import Combine

/// Public IP and geolocation metadata returned by network intelligence checks.
struct GeckoIPInfo: Equatable {
    var ip: String
    var country: String? = nil
    var countryCode: String? = nil
    var city: String? = nil
    var region: String? = nil
    var isp: String? = nil
    var asn: String? = nil
    var latitude: Double? = nil
    var longitude: Double? = nil
    var fraudScore: Int? = nil
    var ipqsProxy: Bool? = nil
    var ipqsVPN: Bool? = nil
    var ipqsTor: Bool? = nil
    var ipqsRecentAbuse: Bool? = nil
}

struct GeckoRotationResult: Equatable {
    var ok: Bool
    var previousIP: String?
    var newIP: String?
    var changed: Bool
    var status: String
}

struct GeckoDNSResolver: Identifiable, Equatable {
    var id: String { ip }
    var ip: String
    var country: String?
    var countryName: String?
    var asn: String?
    var org: String?
}

struct GeckoDNSLeakReport: Equatable {
    var resolvers: [GeckoDNSResolver]
    var conclusion: String?
}

private struct GeckoBashWSRecord: Decodable {
    let ip: String
    let country: String?
    let country_name: String?
    let asn: String?
    let org: String?
    let type: String
}

enum GeckoNetworkError: LocalizedError {
    case badStatus(Int)
    case noPublicIP
    case badResponse
    case badDNSID

    var errorDescription: String? {
        switch self {
        case .badStatus(let code): "HTTP \(code)"
        case .noPublicIP: "public IP lookup failed"
        case .badResponse: "unexpected response"
        case .badDNSID: "DNS test server returned an invalid test id"
        }
    }
}

@MainActor
final class GeckoNetworkModel: ObservableObject {
    @Published var publicIP: String = "—"
    @Published var ipInfo: GeckoIPInfo?
    @Published var expectedCountry: String = UserDefaults.standard.string(forKey: "gecko.expected.country") ?? "" {
        didSet {
            let trimmed = expectedCountry.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            if trimmed.isEmpty {
                UserDefaults.standard.removeObject(forKey: "gecko.expected.country")
            } else {
                UserDefaults.standard.set(trimmed, forKey: "gecko.expected.country")
            }
        }
    }
    @Published var ipqsKey: String = UserDefaults.standard.string(forKey: "gecko.ipqs.key") ?? ""
    @Published var dnsReport: GeckoDNSLeakReport?
    @Published var rotateURL: String = UserDefaults.standard.string(forKey: "gecko.rotate.url") ?? ""
    @Published var rotationStatus: String = ""
    @Published var status: String = ""
    @Published var busy: Bool = false

    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 12
        config.timeoutIntervalForResource = 30
        return URLSession(configuration: config)
    }()

    private let dnsSession: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 6
        return URLSession(configuration: config)
    }()

    // Geo-capable providers run first so country, city, lat/lon, ISP and ASN populate.
    private static let geoProviders: [URL] = [
        URL(string: "https://ipwho.is/")!,
        URL(string: "https://ipapi.co/json/")!
    ]

    // Lightweight plain-IP echoes for fast egress checks or geo-provider fallback.
    private static let publicIPEchoes: [URL] = [
        URL(string: "https://api.ipify.org?format=json")!,
        URL(string: "https://ipv4.icanhazip.com")!,
        URL(string: "https://checkip.amazonaws.com")!
    ]

    private func fetch(_ url: URL) async throws -> Data {
        let (data, response) = try await session.data(from: url)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw GeckoNetworkError.badStatus(http.statusCode)
        }
        return data
    }

    private func parseGeoPayload(_ data: Data) -> GeckoIPInfo? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        if let success = object["success"] as? Bool, !success { return nil }
        if let isError = object["error"] as? Bool, isError { return nil }
        guard let ip = object["ip"] as? String, !ip.isEmpty else { return nil }

        var info = GeckoIPInfo(ip: ip)
        info.country = (object["country"] as? String) ?? (object["country_name"] as? String)
        info.countryCode = object["country_code"] as? String
        info.city = object["city"] as? String
        info.region = object["region"] as? String
        info.latitude = (object["latitude"] as? NSNumber)?.doubleValue
        info.longitude = (object["longitude"] as? NSNumber)?.doubleValue
        if let connection = object["connection"] as? [String: Any] {
            info.isp = connection["isp"] as? String
            info.asn = (connection["asn"] as? String) ?? (connection["asn"] as? NSNumber)?.stringValue
        } else {
            info.isp = object["org"] as? String
            info.asn = (object["asn"] as? String) ?? (object["asn"] as? NSNumber)?.stringValue
        }
        return info
    }

    func coherenceVerdict(expected overrideCountry: String? = nil) -> String {
        guard let code = ipInfo?.countryCode?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
              !code.isEmpty else {
            return "unknown"
        }
        let target = (overrideCountry ?? expectedCountry)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .uppercased()
        guard !target.isEmpty else { return "unchecked" }
        return code == target ? "coherent" : "mismatch"
    }

    func refreshIPInfo() async {
        busy = true
        status = ""
        defer { busy = false }
        do {
            var found: GeckoIPInfo?
            var lastError: Error?

            for url in Self.geoProviders {
                do {
                    let data = try await fetch(url)
                    if let info = parseGeoPayload(data) {
                        found = info
                        break
                    }
                } catch {
                    lastError = error
                }
            }

            if found == nil {
                for url in Self.publicIPEchoes {
                    do {
                        let data = try await fetch(url)
                        if let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                           let ip = object["ip"] as? String, !ip.isEmpty {
                            found = GeckoIPInfo(ip: ip)
                            break
                        }
                        if let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                           !text.isEmpty, !text.contains("<") {
                            found = GeckoIPInfo(ip: text)
                            break
                        }
                    } catch {
                        lastError = error
                    }
                }
            }

            guard var info = found else {
                throw lastError ?? GeckoNetworkError.noPublicIP
            }
            publicIP = info.ip
            ipInfo = info
            let key = ipqsKey.trimmingCharacters(in: .whitespacesAndNewlines)
            if !key.isEmpty {
                UserDefaults.standard.set(key, forKey: "gecko.ipqs.key")
                if let scored = try? await ipqsLookup(ip: info.ip, key: key) {
                    info.fraudScore = (scored["fraud_score"] as? NSNumber)?.intValue
                    info.ipqsProxy = scored["proxy"] as? Bool
                    info.ipqsVPN = scored["vpn"] as? Bool
                    info.ipqsTor = scored["tor"] as? Bool
                    info.ipqsRecentAbuse = scored["recent_abuse"] as? Bool
                    ipInfo = info
                }
            }
            status = "IP intelligence refreshed"
        } catch {
            status = "IP lookup failed: \(error.localizedDescription)"
        }
    }

    private static let pathSegmentAllowed = CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))

    /// Optional IPQS server-side IP reputation using a user-supplied IPQS API key.
    private func ipqsLookup(ip: String, key: String) async throws -> [String: Any] {
        guard let encodedKey = key.addingPercentEncoding(withAllowedCharacters: Self.pathSegmentAllowed),
              let encodedIP = ip.addingPercentEncoding(withAllowedCharacters: Self.pathSegmentAllowed),
              let url = URL(string: "https://ipqualityscore.com/api/json/ip/\(encodedKey)/\(encodedIP)?strictness=1&allow_public_access_points=true") else {
            throw GeckoNetworkError.badResponse
        }
        let data = try await fetch(url)
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              object["success"] as? Bool == true else {
            throw GeckoNetworkError.badResponse
        }
        return object
    }

    /// Public DNS-leak test using bash.ws (no vendor session required).
    func runDNSLeakTest() async {
        busy = true
        status = ""
        defer { busy = false }
        dnsReport = nil
        do {
            let idData = try await fetch(URL(string: "https://bash.ws/id")!)
            let id = (String(data: idData, encoding: .utf8) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)

            guard !id.isEmpty, id.count <= 80,
                  id.unicodeScalars.allSatisfy({ CharacterSet.alphanumerics.contains($0) }) else {
                throw GeckoNetworkError.badDNSID
            }

            for n in 1...5 {
                if let url = URL(string: "https://\(n).\(id).bash.ws/") {
                    _ = try? await dnsSession.data(from: url)
                }
            }
            try await Task.sleep(nanoseconds: 1_000_000_000)

            let data = try await fetch(URL(string: "https://bash.ws/dnsleak/test/\(id)?json")!)
            let records = try JSONDecoder().decode([GeckoBashWSRecord].self, from: data)
            let resolvers = records.filter { $0.type == "dns" }.map {
                GeckoDNSResolver(ip: $0.ip, country: $0.country, countryName: $0.country_name, asn: $0.asn, org: $0.org)
            }
            let conclusion = records.first(where: { $0.type == "conclusion" })?.ip
            dnsReport = GeckoDNSLeakReport(resolvers: resolvers, conclusion: conclusion)
            status = resolvers.isEmpty ? "No DNS resolvers observed yet" : "DNS leak test complete"
        } catch {
            status = "DNS leak test failed: \(error.localizedDescription)"
        }
    }

    /// Calls the configured proxy-rotation webhook, waits for settlement, and verifies egress change.
    @discardableResult
    func rotateProxy(waitSeconds: Double = 2.0) async -> GeckoRotationResult {
        let trimmed = rotateURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            let msg = trimmed.isEmpty ? "no rotate URL set" : "not a valid http(s) URL"
            rotationStatus = msg
            return GeckoRotationResult(ok: false, previousIP: nil, newIP: nil, changed: false, status: msg)
        }
        UserDefaults.standard.set(trimmed, forKey: "gecko.rotate.url")
        busy = true
        rotationStatus = "rotating…"
        defer { busy = false }
        let previousIP = try? await publicIPString()
        do {
            let (_, response) = try await session.data(from: url)
            let code = (response as? HTTPURLResponse)?.statusCode ?? 0
            guard (200..<300).contains(code) else {
                let msg = "rotation call failed: HTTP \(code)"
                rotationStatus = msg
                return GeckoRotationResult(ok: false, previousIP: previousIP, newIP: nil, changed: false, status: msg)
            }
            let delay = max(0.0, min(30.0, waitSeconds))
            if delay > 0 {
                try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            }
            let ip = try await publicIPString()
            publicIP = ip
            let changed = previousIP != nil && previousIP != ip
            let msg = changed
                ? "rotated · \(previousIP ?? "?") → \(ip)"
                : "rotated · egress \(ip)"
            rotationStatus = msg
            return GeckoRotationResult(ok: true, previousIP: previousIP, newIP: ip, changed: changed, status: msg)
        } catch {
            let msg = "rotation failed: \(error.localizedDescription)"
            rotationStatus = msg
            return GeckoRotationResult(ok: false, previousIP: previousIP, newIP: nil, changed: false, status: msg)
        }
    }

    private func publicIPString() async throws -> String {
        for url in Self.publicIPEchoes + Self.geoProviders {
            do {
                let data = try await fetch(url)
                if let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   let ip = object["ip"] as? String, !ip.isEmpty {
                    return ip
                }
                if let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !text.isEmpty, !text.contains("<") {
                    return text
                }
            } catch {
                continue
            }
        }
        throw GeckoNetworkError.noPublicIP
    }
}
