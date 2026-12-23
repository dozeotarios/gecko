import Foundation
import Network
import Combine
import UIKit

/// Gecko's on-device HTTP API (port 8080) for local and Pi-harness control.
final class GeckoLocalServer: ObservableObject {
    static let shared = GeckoLocalServer()

    let port: UInt16 = 8080
    @Published private(set) var isRunning = false
    @Published private(set) var lastError: String?
    @Published var gpsActive = false

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "gecko.local-api")
    private var spoofRunning = false

    private struct HTTPRequest {
        let method: String
        let path: String
        let query: [String: String]
        let headers: [String: String]
        let body: [String: Any]
    }

    private static let maxHeaderBytes = 16 * 1024
    private static let maxBodyBytes = 64 * 1024

    private init() {}

    /// Starts the TCP listener on the configured port if it is not already active.
    func start() {
        DispatchQueue.main.async {
            guard self.listener == nil else { return }
            do {
                let parameters = NWParameters.tcp
                parameters.allowLocalEndpointReuse = true
                guard let port = NWEndpoint.Port(rawValue: self.port) else { return }
                let listener = try NWListener(using: parameters, on: port)
                listener.stateUpdateHandler = { [weak self, weak listener] state in
                    DispatchQueue.main.async {
                        guard let self, let listener, self.listener === listener else { return }
                        switch state {
                        case .ready:
                            self.isRunning = true
                            self.lastError = nil
                        case .failed(let error):
                            listener.stateUpdateHandler = nil
                            listener.cancel()
                            self.listener = nil
                            self.isRunning = false
                            self.lastError = error.localizedDescription
                        case .cancelled:
                            listener.stateUpdateHandler = nil
                            self.listener = nil
                            self.isRunning = false
                        default:
                            break
                        }
                    }
                }
                listener.newConnectionHandler = { [weak self] connection in
                    self?.accept(connection)
                }
                self.listener = listener
                listener.start(queue: self.queue)
            } catch {
                self.listener = nil
                self.lastError = error.localizedDescription
                self.isRunning = false
            }
        }
    }

    func stop() {
        DispatchQueue.main.async {
            self.listener?.stateUpdateHandler = nil
            self.listener?.cancel()
            self.listener = nil
            self.isRunning = false
        }
    }

    private func accept(_ connection: NWConnection) {
        connection.start(queue: queue)
        receive(connection, Data())
    }

    private func parseQuery(_ raw: String) -> [String: String] {
        var result: [String: String] = [:]
        for pair in raw.split(separator: "&") {
            let parts = pair.split(separator: "=", maxSplits: 1)
            let key = String(parts[0]).removingPercentEncoding ?? String(parts[0])
            let val = parts.count > 1 ? (String(parts[1]).removingPercentEncoding ?? String(parts[1])) : ""
            if !key.isEmpty { result[key] = val }
        }
        return result
    }

    private func receive(_ connection: NWConnection, _ buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self else { connection.cancel(); return }
            if error != nil {
                connection.cancel()
                return
            }

            var accumulated = buffer
            if let data, !data.isEmpty {
                accumulated.append(data)
            } else if !isComplete {
                connection.cancel()
                return
            }

            let headerDelimiter = Data("\r\n\r\n".utf8)
            guard let separator = accumulated.range(of: headerDelimiter) else {
                if accumulated.count > Self.maxHeaderBytes {
                    self.send(connection, status: 431, object: ["error": "request headers too large"])
                } else if isComplete {
                    self.send(connection, status: 400, object: ["error": "incomplete request"])
                } else {
                    self.receive(connection, accumulated)
                }
                return
            }

            if separator.lowerBound > Self.maxHeaderBytes {
                self.send(connection, status: 431, object: ["error": "request headers too large"])
                return
            }

            let headerText = String(decoding: accumulated[..<separator.lowerBound], as: UTF8.self)
            let lines = headerText.components(separatedBy: "\r\n")
            let first = lines.first ?? ""
            let firstParts = first.split(separator: " ")
            guard firstParts.count >= 2 else {
                self.send(connection, status: 400, object: ["error": "bad request"])
                return
            }

            let method = String(firstParts[0]).uppercased()
            let targetParts = firstParts[1].split(separator: "?", maxSplits: 1)
            let path = String(targetParts[0])
            let query = targetParts.count > 1 ? self.parseQuery(String(targetParts[1])) : [:]

            var headers: [String: String] = [:]
            var parsedContentLength: Int?
            for line in lines.dropFirst() {
                guard let colon = line.firstIndex(of: ":") else { continue }
                let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
                if k == "content-length" {
                    guard let value = Int(v), value >= 0 else {
                        self.send(connection, status: 400, object: ["error": "invalid content-length"])
                        return
                    }
                    if let existing = parsedContentLength, existing != value {
                        self.send(connection, status: 400, object: ["error": "conflicting content-length"])
                        return
                    }
                    parsedContentLength = value
                }
            }

            let contentLength = parsedContentLength ?? 0
            if contentLength > Self.maxBodyBytes {
                self.send(connection, status: 413, object: ["error": "payload too large"])
                return
            }

            let bodyBytes = accumulated[separator.upperBound...]
            if bodyBytes.count > Self.maxBodyBytes && contentLength == 0 {
                self.send(connection, status: 413, object: ["error": "payload too large"])
                return
            }
            guard bodyBytes.count >= contentLength else {
                if isComplete {
                    self.send(connection, status: 400, object: ["error": "incomplete body"])
                } else {
                    self.receive(connection, accumulated)
                }
                return
            }

            let bodyData = Data(bodyBytes.prefix(contentLength))
            var body: [String: Any] = [:]
            if !bodyData.isEmpty,
               let object = try? JSONSerialization.jsonObject(with: bodyData),
               let dictionary = object as? [String: Any] {
                body = dictionary
            }

            let request = HTTPRequest(method: method, path: path, query: query, headers: headers, body: body)
            Task { @MainActor in
                await self.route(request, connection: connection)
            }
        }
    }

    private func sendEmpty(_ connection: NWConnection, status: Int, reason: String) {
        let headers = [
            "HTTP/1.1 \(status) \(reason)",
            "Content-Length: 0",
            "Connection: close",
            "Access-Control-Allow-Origin: *",
            "Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS",
            "Access-Control-Allow-Headers: Content-Type, X-Gecko-Token, Authorization",
            "",
            ""
        ].joined(separator: "\r\n")
        connection.send(content: Data(headers.utf8), completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    private func send(_ connection: NWConnection, status: Int, object: [String: Any]) {
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 201: reason = "Created"
        case 202: reason = "Accepted"
        case 400: reason = "Bad Request"
        case 401: reason = "Unauthorized"
        case 404: reason = "Not Found"
        case 405: reason = "Method Not Allowed"
        case 409: reason = "Conflict"
        case 413: reason = "Payload Too Large"
        case 431: reason = "Request Header Fields Too Large"
        case 500: reason = "Internal Server Error"
        default: reason = "OK"
        }

        let data = (try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])) ?? Data("{\"error\":\"encoding failed\"}".utf8)
        let headers = [
            "HTTP/1.1 \(status) \(reason)",
            "Content-Type: application/json; charset=utf-8",
            "Content-Length: \(data.count)",
            "Connection: close",
            "Access-Control-Allow-Origin: *",
            "Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS",
            "Access-Control-Allow-Headers: Content-Type, X-Gecko-Token, Authorization",
            "Cache-Control: no-store",
            "",
            ""
        ].joined(separator: "\r\n")
        connection.send(content: Data(headers.utf8) + data, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    private func isAuthorized(_ request: HTTPRequest) -> Bool {
        guard UserDefaults.standard.bool(forKey: "gecko.api.require_auth") else { return true }
        let expected = RemoteAPIServer.token
        if request.headers["x-gecko-token"] == expected { return true }
        if let auth = request.headers["authorization"], auth == "Bearer \(expected)" { return true }
        return false
    }

    @MainActor
    private func route(_ request: HTTPRequest, connection: NWConnection) async {
        if request.method == "OPTIONS" {
            sendEmpty(connection, status: 204, reason: "No Content")
            return
        }

        var path = request.path
        if path == "/api/v1" {
            path = "/"
        } else if path.hasPrefix("/api/v1/") {
            path = String(path.dropFirst(7))
        }
        if path.isEmpty { path = "/" }

        if path != "/ping" && path != "/health" && !isAuthorized(request) {
            send(connection, status: 401, object: ["error": "unauthorized"])
            return
        }

        switch (request.method, path) {
        case ("GET", "/"), ("GET", "/docs"):
            send(connection, status: 200, object: docs())
        case ("GET", "/ping"), ("GET", "/health"):
            send(connection, status: 200, object: [
                "ok": true,
                "version": "v2",
                "service": "Gecko Device API",
                "keepalive": kaenabled
            ])
        case ("GET", "/status"):
            send(connection, status: 200, object: statusObject())

        case ("GET", "/keepalive"):
            send(connection, status: 200, object: ["ok": true, "enabled": kaenabled])
        case ("POST", "/keepalive"):
            if let enabled = request.body["enabled"] as? Bool {
                if enabled != kaenabled { toggleka() }
                UserDefaults.standard.set(kaenabled, forKey: "keepalive")
            } else {
                toggleka()
                UserDefaults.standard.set(kaenabled, forKey: "keepalive")
            }
            send(connection, status: 200, object: ["ok": true, "enabled": kaenabled])

        case ("POST", "/engine/arm"):
            let wait = (request.body["wait"] as? Bool) ?? (request.query["wait"] == "1")
            if wait {
                let (ok, err) = await GeckoManager.shared.prepareForAppActionAsync(acquireLease: false)
                send(connection, status: ok ? 200 : 500, object: [
                    "ok": ok,
                    "error": err ?? NSNull(),
                    "status": statusObject()
                ])
            } else {
                GeckoManager.shared.prepareForAppAction(acquireLease: false) { ok, err in
                    globallogger.log("[local-api] engine/arm finished ok=\(ok) err=\(err ?? "none")")
                }
                send(connection, status: 202, object: ["accepted": true, "note": "poll GET /status until full_stack_ready=true"])
            }

        case ("POST", "/engine/teardown"):
            let wait = (request.body["wait"] as? Bool) ?? (request.query["wait"] == "1")
            if wait {
                let (ok, err) = await GeckoManager.shared.teardownAppActionAsync()
                send(connection, status: ok ? 200 : 500, object: [
                    "ok": ok,
                    "error": err ?? NSNull(),
                    "status": statusObject()
                ])
            } else {
                GeckoManager.shared.teardownAppAction { ok, err in
                    globallogger.log("[local-api] engine/teardown finished ok=\(ok) err=\(err ?? "none")")
                }
                send(connection, status: 202, object: ["accepted": true])
            }

        case ("POST", "/respring"):
            let reloadLS = (request.body["reload_launch_services"] as? Bool) ?? false
            GeckoManager.shared.respring(reloadLaunchServices: reloadLS)
            send(connection, status: 200, object: ["ok": true, "reload_launch_services": reloadLS])

        case ("GET", "/targets"):
            let targets: [[String: Any]] = ProfileTargets.effective().map {
                ["label": $0.label, "keywords": $0.keywords, "groups": $0.groups]
            }
            let installed = gecko_installed_user_apps()
            send(connection, status: 200, object: ["targets": targets, "installed_apps": installed])

        case ("POST", "/targets"):
            guard let bundleID = (request.body["bundle_id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !bundleID.isEmpty else {
                send(connection, status: 400, object: ["error": "missing bundle_id"])
                return
            }
            let name = (request.body["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let displayName = (name?.isEmpty == false) ? name! : (bundleID.split(separator: ".").last.map(String.init) ?? bundleID)
            let def = CustomTargetStore.target(forInstalledApp: bundleID, name: displayName)
            CustomTargetStore.add(def)
            send(connection, status: 201, object: [
                "ok": true,
                "target": ["label": def.label, "keywords": def.keywords, "groups": def.groups]
            ])

        case ("GET", "/containers"):
            send(connection, status: 200, object: [
                "containers": containerRows(),
                "active_container_id": GeckoContainerStore.shared.activeContainerID ?? NSNull()
            ])

        case ("POST", "/containers"):
            guard let profilesMap = request.body["profiles"] as? [String: String], !profilesMap.isEmpty else {
                send(connection, status: 400, object: ["error": "missing profiles map { appLabel: profileId }"])
                return
            }
            let name = (request.body["name"] as? String) ?? ""
            let container = GeckoContainerStore.shared.create(name: name, profiles: profilesMap)
            send(connection, status: 201, object: [
                "ok": true,
                "container": [
                    "id": container.id,
                    "name": container.name,
                    "apps": container.appLabels,
                    "profiles": container.profiles
                ]
            ])

        case ("POST", "/containers/switch"):
            guard let id = request.body["id"] as? String,
                  let container = GeckoContainerStore.shared.containers.first(where: { $0.id == id }) else {
                send(connection, status: 400, object: ["error": "unknown container id"])
                return
            }
            let keepArmed = (request.body["keep_armed"] as? Bool) ?? false
            let result = await switchContainer(container, keepArmed: keepArmed)
            send(connection, status: result.status, object: result.body)

        case ("POST", "/containers/rename"):
            guard let id = request.body["id"] as? String,
                  let name = request.body["name"] as? String,
                  GeckoContainerStore.shared.rename(id, to: name) else {
                send(connection, status: 400, object: ["error": "rename failed"])
                return
            }
            send(connection, status: 200, object: ["ok": true, "id": id, "name": name])

        case ("DELETE", "/containers/all"):
            GeckoContainerStore.shared.deleteAll()
            send(connection, status: 200, object: ["ok": true, "deleted": "all"])

        case ("DELETE", let p) where p.hasPrefix("/containers/"):
            let id = String(p.dropFirst("/containers/".count)).removingPercentEncoding ?? String(p.dropFirst("/containers/".count))
            if id == "all" {
                GeckoContainerStore.shared.deleteAll()
                send(connection, status: 200, object: ["ok": true, "deleted": "all"])
            } else if GeckoContainerStore.shared.delete(id) {
                send(connection, status: 200, object: ["ok": true, "deleted": id])
            } else {
                send(connection, status: 409, object: ["error": "cannot delete active or unknown container"])
            }

        case ("GET", "/profiles"):
            let rows: [[String: Any]] = ProfileStore.shared.profiles.map { p in
                [
                    "id": p.id,
                    "app": p.appLabel,
                    "label": p.label,
                    "bundle_id": p.bundleID,
                    "active": p.isActive,
                    "summary": p.summary ?? ""
                ]
            }
            send(connection, status: 200, object: ["profiles": rows])

        case ("DELETE", let p) where p.hasPrefix("/profiles/"):
            let id = String(p.dropFirst("/profiles/".count)).removingPercentEncoding ?? String(p.dropFirst("/profiles/".count))
            guard ProfileStore.shared.profiles.contains(where: { $0.id == id }) else {
                send(connection, status: 404, object: ["error": "unknown profile id"])
                return
            }
            ProfileStore.shared.deleteProfile(id)
            send(connection, status: 200, object: ["ok": true, "deleted": id])

        case ("POST", "/spoof"):
            let result = await spoof(body: request.body)
            send(connection, status: result.status, object: result.body, requestID: result.requestID)

        case ("POST", "/gps/start"):
            await gpsStart(body: request.body, connection: connection)
        case ("POST", "/gps/stop"):
            let rc = gecko_locationsim_stop()
            gpsActive = false
            send(connection, status: rc == 0 ? 200 : 500, object: ["success": rc == 0, "gps": ["active": false]])

        case ("POST", "/rotate/url"):
            guard let url = request.body["url"] as? String else {
                send(connection, status: 400, object: ["error": "missing url"])
                return
            }
            guard url.lowercased().hasPrefix("http://") || url.lowercased().hasPrefix("https://") else {
                send(connection, status: 400, object: ["error": "not a valid http(s) URL"])
                return
            }
            UserDefaults.standard.set(url, forKey: "gecko.rotate.url")
            send(connection, status: 200, object: ["ok": true, "url": url])
        case ("GET", "/rotate/url"):
            send(connection, status: 200, object: ["url": UserDefaults.standard.string(forKey: "gecko.rotate.url") ?? ""])
        case ("POST", "/rotate"):
            let waitSeconds = (request.body["wait_s"] as? NSNumber)?.doubleValue ?? 2.0
            let model = GeckoNetworkModel()
            let result = await model.rotateProxy(waitSeconds: waitSeconds)
            let statusCode = result.ok ? 200 : (result.status.contains("URL") ? 400 : 500)
            send(connection, status: statusCode, object: [
                "ok": result.ok,
                "previous_ip": result.previousIP ?? NSNull(),
                "new_ip": result.newIP ?? NSNull(),
                "changed": result.changed,
                "status": result.status
            ])

        case ("GET", "/ipintel"):
            await ipintel(query: request.query, connection: connection)
        case ("GET", "/ipintel/dns"):
            await dnsLeak(connection: connection)
        case ("GET", "/ipintel/keys"):
            send(connection, status: 200, object: maskedKeys())
        case ("PUT", "/ipintel/keys"):
            var saved: [String] = []
            for key in ["abuseipdb", "proxycheck", "ipqs"] {
                if let value = request.body[key] as? String {
                    let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                    if trimmed.isEmpty { UserDefaults.standard.removeObject(forKey: "gecko.ipintel.\(key)") }
                    else { UserDefaults.standard.set(trimmed, forKey: "gecko.ipintel.\(key)") }
                    if key == "ipqs" {
                        if trimmed.isEmpty { UserDefaults.standard.removeObject(forKey: "gecko.ipqs.key") }
                        else { UserDefaults.standard.set(trimmed, forKey: "gecko.ipqs.key") }
                    }
                    saved.append(key)
                }
            }
            if let expected = request.body["expected_country"] as? String {
                let trimmed = expected.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
                if trimmed.isEmpty { UserDefaults.standard.removeObject(forKey: "gecko.expected.country") }
                else { UserDefaults.standard.set(trimmed, forKey: "gecko.expected.country") }
                saved.append("expected_country")
            }
            send(connection, status: 200, object: ["ok": true, "saved": saved])

        default:
            send(connection, status: 404, object: ["error": "not found", "method": request.method, "path": request.path])
        }
    }

    // MARK: - Status / docs

    @MainActor
    private func statusObject() -> [String: Any] {
        let manager = GeckoManager.shared
        return [
            "ok": true,
            "version": "v2",
            "exploit_ready": manager.dsready,
            "engine_running": manager.dsrunning || manager.actionPreparationRunning,
            "vfs_ready": manager.vfsready,
            "sandbox_ready": manager.sbxready,
            "full_stack_ready": manager.appActionEnvironmentReady,
            "lease_active": manager.appActionLeaseActive,
            "has_offsets": GeckoManager.hasKernelcacheOffsets(),
            "launchd_quarantined": RemoteCall.launchdRemoteCallRequiresReboot(),
            "remote_call_ready": manager.rcready,
            "keepalive": kaenabled,
            "kernel_base": String(format: "0x%llx", manager.kernbase),
            "gps": ["active": gpsActive],
            "active_container_id": GeckoContainerStore.shared.activeContainerID ?? NSNull()
        ]
    }

    @MainActor
    private func containerRows() -> [[String: Any]] {
        GeckoContainerStore.shared.containers.map { c in
            ["id": c.id, "name": c.name, "apps": c.appLabels, "active": c.id == GeckoContainerStore.shared.activeContainerID, "profiles": c.profiles]
        }
    }

    private func docs() -> [String: Any] {
        [
            "name": "Gecko Device API",
            "version": "v2",
            "base": "http://<phone-ip>:\(port)",
            "authenticated": UserDefaults.standard.bool(forKey: "gecko.api.require_auth"),
            "endpoints": [
                "GET /ping", "GET /status", "GET /keepalive", "POST /keepalive",
                "POST /engine/arm", "POST /engine/teardown", "POST /respring",
                "GET /targets", "POST /targets", "GET /profiles", "DELETE /profiles/<id>",
                "POST /spoof", "GET /containers", "POST /containers",
                "POST /containers/switch", "POST /containers/rename",
                "DELETE /containers/<id>", "DELETE /containers/all",
                "POST /gps/start", "POST /gps/stop",
                "GET /ipintel", "GET /ipintel/dns", "GET /ipintel/keys", "PUT /ipintel/keys",
                "POST /rotate/url", "GET /rotate/url", "POST /rotate"
            ]
        ]
    }

    // MARK: - IP Intel

    @MainActor
    private func ipintel(query: [String: String], connection: NWConnection) async {
        let model = GeckoNetworkModel()
        await model.refreshIPInfo()
        guard let info = model.ipInfo else {
            send(connection, status: 500, object: ["success": false, "error": model.status])
            return
        }
        let expectedOverride = query["expected_country"]
        let effectiveExpected = (expectedOverride ?? model.expectedCountry)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .uppercased()
        var object: [String: Any] = [
            "success": true,
            "ip": info.ip,
            "country": info.country ?? "",
            "country_code": info.countryCode ?? "",
            "city": info.city ?? "",
            "region": info.region ?? "",
            "isp": info.isp ?? "",
            "asn": info.asn ?? "",
            "expected_country": effectiveExpected,
            "coherence": model.coherenceVerdict(expected: expectedOverride),
            "source": "geo+echo"
        ]
        if let lat = info.latitude { object["latitude"] = lat }
        if let lon = info.longitude { object["longitude"] = lon }
        if let score = info.fraudScore { object["fraud_score"] = score }
        for (name, value) in [("proxy", info.ipqsProxy), ("vpn", info.ipqsVPN), ("tor", info.ipqsTor), ("recent_abuse", info.ipqsRecentAbuse)] {
            if let value { object[name] = value }
        }
        send(connection, status: 200, object: object)
    }

    @MainActor
    private func dnsLeak(connection: NWConnection) async {
        let model = GeckoNetworkModel()
        await model.runDNSLeakTest()
        guard let report = model.dnsReport else {
            send(connection, status: 500, object: ["success": false, "error": model.status])
            return
        }
        let rows: [[String: Any]] = report.resolvers.map {
            ["ip": $0.ip, "country": $0.country ?? "", "country_name": $0.countryName ?? "", "asn": $0.asn ?? "", "org": $0.org ?? ""]
        }
        let leak = (report.conclusion ?? "").lowercased().contains("leaking") && !(report.conclusion ?? "").lowercased().contains("not leaking")
        send(connection, status: 200, object: ["success": true, "resolvers": rows, "conclusion": report.conclusion ?? "", "_verdict": leak ? "leak" : "clean", "source": "bash.ws"])
    }

    private func masked(_ value: String?) -> String {
        guard let value, !value.isEmpty else { return "" }
        if value.count <= 7 { return String(repeating: "•", count: value.count) }
        return String(value.prefix(4)) + "…" + String(value.suffix(3))
    }

    private func maskedKeys() -> [String: Any] {
        [
            "abuseipdb": masked(UserDefaults.standard.string(forKey: "gecko.ipintel.abuseipdb")),
            "proxycheck": masked(UserDefaults.standard.string(forKey: "gecko.ipintel.proxycheck")),
            "ipqs": masked(UserDefaults.standard.string(forKey: "gecko.ipintel.ipqs")),
            "expected_country": UserDefaults.standard.string(forKey: "gecko.expected.country") ?? ""
        ]
    }

    // MARK: - GPS

    @MainActor
    private func gpsStart(body: [String: Any], connection: NWConnection) async {
        guard UIApplication.shared.applicationState == .active else {
            send(connection, status: 409, object: ["error": "foreground_required"])
            return
        }
        let lat = (body["lat"] as? NSNumber)?.doubleValue ?? 41.3874
        let lon = (body["lon"] as? NSNumber)?.doubleValue ?? 2.1686
        let rc = gecko_locationsim_start(lat, lon)
        if rc == 0 { gpsActive = true }
        send(connection, status: rc == 0 ? 200 : 500, object: [
            "success": rc == 0,
            "gps": ["active": gpsActive],
            "lat": lat,
            "lon": lon,
            "error": rc == 0 ? NSNull() : String(cString: gecko_locationsim_last_error()),
            "note": "Requires com.apple.locationd.simulation entitlement in the running binary."
        ])
    }

    // MARK: - Container switch

    @MainActor
    private func switchContainer(_ container: GeckoContainer, keepArmed: Bool) async -> (status: Int, body: [String: Any]) {
        let manager = GeckoManager.shared
        let effective = ProfileTargets.effective()
        var steps: [(ProfileTargetDef, SavedProfile)] = []
        for app in container.appLabels {
            guard let profileID = container.profiles[app],
                  let target = effective.first(where: { $0.label == app }),
                  let profile = ProfileStore.shared.profiles.first(where: { $0.id == profileID }) else {
                return (400, ["success": false, "error": "missing profile for \(app)"])
            }
            steps.append((target, profile))
        }
        guard !steps.isEmpty else { return (400, ["success": false, "error": "container has no profiles"]) }

        if RemoteCall.launchdRemoteCallRequiresReboot() && !RemoteCall.repairLaunchdResidueIfNeeded() {
            return (409, ["success": false, "error": "launchd_quarantined_reboot_required", "requires_reboot": true])
        }

        let (prepOK, prepErr) = await manager.prepareForAppActionAsync(acquireLease: true)
        guard prepOK else {
            if !manager.appActionLeaseActive { _ = await manager.teardownAppActionAsync() }
            return (409, ["success": false, "error": prepErr ?? "exploit preparation failed"])
        }

        guard manager.reserveIDFVWorkflow() else {
            if keepArmed { manager.releaseAppActionLease() } else { _ = await manager.teardownAppActionAsync() }
            return (409, ["success": false, "error": "identity operation busy"])
        }

        let result: (ok: Bool, error: String?, requiresReboot: Bool, modifiedAny: Bool, stepResults: [[String: Any]]) = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                guard manager.beginReservedIDFVWorkflow() else {
                    DispatchQueue.main.async {
                        continuation.resume(returning: (false, "could not start identity workflow", false, false, []))
                    }
                    return
                }
                defer { manager.endIDFVWorkflow() }

                var failure: String?
                var rebootRequired = false
                var modifiedAny = false
                var stepResults: [[String: Any]] = []

                for (target, profile) in steps {
                    let active = DispatchQueue.main.sync { ProfileStore.shared.activeProfile(app: target.label) }
                    let checkInDir = (active != nil && active?.id != profile.id)
                        ? ProfileStore.shared.profileDir(active!.id)
                        : nil

                    let outcome = ProfileEngine.shared.switchToProfile(
                        target: target,
                        dir: ProfileStore.shared.profileDir(profile.id),
                        checkInDir: checkInDir
                    )

                    if outcome.liveStateModified { modifiedAny = true }
                    if outcome.requiresReboot || RemoteCall.launchdRemoteCallRequiresReboot() {
                        rebootRequired = true
                    }

                    stepResults.append([
                        "app": target.label,
                        "profile_id": profile.id,
                        "verified": outcome.verified,
                        "requires_reboot": outcome.requiresReboot,
                        "errors": outcome.errors
                    ])

                    DispatchQueue.main.sync {
                        if let active, active.id != profile.id, let checkedIn = outcome.checkedInProfile {
                            ProfileStore.shared.recordCheckpoint(id: active.id, outcome: checkedIn)
                            ProfileStore.shared.save()
                        }
                        if outcome.verified {
                            ProfileStore.shared.setActive(id: profile.id)
                        } else if outcome.liveStateModified && !outcome.rollbackSucceeded {
                            ProfileStore.shared.deactivateAll(app: target.label)
                            ProfileStore.shared.save()
                        }
                    }

                    guard outcome.verified && !rebootRequired else {
                        failure = "switch \(target.label) failed"
                        break
                    }
                }

                DispatchQueue.main.async {
                    if failure == nil && !rebootRequired {
                        GeckoContainerStore.shared.setActive(container.id)
                    }
                    continuation.resume(returning: (failure == nil && !rebootRequired, failure, rebootRequired, modifiedAny, stepResults))
                }
            }
        }

        var teardownError: String?
        if keepArmed {
            manager.releaseAppActionLease()
        } else {
            let (_, tErr) = await manager.teardownAppActionAsync()
            teardownError = tErr
        }

        let body: [String: Any] = [
            "success": result.ok && teardownError == nil,
            "container_id": container.id,
            "container_name": container.name,
            "steps": result.stepResults,
            "requires_reboot": result.requiresReboot,
            "respring_recommended": result.modifiedAny && !result.requiresReboot && teardownError == nil,
            "error": result.error ?? NSNull(),
            "teardown_error": teardownError ?? NSNull()
        ]
        return (result.ok && teardownError == nil ? 200 : 500, body)
    }

    // MARK: - Spoof (save + fresh identity + container creation)

    private func targetForBundleOrLabel(_ token: String, effective: [ProfileTargetDef]) -> ProfileTargetDef? {
        let map = [
            "com.burbn.instagram": "Instagram", "com.burbn.barcelona": "Threads",
            "com.toyopagroup.picaboo": "Snapchat", "com.zhiliaoapp.musically": "TikTok",
            "com.badoo.Badoo": "Badoo", "com.3nder.threender": "Feeld",
            "com.vinted.vinted": "Vinted", "com.facebook.Facebook": "Meta",
            "com.facebook.Messenger": "Meta", "com.tinder": "Tinder",
            "co.hinge": "Hinge", "com.okcupid.okcupid": "OKCupid", "com.reddit.reddit": "Reddit"
        ]
        if let mapped = map[token], let found = effective.first(where: { $0.label == mapped }) {
            return found
        }
        let lower = token.lowercased()
        if let byLabel = effective.first(where: { $0.label.lowercased() == lower }) {
            return byLabel
        }
        if let byKeyword = effective.first(where: { $0.keywords.contains(where: { $0.lowercased() == lower }) }) {
            return byKeyword
        }
        return nil
    }

    private func installedTargets(from effective: [ProfileTargetDef]) -> [ProfileTargetDef] {
        let installedBundleIDs = gecko_installed_user_apps()
            .compactMap { $0["bundleIdentifier"]?.lowercased() }
        guard !installedBundleIDs.isEmpty else { return [] }
        return effective.filter { target in
            installedBundleIDs.contains { bid in
                target.keywords.contains { kw in bid.contains(kw.lowercased()) }
            }
        }
    }

    @MainActor
    private func spoof(body: [String: Any]) async -> (status: Int, body: [String: Any], requestID: String) {
        let requestID = UUID().uuidString
        let manager = GeckoManager.shared
        guard !spoofRunning else {
            return (409, ["success": false, "error": "spoof already running", "steps": [], "failed_steps": []], requestID)
        }

        let effective = ProfileTargets.effective()
        let requested = body["apps"] as? [String]
        let keepArmed = (body["keep_armed"] as? Bool) ?? false
        var targets: [ProfileTargetDef] = []
        if let requested, !requested.isEmpty {
            for item in requested {
                if let target = targetForBundleOrLabel(item, effective: effective) {
                    if !targets.contains(where: { $0.label == target.label }) {
                        targets.append(target)
                    }
                }
            }
        } else {
            targets = installedTargets(from: effective)
        }
        if targets.isEmpty {
            return (400, ["success": false, "error": "no matching installed apps found", "steps": [], "failed_steps": []], requestID)
        }

        if RemoteCall.launchdRemoteCallRequiresReboot() && !RemoteCall.repairLaunchdResidueIfNeeded() {
            return (409, ["success": false, "error": "launchd_quarantined_reboot_required", "requires_reboot": true, "steps": [], "failed_steps": []], requestID)
        }

        let (prepOK, prepErr) = await manager.prepareForAppActionAsync(acquireLease: true)
        guard prepOK else {
            if !manager.appActionLeaseActive { _ = await manager.teardownAppActionAsync() }
            return (409, ["success": false, "error": prepErr ?? "exploit preparation failed", "steps": [], "failed_steps": []], requestID)
        }

        guard manager.reserveIDFVWorkflow() else {
            if keepArmed { manager.releaseAppActionLease() } else { _ = await manager.teardownAppActionAsync() }
            return (409, ["success": false, "error": "identity operation busy", "steps": [], "failed_steps": []], requestID)
        }

        spoofRunning = true
        let customName = (body["container_name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let containerName = (customName?.isEmpty == false) ? customName! : "Container \(GeckoContainerStore.shared.containers.count + 1)"

        let outcome: (ok: Bool, error: String?, failed: [String], steps: [[String: Any]], id: String?, requiresReboot: Bool, modifiedAny: Bool) = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                guard manager.beginReservedIDFVWorkflow() else {
                    DispatchQueue.main.async {
                        continuation.resume(returning: (false, "could not start identity workflow", [], [], nil, false, false))
                    }
                    return
                }
                defer { manager.endIDFVWorkflow() }

                var profiles: [String: String] = [:]
                var steps: [[String: Any]] = []
                var failed: [String] = []
                var rebootRequired = false
                var modifiedAny = false

                for target in targets {
                    let id = UUID().uuidString
                    let dir = ProfileStore.shared.profileDir(id)
                    let result = ProfileEngine.shared.saveProfile(target: target, dir: dir)

                    if result.liveStateModified { modifiedAny = true }
                    if result.requiresReboot || RemoteCall.launchdRemoteCallRequiresReboot() {
                        rebootRequired = true
                    }

                    steps.append([
                        "id": target.label.lowercased(),
                        "app": target.label,
                        "profile_id": id,
                        "success": result.verified,
                        "archive_verified": result.archiveVerified,
                        "requires_reboot": result.requiresReboot,
                        "errors": result.errors
                    ])

                    if result.archiveVerified {
                        let summary = "kc \(result.keychainCaptured) · files \(result.containerItems) · sys \(result.systemCaptured) · tcc \(result.tccCaptured)"
                        let profile = SavedProfile(
                            id: id,
                            appLabel: target.label,
                            bundleID: result.bundleID,
                            createdAt: Date(),
                            label: containerName,
                            isActive: result.rollbackSucceeded,
                            mgUUID1: result.mgUUID1,
                            mgUUID2: result.mgUUID2,
                            summary: summary
                        )
                        DispatchQueue.main.sync {
                            if result.verified || (result.liveStateModified && !result.rollbackSucceeded) {
                                ProfileStore.shared.deactivateAll(app: target.label)
                            }
                            ProfileStore.shared.profiles.append(profile)
                            ProfileStore.shared.save()
                        }
                        profiles[target.label] = id
                    } else {
                        try? FileManager.default.removeItem(atPath: dir)
                    }

                    guard result.verified && !rebootRequired else {
                        failed.append(target.label.lowercased())
                        break
                    }
                }

                DispatchQueue.main.async {
                    if failed.isEmpty && !rebootRequired && !profiles.isEmpty {
                        let container = GeckoContainerStore.shared.create(name: containerName, profiles: profiles)
                        continuation.resume(returning: (true, nil, [], steps, container.id, false, modifiedAny))
                    } else {
                        continuation.resume(returning: (false, rebootRequired ? "requires_reboot" : "spoof_incomplete", failed, steps, nil, rebootRequired, modifiedAny))
                    }
                }
            }
        }

        var teardownError: String?
        if keepArmed {
            manager.releaseAppActionLease()
        } else {
            let (_, tErr) = await manager.teardownAppActionAsync()
            teardownError = tErr
        }
        spoofRunning = false

        let ok = outcome.ok && teardownError == nil
        var payload: [String: Any] = [
            "success": ok,
            "failed_steps": outcome.failed,
            "steps": outcome.steps,
            "requires_reboot": outcome.requiresReboot,
            "respring_recommended": outcome.modifiedAny && !outcome.requiresReboot && teardownError == nil,
            "teardown_error": teardownError ?? NSNull()
        ]
        if let id = outcome.id {
            payload["container_id"] = id
            payload["container_name"] = containerName
        }
        if let err = outcome.error {
            payload["error"] = err
        }
        return (ok ? 200 : 500, payload, requestID)
    }
}

private extension GeckoLocalServer {
    func send(_ connection: NWConnection, status: Int, object: [String: Any], requestID: String?) {
        var copy = object
        if let requestID { copy["request_id"] = requestID }
        send(connection, status: status, object: copy)
    }
}
