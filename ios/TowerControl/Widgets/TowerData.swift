import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Model and Prometheus access for the widgets. Foundation only, so it is unit-tested on Linux (ios/TowerControl/Tests).
// Data comes from Tower Control's token-gated read-only endpoint: <server>/phonebox/api/query?query=…&t=<token>.

struct NodeStat: Codable, Hashable, Identifiable {
    var id: String { name }
    let name: String
    let ready: Bool
    let cpu: Double?   // %
    let mem: Double?   // %
    let temp: Double?  // hottest sensor, °C
    let gpu: Double?   // %, nil without a GPU
}

struct ClusterSnapshot: Codable, Hashable {
    let date: Date
    let nodes: [NodeStat]
    let pods: Int?
    let alerts: Int
    var readyCount: Int { nodes.filter(\.ready).count }

    static let placeholder = ClusterSnapshot(date: Date(), nodes: [
        NodeStat(name: "talosmaster", ready: true, cpu: 14, mem: 18, temp: 40, gpu: nil),
        NodeStat(name: "talosnode1", ready: true, cpu: 9, mem: 29, temp: 61, gpu: 0),
        NodeStat(name: "talos-wvd-ehu", ready: true, cpu: 9, mem: 13, temp: 28, gpu: nil),
    ], pods: 109, alerts: 0)
}

enum TowerError: LocalizedError {
    case badURL, unauthorized, http(Int), badResponse
    var errorDescription: String? {
        switch self {
        case .badURL: return "Invalid Tower URL"
        case .unauthorized: return "Wrong or missing token"
        case .http(let code): return "Tower answered HTTP \(code)"
        case .badResponse: return "Unexpected answer from Tower"
        }
    }
}

enum TowerAPI {
    // Same PromQL as apps/tower/phonebox.html.
    static let queries: [String: String] = [
        "info": "kube_node_info",
        "ready": "kube_node_status_condition{condition=\"Ready\",status=\"true\"}",
        "cpu": "100 * (1 - avg by (instance) (rate(node_cpu_seconds_total{mode=\"idle\"}[2m])))",
        "mem": "100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)",
        "temp": "max by (instance) (node_hwmon_temp_celsius)",
        "pods": "count(kube_pod_status_phase{phase=\"Running\"} == 1)",
        "alerts": "count(ALERTS{alertstate=\"firing\",alertname!~\"Watchdog|InfoInhibitor\"}) or vector(0)",
        "gpu": "100 * nvidia_smi_utilization_gpu_ratio",
    ]

    typealias Sample = (labels: [String: String], value: Double)

    static func queryURL(server: String, token: String, query: String) -> URL? {
        guard var c = URLComponents(string: server.trimmingCharacters(in: .whitespacesAndNewlines)),
              c.scheme == "https" || c.scheme == "http", c.host?.isEmpty == false else { return nil }
        c.path = (c.path.hasSuffix("/") ? String(c.path.dropLast()) : c.path) + "/phonebox/api/query"
        // "+" means a space in a query string: encode it (and the rest of the reserved set) by hand
        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: "+&=?#")
        let enc = { (s: String) in s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s }
        c.percentEncodedQuery = "query=\(enc(query))&t=\(enc(token))"
        return c.url
    }

    /// The samples of a Prometheus instant-query vector answer.
    static func parseVector(_ data: Data) throws -> [Sample] {
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              root["status"] as? String == "success",
              let d = root["data"] as? [String: Any],
              let result = d["result"] as? [[String: Any]] else { throw TowerError.badResponse }
        return result.compactMap { r in
            guard let labels = r["metric"] as? [String: String],
                  let v = r["value"] as? [Any], v.count == 2,
                  let s = v[1] as? String, let value = Double(s), value.isFinite else { return nil }
            return (labels, value)
        }
    }

    /// Joins the query answers into one snapshot (node-exporter series are keyed by IP, kube-state-metrics by node name).
    static func snapshot(_ r: [String: [Sample]], date: Date = Date()) -> ClusterSnapshot {
        let info = r["info"] ?? []
        var ipToNode: [String: String] = [:]
        for s in info { if let ip = s.labels["internal_ip"], let n = s.labels["node"] { ipToNode[ip] = n } }
        func byInstance(_ k: String) -> [String: Double] {
            var out: [String: Double] = [:]
            for s in r[k] ?? [] {
                let ip = String((s.labels["instance"] ?? "").split(separator: ":").first ?? "")
                if let n = ipToNode[ip] { out[n] = s.value }
            }
            return out
        }
        func byNode(_ k: String) -> [String: Double] {
            var out: [String: Double] = [:]
            for s in r[k] ?? [] { if let n = s.labels["node"] { out[n] = s.value } }
            return out
        }
        let ready = byNode("ready"), cpu = byInstance("cpu"), mem = byInstance("mem"), temp = byInstance("temp"), gpu = byNode("gpu")
        let names = Set(info.compactMap { $0.labels["node"] }).sorted()
        let nodes = names.map { n in
            NodeStat(name: n, ready: ready[n] == 1, cpu: cpu[n], mem: mem[n], temp: temp[n], gpu: gpu[n])
        }
        return ClusterSnapshot(date: date, nodes: nodes,
                               pods: (r["pods"]?.first?.value).map { Int($0) },
                               alerts: Int(r["alerts"]?.first?.value ?? 0))
    }

    static func fetch(server: String, token: String, session: URLSession = .shared) async throws -> ClusterSnapshot {
        var results: [String: [Sample]] = [:]
        try await withThrowingTaskGroup(of: (String, [Sample]).self) { group in
            for (key, q) in queries {
                guard let url = queryURL(server: server, token: token, query: q) else { throw TowerError.badURL }
                group.addTask {
                    var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
                    req.httpMethod = "GET"
                    let (data, resp) = try await session.data(for: req)
                    let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
                    if code == 401 || code == 403 { throw TowerError.unauthorized }
                    guard code == 200 else { throw TowerError.http(code) }
                    return (key, try parseVector(data))
                }
            }
            for try await (key, samples) in group { results[key] = samples }
        }
        return snapshot(results)
    }
}
