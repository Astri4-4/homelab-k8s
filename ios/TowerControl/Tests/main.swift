// Linux check of Widgets/TowerData.swift:
//   docker run --rm -v "$PWD":/src -w /src swift:6.4 bash -c 'swiftc -o /tmp/t Widgets/TowerData.swift Tests/main.swift && /tmp/t'
import Foundation

func vec(_ items: [([String: String], String)]) -> Data {
    let result = items.map { ["metric": $0.0, "value": [1796363334.7, $0.1]] as [String: Any] }
    return try! JSONSerialization.data(withJSONObject: ["status": "success", "data": ["resultType": "vector", "result": result]])
}

let r: [String: [TowerAPI.Sample]] = try [
    "info": TowerAPI.parseVector(vec([(["node": "talosnode1", "internal_ip": "192.168.10.120"], "1"),
                                      (["node": "talosmaster", "internal_ip": "192.168.10.121"], "1")])),
    "ready": TowerAPI.parseVector(vec([(["node": "talosnode1"], "1")])),
    "cpu": TowerAPI.parseVector(vec([(["instance": "192.168.10.121:9100"], "13.5"), (["instance": "10.0.0.9:9100"], "99")])),
    "mem": TowerAPI.parseVector(vec([(["instance": "192.168.10.120:9100"], "29.2")])),
    "temp": TowerAPI.parseVector(vec([(["instance": "192.168.10.120:9100"], "NaN")])),
    "pods": TowerAPI.parseVector(vec([([:], "109")])),
    "alerts": TowerAPI.parseVector(vec([([:], "2")])),
    "gpu": TowerAPI.parseVector(vec([(["node": "talosnode1"], "4")])),
]
let s = TowerAPI.snapshot(r)
precondition(s.nodes.map(\.name) == ["talosmaster", "talosnode1"], "sorted node names")
precondition(s.nodes[0].cpu == 13.5 && s.nodes[0].ready == false && s.nodes[0].mem == nil, "join by IP")
precondition(s.nodes[1].ready && s.nodes[1].mem == 29.2 && s.nodes[1].temp == nil && s.nodes[1].gpu == 4, "NaN dropped, gpu by node")
precondition(s.pods == 109 && s.alerts == 2 && s.readyCount == 1, "counts")

let u = TowerAPI.queryURL(server: "https://tower.example.fr/", token: "a-b_c", query: "100 * (1 - x{a=\"b\"}) + 1")!
precondition(u.absoluteString.hasPrefix("https://tower.example.fr/phonebox/api/query?query=100%20*%20(1%20-%20x%7Ba%3D%22b%22%7D)%20%2B%201&t=a-b_c"), u.absoluteString)
precondition(TowerAPI.queryURL(server: "ftp://x", token: "t", query: "q") == nil)
precondition(TowerAPI.queryURL(server: "not a url", token: "t", query: "q") == nil)
do { _ = try TowerAPI.parseVector(Data("{\"status\":\"error\"}".utf8)); preconditionFailure("error answer accepted") } catch {}
print("TowerData: all checks passed")
