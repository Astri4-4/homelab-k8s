import AppIntents
import SwiftUI
import WidgetKit

// Home-screen and lock-screen widgets: per-node CPU / RAM / temperature from Tower Control.
// Set up in the widget itself (long press › Edit widget): Tower URL and the read-only PhoneBox token
//   kubectl -n logging get secret tower-auth -o jsonpath='{.data.phonebox-token}' | base64 -d
// No App Group: SideStore re-signs the app, and the widget keeps its own settings.

struct TowerWidgetIntent: WidgetConfigurationIntent {
    static var title: LocalizedStringResource = "Homelab nodes"
    static var description = IntentDescription("Tower Control URL and its read-only token.")

    @Parameter(title: "Tower URL", default: "https://tower.home.sachaguerin.fr")
    var server: String

    @Parameter(title: "Token")
    var token: String?

    @Parameter(title: "Node (small widget)")
    var node: String?
}

struct TowerEntry: TimelineEntry {
    let date: Date
    let snapshot: ClusterSnapshot?
    let error: String?
    let node: String?
    var stale: Bool { error != nil && snapshot != nil }
}

struct TowerProvider: AppIntentTimelineProvider {
    func placeholder(in context: Context) -> TowerEntry {
        TowerEntry(date: Date(), snapshot: .placeholder, error: nil, node: nil)
    }

    func snapshot(for configuration: TowerWidgetIntent, in context: Context) async -> TowerEntry {
        context.isPreview ? placeholder(in: context) : await load(configuration)
    }

    func timeline(for configuration: TowerWidgetIntent, in context: Context) async -> Timeline<TowerEntry> {
        let entry = await load(configuration)
        // iOS rations widget refreshes; 15 min is about what it grants, sooner after a failure
        let next = Date().addingTimeInterval(entry.error == nil ? 15 * 60 : 5 * 60)
        return Timeline(entries: [entry], policy: .after(next))
    }

    private func load(_ c: TowerWidgetIntent) async -> TowerEntry {
        let node = c.node?.trimmingCharacters(in: .whitespaces).nilIfEmpty
        guard let token = c.token?.trimmingCharacters(in: .whitespaces).nilIfEmpty else {
            return TowerEntry(date: Date(), snapshot: nil, error: "Edit the widget to add the Tower token", node: node)
        }
        let cacheKey = "snapshot:" + c.server
        do {
            let snap = try await TowerAPI.fetch(server: c.server, token: token)
            if let data = try? JSONEncoder().encode(snap) { UserDefaults.standard.set(data, forKey: cacheKey) }
            return TowerEntry(date: Date(), snapshot: snap, error: nil, node: node)
        } catch {
            // off the home network: keep showing the last values, marked stale
            let cached = UserDefaults.standard.data(forKey: cacheKey).flatMap { try? JSONDecoder().decode(ClusterSnapshot.self, from: $0) }
            return TowerEntry(date: Date(), snapshot: cached, error: error.localizedDescription, node: node)
        }
    }
}

extension String { var nilIfEmpty: String? { isEmpty ? nil : self } }

// MARK: - Look (same metric colours as the PhoneBox tile)

enum Palette {
    static let bg = Color(red: 0x11 / 255, green: 0x11 / 255, blue: 0x11 / 255)
    static let cpu = Color(red: 0x2d / 255, green: 0xd4 / 255, blue: 0xbf / 255)
    static let ram = Color(red: 0xa7 / 255, green: 0x8b / 255, blue: 0xfa / 255)
    static let temp = Color(red: 0xfb / 255, green: 0x71 / 255, blue: 0x85 / 255)
    static let gpu = Color(red: 0x84 / 255, green: 0xcc / 255, blue: 0x16 / 255)
    static let ok = Color(red: 0x22 / 255, green: 0xc5 / 255, blue: 0x5e / 255)
    static let warn = Color(red: 0xf5 / 255, green: 0x9e / 255, blue: 0x0b / 255)
    static let err = Color(red: 0xef / 255, green: 0x44 / 255, blue: 0x44 / 255)
}

enum Metric {
    case cpu, ram, temp
    var label: String { switch self { case .cpu: "CPU"; case .ram: "RAM"; case .temp: "TEMP" } }
    var base: Color { switch self { case .cpu: Palette.cpu; case .ram: Palette.ram; case .temp: Palette.temp } }
    var limits: (Double, Double) { switch self { case .cpu: (75, 90); case .ram: (80, 92); case .temp: (75, 88) } }
    func color(_ v: Double?) -> Color {
        guard let v else { return base }
        return v >= limits.1 ? Palette.err : v >= limits.0 ? Palette.warn : base
    }
    func text(_ v: Double?) -> String {
        guard let v else { return "–" }
        return self == .temp ? "\(Int(v.rounded()))°" : "\(Int(v.rounded()))%"
    }
    func value(_ n: NodeStat) -> Double? { switch self { case .cpu: n.cpu; case .ram: n.mem; case .temp: n.temp } }
}

struct Ring: View {
    let metric: Metric
    let value: Double?
    var body: some View {
        ZStack {
            Circle().stroke(Color.white.opacity(0.08), lineWidth: 6)
            Circle().trim(from: 0, to: min(max((value ?? 0) / 100, 0), 1))
                .stroke(metric.color(value), style: StrokeStyle(lineWidth: 6, lineCap: .round))
                .rotationEffect(.degrees(-90))
            VStack(spacing: 0) {
                Text(metric.label).font(.system(size: 7, weight: .bold)).foregroundStyle(.secondary)
                Text(metric.text(value)).font(.system(size: 13, weight: .semibold)).monospacedDigit().minimumScaleFactor(0.6)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(metric.label) \(metric.text(value))")
    }
}

struct Bar: View {
    let metric: Metric
    let value: Double?
    var body: some View {
        HStack(spacing: 6) {
            Text(metric.label).font(.system(size: 9, weight: .bold)).foregroundStyle(.secondary).frame(width: 30, alignment: .leading)
            GeometryReader { g in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.white.opacity(0.08))
                    Capsule().fill(metric.color(value)).frame(width: g.size.width * min(max((value ?? 0) / 100, 0), 1))
                }
            }
            .frame(height: 5)
            Text(metric.text(value)).font(.system(size: 11, weight: .medium)).monospacedDigit().frame(width: 34, alignment: .trailing)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(metric.label) \(metric.text(value))")
    }
}

struct NodeName: View {
    let node: NodeStat
    var body: some View {
        HStack(spacing: 5) {
            Circle().fill(node.ready ? Palette.ok : Palette.err).frame(width: 6, height: 6)
            Text(node.name).font(.system(size: 12, weight: .semibold)).lineLimit(1)
            if !node.ready { Text("NOT READY").font(.system(size: 8, weight: .bold)).foregroundStyle(Palette.err) }
            Spacer(minLength: 0)
            if let g = node.gpu { Text("GPU \(Int(g.rounded()))%").font(.system(size: 9, weight: .medium)).foregroundStyle(Palette.gpu) }
        }
        .accessibilityLabel("\(node.name), \(node.ready ? "ready" : "not ready")")
    }
}

struct Header: View {
    let snap: ClusterSnapshot
    let stale: Bool
    var body: some View {
        HStack(spacing: 4) {
            Text("HOMELAB").font(.system(size: 10, weight: .bold)).tracking(1.2).foregroundStyle(.secondary)
            Text("\(snap.readyCount)/\(snap.nodes.count)").font(.system(size: 10, weight: .semibold))
                .foregroundStyle(snap.readyCount == snap.nodes.count ? Palette.ok : Palette.err)
            if let p = snap.pods { Text("· \(p) pods").font(.system(size: 10)).foregroundStyle(.secondary) }
            if snap.alerts > 0 { Text("· ▲\(snap.alerts)").font(.system(size: 10, weight: .semibold)).foregroundStyle(Palette.warn) }
            Spacer(minLength: 0)
            Text(snap.date, style: .time).font(.system(size: 9)).foregroundStyle(stale ? Palette.warn : Color.secondary)
        }
        .lineLimit(1)
    }
}

// MARK: - Views per family

struct TowerWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let entry: TowerEntry

    var body: some View {
        Group {
            if let snap = entry.snapshot {
                switch family {
                case .accessoryRectangular: lockScreen(snap)
                case .systemSmall: small(snap)
                default: list(snap)
                }
            } else {
                VStack(spacing: 4) {
                    Image(systemName: "server.rack")
                    Text(entry.error ?? "No data").font(.caption2).multilineTextAlignment(.center).foregroundStyle(.secondary)
                }
            }
        }
        .containerBackground(for: .widget) { Palette.bg }
    }

    /// The node the small widget shows: the configured one, else a node that is down, else the busiest.
    private func featured(_ s: ClusterSnapshot) -> NodeStat? {
        if let name = entry.node, let n = s.nodes.first(where: { $0.name == name }) { return n }
        return s.nodes.first { !$0.ready } ?? s.nodes.max { ($0.cpu ?? 0) < ($1.cpu ?? 0) }
    }

    @ViewBuilder private func small(_ s: ClusterSnapshot) -> some View {
        if let n = featured(s) {
            VStack(alignment: .leading, spacing: 6) {
                NodeName(node: n)
                HStack(spacing: 6) { Ring(metric: .cpu, value: n.cpu); Ring(metric: .ram, value: n.mem) }
                HStack(spacing: 6) {
                    Ring(metric: .temp, value: n.temp)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(s.readyCount)/\(s.nodes.count) ready").font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(s.readyCount == s.nodes.count ? Palette.ok : Palette.err)
                        if s.alerts > 0 { Text("▲ \(s.alerts) alerts").font(.system(size: 10)).foregroundStyle(Palette.warn) }
                        Text(s.date, style: .time).font(.system(size: 9)).foregroundStyle(entry.stale ? Palette.warn : Color.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    private func list(_ s: ClusterSnapshot) -> some View {
        let large = family == .systemLarge
        return VStack(alignment: .leading, spacing: large ? 12 : 6) {
            Header(snap: s, stale: entry.stale)
            ForEach(s.nodes.prefix(large ? 6 : 3)) { n in
                VStack(alignment: .leading, spacing: 3) {
                    NodeName(node: n)
                    if large {
                        HStack(spacing: 10) { Ring(metric: .cpu, value: n.cpu); Ring(metric: .ram, value: n.mem); Ring(metric: .temp, value: n.temp) }
                            .frame(height: 64)
                    } else {
                        HStack(spacing: 10) { Bar(metric: .cpu, value: n.cpu); Bar(metric: .ram, value: n.mem); Bar(metric: .temp, value: n.temp) }
                    }
                }
            }
            Spacer(minLength: 0)
        }
    }

    private func lockScreen(_ s: ClusterSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text("Homelab \(s.readyCount)/\(s.nodes.count)\(s.alerts > 0 ? " · ▲\(s.alerts)" : "")").font(.headline).widgetAccentable()
            ForEach(s.nodes.prefix(3)) { n in
                Text("\(n.ready ? "" : "✖ ")\(n.name.prefix(11)) \(Metric.cpu.text(n.cpu)) \(Metric.temp.text(n.temp))")
                    .font(.caption2).monospacedDigit().lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct NodesWidget: Widget {
    var body: some WidgetConfiguration {
        AppIntentConfiguration(kind: "fr.sachaguerin.towercontrol.nodes", intent: TowerWidgetIntent.self, provider: TowerProvider()) {
            TowerWidgetView(entry: $0)
        }
        .configurationDisplayName("Homelab nodes")
        .description("CPU, RAM and temperature of each node. Long-press › Edit widget to add the Tower token.")
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge, .accessoryRectangular])
    }
}

@main
struct TowerWidgetsBundle: WidgetBundle {
    var body: some Widget { NodesWidget() }
}
