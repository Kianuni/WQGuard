import Foundation

/// Encapsulates the overall state, posture, and findings of a complete security scan session.
public struct ScanSession: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public let sessionId: String
    public let timestamp: Date
    public let targetPath: String?
    public let totalApps: Int
    public let riskBreakdown: [RiskTier: Int]
    public let overallPosture: RiskTier
    public let findings: [ScanFinding]
    public let systemVersion: String?
    public let scanDuration: TimeInterval?
    public let engineVersion: String
    public let firmwarePosture: FirmwarePostureReport?

    public var totalScanned: Int { totalApps }
    public var totalAppsScanned: Int { totalApps }

    public var highRiskFindings: [ScanFinding] {
        findings.filter { $0.riskTier == .highRisk }
    }

    public var knownToolFindings: [ScanFinding] {
        findings.filter { $0.riskTier == .knownTool }
    }

    public var cautionFindings: [ScanFinding] {
        findings.filter { $0.riskTier == .caution }
    }

    public var safeFindings: [ScanFinding] {
        findings.filter { $0.riskTier == .safe }
    }

    public init(
        id: UUID = UUID(),
        sessionId: String? = nil,
        timestamp: Date = Date(),
        targetPath: String? = nil,
        totalScanned: Int? = nil,
        findings: [ScanFinding],
        systemVersion: String? = nil,
        scanDuration: TimeInterval? = nil,
        engineVersion: String = "1.0.0",
        firmwarePosture: FirmwarePostureReport? = nil
    ) {
        let resolvedId = id
        self.id = resolvedId
        self.sessionId = sessionId ?? resolvedId.uuidString
        self.timestamp = timestamp
        self.targetPath = targetPath
        self.findings = findings
        self.totalApps = totalScanned ?? findings.count
        var breakdown: [RiskTier: Int] = [
            .highRisk: 0,
            .knownTool: 0,
            .caution: 0,
            .safe: 0
        ]
        for f in findings {
            breakdown[f.riskTier, default: 0] += 1
        }
        self.riskBreakdown = breakdown

        if breakdown[.highRisk, default: 0] > 0 {
            self.overallPosture = .highRisk
        } else if breakdown[.caution, default: 0] > 0 {
            self.overallPosture = .caution
        } else if breakdown[.knownTool, default: 0] > 0 {
            self.overallPosture = .knownTool
        } else {
            self.overallPosture = .safe
        }

        self.systemVersion = systemVersion
        self.scanDuration = scanDuration
        self.engineVersion = engineVersion
        self.firmwarePosture = firmwarePosture
    }

    public init(
        id: UUID = UUID(),
        sessionId: String? = nil,
        timestamp: Date = Date(),
        targetPath: String? = nil,
        totalApps: Int? = nil,
        totalScanned: Int? = nil,
        riskBreakdown: [RiskTier: Int],
        overallPosture: RiskTier? = nil,
        findings: [ScanFinding],
        systemVersion: String? = nil,
        scanDuration: TimeInterval? = nil,
        engineVersion: String = "1.0.0",
        firmwarePosture: FirmwarePostureReport? = nil
    ) {
        let resolvedId = id
        self.id = resolvedId
        self.sessionId = sessionId ?? resolvedId.uuidString
        self.timestamp = timestamp
        self.targetPath = targetPath
        self.totalApps = totalApps ?? totalScanned ?? findings.count
        self.riskBreakdown = riskBreakdown

        if let overallPosture = overallPosture {
            self.overallPosture = overallPosture
        } else {
            if riskBreakdown[.highRisk, default: 0] > 0 {
                self.overallPosture = .highRisk
            } else if riskBreakdown[.caution, default: 0] > 0 {
                self.overallPosture = .caution
            } else if riskBreakdown[.knownTool, default: 0] > 0 {
                self.overallPosture = .knownTool
            } else {
                self.overallPosture = .safe
            }
        }

        self.findings = findings
        self.systemVersion = systemVersion
        self.scanDuration = scanDuration
        self.engineVersion = engineVersion
        self.firmwarePosture = firmwarePosture
    }

    enum CodingKeys: String, CodingKey {
        case id
        case sessionId
        case timestamp
        case targetPath
        case totalApps
        case totalScanned
        case riskBreakdown
        case overallPosture
        case findings
        case systemVersion
        case scanDuration
        case engineVersion
        case firmwarePosture
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let decodedId = try container.decodeIfPresent(UUID.self, forKey: .id)
        let decodedSessionId = try container.decodeIfPresent(String.self, forKey: .sessionId)
        let resolvedId = decodedId ?? (decodedSessionId.flatMap { UUID(uuidString: $0) }) ?? UUID()
        self.id = resolvedId
        self.sessionId = decodedSessionId ?? resolvedId.uuidString
        self.timestamp = try container.decode(Date.self, forKey: .timestamp)
        self.targetPath = try container.decodeIfPresent(String.self, forKey: .targetPath)
        let decodedFindings = try container.decode([ScanFinding].self, forKey: .findings)
        self.findings = decodedFindings

        let decodedBreakdown = try container.decode([RiskTier: Int].self, forKey: .riskBreakdown)
        var findingsCounts: [RiskTier: Int] = [.highRisk: 0, .caution: 0, .knownTool: 0, .safe: 0]
        for f in decodedFindings {
            findingsCounts[f.riskTier, default: 0] += 1
        }
        var reconciledBreakdown: [RiskTier: Int] = [:]
        for tier in [RiskTier.highRisk, .caution, .knownTool, .safe] {
            reconciledBreakdown[tier] = max(decodedBreakdown[tier] ?? 0, findingsCounts[tier] ?? 0, 0)
        }
        self.riskBreakdown = reconciledBreakdown

        let total = try container.decodeIfPresent(Int.self, forKey: .totalApps)
            ?? container.decodeIfPresent(Int.self, forKey: .totalScanned)
            ?? 0
        let sumBreakdown = reconciledBreakdown.values.reduce(0) { acc, val in
            let (sum, overflow) = acc.addingReportingOverflow(val)
            return overflow ? Int.max : sum
        }
        self.totalApps = max(total, decodedFindings.count, sumBreakdown, 0)

        let derivedPosture: RiskTier
        if reconciledBreakdown[.highRisk, default: 0] > 0 {
            derivedPosture = .highRisk
        } else if reconciledBreakdown[.caution, default: 0] > 0 {
            derivedPosture = .caution
        } else if reconciledBreakdown[.knownTool, default: 0] > 0 {
            derivedPosture = .knownTool
        } else {
            derivedPosture = .safe
        }
        let decodedPosture = try container.decodeIfPresent(RiskTier.self, forKey: .overallPosture)
        func postureSeverityRank(_ t: RiskTier) -> Int {
            switch t {
            case .safe: return 0
            case .knownTool: return 1
            case .caution: return 2
            case .highRisk: return 3
            }
        }
        if let dp = decodedPosture, postureSeverityRank(dp) > postureSeverityRank(derivedPosture) {
            self.overallPosture = dp
        } else {
            self.overallPosture = derivedPosture
        }

        self.systemVersion = try container.decodeIfPresent(String.self, forKey: .systemVersion)
        let rawDuration = try container.decodeIfPresent(TimeInterval.self, forKey: .scanDuration)
        if let dur = rawDuration, dur.isFinite, dur >= 0 {
            self.scanDuration = dur
        } else {
            self.scanDuration = nil
        }
        self.engineVersion = try container.decodeIfPresent(String.self, forKey: .engineVersion) ?? "1.0.0"
        self.firmwarePosture = try container.decodeIfPresent(FirmwarePostureReport.self, forKey: .firmwarePosture)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(sessionId, forKey: .sessionId)
        try container.encode(timestamp, forKey: .timestamp)
        try container.encodeIfPresent(targetPath, forKey: .targetPath)
        try container.encode(totalApps, forKey: .totalApps)
        try container.encode(totalApps, forKey: .totalScanned)
        try container.encode(riskBreakdown, forKey: .riskBreakdown)
        try container.encode(overallPosture, forKey: .overallPosture)
        try container.encode(findings, forKey: .findings)
        try container.encodeIfPresent(systemVersion, forKey: .systemVersion)
        if let dur = scanDuration, dur.isFinite, dur >= 0 {
            try container.encode(dur, forKey: .scanDuration)
        }
        try container.encode(engineVersion, forKey: .engineVersion)
        try container.encodeIfPresent(firmwarePosture, forKey: .firmwarePosture)
    }
}
