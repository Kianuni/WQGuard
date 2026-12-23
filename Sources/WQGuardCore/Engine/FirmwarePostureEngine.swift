//
//  FirmwarePostureEngine.swift
//  WQGuardCore
//
//  Feature 26: Firmware CVE Exposure Radar & Non-Upgrade Mitigation Advisor.
//  Evaluates device OS version against known 2026 iOS vulnerabilities and
//  provides actionable non-upgrade mitigations for users remaining on older firmware.
//

import Foundation

// MARK: - 1. System OS Version Model

/// Semantic OS version representation with branch-aware comparison.
///
/// Ordering and equality (`<`, `==`, `hash`) consider ONLY `major`/`minor`/`patch`, keeping the
/// `Comparable` contract consistent (`27.2` == `27.2.0 (24C101)`). Pre-release metadata (`prerelease`)
/// is evaluated separately at CVE boundaries where a fix landed mid-beta (e.g. worse_query in 27.3 beta 2).
public struct SystemOSVersion: Codable, Sendable, Equatable, Hashable, Comparable {
    public let major: Int
    public let minor: Int
    public let patch: Int
    public let build: String?
    public let rawString: String?
    /// Normalized pre-release tag: `"beta<N>"`, `"beta"` (unnumbered/unparseable), `"rc"`, `"rc<N>"`,
    /// `"alpha<N>"`, `"dev"`, or `nil` for GA builds.
    public let prerelease: String?

    enum CodingKeys: String, CodingKey {
        case major, minor, patch, build, rawString, prerelease
    }

    public init(major: Int, minor: Int, patch: Int = 0, build: String? = nil, rawString: String? = nil, prerelease: String? = nil) {
        self.major = major
        self.minor = minor
        self.patch = patch
        self.build = build
        self.rawString = rawString
        self.prerelease = prerelease
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let major = try container.decode(Int.self, forKey: .major)
        let minor = try container.decode(Int.self, forKey: .minor)
        let patch = try container.decode(Int.self, forKey: .patch)
        guard major >= 0, minor >= 0, patch >= 0 else {
            throw DecodingError.dataCorruptedError(
                forKey: .major,
                in: container,
                debugDescription: "OS version components must be non-negative"
            )
        }
        self.major = major
        self.minor = minor
        self.patch = patch
        self.build = try container.decodeIfPresent(String.self, forKey: .build)
        self.rawString = try container.decodeIfPresent(String.self, forKey: .rawString)
        self.prerelease = try container.decodeIfPresent(String.self, forKey: .prerelease)
    }

    public init(operatingSystemVersion: OperatingSystemVersion, build: String? = nil) {
        self.major = operatingSystemVersion.majorVersion
        self.minor = operatingSystemVersion.minorVersion
        self.patch = operatingSystemVersion.patchVersion
        self.build = build
        self.rawString = "\(operatingSystemVersion.majorVersion).\(operatingSystemVersion.minorVersion).\(operatingSystemVersion.patchVersion)"
        self.prerelease = nil
    }

    private static let osLabelAnchorRegex: NSRegularExpression? = try? NSRegularExpression(
        pattern: #"(?:^|[^A-Za-z])(?:CPU\s+(?:iPhone\s+)?OS|iPhone\s+OS|iPadOS|iOS|Version)(?:[\s\-_:]+)(?=\d+[._]\d+)"#,
        options: [.caseInsensitive]
    )
    private static let versionCoreRegex: NSRegularExpression? = try? NSRegularExpression(
        pattern: #"(\d+)\.(\d+)(?:\.(\d+))?"#
    )
    private static let anchoredVersionCoreRegex: NSRegularExpression? = try? NSRegularExpression(
        pattern: #"(\d+)[._](\d+)(?:[._](\d+))?"#
    )
    private static let buildParenRegex: NSRegularExpression? = try? NSRegularExpression(
        pattern: #"\((?:Build\s+)?([A-Za-z0-9]{3,32})\)"#,
        options: [.caseInsensitive]
    )
    private static let rsrSuffixRegex: NSRegularExpression? = try? NSRegularExpression(
        pattern: #"\(\s*[a-zA-Z]\s*\)"#
    )
    private static let prereleaseRegex: NSRegularExpression? = try? NSRegularExpression(
        pattern: #"(?:^|[\-_.(+~/\[:]\s*|\s+)(?:(?:developer|public)\s+)?(beta|seed|rc|alpha|dev|b|a)(?![A-Za-z_])(?:\s*[-_.]?\s*([0-9]+)(?![A-Za-z0-9_]))?"#,
        options: [.caseInsensitive]
    )

    /// Parses version strings such as "26.2", "iOS 27.1", "26.7.2 (24B123)", "27.2.1-beta1", "27.3b1",
    /// "27.3 beta 1 (24D5001a)", "27.3.0-rc", or Safari User-Agent "CPU iPhone OS 26_2 like Mac OS X".
    public init?(string: String) {
        guard !string.isEmpty, string.utf8.count <= 256 else {
            return nil
        }
        let searchStartIndex: String.Index
        let hasOSAnchor: Bool
        if let anchorRegex = Self.osLabelAnchorRegex,
           let anchorMatch = anchorRegex.firstMatch(in: string, range: NSRange(string.startIndex..., in: string)),
           let anchorRange = Range(anchorMatch.range, in: string) {
            searchStartIndex = anchorRange.upperBound
            hasOSAnchor = true
        } else {
            searchStartIndex = string.startIndex
            hasOSAnchor = false
        }
        let activeCoreRegex = hasOSAnchor ? Self.anchoredVersionCoreRegex : Self.versionCoreRegex
        guard let regex = activeCoreRegex,
              let match = regex.firstMatch(in: string, range: NSRange(searchStartIndex..., in: string)) else {
            return nil
        }

        func extract(group: Int) -> String? {
            guard group < match.numberOfRanges, let r = Range(match.range(at: group), in: string) else { return nil }
            return String(string[r])
        }

        // Reject negative version numbers (e.g. "-27.3", " -27.3", "iOS -27.3", "27.-3.1", "−27.3")
        // while preserving hyphenated label prefixes such as "iOS-27.3".
        if let majorRange = Range(match.range(at: 1), in: string) {
            let prefix = string[..<majorRange.lowerBound]
            if prefix.hasSuffix("\u{2212}") {
                return nil
            }
            if prefix.hasSuffix("-") {
                let beforeMinus = prefix.dropLast().last
                let hasAlphaPrefix = beforeMinus.map { $0.isASCII && $0.isLetter } ?? false
                if !hasAlphaPrefix {
                    return nil
                }
            }
        }

        guard let majorStr = extract(group: 1), let major = Int(majorStr),
              let minorStr = extract(group: 2), let minor = Int(minorStr) else {
            return nil
        }

        // Fail-safe: on oversized/non-ASCII patch component, fall back to 0 (< patched threshold) so
        // vulnerable builds like "26.7.99999999999999999999" and "26.7.\u{FF13}" stay EXPOSED.
        let patch = extract(group: 3).flatMap { Int($0) } ?? 0

        // Pre-release tag: inspect the text right after the numeric core.
        let coreGroup = match.range(at: 3).location != NSNotFound ? 3 : 2
        var remainder = ""
        if let coreRange = Range(match.range(at: coreGroup), in: string) {
            remainder = String(string[coreRange.upperBound...])
        }
        if remainder.hasPrefix(".-") || remainder.hasPrefix(".\u{2212}") {
            return nil
        }
        let rsrStrippedRemainder: String
        if let rsrRegex = Self.rsrSuffixRegex {
            let remNSRange = NSRange(remainder.startIndex..<remainder.endIndex, in: remainder)
            rsrStrippedRemainder = rsrRegex.stringByReplacingMatches(in: remainder, range: remNSRange, withTemplate: " ")
        } else {
            rsrStrippedRemainder = remainder
        }
        let build: String?
        if let bpRegex = Self.buildParenRegex,
           let bpMatch = bpRegex.firstMatch(in: rsrStrippedRemainder, range: NSRange(rsrStrippedRemainder.startIndex..., in: rsrStrippedRemainder)),
           bpMatch.numberOfRanges > 1,
           let bRange = Range(bpMatch.range(at: 1), in: rsrStrippedRemainder) {
            let candidate = String(rsrStrippedRemainder[bRange])
            let lowerCand = candidate.lowercased()
            let isPrereleaseWord = lowerCand.hasPrefix("beta") || lowerCand.hasPrefix("alpha") || lowerCand.hasPrefix("seed") || lowerCand.hasPrefix("dev") || lowerCand == "rc"
            build = isPrereleaseWord ? nil : candidate
        } else {
            build = nil
        }

        self.major = major
        self.minor = minor
        self.patch = patch
        self.build = build
        self.rawString = string
        self.prerelease = SystemOSVersion.parsePrerelease(remainder)
    }

    /// Extracts a normalized pre-release tag from the text following the numeric version core.
    /// Unrecognized-but-present beta markers normalize to `"beta"` (unnumbered), which callers treat
    /// as the EARLIEST pre-release (fail-safe: never assumed to contain a mid-beta fix).
    static func parsePrerelease(_ remainder: String) -> String? {
        guard !remainder.isEmpty else { return nil }
        guard remainder.utf8.count <= 256 else { return "beta" }

        // Strip Apple Rapid Security Response / Background Security Improvement post-GA suffixes such as " (a)", " (b)", " (c)"
        // so "iOS 27.3 (a)" is never misclassified as an alpha/beta pre-release.
        let cleanedRemainder: String
        if let rsrRegex = Self.rsrSuffixRegex {
            let range = NSRange(remainder.startIndex..<remainder.endIndex, in: remainder)
            cleanedRemainder = rsrRegex.stringByReplacingMatches(in: remainder, range: range, withTemplate: " ")
        } else {
            cleanedRemainder = remainder
        }

        if let regex = Self.prereleaseRegex {
            let matches = regex.matches(
                in: cleanedRemainder,
                range: NSRange(cleanedRemainder.startIndex..., in: cleanedRemainder)
            )
            for m in matches {
                guard let tagRange = Range(m.range(at: 1), in: cleanedRemainder) else { continue }
                let tag = cleanedRemainder[tagRange].lowercased()
                var number: Int?
                if let numRange = Range(m.range(at: 2), in: cleanedRemainder) {
                    number = Int(cleanedRemainder[numRange])
                    if number == nil { return tag == "rc" ? "rc" : "beta" } // overflow => unclassifiable
                }
                // Single-letter "a"/"b" without an explicit number is only treated as alpha/beta when directly attached (e.g. "27.3b"),
                // avoiding false pre-release matches on standalone words/initials while continuing to scan later tokens (e.g. "27.3 A beta 1").
                if (tag == "a" || tag == "b") && number == nil {
                    guard let fullRange = Range(m.range(at: 0), in: cleanedRemainder) else { continue }
                    let matchedSlice = cleanedRemainder[fullRange]
                    if matchedSlice.first?.isWhitespace == true || matchedSlice.first == "(" {
                        continue
                    }
                }
                switch tag {
                case "beta", "b", "seed":
                    if let n = number { return "beta\(n)" }
                    return "beta"
                case "rc":
                    if let n = number { return "rc\(n)" }
                    return "rc"
                case "alpha", "a":
                    if let n = number { return "alpha\(n)" }
                    return "alpha"
                default:
                    return "dev"
                }
            }
        }

        // Any other mention of a pre-release keyword => unclassifiable beta (fail-safe).
        let lower = cleanedRemainder.lowercased()
        if lower.contains("beta") || lower.contains("seed") || lower.contains("alpha") || lower.contains("dev") {
            return "beta"
        }
        return nil
    }

    /// Beta ordinal for pre-release builds: `nil` for GA / RC builds, `0` for unclassifiable or
    /// pre-beta (alpha/dev) builds, `N` for "beta N".
    public var betaOrdinal: Int? {
        guard let tag = prerelease?.lowercased(), !tag.isEmpty else { return nil }
        if tag.hasPrefix("rc") { return nil }
        if tag.hasPrefix("beta") {
            return Int(tag.dropFirst(4)) ?? 0
        }
        return 0
    }

    public static func == (lhs: SystemOSVersion, rhs: SystemOSVersion) -> Bool {
        lhs.major == rhs.major && lhs.minor == rhs.minor && lhs.patch == rhs.patch
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(major)
        hasher.combine(minor)
        hasher.combine(patch)
    }

    public static func < (lhs: SystemOSVersion, rhs: SystemOSVersion) -> Bool {
        if lhs.major != rhs.major { return lhs.major < rhs.major }
        if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
        return lhs.patch < rhs.patch
    }

    public static var currentDevice: SystemOSVersion {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return SystemOSVersion(operatingSystemVersion: v)
    }

    public var displayString: String {
        if let raw = rawString, !raw.isEmpty {
            let sanitized = ReportGenerator.shared.plain(raw).trimmingCharacters(in: .whitespaces)
            if !sanitized.isEmpty {
                return sanitized
            }
        }
        var base = "\(major).\(minor).\(patch)"
        if let b = build { base += " (\(ReportGenerator.shared.plain(b)))" }
        return base
    }
}

// MARK: - 2. Actionable Mitigation Models

public enum MitigationCategory: String, Codable, Sendable, CaseIterable {
    case networkProxy = "NETWORK_PROXY"         // Surge / Proxy Header Rewrite
    case systemSettings = "SYSTEM_SETTINGS"     // iOS System Settings Toggle
    case appHygiene = "APP_HYGIENE"             // App Hygiene & Configuration
    case wqguardScan = "WQGUARD_SCAN"           // WQGuard Scan & Audit
}

public struct ActionableMitigation: Codable, Sendable, Identifiable, Equatable, Hashable {
    public var id: String { "\(category.rawValue):\(title)" }
    public let title: String
    public let instructions: String
    public let category: MitigationCategory
    public let actionUrl: String?
    public let relatedCVEs: [String]

    public init(
        title: String,
        instructions: String,
        category: MitigationCategory,
        actionUrl: String? = nil,
        relatedCVEs: [String] = []
    ) {
        self.title = title
        self.instructions = instructions
        self.category = category
        self.actionUrl = actionUrl
        self.relatedCVEs = relatedCVEs
    }
}

// MARK: - 3. Firmware Vulnerability Definition

public enum FirmwareCVEID: String, Codable, Sendable, CaseIterable {
    case worseQuery0day = "0day:worse_query"
    case photosBypass = "CVE-2026-112676"
    case brotliOOB = "CVE-2026-111497"
    case coreGraphicsPDF = "CVE-2026-112611"
    case coreGraphics2D = "CVE-2026-86950"
    case appIntentsBypass = "CVE-2026-113963"
    case imessageGroup = "CVE-2026-113960"
    case bluetoothAirPlay = "CVE-2026-113964-70"
    case audioMxdBypass = "CVE-2026-65339"
    case dyldZeroDay = "CVE-2026-20700"
    case webkitSandboxEscape = "CVE-2026-113897"
    case accessorySetupBluetooth = "CVE-2026-84493"
    case bookRestoreEscape = "PoC:BookRestore"
    case mobileBackupSQLite0day = "CVE-2026-145459"
    case boringSSLCertBypass = "CVE-2026-114015"
    case webkitPrivateRelayLeak = "CVE-2026-145443"
    case tccRaceSandboxEscape = "CVE-2026-132413"
    case sandboxFaceTimeEscape = "CVE-2026-132466"
    case apfsKernelOOB = "CVE-2026-113928"
    case hotd0gSandboxEscape = "0day:hotd0g"
}

public struct FirmwareVulnerability: Codable, Sendable, Identifiable, Equatable {
    public var id: String { cveId.rawValue }
    public let cveId: FirmwareCVEID
    public let name: String
    public let subsystem: String
    public let cvssScore: Double?
    public let severity: RiskTier
    public let affectedDescription: String
    public let patchedVersionDescription: String
    public let details: String
    public let mitigations: [ActionableMitigation]

    public init(
        cveId: FirmwareCVEID,
        name: String,
        subsystem: String,
        cvssScore: Double?,
        severity: RiskTier,
        affectedDescription: String,
        patchedVersionDescription: String,
        details: String,
        mitigations: [ActionableMitigation]
    ) {
        self.cveId = cveId
        self.name = name
        self.subsystem = subsystem
        self.cvssScore = cvssScore
        self.severity = severity
        self.affectedDescription = affectedDescription
        self.patchedVersionDescription = patchedVersionDescription
        self.details = details
        self.mitigations = mitigations
    }
}

// MARK: - 4. Firmware Posture Report Model

public struct FirmwarePostureReport: Codable, Sendable, Equatable {
    public let osVersion: SystemOSVersion
    public let evaluatedAt: Date
    public let overallRiskTier: RiskTier
    public let exposedVulnerabilities: [FirmwareVulnerability]
    public let patchedVulnerabilities: [FirmwareVulnerability]
    public let actionableMitigations: [ActionableMitigation]
    public let totalEvaluated: Int
    public let exposedCount: Int

    public init(
        osVersion: SystemOSVersion,
        evaluatedAt: Date = Date(),
        exposedVulnerabilities: [FirmwareVulnerability],
        patchedVulnerabilities: [FirmwareVulnerability],
        actionableMitigations: [ActionableMitigation]
    ) {
        self.osVersion = osVersion
        self.evaluatedAt = evaluatedAt
        self.exposedVulnerabilities = exposedVulnerabilities
        self.patchedVulnerabilities = patchedVulnerabilities
        self.actionableMitigations = actionableMitigations
        self.totalEvaluated = exposedVulnerabilities.count + patchedVulnerabilities.count
        self.exposedCount = exposedVulnerabilities.count
        
        if exposedVulnerabilities.contains(where: { $0.severity == .highRisk }) {
            self.overallRiskTier = .highRisk
        } else if exposedVulnerabilities.contains(where: { $0.severity == .caution }) {
            self.overallRiskTier = .caution
        } else {
            self.overallRiskTier = .safe
        }
    }

    enum CodingKeys: String, CodingKey {
        case osVersion, evaluatedAt, overallRiskTier, exposedVulnerabilities, patchedVulnerabilities, actionableMitigations, totalEvaluated, exposedCount
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let osVersion = try container.decode(SystemOSVersion.self, forKey: .osVersion)
        let evaluatedAt: Date
        if let dateStr = try? container.decode(String.self, forKey: .evaluatedAt) {
            let isoFrac = ISO8601DateFormatter()
            isoFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let parsed = isoFrac.date(from: dateStr) ?? ISO8601DateFormatter().date(from: dateStr) {
                evaluatedAt = parsed
            } else {
                evaluatedAt = try container.decode(Date.self, forKey: .evaluatedAt)
            }
        } else {
            evaluatedAt = try container.decode(Date.self, forKey: .evaluatedAt)
        }
        let exposed = try container.decode([FirmwareVulnerability].self, forKey: .exposedVulnerabilities)
        let patched = try container.decode([FirmwareVulnerability].self, forKey: .patchedVulnerabilities)
        let mitigations = try container.decode([ActionableMitigation].self, forKey: .actionableMitigations)
        self.init(
            osVersion: osVersion,
            evaluatedAt: evaluatedAt,
            exposedVulnerabilities: exposed,
            patchedVulnerabilities: patched,
            actionableMitigations: mitigations
        )
    }
}

// MARK: - 5. Firmware Posture Engine Evaluator

public final class FirmwarePostureEngine: Sendable {
    public static let shared = FirmwarePostureEngine()

    public init() {}

    /// Evaluates vulnerability exposure for a specific OS version.
    public func isVulnerable(_ cve: FirmwareCVEID, in version: SystemOSVersion) -> Bool {
        guard version.major >= 0, version.minor >= 0, version.patch >= 0 else {
            return true // Fail-closed on negative version components
        }
        switch cve {
        case .worseQuery0day:
            // Patched in iOS 27.3 beta 2+ / iOS 27.3; iOS 26.0 - 26.7.3 and 27.0 - 27.2.1 remain exposed
            if version.major < 26 {
                return false
            } else if version.major == 26 {
                return true
            } else if version.major == 27 {
                if version < SystemOSVersion(major: 27, minor: 3, patch: 0) { return true }
                // 27.3.0 pre-releases: only beta 2+ (and RC/GA) carry the fix. Beta 1 and any
                // unclassifiable pre-release tag fail safe as EXPOSED.
                if version.minor == 3, version.patch == 0, let beta = version.betaOrdinal, beta < 2 {
                    return true
                }
                return false
            } else {
                return false
            }

        case .photosBypass, .coreGraphicsPDF, .webkitSandboxEscape:
            // Patched in iOS 27.2 and iOS 26.7.2
            return isExposedBranchMatrix(
                version: version,
                ios26Patch: SystemOSVersion(major: 26, minor: 7, patch: 2),
                ios27Patch: SystemOSVersion(major: 27, minor: 2, patch: 0)
            )

        case .brotliOOB, .appIntentsBypass, .imessageGroup, .bluetoothAirPlay:
            // Patched in iOS 27.2.1 and iOS 26.7.3
            return isExposedBranchMatrix(
                version: version,
                ios26Patch: SystemOSVersion(major: 26, minor: 7, patch: 3),
                ios27Patch: SystemOSVersion(major: 27, minor: 2, patch: 1)
            )

        case .coreGraphics2D:
            // CVE-2026-86950: Patched in iOS 27.0, iOS 26.7.1, and iOS 18.7.11
            return isExposedBranchMatrix(
                version: version,
                ios18Patch: SystemOSVersion(major: 18, minor: 7, patch: 11),
                ios26Patch: SystemOSVersion(major: 26, minor: 7, patch: 1),
                ios27Patch: SystemOSVersion(major: 27, minor: 0, patch: 0)
            )

        case .audioMxdBypass:
            // CVE-2026-65339: Patched in iOS 27.0, iOS 26.6.1, and iOS 18.7.11
            return isExposedBranchMatrix(
                version: version,
                ios18Patch: SystemOSVersion(major: 18, minor: 7, patch: 11),
                ios26Patch: SystemOSVersion(major: 26, minor: 6, patch: 1),
                ios27Patch: SystemOSVersion(major: 27, minor: 0, patch: 0)
            )

        case .dyldZeroDay:
            // CVE-2026-20700: Patched in iOS 27.0, iOS 26.3, and iOS 18.7.5
            return isExposedBranchMatrix(
                version: version,
                ios18Patch: SystemOSVersion(major: 18, minor: 7, patch: 5),
                ios26Patch: SystemOSVersion(major: 26, minor: 3, patch: 0),
                ios27Patch: SystemOSVersion(major: 27, minor: 0, patch: 0)
            )

        case .accessorySetupBluetooth:
            // CVE-2026-84493: Patched in iOS 27.2 and iOS 26.7.2 (iOS 18+ only)
            return isExposedBranchMatrix(
                version: version,
                minMajor: 18,
                ios26Patch: SystemOSVersion(major: 26, minor: 7, patch: 2),
                ios27Patch: SystemOSVersion(major: 27, minor: 2, patch: 0)
            )

        case .bookRestoreEscape:
            // PoC:BookRestore / bl_sbx: Patched in iOS 27.0 and iOS 26.2 (iOS 18+ only)
            return isExposedBranchMatrix(
                version: version,
                minMajor: 18,
                ios26Patch: SystemOSVersion(major: 26, minor: 2, patch: 0),
                ios27Patch: SystemOSVersion(major: 27, minor: 0, patch: 0)
            )

        case .mobileBackupSQLite0day:
            // CVE-2026-145459: Actively exploited 0-day patched ONLY in iOS 27.3.1+ (not backported to iOS 26 or iOS 18)
            return isExposedBranchMatrix(
                version: version,
                ios26Patch: nil,
                ios27Patch: SystemOSVersion(major: 27, minor: 3, patch: 1),
                failSafeOnTargetBeta: true
            )

        case .boringSSLCertBypass:
            // CVE-2026-114015: Patched in iOS/iPadOS 27.3.1, 26.7.5, 18.7.13, and iPadOS 17.7.12 (libboringssl bridge introduced in iOS 12+)
            return isExposedBranchMatrix(
                version: version,
                minMajor: 12,
                ios17Patch: SystemOSVersion(major: 17, minor: 7, patch: 12),
                ios18Patch: SystemOSVersion(major: 18, minor: 7, patch: 13),
                ios26Patch: SystemOSVersion(major: 26, minor: 7, patch: 5),
                ios27Patch: SystemOSVersion(major: 27, minor: 3, patch: 1),
                failSafeOnTargetBeta: true
            )

        case .webkitPrivateRelayLeak:
            // CVE-2026-145443: iCloud Private Relay real-IP leak (iOS 15+ feature), patched in iOS 27.3.1+
            return isExposedBranchMatrix(
                version: version,
                minMajor: 15,
                ios26Patch: nil,
                ios27Patch: SystemOSVersion(major: 27, minor: 3, patch: 1),
                failSafeOnTargetBeta: true
            )

        case .tccRaceSandboxEscape, .sandboxFaceTimeEscape, .apfsKernelOOB:
            // CVE-2026-132413, CVE-2026-132466, CVE-2026-113928: Patched in iOS 27.3 and iOS 26.7.4
            return isExposedBranchMatrix(
                version: version,
                ios26Patch: SystemOSVersion(major: 26, minor: 7, patch: 4),
                ios27Patch: SystemOSVersion(major: 27, minor: 3, patch: 0),
                failSafeOnTargetBeta: true
            )

        case .hotd0gSandboxEscape:
            // 0day:hotd0g (siriactionsd VoiceShortcuts + PhotosFileProvider / LocalStorage):
            // Affects iOS 15.0 through iOS 27.3.1 (still unpatched in iOS 27.3.1 and all iOS 26.x / 18.x releases)
            return isExposedBranchMatrix(
                version: version,
                minMajor: 15,
                ios26Patch: nil,
                ios27Patch: SystemOSVersion(major: 27, minor: 4, patch: 0),
                failSafeOnTargetBeta: true
            )
        }
    }

    private func isBelowPatchThreshold(
        _ version: SystemOSVersion,
        target: SystemOSVersion,
        failSafeOnTargetBeta: Bool
    ) -> Bool {
        if version < target {
            return true
        }
        if failSafeOnTargetBeta && version == target && version.betaOrdinal != nil {
            return true
        }
        return false
    }

    private func isExposedBranchMatrix(
        version: SystemOSVersion,
        minMajor: Int = 0,
        ios17Patch: SystemOSVersion? = nil,
        ios18Patch: SystemOSVersion? = nil,
        ios26Patch: SystemOSVersion?,
        ios27Patch: SystemOSVersion?,
        failSafeOnTargetBeta: Bool = true
    ) -> Bool {
        if version.major < minMajor {
            return false
        }
        if let p27 = ios27Patch {
            if version.major >= 28 {
                return false
            }
            if version.major == 27 {
                return isBelowPatchThreshold(version, target: p27, failSafeOnTargetBeta: failSafeOnTargetBeta)
            }
        } else if version.major >= 27 {
            return false
        }

        if version.major == 26 {
            guard let p26 = ios26Patch else {
                return true
            }
            return isBelowPatchThreshold(version, target: p26, failSafeOnTargetBeta: failSafeOnTargetBeta)
        }
        if let p18 = ios18Patch, version.major == 18 {
            return isBelowPatchThreshold(version, target: p18, failSafeOnTargetBeta: failSafeOnTargetBeta)
        }
        if let p17 = ios17Patch, version.major == 17 {
            return isBelowPatchThreshold(version, target: p17, failSafeOnTargetBeta: failSafeOnTargetBeta)
        }
        return true
    }

    /// Evaluates firmware posture against all cataloged vulnerabilities.
    public func evaluate(osVersion: SystemOSVersion = .currentDevice) -> FirmwarePostureReport {
        let catalog = Self.allVulnerabilities

        var exposed: [FirmwareVulnerability] = []
        var patched: [FirmwareVulnerability] = []
        var mitigations: [ActionableMitigation] = []

        for vuln in catalog {
            if isVulnerable(vuln.cveId, in: osVersion) {
                exposed.append(vuln)
                mitigations.append(contentsOf: vuln.mitigations)
            } else {
                patched.append(vuln)
            }
        }

        // Deduplicate mitigations by ID while preserving order
        var seenIds = Set<String>()
        var uniqueMitigations: [ActionableMitigation] = []
        for m in mitigations {
            if !seenIds.contains(m.id) {
                seenIds.insert(m.id)
                uniqueMitigations.append(m)
            }
        }

        return FirmwarePostureReport(
            osVersion: osVersion,
            exposedVulnerabilities: exposed,
            patchedVulnerabilities: patched,
            actionableMitigations: uniqueMitigations
        )
    }

    // MARK: - Static Catalog Data
    public static var allVulnerabilities: [FirmwareVulnerability] {
        [
            FirmwareVulnerability(
                cveId: .worseQuery0day,
                name: WQLocale.pick(
                    en: "containermanagerd Cross-Sandbox Token Escape (worse_query / bad_query)",
                    zh: "containermanagerd 跨沙盒令牌签发逃逸 (worse_query / bad_query)"
                ),
                subsystem: "Darwin Sandbox / containermanagerd",
                cvssScore: 8.8,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS 26.0 – 26.7.5 and iOS 27.0 – 27.2.1",
                    zh: "iOS 26.0 – 26.7.5 及 iOS 27.0 – 27.2.1"
                ),
                patchedVersionDescription: WQLocale.pick(
                    en: "iOS 27.3 (patched in iOS 27.3 beta 2+)",
                    zh: "iOS 27.3（已于 iOS 27.3 beta 2+ 修复）"
                ),
                details: WQLocale.pick(
                    en: "Confused-deputy flaw in containermanagerd when handling class=7 (App Group) part=3 (Library/Caches) queries without prefix containment checks. Combined with escaping symlinks and \(IOCTokenArmor.tFsgetpath) inode enumeration, it tricks the kernel into issuing sandbox extension tokens for arbitrary app containers. Patched by Apple in iOS 27.3 beta 2+ / iOS 27.3, while iOS 26.0–26.7.5 and 27.0–27.2.1 remain exposed.",
                    zh: "利用 containermanagerd 在处理 class=7 (App Group) part=3 (Library/Caches) 查询时缺少路径前缀隔离校验的 Confused Deputy 漏洞，结合 escaping symlink 与 \(IOCTokenArmor.tFsgetpath) 诱导内核签发任意 App 容器的沙盒扩展令牌。Apple 已在 iOS 27.3 beta 2+ / iOS 27.3 修复，iOS 26.0–26.7.5 与 27.0–27.2.1 仍受影响。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Mandatory Pre-Install IPA Audit",
                            zh: "侧载应用安装前强制审计"
                        ),
                        instructions: WQLocale.pick(
                            en: "Before launching any third-party sideloaded or enterprise-signed IPA, run WQGuard static & sandbox analysis to catch App Group apps invoking containermanagerd IPC or symlink escape primitives.",
                            zh: "在启动任何外部侧载或企业证书签名的 IPA 之前，使用 WQGuard 运行静态与沙盒分析，拦截声明 App Group 并包含 containermanagerd IPC/逃逸特征的应用。"
                        ),
                        category: .wqguardScan,
                        relatedCVEs: ["0day:worse_query"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .photosBypass,
                name: WQLocale.pick(
                    en: "Apple Photos Private TCC Prompt & Access Bypass (CVE-2026-112676)",
                    zh: "Apple Photos 私有相册隐私提示与权限绕过 (CVE-2026-112676)"
                ),
                subsystem: "Photos / TCC Privacy",
                cvssScore: 7.5,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS < 27.2 and iOS 26 < 26.7.2",
                    zh: "iOS < 27.2 且 iOS 26 < 26.7.2"
                ),
                patchedVersionDescription: "iOS 27.2 / iOS 26.7.2",
                details: WQLocale.pick(
                    en: "Malicious local apps can link private \(IOCTokenArmor.tPhotoLibSvc) frameworks or spoof private entitlements to bypass iOS TCC photo authorization prompts and silently exfiltrate user photos and screenshots.",
                    zh: "恶意本地应用可调用私有框架 \(IOCTokenArmor.tPhotoLibSvc) 或利用私有 Entitlement 绕过 iOS TCC 相册访问授权提示，在后台静默读取用户相册与截图。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Remove Sensitive Credentials from Photos",
                            zh: "相册敏感凭证清退"
                        ),
                        instructions: WQLocale.pick(
                            en: "Never keep screenshots of crypto seed phrases, private keys, or identity documents in the system Photo Library; move sensitive images into a hardware-encrypted vault.",
                            zh: "切勿在系统相册中保存加密货币助记词/私钥截图或敏感身份证件；及时将机密照片移至硬件加密金库。"
                        ),
                        category: .appHygiene,
                        relatedCVEs: ["CVE-2026-112676"]
                    ),
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Scan IPAs for Private Photos Frameworks",
                            zh: "开启相册私有调用扫描"
                        ),
                        instructions: WQLocale.pick(
                            en: "Inspect local IPAs with WQGuard to catch unauthorized \(IOCTokenArmor.tPhotoLibSvc) / \(IOCTokenArmor.tPLPhotoLib) linkages.",
                            zh: "使用 WQGuard 扫描本地 IPA，排查非法引用 \(IOCTokenArmor.tPhotoLibSvc) / \(IOCTokenArmor.tPLPhotoLib) 的可疑软件包。"
                        ),
                        category: .wqguardScan,
                        relatedCVEs: ["CVE-2026-112676"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .brotliOOB,
                name: WQLocale.pick(
                    en: "Brotli Decoder Heap Out-of-Bounds Write / RCE (HTTP2Shell, CVE-2026-111497)",
                    zh: "Brotli 解码器堆越界写入 / 远程代码执行 (HTTP2Shell, CVE-2026-111497)"
                ),
                subsystem: "libbrotli / WebKit / CFNetwork",
                cvssScore: 9.2,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS < 27.2.1 and iOS 26 < 26.7.3",
                    zh: "iOS < 27.2.1 且 iOS 26 < 26.7.3"
                ),
                patchedVersionDescription: "iOS 27.2.1 / iOS 26.7.3",
                details: WQLocale.pick(
                    en: "Heap buffer out-of-bounds write in the libbrotli decoder. A malicious server returning a crafted Content-Encoding: br response can corrupt memory and achieve code execution in CFNetwork / WebKit.",
                    zh: "libbrotli 解码器中存在堆缓冲区越界写入缺陷。恶意服务端通过 HTTP/2 下发精心构造的 Content-Encoding: br 压缩流，可诱发 CFNetwork / WebKit 进程内存破坏与任意代码执行。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Enable Proxy Brotli Downgrade Shield (Surge / Shadowrocket / Quantumult X / Loon / Stash)",
                            zh: "启用代理工具 Brotli 降级护盾 (Surge / 小火箭 / 圈 X / Loon / Stash)"
                        ),
                        instructions: WQLocale.pick(
                            en: "Import WQGuard's Brotli Downgrade Shield into Surge, Shadowrocket, Quantumult X, Loon, or Stash to rewrite Accept-Encoding to 'gzip, deflate' and block unsolicited Content-Encoding: br responses.",
                            zh: "在 Surge、Shadowrocket、Quantumult X、Loon 或 Stash 中导入 WQGuard · 防 Brotli 溢出降级护盾规则，强制将 HTTP 请求头 Accept-Encoding 降级为 'gzip, deflate'，阻断网络传输层下发的恶意 Brotli 数据流。"
                        ),
                        category: .networkProxy,
                        actionUrl: ProxyShieldPlatform.surge.oneTapInstallURL?.absoluteString ?? "surge:///install-module",
                        relatedCVEs: ["CVE-2026-111497"]
                    ),
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Enable iOS Lockdown Mode",
                            zh: "开启 Safari 锁定模式 (Lockdown Mode)"
                        ),
                        instructions: WQLocale.pick(
                            en: "For untrusted links and WOFF2 web font hardening, enable strict protection under Settings -> Privacy & Security -> Lockdown Mode.",
                            zh: "对于访问不可信外部链接，在'设置 -> 隐私与安全性 -> 锁定模式'中针对特定网页启用严格防护。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=Privacy&path=LOCKDOWN_MODE",
                        relatedCVEs: ["CVE-2026-111497"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .coreGraphicsPDF,
                name: WQLocale.pick(
                    en: "CoreGraphics Malicious PDF Font & Image OOB Write (CVE-2026-112611)",
                    zh: "CoreGraphics 恶意 PDF 字体与图像渲染越界写入 (CVE-2026-112611)"
                ),
                subsystem: "CoreGraphics / PDFKit",
                cvssScore: 8.8,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS < 27.2 and iOS 26 < 26.7.2",
                    zh: "iOS < 27.2 且 iOS 26 < 26.7.2"
                ),
                patchedVersionDescription: "iOS 27.2 / iOS 26.7.2",
                details: WQLocale.pick(
                    en: "Heap overflow in CoreGraphics while parsing crafted embedded PDF fonts and color spaces, enabling zero-click or one-click exploitation via malicious PDF files.",
                    zh: "CoreGraphics 解析特定格式嵌入式字体与色彩空间时发生堆溢出，可能被攻击者通过恶意 PDF 文件实施零点击或单点击攻击。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Disable Messenger Auto-Download",
                            zh: "关闭即时通讯软件自动下载"
                        ),
                        instructions: WQLocale.pick(
                            en: "Disable automatic media and file downloads in Telegram (Settings -> Data and Storage) and WeChat (Settings -> General -> Photos, Videos, Files & Calls).",
                            zh: "在 Telegram（设置 -> 数据与存储）和微信（设置 -> 通用 -> 照片、视频、文件和通话）中关闭'自动下载媒体与文件'。"
                        ),
                        category: .appHygiene,
                        relatedCVEs: ["CVE-2026-112611"]
                    ),
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Avoid QuickLook Previewing Untrusted PDFs",
                            zh: "避免本地快速预览未知 PDF"
                        ),
                        instructions: WQLocale.pick(
                            en: "Do not preview unknown PDF files directly in system QuickLook, Safari, or unisolated local document readers.",
                            zh: "切勿在系统 QuickLook、Safari 或未隔离的本地阅读器中直接预览来源不明的 PDF 文件。"
                        ),
                        category: .appHygiene,
                        relatedCVEs: ["CVE-2026-112611"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .coreGraphics2D,
                name: WQLocale.pick(
                    en: "CoreGraphics 2D Image Subsystem Memory Corruption 0-day (CVE-2026-86950)",
                    zh: "CoreGraphics 2D 图形引擎内存破坏 0day (CVE-2026-86950)"
                ),
                subsystem: "CoreGraphics / Quartz2D",
                cvssScore: 8.6,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS 26 < 26.7.1, iOS 18 < 18.7.11 (and unpatched legacy branches)",
                    zh: "iOS 26 < 26.7.1、iOS 18 < 18.7.11（及未获回移植补丁的旧分支）"
                ),
                patchedVersionDescription: "iOS 27.0 / iOS 26.7.1 / iOS 18.7.11",
                details: WQLocale.pick(
                    en: "Unbounded memory copy when parsing crafted ICC profiles (officially patched by Apple in iOS 27.0, iOS 26.7.1, and iOS 18.7.11). Devices below 26.7.1 or 18.7.11 remain vulnerable to crafted image payloads.",
                    zh: "图像子系统解析特定 ICC Profile 时存在无界内存复制缺陷（Apple 已在 iOS 27.0、iOS 26.7.1 与 iOS 18.7.11 发布官方安全补丁）；停留在低于 26.7.1 或 18.7.11 的设备易被恶意图像触发内存破坏。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Disable Automatic Image Rendering in Messengers",
                            zh: "禁用通讯软件图像自动渲染"
                        ),
                        instructions: WQLocale.pick(
                            en: "Disable automatic image prefetching and inline rendering in messaging apps to prevent silent processing of crafted image metadata.",
                            zh: "禁用即时通讯软件中的图片自动渲染与预加载功能，防止后台静默渲染恶意图像元数据。"
                        ),
                        category: .appHygiene,
                        relatedCVEs: ["CVE-2026-86950"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .appIntentsBypass,
                name: WQLocale.pick(
                    en: "App Intents & Shortcuts Privilege Authorization Bypass (CVE-2026-113963)",
                    zh: "App Intents 与快捷指令提权授权绕过 (CVE-2026-113963)"
                ),
                subsystem: "AppIntents / Shortcuts",
                cvssScore: 7.8,
                severity: .caution,
                affectedDescription: WQLocale.pick(
                    en: "iOS < 27.2.1 and iOS 26 < 26.7.3",
                    zh: "iOS < 27.2.1 且 iOS 26 < 26.7.3"
                ),
                patchedVersionDescription: "iOS 27.2.1 / iOS 26.7.3",
                details: WQLocale.pick(
                    en: "Crafted AppIntent metadata can bypass system authorization prompts to silently invoke privileged services and clipboard access.",
                    zh: "恶意应用可通过构造特定 AppIntent 元数据绕过系统权限确认对话框，自动触发具备高权限的系统服务与剪贴板访问。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Audit Shortcuts Automations Regularly",
                            zh: "定期审计快捷指令自动化"
                        ),
                        instructions: WQLocale.pick(
                            en: "Open the Apple Shortcuts app and remove unreviewed third-party shared shortcuts or automations.",
                            zh: "进入系统'快捷指令'应用，清理未经审核的第三方共享脚本与自动化流程。"
                        ),
                        category: .appHygiene,
                        actionUrl: "shortcuts://",
                        relatedCVEs: ["CVE-2026-113963"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .imessageGroup,
                name: WQLocale.pick(
                    en: "iMessage Blastdoor Unauthorized Group Join & History Leak (CVE-2026-113960/1)",
                    zh: "iMessage Blastdoor 群聊未授权加入与历史泄露 (CVE-2026-113960/1)"
                ),
                subsystem: "Messages / Blastdoor",
                cvssScore: 8.1,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS < 27.2.1 and iOS 26 < 26.7.3",
                    zh: "iOS < 27.2.1 且 iOS 26 < 26.7.3"
                ),
                patchedVersionDescription: "iOS 27.2.1 / iOS 26.7.3",
                details: WQLocale.pick(
                    en: "Logic flaw in iMessage protocol Group Action parsing that can expose participant lists and partial history metadata.",
                    zh: "iMessage 协议层在解析畸形 Group Action 消息时存在逻辑漏洞，攻击者可诱导客户端泄露群聊参与者列表及部分未解密历史摘要。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Enable Filter Unknown Senders",
                            zh: "开启未知发件人信息过滤"
                        ),
                        instructions: WQLocale.pick(
                            en: "Enable Settings -> Messages -> Filter Unknown Senders, and never share wallet seed phrases or credentials inside group chats.",
                            zh: "进入'设置 -> 信息'，启用'过滤未知发件人'；不要在多人群聊中传递钱包助记词或账户敏感凭据。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=MESSAGES",
                        relatedCVEs: ["CVE-2026-113960"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .bluetoothAirPlay,
                name: WQLocale.pick(
                    en: "Bluetooth CoreUtils Zero-Click Pairing & AirPlay UAF (CVE-2026-113964–70)",
                    zh: "Bluetooth CoreUtils 零点击配对与 AirPlay 释放后使用 (CVE-2026-113964–70)"
                ),
                subsystem: "Bluetooth / AirPlay / rapportd",
                cvssScore: 8.8,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS < 27.2.1 and iOS 26 < 26.7.3",
                    zh: "iOS < 27.2.1 且 iOS 26 < 26.7.3"
                ),
                patchedVersionDescription: "iOS 27.2.1 / iOS 26.7.3",
                details: WQLocale.pick(
                    en: "Rate-limit bypass and use-after-free memory corruption in CoreUtils proximity pairing and AirPlay rapportd daemon, allowing nearby attackers to probe or exploit wireless services.",
                    zh: "CoreUtils 蓝牙邻近配对状态机及 AirPlay rapportd 守护进程中存在速率限制绕过与 UAF 内存破坏漏洞，附近恶意发射源可发起未授权配对嗅探。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Set Automatically AirPlay to Never",
                            zh: "将自动隔空播放设为从不"
                        ),
                        instructions: WQLocale.pick(
                            en: "Go to Settings -> General -> AirPlay & Continuity and set Automatically AirPlay to Never.",
                            zh: "进入'设置 -> 通用 -> 隔空播放与接力'，将'自动隔空播放到电视'调整为'从不'。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=General&path=AIRPLAY",
                        relatedCVEs: ["CVE-2026-113964-70"]
                    ),
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Turn Off Bluetooth in Settings in Public",
                            zh: "公共场所彻底关闭蓝牙"
                        ),
                        instructions: WQLocale.pick(
                            en: "In airports, transit hubs, or untrusted public spaces, disable Bluetooth completely in Settings -> Bluetooth rather than only in Control Center.",
                            zh: "在机场、高铁站等不可信人员密集场所，前往'设置 -> 蓝牙'彻底关闭蓝牙开关（而非仅在控制中心临时断开）。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=Bluetooth",
                        relatedCVEs: ["CVE-2026-113964-70"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .audioMxdBypass,
                name: WQLocale.pick(
                    en: "AudioMxd Microphone TCC & MediaExperience Bypass (CVE-2026-65339)",
                    zh: "AudioMxd 麦克风隐私权限与 MediaExperience 绕过 (CVE-2026-65339)"
                ),
                subsystem: "CoreMedia / audiomxd / MediaExperience",
                cvssScore: 7.8,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS < 27.0, iOS 26 < 26.6.1, iOS 18 < 18.7.11 (and unpatched legacy branches)",
                    zh: "iOS < 27.0、iOS 26 < 26.6.1、iOS 18 < 18.7.11（及未获补丁旧分支）"
                ),
                patchedVersionDescription: "iOS 27.0 / iOS 26.6.1 / iOS 18.7.11",
                details: WQLocale.pick(
                    en: "Privilege validation flaw in audiomxd and MediaExperience allows crafted apps to invoke private CMSession/AudioSession properties or spoof entitlements to bypass microphone TCC consent checks. Patched in iOS 27.0, 26.6.1, and 18.7.11.",
                    zh: "audiomxd 与 MediaExperience 进程存在权限校验缺陷，恶意应用可通过调用私有 CMSession/AudioSession 属性或伪造私有 Entitlement 绕过系统麦克风 TCC 授权提示。已于 iOS 27.0、26.6.1 及 18.7.11 修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Audit Microphone Permissions & Indicator",
                            zh: "核查麦克风权限与状态栏橙点"
                        ),
                        instructions: WQLocale.pick(
                            en: "Review Settings -> Privacy & Security -> Microphone and revoke access for untrusted sideloaded apps; watch for unexpected orange microphone indicators in Control Center.",
                            zh: "前往「设置 -> 隐私与安全性 -> 麦克风」撤回非必要应用的麦克风授权，并留意控制中心顶部的橙色麦克风调用指示灯。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=Privacy&path=MICROPHONE",
                        relatedCVEs: ["CVE-2026-65339"]
                    ),
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Scan IPAs for AudioMxd Bypass Signatures",
                            zh: "扫描 IPA 中的 AudioMxd 越权特征"
                        ),
                        instructions: WQLocale.pick(
                            en: "Run WQGuard static IPA analysis to detect unauthorized \(IOCTokenArmor.tMediaExpFw) linkage, \(IOCTokenArmor.tCMSessionSetProp) symbols, or \(IOCTokenArmor.tAudioDaemon) XPC targeting.",
                            zh: "使用 WQGuard 扫描本地 IPA，排查非法引用 \(IOCTokenArmor.tMediaExpFw)、\(IOCTokenArmor.tCMSessionSetProp) 符号或访问 \(IOCTokenArmor.tAudioDaemon) 服务的可疑应用。"
                        ),
                        category: .wqguardScan,
                        relatedCVEs: ["CVE-2026-65339"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .dyldZeroDay,
                name: WQLocale.pick(
                    en: "dyld Dynamic Linker Arbitrary Memory Write 0-day (CVE-2026-20700)",
                    zh: "dyld 动态链接器任意内存写入 0day (CVE-2026-20700)"
                ),
                subsystem: "dyld / Mach-O Dynamic Linker",
                cvssScore: 7.8,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS < 27.0, iOS 26 < 26.3, iOS 18 < 18.7.5 (and unpatched legacy branches)",
                    zh: "iOS < 27.0、iOS 26 < 26.3、iOS 18 < 18.7.5（及未获补丁旧分支）"
                ),
                patchedVersionDescription: "iOS 27.0 / iOS 26.3 / iOS 18.7.5",
                details: WQLocale.pick(
                    en: "Memory corruption vulnerability in dyld dynamic linker image loading and Mach-O fixup parsing, exploited in the wild for arbitrary code execution via crafted binaries or web content chains. Patched in iOS 27.0, 26.3, and 18.7.5.",
                    zh: "dyld 动态链接器在解析 Mach-O 镜像加载与重定位数据时存在任意内存写入漏洞，可在恶意二进制或组合攻击链中触发越权代码执行。已于 iOS 27.0、26.3 及 18.7.5 修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Enable Lockdown Mode for High-Risk Targets",
                            zh: "高风险目标开启锁定模式 (Lockdown Mode)"
                        ),
                        instructions: WQLocale.pick(
                            en: "Enable Settings -> Privacy & Security -> Lockdown Mode to harden JIT/dyld attack surfaces against targeted exploit chains, and avoid installing unverified Mach-O binaries.",
                            zh: "前往「设置 -> 隐私与安全性 -> 锁定模式」启用严格防护以收紧 JIT 与动态加载攻击面，切勿安装来源不明的 Mach-O 应用。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=Privacy&path=LOCKDOWN_MODE",
                        relatedCVEs: ["CVE-2026-20700"]
                    ),
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Audit Sideloaded Mach-O Binaries with WQGuard",
                            zh: "使用 WQGuard 审查侧载 Mach-O 二进制"
                        ),
                        instructions: WQLocale.pick(
                            en: "Inspect sideloaded IPAs with WQGuard prior to execution to catch anomalous dylibs, direct syscall evasion (svc #0x80), and unsigned executable payloads.",
                            zh: "在运行外部侧载 IPA 前使用 WQGuard 审查可疑动态库注入、内联直接系统调用 (svc #0x80) 与异常 Mach-O 载荷。"
                        ),
                        category: .wqguardScan,
                        relatedCVEs: ["CVE-2026-20700"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .webkitSandboxEscape,
                name: WQLocale.pick(
                    en: "WebKit GPU & WebContent Sandbox Escape Chain (CVE-2026-113897)",
                    zh: "WebKit 渲染与 GPU 进程沙盒逃逸链 (CVE-2026-113897)"
                ),
                subsystem: "WebKit / WebContent / GPU Process",
                cvssScore: 8.8,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS < 27.2 and iOS 26 < 26.7.2 (and unpatched legacy branches)",
                    zh: "iOS < 27.2 且 iOS 26 < 26.7.2（及未获补丁旧分支）"
                ),
                patchedVersionDescription: "iOS 27.2 / iOS 26.7.2",
                details: WQLocale.pick(
                    en: "Sandbox escape flaw in WebKit IPC and GPU process resource validation allowing compromised WebContent renderers to break out of the browser sandbox via malicious web pages. Patched in iOS 27.2 and 26.7.2.",
                    zh: "WebKit 进程间通信与 GPU 进程资源校验存在缺陷，受恶意网页攻破的 WebContent 渲染进程可借此突破浏览器沙盒隔离边界。已于 iOS 27.2 及 26.7.2 修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Harden Safari & WebView via Lockdown Mode",
                            zh: "通过锁定模式加固 Safari 与 WebView"
                        ),
                        instructions: WQLocale.pick(
                            en: "Enable Lockdown Mode (Settings -> Privacy & Security -> Lockdown Mode) or disable JavaScript for untrusted sites under Safari -> Settings -> Advanced.",
                            zh: "开启系统锁定模式（设置 -> 隐私与安全性 -> 锁定模式），或在「设置 -> Safari 浏览器 -> 高级」中对不可信站点限制 JavaScript 执行。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=Privacy&path=LOCKDOWN_MODE",
                        relatedCVEs: ["CVE-2026-113897"]
                    ),
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Isolate Wallet & Untrusted Web Browsing",
                            zh: "隔离钱包操作与不可信网页浏览"
                        ),
                        instructions: WQLocale.pick(
                            en: "Avoid opening unverified DApp links or phishing URLs inside in-app WebViews alongside sensitive cryptocurrency wallets or signing sessions.",
                            zh: "避免在持有高价值加密钱包或登录会话的设备中使用 App 内置 WebView 打开不明 DApp 或可疑短链接。"
                        ),
                        category: .appHygiene,
                        relatedCVEs: ["CVE-2026-113897"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .accessorySetupBluetooth,
                name: WQLocale.pick(
                    en: "AccessorySetupKit Bluetooth Pairing & Privacy Bypass (CVE-2026-84493)",
                    zh: "AccessorySetupKit 蓝牙配对与隐私授权绕过 (CVE-2026-84493)"
                ),
                subsystem: "AccessorySetupKit / CoreBluetooth",
                cvssScore: 6.5,
                severity: .caution,
                affectedDescription: WQLocale.pick(
                    en: "iOS 18+ (< 27.2 and iOS 26 < 26.7.2)",
                    zh: "iOS 18+（< 27.2 且 iOS 26 < 26.7.2）"
                ),
                patchedVersionDescription: "iOS 27.2 / iOS 26.7.2",
                details: WQLocale.pick(
                    en: "Authorization validation bypass in AccessorySetupKit allows sideloaded apps lacking proper Bluetooth privacy usage declarations or AccessorySetupKitSupports entries to silently discover or interact with nearby Bluetooth accessories on iOS 18+. Patched in iOS 27.2 and 26.7.2.",
                    zh: "AccessorySetupKit 权限校验绕过缺陷允许缺少合规蓝牙隐私声明或 NSAccessorySetupKitSupports 配置的侧载应用，在 iOS 18+ 上静默发现或访问邻近蓝牙外设。已于 iOS 27.2 及 26.7.2 修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Restrict App Bluetooth & Accessory Permissions",
                            zh: "收紧应用蓝牙与外设访问权限"
                        ),
                        instructions: WQLocale.pick(
                            en: "Review Settings -> Privacy & Security -> Bluetooth and disable access for unknown or sideloaded apps that do not require hardware accessories.",
                            zh: "前往「设置 -> 隐私与安全性 -> 蓝牙」，关闭无需连接硬件外设的未知或侧载应用蓝牙权限。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=Privacy&path=BT_PERIPHERAL",
                        relatedCVEs: ["CVE-2026-84493"]
                    ),
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Audit IPAs for AccessorySetupKit Info.plist Bypass",
                            zh: "排查 IPA 中的 AccessorySetupKit 声明绕过"
                        ),
                        instructions: WQLocale.pick(
                            en: "Scan sideloaded IPAs with WQGuard to flag apps linking \(IOCTokenArmor.tAccSetupFw) / \(IOCTokenArmor.tASAccSess) without required Info.plist privacy declarations.",
                            zh: "使用 WQGuard 扫描侧载 IPA，识别调用 \(IOCTokenArmor.tAccSetupFw) / \(IOCTokenArmor.tASAccSess) 却缺失合规 Info.plist 蓝牙声明的异常应用。"
                        ),
                        category: .wqguardScan,
                        relatedCVEs: ["CVE-2026-84493"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .bookRestoreEscape,
                name: WQLocale.pick(
                    en: "BookRestore / bl_sbx Arbitrary System File Overwrite (PoC:BookRestore)",
                    zh: "BookRestore / bl_sbx 系统文件越权覆写逃逸 (PoC:BookRestore)"
                ),
                subsystem: "bookassetd / itunesstored / MobileGestalt",
                cvssScore: 7.8,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS 18+ (< 27.0 and iOS 26 < 26.2)",
                    zh: "iOS 18+（< 27.0 且 iOS 26 < 26.2）"
                ),
                patchedVersionDescription: "iOS 27.0 / iOS 26.2",
                details: WQLocale.pick(
                    en: "Path traversal and SQLite restoration abuse in bookassetd / itunesstored (\(IOCTokenArmor.tBookSQLite) / \(IOCTokenArmor.tDownloadsSQLite)), allowing unprivileged apps on iOS 18+ to overwrite protected system files such as MobileGestalt caches outside the app sandbox. Patched in iOS 27.0 and 26.2.",
                    zh: "bookassetd 与 itunesstored（\(IOCTokenArmor.tBookSQLite) / \(IOCTokenArmor.tDownloadsSQLite)）恢复流程存在路径穿越缺陷，可在 iOS 18+ 上越权覆写沙盒外的系统文件（如 MobileGestalt 缓存）。已于 iOS 27.0 及 26.2 修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Block BookRestore & MobileGestalt Tamper IPAs",
                            zh: "拦截 BookRestore 与 MobileGestalt 篡改应用"
                        ),
                        instructions: WQLocale.pick(
                            en: "Run WQGuard static IPA analysis before installing sideloaded packages to detect \(IOCTokenArmor.tBookPrivFw), bookassetd/itunesstored XPC targeting, \(IOCTokenArmor.tBookSQLite), or MobileGestalt cache strings.",
                            zh: "安装外部侧载包前通过 WQGuard 静态审查，拦截包含 \(IOCTokenArmor.tBookPrivFw)、bookassetd/itunesstored 交互、\(IOCTokenArmor.tBookSQLite) 或 MobileGestalt 缓存路径的越权包。"
                        ),
                        category: .wqguardScan,
                        relatedCVEs: ["PoC:BookRestore"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .mobileBackupSQLite0day,
                name: WQLocale.pick(
                    en: "MobileBackup SQLite Arbitrary Code Execution 0-Day (CVE-2026-145459)",
                    zh: "MobileBackup 备份数据库 SQLite 任意代码执行在野 0-Day (CVE-2026-145459)"
                ),
                subsystem: "MobileBackup / SQLite",
                cvssScore: 7.8,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "All iOS versions prior to iOS 27.3.1 (including iOS 27.3.0 and iOS 26.x)",
                    zh: "iOS 27.3.1 之前的全部版本（含 iOS 27.3.0 与 iOS 26.x 全系）"
                ),
                patchedVersionDescription: "iOS 27.3.1",
                details: WQLocale.pick(
                    en: "SQL injection and path-validation vulnerability in MobileBackup when processing maliciously crafted SQLite backup databases. Confirmed by Apple to have been actively exploited in the wild against targeted individuals prior to iOS 27.3.1. Fixed only in iOS 27.3.1+.",
                    zh: "MobileBackup 在解析构造的恶意 SQLite 备份数据库时存在 SQL 注入与路径校验缺陷，可导致高权限守护进程执行任意代码。Apple 官方确认该漏洞在修复前已在野遭针对性利用，仅在 iOS 27.3.1 及更高版本修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Audit IPAs & Backup Databases for SQLite Exploit Payloads",
                            zh: "审查侧载包与备份数据库中的恶意 SQLite 载荷"
                        ),
                        instructions: WQLocale.pick(
                            en: "Never restore untrusted iTunes/Finder backups, enable Encrypted Local Backups, and scan third-party IPAs or Manifest.db files with WQGuard to detect weaponized SQLite payloads and \(IOCTokenArmor.tMobileBackupFw) linkage.",
                            zh: "严禁恢复来源不明的本地备份并开启加密本地备份；在安装第三方 IPA 或使用备份前通过 WQGuard 扫描内嵌 SQLite 数据库（如 Manifest.db）与 \(IOCTokenArmor.tMobileBackupFw) 调用。"
                        ),
                        category: .wqguardScan,
                        relatedCVEs: ["CVE-2026-145459"]
                    ),
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Restrict Unpaired Host Computer Trust & Enable Lockdown Mode",
                            zh: "限制陌生电脑信任配对并按需开启锁定模式"
                        ),
                        instructions: WQLocale.pick(
                            en: "Decline 'Trust This Computer' prompts on untrusted USB hosts/chargers, or enable Settings -> Privacy & Security -> Lockdown Mode if facing targeted spyware risk.",
                            zh: "连接陌生电脑或公共充电口时一律拒绝「信任此电脑」配对弹窗；高风险目标人群可前往「设置 -> 隐私与安全性 -> 锁定模式」开启强隔离。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=Privacy",
                        relatedCVEs: ["CVE-2026-145459"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .boringSSLCertBypass,
                name: WQLocale.pick(
                    en: "BoringSSL TLS & AirDrop Self-Sender Certificate Validation Bypass (CVE-2026-114015)",
                    zh: "BoringSSL TLS 中间人劫持与隔空投送 AirDrop 自投送证书绕过 (CVE-2026-114015)"
                ),
                subsystem: "BoringSSL / Security.framework / AirDrop (sharingd)",
                cvssScore: 8.1,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS/iPadOS 27 < 27.3.1, 26 < 26.7.5, 18 < 18.7.13, and iPadOS 17 < 17.7.12 (iOS 12+)",
                    zh: "iOS/iPadOS 27 < 27.3.1、26 < 26.7.5、18 < 18.7.13 及 iPadOS 17 < 17.7.12（iOS 12+）"
                ),
                patchedVersionDescription: "iOS 27.3.1 / iOS 26.7.5 / iOS 18.7.13 / iPadOS 17.7.12",
                details: WQLocale.pick(
                    en: "Certificate-validation fail-open between libboringssl and Security.framework where prepending a DER-corrupted malformed leaf certificate at index 0 ahead of a genuine chain causes BoringSSL to authenticate with the attacker's key while SecCertificateCreateWithBytes skips index 0 and hands index 1 to SecTrust (bypassing even NSURLSession SecTrust certificate pinning without any root CA installed). Enables zero-CA HTTPS MITM (e.g. mitmproxy \(IOCTokenArmor.tLmBfOpt)) and AirDrop self-sender forgery bypassing 'Contacts Only' to auto-accept and auto-open files. Patched in iOS/iPadOS 27.3.1, 26.7.5, 18.7.13, and iPadOS 17.7.12.",
                    zh: "libboringssl 与 Security.framework 桥接层存在证书校验失效缺陷：在真实证书链首位（index 0）拼接 DER 字段损坏的攻击者叶子证书时，BoringSSL 采用攻击者公钥完成握手，而 SecCertificateCreateWithBytes 静默跳过 index 0 并将 index 1 真实证书链交给 SecTrust（无需安装根证书即可穿透系统 TLS 与常规 NSURLSession SecTrust 证书锁定）。既可用于局域网免证书 HTTPS 劫持，也可伪造本人 Apple ID 绕过隔空投送（AirDrop）「仅限联系人」免弹窗接收并自动打开 PDF。已于 iOS/iPadOS 27.3.1、26.7.5、18.7.13 及 iPadOS 17.7.12 修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Set AirDrop to 'Receiving Off' ('Contacts Only' Remains Vulnerable)",
                            zh: "立即将隔空投送设为「接收关闭」（仅限联系人仍受影响）"
                        ),
                        instructions: WQLocale.pick(
                            en: "Until updating to iOS/iPadOS 27.3.1 / 26.7.5 / 18.7.13 / 17.7.12, go to Settings -> General -> AirDrop and select 'Receiving Off' to block zero-click spoofed self-AirDrop auto-accept and PDF auto-open chains.",
                            zh: "升级至 iOS/iPadOS 27.3.1 / 26.7.5 / 18.7.13 / 17.7.12 前，请立即前往「设置 -> 通用 -> 隔空投送」勾选「接收关闭」，物理阻断近场伪造自投送免弹窗接收与自动打开 PDF 攻击链。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=General&path=AIRDROP_LINK",
                        relatedCVEs: ["CVE-2026-114015"]
                    ),
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Enforce Global Symmetric-Key Tunnel on Public Wi-Fi (Disable DIRECT Split-Tunneling)",
                            zh: "公共 Wi-Fi 下切为全局对称密钥隧道（禁用 DIRECT 直连分流）"
                        ),
                        instructions: WQLocale.pick(
                            en: "Disable Auto-Join on public Wi-Fi in Settings -> Wi-Fi or use cellular data. When using a proxy on unpatched firmware, switch from Rule split-tunneling (where DIRECT traffic still uses vulnerable system Network.framework) to Global mode over WireGuard, Shadowsocks-2022 AEAD, or a standalone Go/Rust TLS core rather than system SecTrust outbounds.",
                            zh: "在「设置 -> 无线局域网」关闭公共 Wi-Fi 自动加入或改用蜂窝网络；未升级固件连不可信 Wi-Fi 时，需将代理从分流模式（国内 DIRECT 直连仍走系统 Network.framework 裸奔）切为全局隧道，并优先选用 WireGuard、Shadowsocks-2022 对称密钥协议或自带独立 Go/Rust TLS 校验栈的出站节点，勿依赖系统 SecTrust 链路。"
                        ),
                        category: .networkProxy,
                        actionUrl: "App-Prefs:root=WIFI",
                        relatedCVEs: ["CVE-2026-114015"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .webkitPrivateRelayLeak,
                name: WQLocale.pick(
                    en: "WebKit iCloud Private Relay Real-IP Deanonymization (CVE-2026-145443)",
                    zh: "WebKit iCloud 专用代理真实 IP 地址泄露 (CVE-2026-145443)"
                ),
                subsystem: "WebKit / iCloud Private Relay",
                cvssScore: 6.5,
                severity: .caution,
                affectedDescription: WQLocale.pick(
                    en: "iOS 15.0 – 27.3.0 (all iCloud Private Relay builds prior to iOS 27.3.1)",
                    zh: "iOS 15.0 – 27.3.0（iOS 27.3.1 之前支持 iCloud 专用代理的全部版本）"
                ),
                patchedVersionDescription: "iOS 27.3.1",
                details: WQLocale.pick(
                    en: "Network egress handling flaw in WebKit where maliciously crafted web content can bypass iCloud Private Relay egress proxying and expose the client's real IP address to a remote server. Patched in iOS 27.3.1.",
                    zh: "WebKit 网络出口路径处理存在绕过缺陷，恶意网页可穿透 iCloud 专用代理出口并将设备真实公网 IP 暴露给远端服务器。Apple 已于 iOS 27.3.1 修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Route WebKit Traffic Through System-Wide TUN Proxy",
                            zh: "使用全局 TUN 级网络代理接管 WebKit 出口流量"
                        ),
                        instructions: WQLocale.pick(
                            en: "Do not rely solely on iCloud Private Relay for IP anonymity on iOS < 27.3.1; use a system-wide TUN/VPN proxy (such as Surge, Loon, Stash, or Shadowrocket) with UDP/WebRTC leak protection enabled.",
                            zh: "在 iOS 27.3.1 以下版本切勿单独依赖 iCloud 专用代理隐藏真实 IP；建议启用全局 TUN 模式网络代理（如 Surge、Loon、Stash 或 Shadowrocket）并开启 WebRTC/UDP 防泄漏。"
                        ),
                        category: .networkProxy,
                        relatedCVEs: ["CVE-2026-145443"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .tccRaceSandboxEscape,
                name: WQLocale.pick(
                    en: "TCC Authorization Daemon Race Condition Sandbox Escape (CVE-2026-132413)",
                    zh: "TCC 隐私守护进程竞态条件沙盒逃逸 (CVE-2026-132413)"
                ),
                subsystem: "TCC (Transparency, Consent, and Control)",
                cvssScore: 8.4,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS 27 < 27.3 and iOS 26 < 26.7.4",
                    zh: "iOS 27 < 27.3 及 iOS 26 < 26.7.4"
                ),
                patchedVersionDescription: "iOS 27.3 / iOS 26.7.4",
                details: WQLocale.pick(
                    en: "Time-of-check to time-of-use (TOCTOU) race condition in TCC client validation allowing a local malicious application to break out of its Seatbelt sandbox and obtain unauthorized privacy permissions. Patched in iOS 27.3 and iOS 26.7.4.",
                    zh: "TCC 权限守护进程在校验客户端身份时存在检查时间与使用时间（TOCTOU）竞态漏洞，本地恶意应用可通过并发冲击突破应用沙盒并越权获取隐私访问权限。已于 iOS 27.3 与 iOS 26.7.4 修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Audit Installed & Sideloaded Apps for Private TCC Linkage",
                            zh: "静态排查直接链接私有 TCC 框架与服务的应用"
                        ),
                        instructions: WQLocale.pick(
                            en: "Run WQGuard on installed apps and IPAs to detect unauthorized \(IOCTokenArmor.tTCCPrivFw) imports, private TCC mutation SPIs, \(IOCTokenArmor.tTCCDaemon) XPC targeting, or \(IOCTokenArmor.tTCCPrivPrefix)* manager entitlements.",
                            zh: "使用 WQGuard 扫描已安装应用与待装 IPA，精准拦截直接引用 \(IOCTokenArmor.tTCCPrivFw)、私有 TCC 篡改接口、\(IOCTokenArmor.tTCCDaemon) 服务或持有 \(IOCTokenArmor.tTCCPrivPrefix)* 特权的高危包。"
                        ),
                        category: .wqguardScan,
                        relatedCVEs: ["CVE-2026-132413"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .sandboxFaceTimeEscape,
                name: WQLocale.pick(
                    en: "Sandbox & FaceTime Out-of-Bounds Write Escape (CVE-2026-132466)",
                    zh: "Sandbox 与 FaceTime 越界写入沙盒逃逸 (CVE-2026-132466)"
                ),
                subsystem: "Darwin Sandbox / FaceTime",
                cvssScore: 8.6,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS 27 < 27.3 and iOS 26 < 26.7.4",
                    zh: "iOS 27 < 27.3 及 iOS 26 < 26.7.4"
                ),
                patchedVersionDescription: "iOS 27.3 / iOS 26.7.4",
                details: WQLocale.pick(
                    en: "Out-of-bounds write vulnerability in Sandbox and FaceTime IPC handling allowing a malicious application or crafted session payload to escape application sandbox confinement. Patched in iOS 27.3 and iOS 26.7.4.",
                    zh: "Sandbox 与 FaceTime 跨进程通信处理存在越界写入漏洞，恶意本地应用或畸形会话载荷可利用该内存破坏原语逃逸出应用沙盒限制。Apple 已于 iOS 27.3 与 iOS 26.7.4 修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Restrict FaceTime Calls From Unknown Contacts",
                            zh: "限制陌生账号呼入并定期排查高危侧载包"
                        ),
                        instructions: WQLocale.pick(
                            en: "Enable Silence Unknown Callers in Settings -> Apps -> FaceTime and remove unverified sideloaded packages flagged by WQGuard on devices running firmware older than iOS 27.3 / 26.7.4.",
                            zh: "在「设置 -> App -> FaceTime 通话」中开启「静音未知来电」，并在低于 iOS 27.3 / 26.7.4 的设备上清理经 WQGuard 检出异常权限或内联系统调用的侧载应用。"
                        ),
                        category: .systemSettings,
                        actionUrl: "App-Prefs:root=FACETIME",
                        relatedCVEs: ["CVE-2026-132466"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .apfsKernelOOB,
                name: WQLocale.pick(
                    en: "APFS Kernel Integer Overflow & Memory Corruption (CVE-2026-113928)",
                    zh: "APFS 文件系统内核整数溢出与越界内存破坏 (CVE-2026-113928)"
                ),
                subsystem: "APFS / XNU Kernel",
                cvssScore: 7.8,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS 27 < 27.3 and iOS 26 < 26.7.4",
                    zh: "iOS 27 < 27.3 及 iOS 26 < 26.7.4"
                ),
                patchedVersionDescription: "iOS 27.3 / iOS 26.7.4",
                details: WQLocale.pick(
                    en: "Integer overflow leading to out-of-bounds kernel memory write in Apple File System (APFS), enabling a local application to trigger unexpected kernel termination or corrupt kernel heap memory. Patched in iOS 27.3 and iOS 26.7.4.",
                    zh: "Apple 文件系统（APFS）内核驱动存在整数溢出并引发内核态越界内存写入，本地恶意应用可借此触发内核崩溃或破坏内核堆内存以配合本地提权链。已于 iOS 27.3 与 iOS 26.7.4 修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Block Direct-Syscall & Untrusted Sideloaded Binaries",
                            zh: "阻断含直接内核系统调用与未知来源的侧载二进制"
                        ),
                        instructions: WQLocale.pick(
                            en: "Use WQGuard before installing sideloaded IPAs to block binaries containing inline ARM64 svc #0x80 kernel syscalls, \(IOCTokenArmor.tFsgetpath) APFS inode enumeration, or unauthorized container entitlements.",
                            zh: "在安装第三方侧载包前通过 WQGuard 执行 Mach-O 指令级与导入表扫描，阻断包含内联 ARM64 svc #0x80 内核系统调用、\(IOCTokenArmor.tFsgetpath) 节点遍历或越权容器声明的可疑二进制。"
                        ),
                        category: .wqguardScan,
                        relatedCVEs: ["CVE-2026-113928"]
                    )
                ]
            ),
            FirmwareVulnerability(
                cveId: .hotd0gSandboxEscape,
                name: WQLocale.pick(
                    en: "siriactionsd / VoiceShortcuts & PhotosFileProvider Cross-Sandbox Escape (0day:hotd0g)",
                    zh: "siriactionsd / VoiceShortcuts 与 PhotosFileProvider 跨沙盒任意读写逃逸 (0day:hotd0g)"
                ),
                subsystem: "siriactionsd / VoiceShortcuts / PhotosFileProvider",
                cvssScore: 8.6,
                severity: .highRisk,
                affectedDescription: WQLocale.pick(
                    en: "iOS 15.0 – 27.3.x (unpatched through iOS 27.3.1+ and all iOS 26.x / 18.x releases)",
                    zh: "iOS 15.0 – 27.3.x（截至 iOS 27.3.1+ 仍未修复，含 iOS 26.x / 18.x 全系）"
                ),
                patchedVersionDescription: WQLocale.pick(
                    en: "Unpatched in iOS 27.3.1+ (0-day with public PoC)",
                    zh: "截至 iOS 27.3.1+ 仍未修复（已公开在野 0day PoC）"
                ),
                details: WQLocale.pick(
                    en: "Missing VCAccessSpecifier allowFileBookmarksAccess check on \(IOCTokenArmor.tResolveBookmarkSel) inside \(IOCTokenArmor.tVoiceShortcutsXPC) (siriactionsd), chained with path traversal in \(IOCTokenArmor.tPhotosFileProviderId) and fid=<inode> resolution in \(IOCTokenArmor.tLocalStorageProviderId). Allows any unentitled local app (even without App Groups) to mint read-write Seatbelt tokens for other apps' data containers, Media, and Library. Remains unpatched in iOS 27.3.1.",
                    zh: "siriactionsd 导出的 \(IOCTokenArmor.tVoiceShortcutsXPC) 服务在处理 \(IOCTokenArmor.tResolveBookmarkSel) 时缺失 allowFileBookmarksAccess 调用方鉴权，串联 \(IOCTokenArmor.tPhotosFileProviderId) 相对路径穿越与 \(IOCTokenArmor.tLocalStorageProviderId) 的 fid=<inode> 节点解析，使无任何特权（甚至无需声明 App Group）的本地应用可直接获取读写其他 App 数据容器、相册 Media 与 Library 的内核沙盒令牌。截至 iOS 27.3.1 仍未获官方补丁修复。"
                ),
                mitigations: [
                    ActionableMitigation(
                        title: WQLocale.pick(
                            en: "Mandatory Pre-Install IPA & Registry Scan for hotd0g Signatures",
                            zh: "安装侧载包前强制执行 WQGuard hotd0g 静态特征与行为元组审计"
                        ),
                        instructions: WQLocale.pick(
                            en: "Because hotd0g remains unpatched even on iOS 27.3.1 and requires zero App Groups, always scan third-party IPAs with WQGuard before installation to block \(IOCTokenArmor.tVoiceShortcutsFw), \(IOCTokenArmor.tVoiceShortcutsXPC), \(IOCTokenArmor.tResolveBookmarkSel), forged FileProvider bookmark targets, and XPC bookmark sandbox-token tuples.",
                            zh: "由于 hotd0g 在最新 iOS 27.3.1 上依旧未修复且无需声明 App Group，安装任何第三方侧载 IPA 前务必先用 WQGuard 执行静态二进制扫描，精准拦截 \(IOCTokenArmor.tVoiceShortcutsFw)、\(IOCTokenArmor.tVoiceShortcutsXPC)、\(IOCTokenArmor.tResolveBookmarkSel)、伪造 FileProvider 书签标识及抗混淆 XPC 令牌消费元组。"
                        ),
                        category: .wqguardScan,
                        relatedCVEs: ["0day:hotd0g"]
                    )
                ]
            )
        ]
    }
}
