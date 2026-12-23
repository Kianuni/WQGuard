//
//  AuditV141Hotd0gAndAirDropCertBypassTests.swift
//  WQGuardCoreTests
//
//  Verification suite for 0day:hotd0g (siriactionsd / VoiceShortcuts bookmark resolution +
//  PhotosFileProvider / LocalStorage cross-sandbox escape, unpatched through iOS 27.3.1) and
//  CVE-2026-114015 BoringSSL malformed-leaf AirDrop self-sender identity spoofing mitigations.
//

import XCTest
import Foundation
@testable import WQGuardCore

final class AuditV141Hotd0gAndAirDropCertBypassTests: XCTestCase {

    private var tempURLs: [URL] = []

    override func setUp() {
        super.setUp()
        WQLocale.overrideLanguageCode = nil
        WhitelistEngine.shared.resetToDefaults()
    }

    override func tearDown() {
        WQLocale.overrideLanguageCode = nil
        WhitelistEngine.shared.resetToDefaults()
        for url in tempURLs {
            try? FileManager.default.removeItem(at: url)
        }
        tempURLs.removeAll()
        super.tearDown()
    }

    private func makeTempURL(_ name: String) -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("wqg_v141_\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        tempURLs.append(dir)
        return dir.appendingPathComponent(name)
    }

    func test_hotd0g_authenticPoC_protocolFallback_stringXOR_entitlements_andZeroFalsePositives() throws {
        // 1. Authentic lostfnm/hotd0g PoC replica (ZERO App Groups, dlopen VoiceShortcuts, NSXPCConnection -> com.apple.siri.VoiceShortcuts.xpc,
        // VCVoiceShortcutManagerXPCInterface, resolveBookmarkData:completion:, PhotosFileProvider & LocalStorage forged providers, syscall + sandbox_extension_consume)
        let authenticHotd0gBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "/System/Library/Frameworks/Foundation.framework/Foundation",
                "/System/Library/Frameworks/FileProvider.framework/FileProvider"
            ],
            symbols: [
                "_main",
                "_dlopen",
                "_NSClassFromString",
                "_NSSelectorFromString",
                "_NSProtocolFromString",
                "_sandbox_extension_consume",
                "_syscall",
                "resolveBookmarkData:completion:"
            ],
            extraCStringLiterals: [
                "/System/Library/PrivateFrameworks/VoiceShortcuts.framework/VoiceShortcuts",
                "NSXPCConnection",
                "initWithMachServiceName:options:",
                "com.apple.siri.VoiceShortcuts.xpc",
                "VCVoiceShortcutManagerXPCInterface",
                "com.apple.mobileslideshow.PhotosFileProvider",
                "com.apple.FileProvider.LocalStorage"
            ]
        ))
        let authenticIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "hotdog",
            bundleIdentifier: "com.test.hotd0g",
            executableBinary: authenticHotd0gBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMHD1234", devices: ["D1"])
        ))
        tempURLs.append(authenticIPA)

        let authenticFinding = try SecurityPipeline.shared.scanIPA(at: authenticIPA)
        XCTAssertEqual(authenticFinding.riskTier, .highRisk, "Authentic hotd0g IPA lacking App Groups must never fast-path to .safe")
        let authenticSigs = Set(authenticFinding.indicators.map(\.signature))
        XCTAssertTrue(authenticSigs.contains("0day:hotd0g:VoiceShortcuts.framework"), "Got: \(authenticSigs)")
        XCTAssertTrue(authenticSigs.contains("0day:hotd0g:com.apple.siri.VoiceShortcuts.xpc"))
        XCTAssertTrue(authenticSigs.contains("0day:hotd0g:VCVoiceShortcutManagerXPCInterface"))
        XCTAssertTrue(authenticSigs.contains("0day:hotd0g:resolveBookmarkData:completion:"))
        XCTAssertTrue(authenticSigs.contains("0day:hotd0g:com.apple.mobileslideshow.PhotosFileProvider"))
        XCTAssertTrue(authenticSigs.contains("0day:hotd0g:com.apple.FileProvider.LocalStorage"))

        // 2. Fallback @protocol / ObjC ABI protocol symbol variant (NO VoiceShortcuts.framework dlopen, NO XPC string literals)
        let protoOnlyBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main", "__OBJC_PROTOCOL_$_VCVoiceShortcutManagerXPCInterface"]
        ))
        let protoRes = try MachOScanner.shared.scan(
            binaryData: protoOnlyBin,
            context: .init(bundleId: "com.test.protoonly", appGroups: [])
        )
        XCTAssertEqual(protoRes.riskTier, .highRisk)
        XCTAssertTrue(protoRes.indicators.contains { $0.signature == "0day:hotd0g:VCVoiceShortcutManagerXPCInterface" })

        // 3. String-XOR-obfuscated hotd0g variant (ALL 8 hotd0g strings & selectors encrypted at runtime, ZERO App Groups;
        // only NSXPCConnection / xpc_connection_create_mach_service + bookmarkDataWithOptions:/syscall + sandbox_extension_consume)
        let obfuscatedObjCBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: [
                "_main",
                "_OBJC_CLASS_$_NSXPCConnection",
                "bookmarkDataWithOptions:includingResourceValuesForKeys:relativeToURL:error:",
                "_sandbox_extension_consume"
            ]
        ))
        let obfObjCFinding = try MachOScanner.shared.scan(
            binaryData: obfuscatedObjCBin,
            context: .init(bundleId: "com.test.obfobjc", appGroups: [])
        )
        XCTAssertEqual(obfObjCFinding.riskTier, .highRisk)
        XCTAssertTrue(obfObjCFinding.indicators.contains { $0.signature == "0day:hotd0g:XPCBookmarkTokenEscapeTuple" })

        // Pure C `dlsym`-resolved obfuscated hotd0g variant
        let obfuscatedDlsymBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main", "_dlsym"],
            extraCStringLiterals: [
                "xpc_connection_create_mach_service",
                "CFURLCreateBookmarkData",
                "sandbox_extension_consume"
            ]
        ))
        let obfDlsymFinding = try MachOScanner.shared.scan(
            binaryData: obfuscatedDlsymBin,
            context: .init(bundleId: "com.test.obfdlsym", appGroups: [])
        )
        XCTAssertEqual(obfDlsymFinding.riskTier, .highRisk)
        XCTAssertTrue(obfDlsymFinding.indicators.contains { $0.signature == "0day:hotd0g:XPCBookmarkTokenEscapeTuple" })

        // 4. Restricted VoiceShortcuts / siriactionsd entitlements in InstalledAppRegistryScanner & CSBlob (zero FP on Apple stock Shortcuts)
        let rogueShortcutRecord = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.rogue.shortcutstool",
            "CFBundleDisplayName": "RogueShortcuts",
            "ApplicationType": "User",
            "SignerIdentity": "Apple Development: Rogue (TEAMRS1234)",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-RS/RogueShortcuts.app",
            "Entitlements": [
                "com.apple.private.siri.voice-shortcuts": true,
                "com.apple.siri.VoiceShortcuts.xpc": true
            ]
        ]))
        let stockShortcutsRecord = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.apple.shortcuts",
            "CFBundleDisplayName": "Shortcuts",
            "ApplicationType": "System",
            "Path": "/Applications/Shortcuts.app",
            "Entitlements": [
                "platform-application": true,
                "com.apple.private.siri.voice-shortcuts": true,
                "com.apple.siri.VoiceShortcuts.xpc": true
            ]
        ]))
        let regFindings = InstalledAppRegistryScanner.shared.evaluateRecords([rogueShortcutRecord, stockShortcutsRecord], includeAppStoreApps: true)
        XCTAssertEqual(regFindings.count, 1, "Stock Apple Shortcuts.app must never trigger false positives")
        XCTAssertEqual(regFindings.first?.riskTier, .highRisk)
        let regSigs = Set(regFindings.first?.indicators.map(\.signature) ?? [])
        XCTAssertTrue(regSigs.contains("0day:hotd0g:com.apple.private.siri.voice-shortcuts"))

        // 5. Strict Negative Control: legitimate third-party AppIntents / Shortcuts / FileProvider / PhotosUI app
        // using public symbols (`PUPhotosFileProviderItemProvider`, `__INVCVoiceShortcutClient`, `FPSandboxingURLWrapper`,
        // `NSXPCConnection` for its own `.appex`, `bookmarkDataWithOptions:`, `startAccessingSecurityScopedResource`,
        // custom `@rpath/VoiceShortcuts.framework`, inactive entitlements, and English prose mentioning `siriactionsd`) -> MUST BE `.safe`!
        let benignShortcutsEnts = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>com.apple.private.siri.voice-shortcuts</key><false/>
        </dict></plist>
        """
        let benignShortcutsBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "/System/Library/Frameworks/AppIntents.framework/AppIntents",
                "/System/Library/Frameworks/Intents.framework/Intents",
                "/System/Library/Frameworks/FileProvider.framework/FileProvider",
                "/System/Library/Frameworks/PhotosUI.framework/PhotosUI",
                "@rpath/VoiceShortcuts.framework/VoiceShortcuts"
            ],
            symbols: [
                "_main",
                "_OBJC_CLASS_$_INVoiceShortcutCenter",
                "__INVCVoiceShortcutClient",
                "_OBJC_CLASS_$_PUPhotosFileProviderItemProvider",
                "_OBJC_CLASS_$_FPSandboxingURLWrapper",
                "_OBJC_CLASS_$_NSXPCConnection",
                "initWithMachServiceName:options:",
                "bookmarkDataWithOptions:includingResourceValuesForKeys:relativeToURL:error:",
                "URLByResolvingBookmarkData:options:relativeToURL:bookmarkDataIsStale:error:",
                "startAccessingSecurityScopedResource"
            ],
            xmlEntitlements: benignShortcutsEnts,
            extraCStringLiterals: [
                "Release notes: com.apple.siri.VoiceShortcuts.xpc and com.apple.siriactionsd manage system shortcuts.",
                "com.example.myapp.FileProvider"
            ]
        ))
        let benignIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "CleanShortcutsApp",
            bundleIdentifier: "com.clean.shortcutsapp",
            executableBinary: benignShortcutsBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMCS1234", devices: ["D1"])
        ))
        tempURLs.append(benignIPA)
        let benignFinding = try SecurityPipeline.shared.scanIPA(at: benignIPA)
        XCTAssertEqual(benignFinding.riskTier, .safe, "Legitimate AppIntents/FileProvider/PhotosUI app triggered false positive: \(benignFinding.indicators)")
    }

    func test_hotd0g_splitBinaryBundle_objcMethodSym_swiftMangled_twoStageDlsym_forgedFPBookmark_whitelist_andTestFlightEmptyEnt() throws {
        // 1. Split-binary obfuscated tuple across MainApp + Frameworks/Helper.framework (ZERO App Groups, ZERO hotd0g strings)
        let splitMainBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib", "@rpath/Helper.framework/Helper"],
            symbols: [
                "_main",
                "_OBJC_CLASS_$_NSXPCConnection",
                "_$s10Foundation3URLV12bookmarkData7options28includingResourceValuesForKeys10relativeTo0E0AC08BookmarkF0OptionsV_SaySo16NSURLResourceKeyaGSgACSgKF"
            ]
        ))
        let splitHelperBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_helper_entry", "_sandbox_extension_consume"]
        ))
        let helperPlist = try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleIdentifier": "com.test.split.helper",
            "CFBundleExecutable": "Helper",
            "CFBundlePackageType": "FMWK"
        ], format: .xml, options: 0)
        let splitTupleIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "SplitTupleApp",
            bundleIdentifier: "com.test.splittuple",
            executableBinary: splitMainBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMSP1234", devices: ["D1"]),
            additionalFiles: [
                "Frameworks/Helper.framework/Info.plist": helperPlist,
                "Frameworks/Helper.framework/Helper": splitHelperBin
            ]
        ))
        tempURLs.append(splitTupleIPA)
        let splitTupleFinding = try SecurityPipeline.shared.scanIPA(at: splitTupleIPA)
        XCTAssertEqual(splitTupleFinding.riskTier, .highRisk, "Split-binary pure-Swift URL.bookmarkData + sandbox_extension_consume must flag .highRisk")
        XCTAssertTrue(splitTupleFinding.indicators.contains { $0.signature == "0day:hotd0g:XPCBookmarkTokenEscapeTuple" })

        // 2. Split dynamic loader (`dlopen` + `NSProtocolFromString` in MainApp) + C-string table in `Frameworks/Helper.framework`
        let loaderOnlyMain = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main", "_dlopen", "_NSProtocolFromString"]
        ))
        let stringsOnlyHelper = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_helper_const"],
            extraCStringLiterals: [
                "/System/Library/PrivateFrameworks/VoiceShortcuts.framework/VoiceShortcuts",
                "VCVoiceShortcutManagerXPCInterface"
            ]
        ))
        let splitDynIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "SplitDynApp",
            bundleIdentifier: "com.test.splitdyn",
            executableBinary: loaderOnlyMain,
            provisioningProfile: .developerSideloaded(teamId: "TEAMSD1234", devices: ["D1"]),
            additionalFiles: [
                "Frameworks/Helper.framework/Info.plist": helperPlist,
                "Frameworks/Helper.framework/Helper": stringsOnlyHelper
            ]
        ))
        tempURLs.append(splitDynIPA)
        let splitDynFinding = try SecurityPipeline.shared.scanIPA(at: splitDynIPA)
        XCTAssertEqual(splitDynFinding.riskTier, .highRisk, "Split dynamic loader + C-string table across binaries must flag .highRisk")
        let splitDynSigs = Set(splitDynFinding.indicators.map(\.signature))
        XCTAssertTrue(splitDynSigs.contains("0day:hotd0g:VoiceShortcuts.framework"))
        XCTAssertTrue(splitDynSigs.contains("0day:hotd0g:VCVoiceShortcutManagerXPCInterface"))

        // 3. ObjC method symbol `-[HDProxy resolveBookmarkData:completion:]`, Swift mangled `@objc protocol` `_TtP...34VCVoiceShortcutManagerXPCInterface_`,
        // two-stage `_dlsym` -> `"objc_getClass"` + `"sel_registerName"` + `"FPSandboxingURLWrapper"` (raw bookmark forgery), and `fp:/...` with spaces (`Application Support`) & >260 bytes
        let objcMethodBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main", "-[HDProxy resolveBookmarkData:completion:]"]
        ))
        XCTAssertEqual(try MachOScanner.shared.scan(binaryData: objcMethodBin, context: .init(bundleId: "com.test.objcmeth", appGroups: [])).riskTier, .highRisk)

        let swiftMangledProtoBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main", "__OBJC_PROTOCOL_$__TtP6Hotd0g34VCVoiceShortcutManagerXPCInterface_"]
        ))
        XCTAssertEqual(try MachOScanner.shared.scan(binaryData: swiftMangledProtoBin, context: .init(bundleId: "com.test.swiftproto", appGroups: [])).riskTier, .highRisk)

        let twoStageDlsymRawBmBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main", "_dlsym"],
            extraCStringLiterals: [
                "objc_getClass",
                "sel_registerName",
                "NSXPCConnection",
                "initWithMachServiceName:options:",
                "FPSandboxingURLWrapper",
                "sandbox_extension_consume"
            ]
        ))
        let twoStageFinding = try MachOScanner.shared.scan(binaryData: twoStageDlsymRawBmBin, context: .init(bundleId: "com.test.twostage", appGroups: []))
        XCTAssertEqual(twoStageFinding.riskTier, .highRisk, "Two-stage dlsym + FPSandboxingURLWrapper raw-bookmark tuple must flag .highRisk")
        XCTAssertTrue(twoStageFinding.indicators.contains { $0.signature == "0day:hotd0g:XPCBookmarkTokenEscapeTuple" })

        let longForgedFP = "fp:/" + String(repeating: "A", count: 44) + "/com.apple.mobileslideshow.PhotosFileProvider//../../../../Data/Application/" + String(repeating: "B", count: 220) + "/Library/Application Support/secret.db"
        XCTAssertGreaterThan(longForgedFP.utf8.count, 260)
        let forgedFPBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"],
            extraCStringLiterals: [longForgedFP]
        ))
        let forgedFPRes = try MachOScanner.shared.scan(binaryData: forgedFPBin, context: .init(bundleId: "com.test.forgedfp", appGroups: []))
        XCTAssertEqual(forgedFPRes.riskTier, .highRisk, "Forged fp:/.../PhotosFileProvider/... path with spaces and >260 bytes must flag .highRisk")
        XCTAssertTrue(forgedFPRes.indicators.contains { $0.signature == "0day:hotd0g:com.apple.mobileslideshow.PhotosFileProvider" })

        // 4. Custom WhitelistedTool (`expectedSignatures: []`) trojanized with `0day:hotd0g` MUST NOT be downgraded to `.knownTool`
        WhitelistEngine.shared.registerCustomTool(WhitelistedTool(
            name: "CustomDevUtility",
            allowedBundleIds: ["com.custom.devutil"],
            isEnabled: true,
            isBuiltIn: false
        ))
        let trojanWlCheck = WhitelistEngine.shared.isWhitelisted(
            bundleId: "com.custom.devutil",
            appGroups: [],
            matchedSignatures: ["0day:hotd0g:XPCBookmarkTokenEscapeTuple"]
        )
        XCTAssertFalse(trojanWlCheck.isWhitelisted, "Custom whitelist rule must never downgrade 0day:hotd0g indicators")

        // 5. TestFlight record with empty `[]` placeholder for `com.apple.private.siri.voice-shortcuts` must stay `.safe` (`.testFlight`)
        let tfPlaceholderRecord = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.vendor.tfshortcuts",
            "CFBundleDisplayName": "TFShortcuts",
            "ApplicationType": "User",
            "SignerIdentity": "TestFlight Beta Distribution",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-TF/TFShortcuts.app",
            "Entitlements": [
                "beta-reports-active": true,
                "com.apple.private.siri.voice-shortcuts": [Any]()
            ]
        ]))
        let tfEvaluated = InstalledAppRegistryScanner.shared.evaluateRecord(tfPlaceholderRecord)
        XCTAssertEqual(tfEvaluated.installChannel, .testFlight)
        XCTAssertEqual(tfEvaluated.riskTier, .safe, "TestFlight app with empty [] VoiceShortcuts entitlement placeholder must be .safe: \(tfEvaluated.indicators)")

        // 6. Split-binary `dlsym` / ObjC-runtime obfuscated tuple evasion across Main + Framework (`_dlsym` in Main, C-strings in Helper)
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("wq_hotd0g_split_\(UUID().uuidString)", isDirectory: true)
        tempURLs.append(tempDir)
        let splitDlsymAppDir = tempDir.appendingPathComponent("SplitDlsymHotd0g.app", isDirectory: true)
        let splitDlsymFwDir = splitDlsymAppDir.appendingPathComponent("Frameworks/DynStrings.framework", isDirectory: true)
        try FileManager.default.createDirectory(at: splitDlsymFwDir, withIntermediateDirectories: true)
        let splitDlsymInfo: [String: Any] = [
            "CFBundleIdentifier": "com.evil.splitdlsym",
            "CFBundleDisplayName": "SplitDlsymHotd0g",
            "CFBundleExecutable": "SplitDlsymHotd0g",
            "CFBundleShortVersionString": "1.0"
        ]
        try PropertyListSerialization.data(fromPropertyList: splitDlsymInfo, format: .xml, options: 0)
            .write(to: splitDlsymAppDir.appendingPathComponent("Info.plist"))
        try SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main", "_dlsym"]
        )).write(to: splitDlsymAppDir.appendingPathComponent("SplitDlsymHotd0g"))
        try SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_helper_entry"],
            extraCStringLiterals: [
                IOCTokenArmor.tXpcCreateMachSvc,
                IOCTokenArmor.tCFURLCreateBm,
                IOCTokenArmor.tSbxConsume
            ]
        )).write(to: splitDlsymFwDir.appendingPathComponent("DynStrings"))
        let splitDlsymRes = try SecurityPipeline.shared.scanBundle(at: splitDlsymAppDir)
        XCTAssertEqual(splitDlsymRes.riskTier, .highRisk, "Split-binary dlsym (Main) + C-string tuple operands (Framework) must flag .highRisk")
        XCTAssertTrue(splitDlsymRes.indicators.contains { $0.signature == "0day:hotd0g:XPCBookmarkTokenEscapeTuple" })

        // 6b. Split-binary `NSClassFromString` + `NSSelectorFromString` + `sandbox_extension_consume` (Main) + ObjC class/selector C-strings (Framework)
        let splitObjCAppDir = tempDir.appendingPathComponent("SplitObjCHotd0g.app", isDirectory: true)
        let splitObjCFwDir = splitObjCAppDir.appendingPathComponent("Frameworks/ObjCStrings.framework", isDirectory: true)
        try FileManager.default.createDirectory(at: splitObjCFwDir, withIntermediateDirectories: true)
        let splitObjCInfo: [String: Any] = [
            "CFBundleIdentifier": "com.evil.splitobjc",
            "CFBundleDisplayName": "SplitObjCHotd0g",
            "CFBundleExecutable": "SplitObjCHotd0g",
            "CFBundleShortVersionString": "1.0"
        ]
        try PropertyListSerialization.data(fromPropertyList: splitObjCInfo, format: .xml, options: 0)
            .write(to: splitObjCAppDir.appendingPathComponent("Info.plist"))
        try SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main", "_\(IOCTokenArmor.tNSClassFromStr)", "_\(IOCTokenArmor.tNSSelFromStr)", "_\(IOCTokenArmor.tSbxConsume)"]
        )).write(to: splitObjCAppDir.appendingPathComponent("SplitObjCHotd0g"))
        try SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_helper_entry"],
            extraCStringLiterals: [
                IOCTokenArmor.tXPCConnCls,
                IOCTokenArmor.tInitMachSvcOptsSel,
                IOCTokenArmor.tFPSbxWrapperCls
            ]
        )).write(to: splitObjCFwDir.appendingPathComponent("ObjCStrings"))
        let splitObjCRes = try SecurityPipeline.shared.scanBundle(at: splitObjCAppDir)
        XCTAssertEqual(splitObjCRes.riskTier, .highRisk, "Split-binary ObjC runtime resolvers (Main) + class/selector C-strings (Framework) must flag .highRisk")
        XCTAssertTrue(splitObjCRes.indicators.contains { $0.signature == "0day:hotd0g:XPCBookmarkTokenEscapeTuple" })

        // 7. Swift 5 `$s` / `_$s` ABI mangling, digit-ending Swift module names (`4App134...`), Clang block ObjC helpers, and length-mismatch non-FP (`134...`)
        for swiftOrBlockSym in [
            "_$sSo34\(IOCTokenArmor.tVCVoiceShortcutIface)Mp",
            "_$s6Hotd0g35\(IOCTokenArmor.tVCVoiceShortcutWrapper)CMa",
            "__OBJC_PROTOCOL_$__TtP4App134\(IOCTokenArmor.tVCVoiceShortcutIface)_",
            "__OBJC_LABEL_PROTOCOL_$_" + IOCTokenArmor.tVCVoiceShortcutIface,
            "___44-[HDProxy \(IOCTokenArmor.tResolveBookmarkSel)]_block_invoke",
            "-[HDProxy (Cat) \(IOCTokenArmor.tResolveBookmarkSel)]"
        ] {
            let bin = SyntheticMachOGenerator.shared.generateThin(config: .init(
                arch: .arm64,
                cryptid: 0,
                linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
                symbols: ["_main", swiftOrBlockSym]
            ))
            let res = try MachOScanner.shared.scan(binaryData: bin, context: .init(bundleId: "com.test.mangled", appGroups: []))
            XCTAssertEqual(res.riskTier, .highRisk, "Symbol \(swiftOrBlockSym) must flag 0day:hotd0g .highRisk")
            XCTAssertTrue(res.indicators.contains { $0.signature.hasPrefix("0day:hotd0g:") })
        }
        // Decoy length `134` must NOT false-positive
        let bogus134Bin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main", "_$sSo134\(IOCTokenArmor.tVCVoiceShortcutIface)" + String(repeating: "X", count: 100) + "Mp"]
        ))
        let bogus134Res = try MachOScanner.shared.scan(binaryData: bogus134Bin, context: .init(bundleId: "com.test.bogus134", appGroups: []))
        XCTAssertEqual(bogus134Res.riskTier, .safe, "Length-mismatched 134... Swift symbol must stay .safe")

        // 8. Shared-slash `fp:/com.apple.mobileslideshow.PhotosFileProvider/...` (empty `<blob>`) & split-format `snprintf` relative traversal literal
        for forgedLiteral in [
            "fp:/\(IOCTokenArmor.tPhotosFileProviderId)/NSFileProviderDomainDefault/../../../../Data/Application/" + String(repeating: "B", count: 220) + "/Library/Application Support/secret.db",
            "\(IOCTokenArmor.tPhotosFileProviderId)/NSFileProviderDomainDefault/../../../../Data/Application/UUID/Library/Application Support/secret.db",
            "\(IOCTokenArmor.tLocalStorageProviderId)/NSFileProviderDomainDefault/fid=987654 /Application Support"
        ] {
            let bin = SyntheticMachOGenerator.shared.generateThin(config: .init(
                arch: .arm64,
                cryptid: 0,
                linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
                symbols: ["_main"],
                extraCStringLiterals: [forgedLiteral]
            ))
            let res = try MachOScanner.shared.scan(binaryData: bin, context: .init(bundleId: "com.test.forgedsplit", appGroups: []))
            XCTAssertEqual(res.riskTier, .highRisk, "Forged FileProvider literal \(forgedLiteral) must flag .highRisk")
            XCTAssertTrue(res.indicators.contains { $0.signature.hasPrefix("0day:hotd0g:") })
        }
        // Prose sentence mentioning `<providerId>/../` after a space must NOT false-positive
        let proseNonFPBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"],
            extraCStringLiterals: ["Audit note: blocks \(IOCTokenArmor.tPhotosFileProviderId)/../../Data traversal"]
        ))
        let proseNonFPRes = try MachOScanner.shared.scan(binaryData: proseNonFPBin, context: .init(bundleId: "com.test.prosenonfp", appGroups: []))
        XCTAssertEqual(proseNonFPRes.riskTier, .safe, "English prose mentioning provider traversal must stay .safe")

        // 9. Stripped Swift Release `__TEXT,__objc_classname`, single-underscore `_TtP...` / `_T0...`, `_T0` with digit-ending module,
        // and Mode A co-occurrence prose non-FP (`"fp:/ ... /com.apple.mobileslideshow.PhotosFileProvider/"`)
        for mangledSym in [
            "_TtP6Hotd0g34\(IOCTokenArmor.tVCVoiceShortcutIface)_",
            "_TtC6Hotd0g35\(IOCTokenArmor.tVCVoiceShortcutWrapper)",
            "_T06Hotd0g34\(IOCTokenArmor.tVCVoiceShortcutIface)Mp",
            "__T04App134\(IOCTokenArmor.tVCVoiceShortcutIface)Mp",
            "__T04Hot034\(IOCTokenArmor.tVCVoiceShortcutIface)Mp"
        ] {
            let bin = SyntheticMachOGenerator.shared.generateThin(config: .init(
                arch: .arm64,
                cryptid: 0,
                linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
                symbols: ["_main", mangledSym]
            ))
            let res = try MachOScanner.shared.scan(binaryData: bin, context: .init(bundleId: "com.test.mangledsym", appGroups: []))
            XCTAssertEqual(res.riskTier, .highRisk, "Mangled symbol \(mangledSym) must flag .highRisk")
        }
        for bogusT0Sym in [
            "__T014App134\(IOCTokenArmor.tVCVoiceShortcutIface)" + String(repeating: "X", count: 10) + "Mp",
            "__T0104App134\(IOCTokenArmor.tVCVoiceShortcutIface)" + String(repeating: "X", count: 100) + "Mp"
        ] {
            let bin = SyntheticMachOGenerator.shared.generateThin(config: .init(
                arch: .arm64,
                cryptid: 0,
                linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
                symbols: ["_main", bogusT0Sym]
            ))
            let res = try MachOScanner.shared.scan(binaryData: bin, context: .init(bundleId: "com.test.bogust0", appGroups: []))
            XCTAssertEqual(res.riskTier, .safe, "Length-mismatched _T0 symbol \(bogusT0Sym) must stay .safe")
        }

        let strippedSwiftObjCClassnameBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"],
            extraCStringLiterals: ["_TtP6Hotd0g34\(IOCTokenArmor.tVCVoiceShortcutIface)_"]
        ))
        let strippedSwiftRes = try MachOScanner.shared.scan(binaryData: strippedSwiftObjCClassnameBin, context: .init(bundleId: "com.test.strippedswift", appGroups: []))
        XCTAssertEqual(strippedSwiftRes.riskTier, .highRisk, "Stripped Swift Release __objc_classname _TtP... protocol must flag .highRisk")
        XCTAssertTrue(strippedSwiftRes.indicators.contains { $0.signature == "0day:hotd0g:\(IOCTokenArmor.tVCVoiceShortcutIface)" })

        let coOccurProseNonFPBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"],
            extraCStringLiterals: [
                "Audit note: blocks forged fp:/ bookmarks targeting /\(IOCTokenArmor.tPhotosFileProviderId)/ traversal",
                "Audit note: _TtP6Hotd0g34\(IOCTokenArmor.tVCVoiceShortcutIface)_ is blocked"
            ]
        ))
        let coOccurProseRes = try MachOScanner.shared.scan(binaryData: coOccurProseNonFPBin, context: .init(bundleId: "com.test.cooccurprose", appGroups: []))
        XCTAssertEqual(coOccurProseRes.riskTier, .safe, "Co-occurring fp:/ and /<providerId>/ or _TtP... inside English prose must stay .safe")
    }

    func test_firmwarePosture_hotd0gUnpatchedOn27_3_1_and_cve2026_114015_airDropReceivingOffMitigation() {
        let engine = FirmwarePostureEngine.shared

        // 1. 0day:hotd0g requires iOS 15.0+ and remains EXPOSED through iOS 27.3.1 (including 27.3.1 RSR & 26.7.5 & 18.7.13)
        XCTAssertFalse(engine.isVulnerable(.hotd0gSandboxEscape, in: SystemOSVersion(major: 14, minor: 8, patch: 0)))
        for exposedVer in [
            SystemOSVersion(major: 15, minor: 0, patch: 0),
            SystemOSVersion(major: 18, minor: 7, patch: 13),
            SystemOSVersion(major: 26, minor: 7, patch: 5),
            SystemOSVersion(major: 27, minor: 3, patch: 0),
            SystemOSVersion(major: 27, minor: 3, patch: 1),
            SystemOSVersion(string: "iOS 27.3.1 (a)")!
        ] {
            XCTAssertTrue(engine.isVulnerable(.hotd0gSandboxEscape, in: exposedVer), "0day:hotd0g must be exposed on \(exposedVer.displayString)")
        }
        XCTAssertFalse(engine.isVulnerable(.hotd0gSandboxEscape, in: SystemOSVersion(major: 27, minor: 4, patch: 0)))
        XCTAssertFalse(engine.isVulnerable(.hotd0gSandboxEscape, in: SystemOSVersion(major: 28, minor: 0, patch: 0)))

        // 2. CVE-2026-114015 branch boundaries (`minMajor: 12`, `17.7.12`, `18.7.13`, `26.7.5`, `27.3.1`) & AirDrop + Global WireGuard/non-SecTrust mitigations
        XCTAssertFalse(engine.isVulnerable(.boringSSLCertBypass, in: SystemOSVersion(major: 11, minor: 4, patch: 1)))
        XCTAssertTrue(engine.isVulnerable(.boringSSLCertBypass, in: SystemOSVersion(major: 12, minor: 0, patch: 0)))
        XCTAssertTrue(engine.isVulnerable(.boringSSLCertBypass, in: SystemOSVersion(major: 17, minor: 7, patch: 11)))
        XCTAssertTrue(engine.isVulnerable(.boringSSLCertBypass, in: SystemOSVersion(string: "17.7.12-beta1")!))
        XCTAssertFalse(engine.isVulnerable(.boringSSLCertBypass, in: SystemOSVersion(major: 17, minor: 7, patch: 12)))

        WQLocale.overrideLanguageCode = "en"
        let en27_2 = engine.evaluate(osVersion: SystemOSVersion(major: 27, minor: 2, patch: 1))
        let en114015 = en27_2.exposedVulnerabilities.first { $0.cveId == .boringSSLCertBypass }
        XCTAssertNotNil(en114015)
        XCTAssertTrue(en114015?.details.contains("AirDrop") == true)
        XCTAssertTrue(en114015?.mitigations.contains { $0.title.contains("Receiving Off") && $0.instructions.contains("AirDrop") } == true)
        XCTAssertTrue(en114015?.mitigations.contains { $0.instructions.contains("DIRECT") && $0.instructions.contains("WireGuard") } == true)

        WQLocale.overrideLanguageCode = "zh-Hans"
        let zh27_2 = engine.evaluate(osVersion: SystemOSVersion(major: 27, minor: 2, patch: 1))
        let zh114015 = zh27_2.exposedVulnerabilities.first { $0.cveId == .boringSSLCertBypass }
        XCTAssertNotNil(zh114015)
        XCTAssertTrue(zh114015?.details.contains("AirDrop") == true)
        XCTAssertTrue(zh114015?.mitigations.contains { $0.title.contains("接收关闭") && $0.instructions.contains("隔空投送") } == true)
        XCTAssertTrue(zh114015?.mitigations.contains { $0.instructions.contains("DIRECT") && $0.instructions.contains("WireGuard") } == true)

        // On iOS 27.3.1, CVE-2026-114015 is patched while 0day:hotd0g remains the sole exposed vulnerability
        let zh27_3_1 = engine.evaluate(osVersion: SystemOSVersion(major: 27, minor: 3, patch: 1))
        XCTAssertFalse(zh27_3_1.exposedVulnerabilities.contains { $0.cveId == .boringSSLCertBypass })
        XCTAssertEqual(zh27_3_1.exposedVulnerabilities.map(\.cveId), [.hotd0gSandboxEscape])
    }
}
