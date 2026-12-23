//
//  AuditV142SideloadTunnelAndLocalMITMTests.swift
//  WQGuardCoreTests
//
//  Verification suite for 3-tier static and registry detection of sideloaded
//  NetworkExtension full-traffic tunnel packages and on-device CVE-2026-114015
//  malformed-leaf local TLS MITM payloads (e.g., MLoc / WlocTunnel.appex).
//

import XCTest
import Foundation
@testable import WQGuardCore

final class AuditV142SideloadTunnelAndLocalMITMTests: XCTestCase {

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

    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("wqg_v142_\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        tempURLs.append(dir)
        return dir
    }

    private func serializePlist(_ dict: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
    }

    func test_authenticUnsignedMLocIPA_goRodataAndAppexInfoPlist_detectedAsHighRisk() throws {
        // Replicates an unsigned MLoc.ipa built with `CODE_SIGN_ENTITLEMENTS=""` and `go build -ldflags="-s -w" -buildmode=c-archive`:
        // - Zero App Groups, zero CSBlob entitlements on main app and WlocTunnel.appex
        // - `PlugIns/WlocTunnel.appex/Info.plist` declares `com.apple.networkextension.packet-tunnel`
        // - Go strings packed back-to-back without NUL terminators in `(__TEXT, __rodata)`
        let mainBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension"
            ],
            symbols: [
                "_main",
                "_OBJC_CLASS_$_NETunnelProviderManager",
                "_OBJC_CLASS_$_NETunnelProviderProtocol"
            ],
            includeCodeSignature: false,
            extraCStringLiterals: [
                "gs-loc.apple.com",
                "gs-loc-cn.apple.com"
            ]
        ))

        let packedGoRodata = Data([
            "Connection",
            "/clls/wloc",
            "Keep-Alive",
            "/clls/wloc?",
            "gs-loc.apple.com",
            "reflect.Value.Call",
            "wloc-mitm attacker",
            "gs-loc-cn.apple.com",
            "unexpected certificate DER",
            "first certificate field is not TBSCertificate",
            "origin sent no certificates",
            "[wloc-mitm] target enabled=%v lat=%.6f lon=%.6f"
        ].joined().utf8)

        let tunnelBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension"
            ],
            symbols: [
                "_NSExtensionMain",
                "_OBJC_CLASS_$_NEPacketTunnelProvider",
                "_OBJC_CLASS_$_NEPacketTunnelNetworkSettings",
                "_OBJC_CLASS_$_NEProxySettings",
                "_OBJC_CLASS_$_NEProxyServer",
                "setTunnelNetworkSettings:completionHandler:"
            ],
            includeCodeSignature: false,
            customSections: [
                (segName: "__TEXT", sectName: "__rodata", flags: 0, payload: packedGoRodata)
            ]
        ))

        let appexPlist = try serializePlist([
            "CFBundleIdentifier": "com.huami.mloc.tunnel",
            "CFBundleExecutable": "WlocTunnel",
            "CFBundleName": "WlocTunnel",
            "CFBundleDisplayName": "MLoc Tunnel",
            "CFBundlePackageType": "XPC!",
            "NSExtension": [
                "NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel",
                "NSExtensionPrincipalClass": "WlocTunnel.PacketTunnelProvider"
            ]
        ])

        let mlocIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "RoamControl",
            bundleIdentifier: "com.huami.mloc",
            executableBinary: mainBin,
            provisioningProfile: .none,
            additionalFiles: [
                "PlugIns/WlocTunnel.appex/Info.plist": appexPlist,
                "PlugIns/WlocTunnel.appex/WlocTunnel": tunnelBin
            ]
        ))
        tempURLs.append(mlocIPA)

        let finding = try SecurityPipeline.shared.scanIPA(at: mlocIPA)
        XCTAssertEqual(finding.riskTier, .highRisk)
        XCTAssertFalse(finding.evidence.hasAppGroups)
        let sigs = Set(finding.indicators.map(\.signature))
        XCTAssertTrue(sigs.contains("CVE-2026-114015:wloc-mitm"), "Got: \(sigs)")
        XCTAssertTrue(sigs.contains("CVE-2026-114015:MalformedTBSCertificateLeaf"), "Got: \(sigs)")
        XCTAssertTrue(sigs.contains("CVE-2026-114015:LocalTunnelMITMHijack"), "Got: \(sigs)")
        XCTAssertTrue(sigs.contains("NetworkExtension:SideloadedTunnel"), "Got: \(sigs)")
    }

    func test_renamedCleanRoomTunnelMitmAndSplitComponentEvasion_detectedAsHighRisk() throws {
        // 1. Clean-room renamed clone: all `wloc_mitm_*` symbols and `[wloc-mitm]` / `TBSCertificate` strings removed;
        //    only `NEPacketTunnelProvider` + `/clls/wloc` endpoint path remain, with zero App Groups.
        let cleanRoomBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension"
            ],
            symbols: [
                "_NSExtensionMain",
                "_OBJC_CLASS_$_NEPacketTunnelProvider"
            ],
            extraCStringLiterals: [
                "https://gs-loc.apple.com/clls/wloc"
            ]
        ))
        let standaloneRes = try MachOScanner.shared.scan(
            binaryData: cleanRoomBin,
            context: .init(bundleId: "com.custom.locproxy.tunnel", appGroups: [])
        )
        XCTAssertEqual(standaloneRes.riskTier, .highRisk)
        XCTAssertTrue(standaloneRes.indicators.contains { $0.signature == "CVE-2026-114015:LocalTunnelMITMHijack" })

        // 2. Split-component bundle evasion:
        //    - `PlugIns/Tunnel.appex/Info.plist` declares `com.apple.networkextension.packet-tunnel` (with minimal binary lacking NE symbols)
        //    - `Frameworks/MitmCore.framework/MitmCore` contains Go `__rodata` `/clls/wloc` (without NE symbols)
        let minimalBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"]
        ))
        let splitCoreBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_core_init"],
            customSections: [
                (segName: "__TEXT", sectName: "__rodata", flags: 0, payload: Data("Keep-Alive/clls/wloc?http/1.1".utf8))
            ]
        ))
        let tunnelPlist = try serializePlist([
            "CFBundleIdentifier": "com.split.app.tunnel",
            "CFBundleExecutable": "Tunnel",
            "NSExtension": [
                "NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"
            ]
        ])
        let splitIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "SplitHost",
            bundleIdentifier: "com.split.app",
            executableBinary: minimalBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMSPL123", devices: ["D1"]),
            embeddedFrameworks: [
                "MitmCore.framework/MitmCore": splitCoreBin
            ],
            additionalFiles: [
                "PlugIns/Tunnel.appex/Info.plist": tunnelPlist,
                "PlugIns/Tunnel.appex/Tunnel": minimalBin
            ]
        ))
        tempURLs.append(splitIPA)

        let splitFinding = try SecurityPipeline.shared.scanIPA(at: splitIPA)
        XCTAssertEqual(splitFinding.riskTier, .highRisk)
        let splitSigs = Set(splitFinding.indicators.map(\.signature))
        XCTAssertTrue(splitSigs.contains("CVE-2026-114015:LocalTunnelMITMHijack"), "Got: \(splitSigs)")
        XCTAssertTrue(splitSigs.contains("NetworkExtension:SideloadedTunnel"), "Got: \(splitSigs)")

        // 3. Direct `.appex` bundle scan via `SecurityPipeline.scanBundle` + dynamic `dlsym` symbol resolution
        let rootDir = try makeTempDir()
        let appexDir = rootDir.appendingPathComponent("DirectTunnel.appex")
        try FileManager.default.createDirectory(at: appexDir, withIntermediateDirectories: true)
        let directAppexPlist = try serializePlist([
            "CFBundleIdentifier": "com.direct.tunnel",
            "CFBundleExecutable": "DirectTunnel",
            "NSExtension": [
                "NSExtensionPointIdentifier": "com.apple.networkextension.app-proxy"
            ]
        ])
        try directAppexPlist.write(to: appexDir.appendingPathComponent("Info.plist"))
        let dlsymMitmBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_NSExtensionMain", "_dlsym"],
            extraCStringLiterals: [
                "wloc_mitm_start",
                "wloc_mitm_set_target",
                "--boringfail",
                "libwloc_mitm.dylib"
            ]
        ))
        try dlsymMitmBin.write(to: appexDir.appendingPathComponent("DirectTunnel"))

        let directFinding = try SecurityPipeline.shared.scanBundle(at: appexDir)
        XCTAssertEqual(directFinding.riskTier, .highRisk)
        let directSigs = Set(directFinding.indicators.map(\.signature))
        XCTAssertTrue(directSigs.contains("CVE-2026-114015:wloc_mitm_start"), "Got: \(directSigs)")
        XCTAssertTrue(directSigs.contains("CVE-2026-114015:wloc_mitm_set_target"), "Got: \(directSigs)")
        XCTAssertTrue(directSigs.contains("CVE-2026-114015:boringfail"), "Got: \(directSigs)")
        XCTAssertTrue(directSigs.contains("CVE-2026-114015:libwloc_mitm"), "Got: \(directSigs)")
        XCTAssertTrue(directSigs.contains("NetworkExtension:SideloadedTunnel"), "Got: \(directSigs)")
    }

    func test_privateNetworkEntitlements_flaggedHighRiskAcrossCSBlobAndRegistry_whileInactivePlaceholdersStaySafe() throws {
        let privEntXML = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>com.apple.private.necp.match</key>
            <true/>
            <key>com.apple.private.neagent.client</key>
            <true/>
        </dict>
        </plist>
        """
        let privBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"],
            xmlEntitlements: privEntXML
        ))
        let privIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "NecpTool",
            bundleIdentifier: "com.test.necptool",
            executableBinary: privBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMNC1234", devices: ["D1"])
        ))
        tempURLs.append(privIPA)

        let ipaFinding = try SecurityPipeline.shared.scanIPA(at: privIPA)
        XCTAssertEqual(ipaFinding.riskTier, .highRisk)
        let ipaSigs = Set(ipaFinding.indicators.map(\.signature))
        XCTAssertTrue(ipaSigs.contains("CVE-2026-114015:com.apple.private.necp.match"), "Got: \(ipaSigs)")
        XCTAssertTrue(ipaSigs.contains("CVE-2026-114015:com.apple.private.neagent.client"), "Got: \(ipaSigs)")

        // Registry record holding private NECP entitlement inside an embedded PluginKitPlugins entry
        let roguePluginRec = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.rogue.vpnclient",
            "CFBundleDisplayName": "RogueVPN",
            "ApplicationType": "User",
            "SignerIdentity": "Apple Development: Rogue (TEAMRV1234)",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-RV/RogueVPN.app",
            "Entitlements": [:],
            "PluginKitPlugins": [
                [
                    "CFBundleIdentifier": "com.rogue.vpnclient.tunnel",
                    "Entitlements": [
                        "com.apple.private.networkextension.configuration": true
                    ]
                ]
            ]
        ]))
        let rogueFinding = InstalledAppRegistryScanner.shared.evaluateRecord(roguePluginRec)
        XCTAssertEqual(rogueFinding.riskTier, .highRisk)
        XCTAssertTrue(rogueFinding.indicators.contains {
            $0.signature == "CVE-2026-114015:com.apple.private.networkextension.configuration"
        })

        // Official TestFlight app with empty placeholder arrays for public & private network entitlements -> SAFE
        let tfPlaceholderRec = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.legit.tfproxy",
            "CFBundleDisplayName": "TFProxy",
            "ApplicationType": "User",
            "SignerIdentity": "TestFlight Beta Distribution",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-TF/TFProxy.app",
            "Entitlements": [
                "com.apple.developer.networking.networkextension": [String](),
                "com.apple.developer.networking.vpn.api": [String](),
                "com.apple.private.necp.match": false
            ]
        ]))
        let tfFinding = InstalledAppRegistryScanner.shared.evaluateRecord(tfPlaceholderRec)
        XCTAssertEqual(tfFinding.riskTier, .safe, "Got indicators: \(tfFinding.indicators)")
    }

    func test_benignSideloadedVPN_landsStrictlyInCaution_neverEscalatedToHighRisk() throws {
        // Self-compiled Sing-box / Mihomo / WireGuard sideloaded IPA:
        // - Zero App Groups
        // - Declares `packet-tunnel-provider` + `allow-vpn`
        // - Links `NetworkExtension.framework`, imports `NEPacketTunnelProvider` & `NEProxySettings` (`127.0.0.1`)
        // - Embeds Go `crypto/x509` strings and routing exclusion rules (`-gs-loc.apple.com`, `DOMAIN,gs-loc.apple.com,DIRECT`)
        // - Does NOT contain `/clls/wloc` or `wloc-mitm` / `TBSCertificate` malformed-leaf stripping
        let vpnEntXML = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>com.apple.developer.networking.networkextension</key>
            <array>
                <string>packet-tunnel-provider</string>
            </array>
            <key>com.apple.developer.networking.vpn.api</key>
            <array>
                <string>allow-vpn</string>
            </array>
        </dict>
        </plist>
        """
        let goStdlibAndRoutingRodata = Data([
            "x509: malformed tbs certificate",
            "crypto/tls: invalid certificate",
            "-gs-loc.apple.com",
            "DOMAIN,gs-loc.apple.com,DIRECT",
            "127.0.0.1:2080"
        ].joined().utf8)
        let benignTunnelBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension"
            ],
            symbols: [
                "_NSExtensionMain",
                "_OBJC_CLASS_$_NEPacketTunnelProvider",
                "_OBJC_CLASS_$_NEProxySettings",
                "_OBJC_CLASS_$_NEProxyServer"
            ],
            xmlEntitlements: vpnEntXML,
            customSections: [
                (segName: "__TEXT", sectName: "__rodata", flags: 0, payload: goStdlibAndRoutingRodata)
            ],
            extraCStringLiterals: [
                "-gs-loc.apple.com",
                "DOMAIN,gs-loc-cn.apple.com,DIRECT",
                "127.0.0.1"
            ]
        ))
        let appexPlist = try serializePlist([
            "CFBundleIdentifier": "io.nekohasekai.sfavt.standalone.extension",
            "CFBundleExecutable": "Extension",
            "NSExtension": [
                "NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"
            ]
        ])
        let mainBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"],
            xmlEntitlements: vpnEntXML
        ))
        let singboxIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "SFI",
            bundleIdentifier: "io.nekohasekai.sfavt.standalone",
            executableBinary: mainBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMSFI123", devices: ["D1"]),
            additionalFiles: [
                "PlugIns/Extension.appex/Info.plist": appexPlist,
                "PlugIns/Extension.appex/Extension": benignTunnelBin
            ]
        ))
        tempURLs.append(singboxIPA)

        let ipaFinding = try SecurityPipeline.shared.scanIPA(at: singboxIPA)
        XCTAssertEqual(ipaFinding.riskTier, .caution, "Benign sideloaded VPN must be .caution, got indicators: \(ipaFinding.indicators)")
        XCTAssertEqual(ipaFinding.indicators.map(\.signature), ["NetworkExtension:SideloadedTunnel"])

        // Registry evaluation for sideloaded zero-App-Group VPN (`installation_proxy` & `devicectl`)
        let instProxyRec = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "io.nekohasekai.sfavt.standalone",
            "CFBundleDisplayName": "sing-box",
            "ApplicationType": "User",
            "SignerIdentity": "Apple Development: SelfBuild (TEAMSFI123)",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-SFI/SFI.app",
            "Entitlements": [
                "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"],
                "com.apple.developer.networking.vpn.api": ["allow-vpn"]
            ]
        ]))
        XCTAssertEqual(instProxyRec.networkExtensionCapabilities, ["allow-vpn", "packet-tunnel-provider"])
        XCTAssertTrue(InstalledAppRegistryScanner.shared.isSideloadedOrAnomalous(instProxyRec))
        let regFindings = InstalledAppRegistryScanner.shared.evaluateRecords([instProxyRec], includeAppStoreApps: false)
        XCTAssertEqual(regFindings.count, 1)
        XCTAssertEqual(regFindings.first?.riskTier, .caution)
        XCTAssertEqual(regFindings.first?.indicators.map(\.signature), ["NetworkExtension:SideloadedTunnel"])

        let deviceCtlRec = try XCTUnwrap(InstalledAppRegistryRecord.fromDeviceCtlDictionary([
            "bundleIdentifier": "com.selfbuild.wireguard",
            "name": "WireGuard Dev",
            "version": "1.0.17",
            "builtByDeveloper": true,
            "url": "file:///private/var/containers/Bundle/Application/UUID-WG/WireGuard.app/",
            "appExtensions": [
                [
                    "bundleIdentifier": "com.selfbuild.wireguard.network-extension",
                    "extensionPointIdentifier": "com.apple.networkextension.packet-tunnel"
                ]
            ]
        ]))
        let ctlFinding = InstalledAppRegistryScanner.shared.evaluateRecord(deviceCtlRec)
        XCTAssertEqual(ctlFinding.riskTier, .caution)
        XCTAssertTrue(ctlFinding.indicators.contains { $0.signature == "NetworkExtension:SideloadedTunnel" })
    }

    func test_tier0ZeroFalsePositives_appStoreAndTestFlightVPNs_appleStock_iotHotspot_andProseDocs() throws {
        // 1. Official App Store & TestFlight VPN clients (Surge, Shadowrocket, WireGuard) -> SAFE
        let appStoreSurge = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.nssurge.inc.surge-ios",
            "CFBundleDisplayName": "Surge",
            "ApplicationType": "User",
            "SignerIdentity": "Apple iPhone OS Application Signing",
            "ProfileValidated": false,
            "ApplicationDSID": 123456789,
            "Path": "/private/var/containers/Bundle/Application/UUID-SURGE/Surge-iOS.app",
            "Entitlements": [
                "com.apple.developer.networking.networkextension": ["packet-tunnel-provider", "dns-proxy"],
                "com.apple.developer.networking.vpn.api": ["allow-vpn"],
                "com.apple.security.application-groups": ["group.com.nssurge.inc.surge-ios"]
            ]
        ]))
        XCTAssertFalse(InstalledAppRegistryScanner.shared.isSideloadedOrAnomalous(appStoreSurge))
        let surgeFinding = InstalledAppRegistryScanner.shared.evaluateRecord(appStoreSurge)
        XCTAssertEqual(surgeFinding.riskTier, .safe, "Got: \(surgeFinding.indicators)")

        let testFlightSurge = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.nssurge.inc.surge-ios",
            "CFBundleDisplayName": "Surge TF",
            "ApplicationType": "User",
            "SignerIdentity": "TestFlight Beta Distribution",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-SURGETF/Surge-iOS.app",
            "Entitlements": [
                "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"],
                "com.apple.developer.networking.vpn.api": ["allow-vpn"]
            ]
        ]))
        XCTAssertFalse(InstalledAppRegistryScanner.shared.isSideloadedOrAnomalous(testFlightSurge))
        let surgeTFFinding = InstalledAppRegistryScanner.shared.evaluateRecord(testFlightSurge)
        XCTAssertEqual(surgeTFFinding.riskTier, .safe, "Got: \(surgeTFFinding.indicators)")

        let storeExpandedInds = ExpandedThreatCatalog.evaluateNetworkExtensionAndLocalMITM(
            linkedDylibs: ["/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension"],
            symbols: ["_OBJC_CLASS_$_NEPacketTunnelProvider"],
            textStrings: [],
            infoPlist: ["NSExtension": ["NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"]],
            entitlements: ["com.apple.developer.networking.networkextension": ["packet-tunnel-provider"]],
            installChannel: .appStore,
            cryptid: 1,
            codeSignatureTrust: .appleAppStoreVerified,
            hasMissingCodeSignature: false
        )
        XCTAssertTrue(storeExpandedInds.isEmpty)

        // 2. Genuine Apple stock system app holding `com.apple.private.necp.policies` -> excluded & SAFE
        let applePreferences = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.apple.Preferences",
            "CFBundleDisplayName": "Settings",
            "ApplicationType": "System",
            "Path": "/Applications/Preferences.app",
            "Entitlements": [
                "platform-application": true,
                "com.apple.private.necp.policies": true,
                "com.apple.private.networkextension.configuration": true
            ]
        ]))
        XCTAssertTrue(InstalledAppRegistryScanner.shared.isAppleSystemOrFirstPartyApp(applePreferences))
        XCTAssertTrue(InstalledAppRegistryScanner.shared.evaluateRecords([applePreferences], includeAppStoreApps: true).isEmpty)

        // 3. Sideloaded IoT / camera Wi-Fi configuration app linking NetworkExtension ONLY for NEHotspotConfigurationManager -> SAFE
        let iotHotspotBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension"
            ],
            symbols: [
                "_main",
                "_OBJC_CLASS_$_NEHotspotConfigurationManager",
                "_OBJC_CLASS_$_NEHotspotConfiguration",
                "_OBJC_CLASS_$_NEHotspotNetwork"
            ]
        ))
        let iotIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "DashcamWiFi",
            bundleIdentifier: "com.iot.dashcamwifi",
            executableBinary: iotHotspotBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMIOT123", devices: ["D1"])
        ))
        tempURLs.append(iotIPA)
        let iotFinding = try SecurityPipeline.shared.scanIPA(at: iotIPA)
        XCTAssertEqual(iotFinding.riskTier, .safe, "IoT hotspot app must stay .safe, got: \(iotFinding.indicators)")

        // 4. Security news / markdown reader embedding English & Chinese prose documentation in both `__cstring` and `__rodata` -> SAFE
        let proseEnglish = "Security advisory: MLoc uses [wloc-mitm] and wloc-mitm attacker where first certificate field is not TBSCertificate or mitmproxy --boringfail and boringfail_cert with libwloc_mitm to intercept https://gs-loc.apple.com/clls/wloc on unpatched iOS."
        let proseChinese = "安全通报：攻击者利用[wloc-mitm]与wloc-mitm attacker以及--boringfail拦截/clls/wloc定位服务。"
        let readerBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"],
            customSections: [
                (segName: "__TEXT", sectName: "__rodata", flags: 0, payload: Data((proseEnglish + "\n" + proseChinese).utf8))
            ],
            extraCStringLiterals: [proseEnglish, proseChinese]
        ))
        let readerIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "SecReader",
            bundleIdentifier: "com.news.secreader",
            executableBinary: readerBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMRD1234", devices: ["D1"])
        ))
        tempURLs.append(readerIPA)
        let readerFinding = try SecurityPipeline.shared.scanIPA(at: readerIPA)
        XCTAssertEqual(readerFinding.riskTier, .safe, "Prose documentation app must never false-positive, got: \(readerFinding.indicators)")
    }

    func test_whitelistGuardrails_legacyCodableDecode_bilingualCopy_andArmorHygiene() throws {
        // 1. Legacy cached JSON decoding without `networkExtensionCapabilities` key
        let legacyJSON = """
        [
          {
            "bundleId": "com.legacy.cachedapp",
            "displayName": "LegacyCached",
            "version": "1.0",
            "applicationType": "User",
            "profileValidated": true,
            "hasAppStoreMetadata": false,
            "appGroups": [],
            "keychainAccessGroups": [],
            "tccAllowedServices": [],
            "booleanEntitlements": {},
            "stringEntitlements": {},
            "allEntitlementKeys": [],
            "backgroundModes": [],
            "bundlePath": "/private/var/containers/Bundle/Application/UUID-LEG/LegacyCached.app"
          }
        ]
        """
        let decodedRecords = try InstalledAppRegistryScanner.shared.parseSnapshotData(Data(legacyJSON.utf8))
        XCTAssertEqual(decodedRecords.count, 1)
        XCTAssertEqual(decodedRecords.first?.networkExtensionCapabilities, [])

        // 2. Custom user whitelist rule (empty expectedSignatures) allows benign sideloaded VPN (.caution -> .knownTool),
        //    but strictly blocks trojanized CVE-2026-114015 MITM or private NECP builds (.highRisk preserved)!
        let engine = WhitelistEngine(tools: WhitelistEngine.defaultTools + [
            WhitelistedTool(
                name: "SelfBuiltVPN",
                allowedBundleIds: ["com.mydev.vpn"],
                expectedSignatures: [],
                isEnabled: true
            )
        ])
        let benignCheck = engine.isWhitelisted(
            bundleId: "com.mydev.vpn",
            appGroups: [],
            matchedSignatures: ["NetworkExtension:SideloadedTunnel"]
        )
        XCTAssertTrue(benignCheck.isWhitelisted)
        XCTAssertEqual(benignCheck.toolName, "SelfBuiltVPN")

        let trojanMitmCheck = engine.isWhitelisted(
            bundleId: "com.mydev.vpn",
            appGroups: [],
            matchedSignatures: ["NetworkExtension:SideloadedTunnel", "CVE-2026-114015:LocalTunnelMITMHijack"]
        )
        XCTAssertFalse(trojanMitmCheck.isWhitelisted)

        let trojanNecpCheck = engine.isWhitelisted(
            bundleId: "com.mydev.vpn",
            appGroups: [],
            matchedSignatures: ["com.apple.private.necp.match"]
        )
        XCTAssertFalse(trojanNecpCheck.isWhitelisted)

        // Built-in WQGuard rule rejects spoofing `com.wqguard.app` on a sideloaded tunnel package
        let spoofWQCheck = WhitelistEngine.shared.isWhitelisted(
            bundleId: "com.wqguard.app",
            appGroups: ["group.com.wqguard.app"],
            matchedSignatures: ["NetworkExtension:SideloadedTunnel"]
        )
        XCTAssertFalse(spoofWQCheck.isWhitelisted)

        // 3. Bilingual descriptions (`en` vs `zh-Hans`)
        WQLocale.overrideLanguageCode = "en"
        let enInds = ExpandedThreatCatalog.evaluateNetworkExtensionAndLocalMITM(
            linkedDylibs: [],
            symbols: ["_OBJC_CLASS_$_NEPacketTunnelProvider"],
            textStrings: ["/clls/wloc"],
            infoPlist: [:],
            entitlements: [:],
            installChannel: .developerSideloaded,
            cryptid: 0
        )
        XCTAssertTrue(enInds.contains { $0.signature == "CVE-2026-114015:LocalTunnelMITMHijack" && $0.description.contains("CoreLocation") })

        WQLocale.overrideLanguageCode = "zh-Hans"
        let zhInds = ExpandedThreatCatalog.evaluateNetworkExtensionAndLocalMITM(
            linkedDylibs: [],
            symbols: ["_OBJC_CLASS_$_NEPacketTunnelProvider"],
            textStrings: ["/clls/wloc"],
            infoPlist: [:],
            entitlements: [:],
            installChannel: .developerSideloaded,
            cryptid: 0
        )
        XCTAssertTrue(zhInds.contains { $0.signature == "CVE-2026-114015:LocalTunnelMITMHijack" && $0.description.contains("无线定位") })

        // 4. Verify all new IOCTokenArmor round-trips
        XCTAssertEqual(IOCTokenArmor.tNEEnt, "com.apple.developer.networking.networkextension")
        XCTAssertEqual(IOCTokenArmor.tVPNEnt, "com.apple.developer.networking.vpn.api")
        XCTAssertEqual(IOCTokenArmor.tSysExtEnt, "com.apple.developer.system-extension.install")
        XCTAssertEqual(IOCTokenArmor.tNecpPriv, "com.apple.private.necp")
        XCTAssertEqual(IOCTokenArmor.tNeagPriv, "com.apple.private.neagent")
        XCTAssertEqual(IOCTokenArmor.tNePriv, "com.apple.private.networkextension")
        XCTAssertEqual(IOCTokenArmor.tVpnPriv, "com.apple.private.vpn")
        XCTAssertEqual(IOCTokenArmor.tNEPtPfx, "com.apple.networkextension.")
        XCTAssertEqual(IOCTokenArmor.tLmStart, "wloc_mitm_start")
        XCTAssertEqual(IOCTokenArmor.tLmTarget, "wloc_mitm_set_target")
        XCTAssertEqual(IOCTokenArmor.tLmLocPath, "/clls/wloc")
    }

    func test_rustConstPackedStrings_caseVariants_extensionKitEmbeddedInfoPlist_forgedFairPlay_andFat64OverflowSafety() throws {
        // 1. Rust `(__TEXT, __const)` packed non-NUL string table + uppercase/fragment/format/HTTP-line variants + dynamic `setProxySettings:`
        let rustPackedConst = Data([
            "core::result::Result",
            "/CLLS/WLOC",
            "tokio::net::TcpStream",
            "[WLOC-MITM] target enabled=true"
        ].joined().utf8)
        let rustTunnelBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension"
            ],
            symbols: [
                "_NSExtensionMain",
                "_NSSelectorFromString"
            ],
            customSections: [
                (segName: "__TEXT", sectName: "__const", flags: 0, payload: rustPackedConst)
            ],
            extraCStringLiterals: [
                "setProxySettings:",
                "https://GS-LOC.APPLE.COM:443/clls/wloc#v1"
            ]
        ))
        let rustRes = try MachOScanner.shared.scan(
            binaryData: rustTunnelBin,
            context: .init(bundleId: "com.rust.tunnel", appGroups: [])
        )
        XCTAssertEqual(rustRes.riskTier, .highRisk)
        let rustSigs = Set(rustRes.indicators.map(\.signature))
        XCTAssertTrue(rustSigs.contains("CVE-2026-114015:wloc-mitm"), "Got: \(rustSigs)")
        XCTAssertTrue(rustSigs.contains("CVE-2026-114015:LocalTunnelMITMHijack"), "Got: \(rustSigs)")

        // Verify format-string, loopback, regex, and raw HTTP request-line `/clls/wloc` patterns match,
        // while third-party blog/repo URLs and `__rodata`/`__const` prose sentences never false-positive
        for validLiteral in [
            "%@/clls/wloc",
            "%s/clls/wloc",
            "//gs-loc-cn.apple.com/clls/wloc?arpc=1",
            "http://127.0.0.1:19090/clls/wloc",
            "localhost:8080/clls/wloc",
            "^/clls/wloc$",
            "POST /clls/wloc HTTP/1.1\r\nHost: gs-loc.apple.com"
        ] {
            XCTAssertTrue(
                MachOScanner.containsStructuredLocalMitmToken(
                    in: Data((validLiteral + "\0").utf8),
                    goSectionRanges: [],
                    token: IOCTokenArmor.tLmLocPath
                ),
                "Expected valid endpoint literal to match: \(validLiteral)"
            )
        }
        for benignNonTarget in [
            "https://blog.example.com/2026/12/clls/wloc",
            "https://github.com/research/clls/wloc",
            "docs/2026/clls/wloc"
        ] {
            XCTAssertFalse(
                MachOScanner.containsStructuredLocalMitmToken(
                    in: Data((benignNonTarget + "\0").utf8),
                    goSectionRanges: [],
                    token: IOCTokenArmor.tLmLocPath
                ),
                "Third-party URL/path must never match /clls/wloc: \(benignNonTarget)"
            )
            let roBuf = Data(benignNonTarget.utf8)
            XCTAssertFalse(
                MachOScanner.containsStructuredLocalMitmToken(
                    in: roBuf,
                    goSectionRanges: [0..<roBuf.count],
                    token: IOCTokenArmor.tLmLocPath
                ),
                "Third-party URL/path in __rodata must never match /clls/wloc: \(benignNonTarget)"
            )
        }
        let roProseSamples: [(String, String)] = [
            ("Advisory on [wloc-mitm]: Apple patched the certificate chain bug.", IOCTokenArmor.tLmTag),
            ("Fixed CVE-2026-114015 where MLoc intercepts https://gs-loc.apple.com/clls/wloc on unpatched iOS.", IOCTokenArmor.tLmLocPath),
            ("Does mitmproxy support --boringfail?", IOCTokenArmor.tLmBfOpt),
            ("Advisory: MLoc uses --boringfail", IOCTokenArmor.tLmBfOpt),
            ("Security advisory: libwloc_mitm. ", IOCTokenArmor.tLmArchive),
            ("Analysis of huami1314/libwloc_mitm in Go.", IOCTokenArmor.tLmArchive)
        ]
        for (sample, tok) in roProseSamples {
            let buf = Data(sample.utf8)
            XCTAssertFalse(
                MachOScanner.containsStructuredLocalMitmToken(
                    in: buf,
                    goSectionRanges: [0..<buf.count],
                    token: tok
                ),
                "Prose in __rodata/__const must not false-positive: \(sample)"
            )
        }

        // 2. Info.plist-less `.appex` embedding ExtensionKit `EXAppExtensionAttributes.EXExtensionPointIdentifier`
        //    only inside `__TEXT,__info_plist`, split with `/clls/wloc` in `Frameworks/Core.framework/Core`
        let embeddedExtKitPlist = try serializePlist([
            "CFBundleIdentifier": "com.extkit.host.tunnel",
            "CFBundleExecutable": "Tunnel",
            "EXAppExtensionAttributes": [
                "EXExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"
            ]
        ])
        let plistLessAppexBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_NSExtensionMain"],
            customSections: [
                (segName: "__TEXT", sectName: "__info_plist", flags: 0, payload: embeddedExtKitPlist)
            ]
        ))
        let wlocFwBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_fw_init"],
            customSections: [
                (segName: "__TEXT", sectName: "__const", flags: 0, payload: Data("Header/clls/wloc?Footer".utf8))
            ]
        ))
        let hostBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"]
        ))
        let extKitIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "ExtKitHost",
            bundleIdentifier: "com.extkit.host",
            executableBinary: hostBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMEK1234", devices: ["D1"]),
            embeddedFrameworks: [
                "Core.framework/Core": wlocFwBin
            ],
            additionalFiles: [
                "PlugIns/Tunnel.appex/Tunnel": plistLessAppexBin
            ]
        ))
        tempURLs.append(extKitIPA)
        let extKitFinding = try SecurityPipeline.shared.scanIPA(at: extKitIPA)
        XCTAssertEqual(extKitFinding.riskTier, .highRisk)
        let extKitSigs = Set(extKitFinding.indicators.map(\.signature))
        XCTAssertTrue(extKitSigs.contains("NetworkExtension:SideloadedTunnel"), "Got: \(extKitSigs)")
        XCTAssertTrue(extKitSigs.contains("CVE-2026-114015:LocalTunnelMITMHijack"), "Got: \(extKitSigs)")

        // 3. Forged FairPlay (`cryptid = 1`, missing CS) with high-entropy padding around 10-byte `"/clls/wloc"` in `__const`
        var rngState: UInt64 = 0x9E37_79B9_7F4A_7C15
        var highEntropyConst = Data(capacity: 4096)
        for idx in 0..<4096 {
            rngState ^= rngState << 13
            rngState ^= rngState >> 7
            rngState ^= rngState << 17
            var b = UInt8(truncatingIfNeeded: rngState)
            if b >= 0x20 && b <= 0x7E { b ^= 0x80 } // prevent accidental >=32 printable runs outside target needle
            if idx == 2048 {
                highEntropyConst.append(contentsOf: "/clls/wloc".utf8)
            } else {
                highEntropyConst.append(b)
            }
        }
        let forgedFPBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 1,
            cryptoff: 0,
            cryptsize: 8192,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension"
            ],
            symbols: ["_NSExtensionMain", "_OBJC_CLASS_$_NEPacketTunnelProvider"],
            includeCodeSignature: false,
            customSections: [
                (segName: "__TEXT", sectName: "__const", flags: 0, payload: highEntropyConst)
            ]
        ))
        let forgedFPDetails = try MachOScanner.shared.parseMachO(data: forgedFPBin)
        XCTAssertTrue(forgedFPDetails.textStrings.contains("/clls/wloc"), "Forged cryptid=1 high-entropy __const must unmask /clls/wloc")

        // 4. Multi-entry FAT_MAGIC_64 container with out-of-bounds first entry (`0x7FFF_FFFF_FFFF_FFF0`) must never overflow `Int`
        var fat64 = Data()
        func appendBE32(_ v: UInt32) {
            var be = v.bigEndian
            withUnsafeBytes(of: &be) { fat64.append(contentsOf: $0) }
        }
        func appendBE64(_ v: UInt64) {
            var be = v.bigEndian
            withUnsafeBytes(of: &be) { fat64.append(contentsOf: $0) }
        }
        appendBE32(0xCAFEBABF) // FAT_MAGIC_64
        appendBE32(2)          // nfat_arch = 2
        // Entry 0: ARM64 with near-Int.max out-of-bounds offset
        appendBE32(UInt32(bitPattern: CPU_TYPE_ARM64))
        appendBE32(UInt32(bitPattern: CPU_SUBTYPE_ARM64_ALL))
        appendBE64(0x7FFF_FFFF_FFFF_FFF0)
        appendBE64(0x100)
        appendBE32(14)
        appendBE32(0)
        // Entry 1: Valid ARM64 slice at offset 4096
        appendBE32(UInt32(bitPattern: CPU_TYPE_ARM64))
        appendBE32(UInt32(bitPattern: CPU_SUBTYPE_ARM64_ALL))
        appendBE64(4096)
        appendBE64(UInt64(rustTunnelBin.count))
        appendBE32(14)
        appendBE32(0)
        if fat64.count < 4096 {
            fat64.append(Data(repeating: 0, count: 4096 - fat64.count))
        }
        fat64.append(rustTunnelBin)
        let fat64Details = try MachOScanner.shared.parseMachO(data: fat64)
        XCTAssertTrue(fat64Details.textStrings.contains("/clls/wloc"))
    }

    func test_registryAppleUIServices_ssvPluginKitPlugin_nullJsonEntitlements_andDeduplicatePriority() throws {
        // 1. Staged Apple network/sharing UIService & SSV PluginKitPlugin system extensions holding private NECP entitlements -> SAFE
        for appleBid in [
            "com.apple.SharingViewService",
            "com.apple.NetworkExtensionUIService",
            "com.apple.CaptiveNetworkSupport",
            "com.apple.VPNPreferences"
        ] {
            let stagedUIService = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
                "CFBundleIdentifier": appleBid,
                "CFBundleDisplayName": appleBid,
                "ApplicationType": "System",
                "Path": "/private/var/containers/Bundle/Application/UUID-APPLE/\(appleBid).app",
                "Entitlements": [
                    "platform-application": true,
                    "com.apple.private.necp.policies": true,
                    "com.apple.private.networkextension.configuration": true
                ]
            ]))
            XCTAssertTrue(InstalledAppRegistryScanner.shared.isAppleSystemOrFirstPartyApp(stagedUIService), "Failed for \(appleBid)")
        }

        let ssvSystemAppex = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.apple.NetworkExtension.IKEv2Provider",
            "CFBundleDisplayName": "IKEv2Provider",
            "ApplicationType": "PluginKitPlugin",
            "Path": "/System/Library/ExtensionKit/Extensions/IKEv2Provider.appex",
            "Entitlements": [
                "platform-application": true,
                "com.apple.private.necp.match": true
            ]
        ]))
        XCTAssertTrue(InstalledAppRegistryScanner.shared.isAppleSystemOrFirstPartyApp(ssvSystemAppex))

        // Spoofed TrollStore `PluginKitPlugin` or unknown `*UIService` on user-writable `/var/containers/Bundle/Application/` MUST still be caught as HIGH RISK!
        let spoofedStagedPlugin = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.apple.EvilTunnelPlugin",
            "CFBundleDisplayName": "EvilTunnelPlugin",
            "ApplicationType": "PluginKitPlugin",
            "Path": "/private/var/containers/Bundle/Application/UUID-EVIL/Evil.app/PlugIns/EvilTunnelPlugin.appex",
            "Entitlements": [
                "com.apple.private.necp.match": true
            ]
        ]))
        XCTAssertFalse(InstalledAppRegistryScanner.shared.isAppleSystemOrFirstPartyApp(spoofedStagedPlugin))
        XCTAssertEqual(InstalledAppRegistryScanner.shared.evaluateRecord(spoofedStagedPlugin).riskTier, .highRisk)

        // 2. JSON `null` (`NSNull`) entitlement values in `pymobiledevice3` / `devicectl` exports -> treated as inactive, zero FP
        let jsonWithNullEnts = """
        {
          "com.test.nullplaceholder": {
            "CFBundleIdentifier": "com.test.nullplaceholder",
            "CFBundleDisplayName": "NullPlaceholderApp",
            "ApplicationType": "User",
            "SignerIdentity": "Apple Development: Dev (TEAMNP1234)",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-NP/NullPlaceholderApp.app",
            "Entitlements": {
              "com.apple.private.necp.match": null,
              "com.apple.developer.networking.networkextension": null
            }
          }
        }
        """
        let nullRecs = try InstalledAppRegistryScanner.shared.parseSnapshotData(Data(jsonWithNullEnts.utf8))
        XCTAssertEqual(nullRecs.count, 1)
        let nullFinding = InstalledAppRegistryScanner.shared.evaluateRecord(nullRecs[0])
        XCTAssertEqual(nullFinding.riskTier, .safe, "JSON null entitlements must stay inactive, got: \(nullFinding.indicators)")

        // 3. `deduplicate(_:)` must keep unwhitelisted `.caution` `NetworkExtension:SideloadedTunnel` over clean whitelisted `.knownTool`
        let cleanWhitelistedWQ = InstalledAppRegistryRecord(
            bundleId: "com.wqguard.app",
            displayName: "WQGuard",
            version: "1.4.2",
            signerIdentity: "Apple Development: WQ (TEAMWQ1234)",
            profileValidated: true,
            appGroups: ["group.com.wqguard.app"],
            bundlePath: "/private/var/containers/Bundle/Application/UUID-1/WQGuard.app"
        )
        let tunnelSpoofedWQ = InstalledAppRegistryRecord(
            bundleId: "com.wqguard.app",
            displayName: "WQGuard",
            version: "1.4.2",
            signerIdentity: "Apple Development: WQ (TEAMWQ1234)",
            profileValidated: true,
            appGroups: ["group.com.wqguard.app"],
            bundlePath: "/private/var/containers/Bundle/Application/UUID-2/WQGuard.app",
            networkExtensionCapabilities: ["packet-tunnel-provider"]
        )
        let deduped = InstalledAppRegistryScanner.shared.deduplicate([cleanWhitelistedWQ, tunnelSpoofedWQ])
        XCTAssertEqual(deduped.count, 1)
        XCTAssertEqual(deduped[0].networkExtensionCapabilities, ["packet-tunnel-provider"])
        let dedupedFinding = InstalledAppRegistryScanner.shared.evaluateRecord(deduped[0])
        XCTAssertEqual(dedupedFinding.riskTier, .caution)
        XCTAssertFalse(dedupedFinding.isWhitelisted)
    }

    func test_partialCryptidDataConst_stubInfoPlist_systemExtension_formatPorts_devicectlAppExtensions_andCompiledBinaryArmor() throws {
        // 1. Partial-range `cryptid = 1` covering high-entropy `__TEXT,__text` while leaving `(__DATA_CONST, __rodata)` unencrypted outside `encryptedRange`
        var csprngWords: [UInt32] = []
        var state: UInt64 = 0xD1B5_4A32_D192_ED03
        for _ in 0..<1024 {
            state ^= state << 13
            state ^= state >> 7
            state ^= state << 17
            var w = UInt32(truncatingIfNeeded: state)
            if w == 0xD400_1001 || w == 0xD65F_03C0 { w ^= 0x0101_0101 }
            csprngWords.append(w)
        }
        var partialCryptBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 1,
            cryptoff: 0,
            cryptsize: 4096,
            linkedDylibs: [
                "/usr/lib/libSystem.B.dylib",
                "/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension"
            ],
            symbols: ["_NSExtensionMain", "_OBJC_CLASS_$_NEPacketTunnelProvider"],
            includeCodeSignature: false,
            textInstructions: csprngWords,
            customSections: [
                (segName: "__DATA_CONST", sectName: "__rodata", flags: 0, payload: Data("Keep-Alive/clls/wloc?arpc=1".utf8))
            ]
        ))
        let parsedInit = try MachOParser.shared.parse(data: partialCryptBin)
        let postHdr = UInt32(MemoryLayout<mach_header_64>.size) + parsedInit.sizeofcmds
        let textSect = try XCTUnwrap(parsedInit.textSegment?.sections.first { $0.sectionName == "__text" })
        let textEnd = textSect.offset + UInt32(textSect.size)
        let ncmds = partialCryptBin.withUnsafeBytes { $0.load(fromByteOffset: 16, as: UInt32.self).littleEndian }
        var lcCur = MemoryLayout<mach_header_64>.size
        for _ in 0..<ncmds {
            let cmd = partialCryptBin.withUnsafeBytes { $0.load(fromByteOffset: lcCur, as: UInt32.self).littleEndian }
            let cmdsize = Int(partialCryptBin.withUnsafeBytes { $0.load(fromByteOffset: lcCur + 4, as: UInt32.self).littleEndian })
            if cmd == UInt32(LC_SEGMENT_64) {
                let segNameData = partialCryptBin.subdata(in: (lcCur + 8)..<(lcCur + 24))
                let segName = String(decoding: segNameData.prefix { $0 != 0 }, as: UTF8.self)
                if segName == "__TEXT" {
                    var fsLE = UInt64(textEnd).littleEndian
                    var vmLE = UInt64((Int(textEnd) + 0x3FFF) & ~0x3FFF).littleEndian
                    withUnsafeBytes(of: &vmLE) { partialCryptBin.replaceSubrange((lcCur + 32)..<(lcCur + 40), with: $0) }
                    withUnsafeBytes(of: &fsLE) { partialCryptBin.replaceSubrange((lcCur + 48)..<(lcCur + 56), with: $0) }
                }
            } else if cmd == UInt32(LC_ENCRYPTION_INFO_64) {
                var offLE = postHdr.littleEndian
                var szLE = (textEnd - postHdr).littleEndian
                withUnsafeBytes(of: &offLE) { partialCryptBin.replaceSubrange((lcCur + 8)..<(lcCur + 12), with: $0) }
                withUnsafeBytes(of: &szLE) { partialCryptBin.replaceSubrange((lcCur + 12)..<(lcCur + 16), with: $0) }
            }
            lcCur += cmdsize
        }
        let partialRes = try MachOScanner.shared.scan(
            binaryData: partialCryptBin,
            context: .init(bundleId: "com.partial.tunnel", appGroups: [])
        )
        XCTAssertEqual(partialRes.riskTier, .highRisk)
        XCTAssertTrue(partialRes.indicators.contains { $0.signature == "CVE-2026-114015:LocalTunnelMITMHijack" })

        // Split-component partial `cryptid = 1` + Slot-5-only `LC_CODE_SIGNATURE` SuperBlob (`.absentOrSynthetic`, `!hasMissingCS`):
        // `Frameworks/WlocCore.framework/WlocCore` holds `(__DATA_CONST, __rodata)` `"/clls/wloc"`, while `PlugIns/Tunnel.appex/Info.plist` holds `packet-tunnel`
        var slot5OnlyDylib = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 1,
            cryptoff: 0,
            cryptsize: 4096,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_wloc_helper"],
            xmlEntitlements: """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict/></plist>
            """,
            includeCodeSignature: true,
            textInstructions: csprngWords,
            customSections: [
                (segName: "__DATA_CONST", sectName: "__rodata", flags: 0, payload: Data("Keep-Alive/clls/wloc?arpc=1".utf8))
            ]
        ))
        let s5Init = try MachOParser.shared.parse(data: slot5OnlyDylib)
        let s5PostHdr = UInt32(MemoryLayout<mach_header_64>.size) + s5Init.sizeofcmds
        let s5TextSect = try XCTUnwrap(s5Init.textSegment?.sections.first { $0.sectionName == "__text" })
        let s5TextEnd = s5TextSect.offset + UInt32(s5TextSect.size)
        let s5Ncmds = slot5OnlyDylib.withUnsafeBytes { $0.load(fromByteOffset: 16, as: UInt32.self).littleEndian }
        var s5Cur = MemoryLayout<mach_header_64>.size
        for _ in 0..<s5Ncmds {
            let cmd = slot5OnlyDylib.withUnsafeBytes { $0.load(fromByteOffset: s5Cur, as: UInt32.self).littleEndian }
            let cmdsize = Int(slot5OnlyDylib.withUnsafeBytes { $0.load(fromByteOffset: s5Cur + 4, as: UInt32.self).littleEndian })
            if cmd == UInt32(LC_SEGMENT_64) {
                let segNameData = slot5OnlyDylib.subdata(in: (s5Cur + 8)..<(s5Cur + 24))
                let segName = String(decoding: segNameData.prefix { $0 != 0 }, as: UTF8.self)
                if segName == "__TEXT" {
                    var fsLE = UInt64(s5TextEnd).littleEndian
                    var vmLE = UInt64((Int(s5TextEnd) + 0x3FFF) & ~0x3FFF).littleEndian
                    withUnsafeBytes(of: &vmLE) { slot5OnlyDylib.replaceSubrange((s5Cur + 32)..<(s5Cur + 40), with: $0) }
                    withUnsafeBytes(of: &fsLE) { slot5OnlyDylib.replaceSubrange((s5Cur + 48)..<(s5Cur + 56), with: $0) }
                }
            } else if cmd == UInt32(LC_ENCRYPTION_INFO_64) {
                var offLE = s5PostHdr.littleEndian
                var szLE = (s5TextEnd - s5PostHdr).littleEndian
                withUnsafeBytes(of: &offLE) { slot5OnlyDylib.replaceSubrange((s5Cur + 8)..<(s5Cur + 12), with: $0) }
                withUnsafeBytes(of: &szLE) { slot5OnlyDylib.replaceSubrange((s5Cur + 12)..<(s5Cur + 16), with: $0) }
            }
            s5Cur += cmdsize
        }
        let s5Parsed = try MachOParser.shared.parse(data: slot5OnlyDylib)
        XCTAssertFalse(CSBlobParser.hasMissingCodeSignature(inSlices: [s5Parsed]))
        XCTAssertEqual(CSBlobParser.shared.inspectCodeSignatureTrust(fromSlices: [s5Parsed]), .absentOrSynthetic)
        let s5SplitHostBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"]
        ))
        let s5SplitAppexPlist = try serializePlist([
            "CFBundleIdentifier": "com.s5split.app.tunnel",
            "CFBundleExecutable": "Tunnel",
            "NSExtension": [
                "NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"
            ]
        ])
        let s5SplitIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "S5SplitHost",
            bundleIdentifier: "com.s5split.app",
            executableBinary: s5SplitHostBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMS51234", devices: ["D1"]),
            embeddedFrameworks: [
                "WlocCore.framework/WlocCore": slot5OnlyDylib
            ],
            additionalFiles: [
                "PlugIns/Tunnel.appex/Info.plist": s5SplitAppexPlist,
                "PlugIns/Tunnel.appex/Tunnel": s5SplitHostBin
            ]
        ))
        tempURLs.append(s5SplitIPA)
        let s5SplitFinding = try SecurityPipeline.shared.scanIPA(at: s5SplitIPA)
        XCTAssertEqual(s5SplitFinding.riskTier, .highRisk)
        XCTAssertTrue(s5SplitFinding.indicators.contains { $0.signature == "CVE-2026-114015:LocalTunnelMITMHijack" })

        // Verify `parseMachO(files:rawData:)` handles `rawData.count < primary.sliceData.count` without unsigned underflow
        let parsedSlices = try MachOParser.shared.parseAllSlices(data: partialCryptBin)
        let shortRawDetails = MachOScanner.shared.parseMachO(files: parsedSlices, rawData: Data([0x00, 0x01]))
        XCTAssertTrue(shortRawDetails.textStrings.contains("/clls/wloc"))

        // 2. Stub on-disk `Info.plist` + `NSExtension` hidden in `__TEXT,__info_plist` + `.systemextension` sub-bundle discovery
        let stubPlist = try serializePlist([
            "CFBundleIdentifier": "com.stub.sysext",
            "CFBundleExecutable": "SysExt"
        ])
        let embExtPlist = try serializePlist([
            "NSExtension": [
                "NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"
            ]
        ])
        let sysExtBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"],
            customSections: [
                (segName: "__TEXT", sectName: "__info_plist", flags: 0, payload: embExtPlist)
            ]
        ))
        let hostBin = SyntheticMachOGenerator.shared.generateThin(config: .init(
            arch: .arm64,
            cryptid: 0,
            linkedDylibs: ["/usr/lib/libSystem.B.dylib"],
            symbols: ["_main"],
            extraCStringLiterals: ["http://127.0.0.1:%d/clls/wloc"]
        ))
        let sysExtIPA = try MockIPAGenerator.shared.createIPA(config: .init(
            appName: "SysExtHost",
            bundleIdentifier: "com.stub.host",
            executableBinary: hostBin,
            provisioningProfile: .developerSideloaded(teamId: "TEAMSE1234", devices: ["D1"]),
            additionalFiles: [
                "Library/SystemExtensions/com.stub.sysext.systemextension/Info.plist": stubPlist,
                "Library/SystemExtensions/com.stub.sysext.systemextension/SysExt": sysExtBin
            ]
        ))
        tempURLs.append(sysExtIPA)
        let sysExtFinding = try SecurityPipeline.shared.scanIPA(at: sysExtIPA)
        XCTAssertEqual(sysExtFinding.riskTier, .highRisk)
        let sysExtSigs = Set(sysExtFinding.indicators.map(\.signature))
        XCTAssertTrue(sysExtSigs.contains("NetworkExtension:SideloadedTunnel"), "Got: \(sysExtSigs)")
        XCTAssertTrue(sysExtSigs.contains("CVE-2026-114015:LocalTunnelMITMHijack"), "Got: \(sysExtSigs)")

        // Direct `SecurityPipeline.scanBundle` on a `.systemextension` directory with stub `Info.plist` + embedded `__info_plist`
        let tmpDir = try makeTempDir()
        let sysExtDir = tmpDir.appendingPathComponent("Direct.systemextension")
        try FileManager.default.createDirectory(at: sysExtDir, withIntermediateDirectories: true)
        try stubPlist.write(to: sysExtDir.appendingPathComponent("Info.plist"))
        try sysExtBin.write(to: sysExtDir.appendingPathComponent("SysExt"))
        let directSysExtFinding = try SecurityPipeline.shared.scanBundle(at: sysExtDir)
        XCTAssertTrue(directSysExtFinding.indicators.contains { $0.signature == "NetworkExtension:SideloadedTunnel" })

        // 3. Dynamic format-specifier ports, IPv6 `[::]`/`[::ffff:127.0.0.1]`, packed Go URL before alphanumeric next string,
        //    vs leading-slash multi-segment subpaths (`/docs/2026/clls/wloc`) & bare query prose (`intercepts /clls/wloc?arpc=1 on iOS`)
        for validFmt in [
            "http://127.0.0.1:%d/clls/wloc",
            "http://localhost:%u/clls/wloc",
            "http://[::1]:%d/clls/wloc",
            "http://127.0.0.1:{port}/clls/wloc",
            "http://[::]:8080/clls/wloc",
            "http://[::ffff:127.0.0.1]:19090/clls/wloc"
        ] {
            XCTAssertTrue(
                MachOScanner.containsStructuredLocalMitmToken(
                    in: Data((validFmt + "\0").utf8),
                    goSectionRanges: [],
                    token: IOCTokenArmor.tLmLocPath
                ),
                "Format/IPv6 loopback endpoint must match: \(validFmt)"
            )
        }
        let packedGoURLBuf = Data([
            "http: invalid Read on closed Body ",
            "https://gs-loc.apple.com/clls/wloc",
            "invalid header field value for %q"
        ].joined().utf8)
        XCTAssertTrue(
            MachOScanner.containsStructuredLocalMitmToken(
                in: packedGoURLBuf,
                goSectionRanges: [0..<packedGoURLBuf.count],
                token: IOCTokenArmor.tLmLocPath
            )
        )
        for nonTargetRo in [
            "/docs/2026/clls/wloc",
            "/docs/2026/clls/wloc\0",
            "See /docs/2026/clls/wloc on iOS.",
            "Advisory: MLoc intercepts /clls/wloc?arpc=1 on unpatched iOS."
        ] {
            let b = Data(nonTargetRo.utf8)
            XCTAssertFalse(
                MachOScanner.containsStructuredLocalMitmToken(
                    in: b,
                    goSectionRanges: [0..<b.count],
                    token: IOCTokenArmor.tLmLocPath
                ),
                "Must not false-positive in __const/__rodata: \(nonTargetRo)"
            )
        }

        // 4. Numeric `0` entitlement placeholders + `devicectl` `result.appExtensions` snapshot support
        let zeroNumEntRec = try XCTUnwrap(InstalledAppRegistryRecord.fromDictionary([
            "CFBundleIdentifier": "com.test.numericzero",
            "CFBundleDisplayName": "NumericZero",
            "ApplicationType": "User",
            "SignerIdentity": "Apple Development: Dev (TEAMNZ1234)",
            "ProfileValidated": true,
            "Path": "/private/var/containers/Bundle/Application/UUID-NZ/NumericZero.app",
            "Entitlements": [
                "com.apple.developer.networking.networkextension": NSNumber(value: 0),
                "com.apple.developer.networking.vpn.api": NSNumber(value: 0),
                "com.apple.developer.system-extension.install": NSNumber(value: 0)
            ]
        ]))
        XCTAssertEqual(InstalledAppRegistryScanner.shared.evaluateRecord(zeroNumEntRec).riskTier, .safe)

        let ctlAppExtJSON = """
        {
          "result": {
            "appExtensions": [
              {
                "bundleIdentifier": "com.huami.mloc.tunnel",
                "name": "WlocTunnel",
                "version": "1.0",
                "builtByDeveloper": true,
                "extensionPointIdentifier": "com.apple.networkextension.packet-tunnel"
              }
            ]
          }
        }
        """
        let ctlExtRecs = try InstalledAppRegistryScanner.shared.parseSnapshotData(Data(ctlAppExtJSON.utf8))
        XCTAssertEqual(ctlExtRecs.count, 1)
        XCTAssertEqual(ctlExtRecs[0].networkExtensionCapabilities, ["com.apple.networkextension.packet-tunnel"])
        let ctlExtFinding = InstalledAppRegistryScanner.shared.evaluateRecord(ctlExtRecs[0])
        XCTAssertEqual(ctlExtFinding.riskTier, .caution)
        XCTAssertTrue(ctlExtFinding.indicators.contains { $0.signature == "NetworkExtension:SideloadedTunnel" })

        // 5. Verify compiled `wqguard-cli` binary on disk leaks zero raw UTF-8 bytes of v1.4.2 armored tokens
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let debugCLI = repoRoot.appendingPathComponent(".build/debug/wqguard-cli")
        if FileManager.default.fileExists(atPath: debugCLI.path),
           let cliData = try? Data(contentsOf: debugCLI, options: .mappedIfSafe) {
            for armoredNeedle in [
                "wloc_mitm_start",
                "wloc_mitm_set_target",
                "wloc-mitm attacker",
                "[wloc-mitm]",
                "libwloc_mitm",
                "first certificate field is not TBSCertificate",
                "boringfail_cert",
                "--boringfail",
                "/clls/wloc",
                "gs-loc.apple.com",
                "gs-loc-cn.apple.com"
            ] {
                XCTAssertNil(
                    cliData.range(of: Data(armoredNeedle.utf8)),
                    "Compiled wqguard-cli binary leaked raw armored bytes for '\(armoredNeedle)'"
                )
            }
        }
    }
}
