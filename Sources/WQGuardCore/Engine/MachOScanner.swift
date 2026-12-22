//
//  MachOScanner.swift
//  WQGuardCore
//
//  Layer 2 Mach-O binary, load command, symbol table, and string scanner.
//  100% read-only bounds checking with FairPlay DRM handling and whitelist integration.
//

import Foundation
import MachO

/// Static Mach-O binary, symbol table, and string scanner (Layer 2 of WQGuard pipeline).
public final class MachOScanner: @unchecked Sendable {
    public static let shared = MachOScanner()

    private let whitelistEngine: WhitelistEngine
    
    /// Scan context parameters providing application identity and entitlement information.
    public struct ScanContext: Sendable {
        public let bundleId: String?
        public let displayName: String
        public let version: String
        public let teamId: String?
        public let bundlePath: String
        public let executablePath: String?
        public let installChannel: InstallChannel
        public let appGroups: [String]
        public let disqualifyAppStoreExemption: Bool
        
        public init(
            bundleId: String? = nil,
            displayName: String = "App",
            version: String = "1.0",
            teamId: String? = nil,
            bundlePath: String = "",
            executablePath: String? = nil,
            installChannel: InstallChannel = .developerSideloaded,
            appGroups: [String] = [],
            disqualifyAppStoreExemption: Bool = false
        ) {
            self.bundleId = bundleId
            self.displayName = displayName
            self.version = version
            self.teamId = teamId
            self.bundlePath = bundlePath
            self.executablePath = executablePath
            self.installChannel = installChannel
            self.appGroups = appGroups
            self.disqualifyAppStoreExemption = disqualifyAppStoreExemption
        }
    }
    
    /// Low-level details parsed directly from a Mach-O slice.
    public struct ParsedBinaryDetails: Sendable {
        public let cryptid: UInt32
        public let linkedDylibs: [String]
        public let symbols: [String]
        public let textStrings: [String]
        public let isFairPlayEncrypted: Bool
        public let directSyscallSites: [DirectSyscallSite]
        public let directSyscallCount: Int
        public let corruptedSliceCount: Int
        public let hasUnencryptedSegments: Bool
        
        public init(
            cryptid: UInt32,
            linkedDylibs: [String],
            symbols: [String],
            textStrings: [String],
            isFairPlayEncrypted: Bool,
            directSyscallSites: [DirectSyscallSite] = [],
            directSyscallCount: Int = 0,
            corruptedSliceCount: Int = 0,
            hasUnencryptedSegments: Bool = false
        ) {
            self.cryptid = cryptid
            self.linkedDylibs = linkedDylibs
            self.symbols = symbols
            self.textStrings = textStrings
            self.isFairPlayEncrypted = isFairPlayEncrypted
            self.directSyscallSites = directSyscallSites
            self.directSyscallCount = directSyscallCount
            self.corruptedSliceCount = corruptedSliceCount
            self.hasUnencryptedSegments = hasUnencryptedSegments
        }
    }
    
    public init(whitelistEngine: WhitelistEngine = .shared) {
        self.whitelistEngine = whitelistEngine
    }
    // MARK: - Mach-O Parsing (Delegated to MachOParser)
    
    /// Parses load commands, symbols, Objective-C selectors, and string tables across all slices in raw Mach-O data.
    public func parseMachO(data rawInput: Data) throws -> ParsedBinaryDetails {
        let data = rawInput.startIndex == 0 ? rawInput : Data(rawInput)
        let slices = try MachOParser.shared.parseAllSlices(data: data)
        let declaredCount = slices.first?.slicesInContainer.count
        return parseMachO(files: slices, rawData: data, expectedContainerSliceCount: declaredCount)
    }
    
    /// Extracts `ParsedBinaryDetails` from a single parsed `MachOFile`.
    public func parseMachO(file: MachOFile, rawData: Data? = nil) -> ParsedBinaryDetails {
        parseMachO(files: [file], rawData: rawData, expectedContainerSliceCount: nil)
    }

    /// Extracts and unions `ParsedBinaryDetails` across one or more Mach-O architecture slices.
    public func parseMachO(
        files: [MachOFile],
        rawData: Data? = nil,
        expectedContainerSliceCount: Int? = nil
    ) -> ParsedBinaryDetails {
        let targetFiles = MachOParser.selectAuditSlices(from: files)
        guard let primary = targetFiles.first else {
            return ParsedBinaryDetails(cryptid: 0, linkedDylibs: [], symbols: [], textStrings: [], isFairPlayEncrypted: false)
        }

        let corruptedSliceCount: Int
        if let expected = expectedContainerSliceCount, expected > files.count {
            corruptedSliceCount = expected - files.count
        } else {
            corruptedSliceCount = 0
        }

        let allEncrypted = targetFiles.allSatisfy { $0.isFairPlayEncrypted }
        let cryptid: UInt32 = allEncrypted ? primary.cryptid : 0
        let isFairPlayEncrypted = allEncrypted

        var linkedDylibs: [String] = []
        var dylibSet: Set<String> = []
        var symbols: [String] = []
        var symbolSet: Set<String> = []
        var directSyscallSites: [DirectSyscallSite] = []
        var directSyscallCount = 0
        let maxSyscallSamples = 16

        for f in targetFiles {
            for dylib in f.linkedDylibPaths where dylibSet.insert(dylib).inserted {
                linkedDylibs.append(dylib)
            }
            for sym in f.symbols where symbolSet.insert(sym).inserted {
                symbols.append(sym)
            }
            for sel in f.objcMethodNames where symbolSet.insert(sel).inserted {
                symbols.append(sel)
            }
            let remainingSampleCapacity = max(0, maxSyscallSamples - directSyscallSites.count)
            let syscallScan = f.scanDirectSyscalls(maxSampleSites: remainingSampleCapacity)
            directSyscallCount += syscallScan.totalCount
            if remainingSampleCapacity > 0 && !syscallScan.sampleSites.isEmpty {
                directSyscallSites.append(contentsOf: syscallScan.sampleSites.prefix(remainingSampleCapacity))
            }
        }

        // Build unencrypted byte buffers per slice (redacting genuine FairPlay encryptedRange bytes to NUL so partial
        // LC_ENCRYPTION_INFO_64 headers cannot hide unencrypted __cstring/__TEXT payloads while ciphertext never false-positives).
        var inspectableBuffers: [Data] = []
        var sawPartialUnencryptedContent = false
        for f in targetFiles {
            if !f.isFairPlayEncrypted || f.hasForgedPlaintextFairPlayRange {
                inspectableBuffers.append(f.sliceData)
                sawPartialUnencryptedContent = true
            } else if let er = f.encryptionInfo?.encryptedRange {
                let headerSize = f.is64Bit ? MemoryLayout<mach_header_64>.size : MemoryLayout<mach_header>.size
                let postHeaderStart = min(f.sliceData.count, headerSize + Int(f.sizeofcmds))
                let hasExposedSectionOrText = f.segments.contains { seg in
                    guard seg.name == "__TEXT" || (seg.initialProtection & 0x04) != 0 else { return false }
                    for sect in seg.sections where sect.size > 0 {
                        if let sOff = Int(exactly: sect.offset), let sSz = Int(exactly: sect.size),
                           sOff >= 0, sOff + sSz <= f.sliceData.count {
                            if sOff < er.lowerBound || (sOff + sSz) > er.upperBound {
                                return true
                            }
                        }
                    }
                    if let segRange = seg.fileRange {
                        let bodyStart = max(segRange.lowerBound, postHeaderStart)
                        let bodyEnd = min(segRange.upperBound, f.sliceData.count)
                        if bodyEnd > bodyStart && (bodyStart < er.lowerBound || bodyEnd > er.upperBound) {
                            return true
                        }
                    }
                    return false
                }
                if hasExposedSectionOrText {
                    var masked = f.sliceData
                    let clampLo = max(0, min(er.lowerBound, masked.count))
                    let clampHi = max(clampLo, min(er.upperBound, masked.count))
                    if clampHi > clampLo {
                        masked.resetBytes(in: clampLo..<clampHi)
                    }
                    inspectableBuffers.append(masked)
                    sawPartialUnencryptedContent = true
                }
            } else {
                // `cryptid != 0` with `cryptsize == 0` (`encryptedRange == nil`): zero encrypted bytes, so full slice is plaintext.
                inspectableBuffers.append(f.sliceData)
                sawPartialUnencryptedContent = true
            }
        }
        
        var textStrings: [String] = []
        if !inspectableBuffers.isEmpty {
            var candidateStrings: [String] = [
                "com.apple.containermanagerd.system",
                "com.apple.containermanagerd",
                "/Containers/Data/",
                "/Containers/Shared/",
                "/var/mobile/Containers/",
                "/private/var/mobile/Containers/",
                ".com.apple.mobile_container_manager.metadata.plist",
                ".csstore",
                "com.apple.LaunchServices-",
                SignatureCatalog.targetDylibName
            ]
            for extra in SignatureCatalog.standaloneExploitCandidateStrings where !candidateStrings.contains(extra) {
                candidateStrings.append(extra)
            }
            let caseInsensitiveFwKeys = Set(SignatureCatalog.standaloneExploitDylibRules.keys).union([SignatureCatalog.targetDylibName])
            let standaloneSymKeys = Set(SignatureCatalog.standaloneExploitSymbolRules.keys)
            let exactTokenDaemonKeys: Set<String> = [
                IOCTokenArmor.tBackupDaemon,
                IOCTokenArmor.tMobileBackupDaemon,
                IOCTokenArmor.tTCCDaemon,
                IOCTokenArmor.tTCCDaemonSys
            ]
            for extra in SignatureCatalog.standaloneExploitDylibRules.keys.sorted() where !candidateStrings.contains(extra) {
                candidateStrings.append(extra)
            }
            for extra in standaloneSymKeys.sorted() where !candidateStrings.contains(extra) {
                candidateStrings.append(extra)
            }
            for extra in SignatureCatalog.privateContainerSymbols.keys.sorted() where !candidateStrings.contains(extra) {
                candidateStrings.append(extra)
            }
            let pathEnumKeys = Set(SignatureCatalog.pathEnumerationSymbols.keys)
            for extra in pathEnumKeys.sorted() where !candidateStrings.contains(extra) {
                candidateStrings.append(extra)
            }
            
            let checkRawToo = (!isFairPlayEncrypted && files.count == 1 && rawData != nil && rawData!.count != primary.sliceData.count)

            for target in candidateStrings {
                let needle = Data(target.utf8)
                if pathEnumKeys.contains(target) || standaloneSymKeys.contains(target) {
                    let inSliceExact = inspectableBuffers.contains { Self.containsExactCStringSymbol(in: $0, symbolUTF8: needle) }
                    let inRawExact = checkRawToo && rawData != nil && Self.containsExactCStringSymbol(in: rawData!, symbolUTF8: needle)
                    if inSliceExact || inRawExact || symbolSet.contains(target) {
                        textStrings.append(target)
                    }
                } else if exactTokenDaemonKeys.contains(target) {
                    let inSliceToken = inspectableBuffers.contains { Self.containsDaemonServiceTokenCString(in: $0, serviceName: target) }
                    let inRawToken = checkRawToo && rawData != nil && Self.containsDaemonServiceTokenCString(in: rawData!, serviceName: target)
                    if inSliceToken || inRawToken || symbolSet.contains(target) {
                        textStrings.append(target)
                    }
                } else if caseInsensitiveFwKeys.contains(target) && target != SignatureCatalog.targetDylibName {
                    let inSliceFw = inspectableBuffers.contains { Self.containsStandaloneFrameworkPathCString(in: $0, frameworkPattern: target) }
                    let inRawFw = checkRawToo && rawData != nil && Self.containsStandaloneFrameworkPathCString(in: rawData!, frameworkPattern: target)
                    if inSliceFw || inRawFw || symbolSet.contains(target) {
                        textStrings.append(target)
                    }
                } else {
                    var inSlice = inspectableBuffers.contains { $0.range(of: needle) != nil }
                    if !inSlice && caseInsensitiveFwKeys.contains(target) {
                        let lowerNeedle = Array(target.lowercased().utf8)
                        inSlice = inspectableBuffers.contains { Self.containsASCIIBytesCaseInsensitive(lowerNeedle, in: $0) }
                    }
                    if inSlice ||
                       (checkRawToo && rawData?.range(of: needle) != nil) ||
                       symbolSet.contains(target) {
                        textStrings.append(target)
                    }
                }
            }

            // Surface dynamically loaded framework paths (`dlopen` / `CFBundleLoadExecutable` / `NSBundle`) and
            // Objective-C runtime class/selector resolution (`NSClassFromString`, `objc_getClass`, `dlsym` `OBJC_CLASS_$_*`, `NSSelectorFromString`, `sel_registerName`)
            // so `ExpandedThreatCatalog` evaluators cannot be bypassed by avoiding static `LC_LOAD_DYLIB` / `LC_SYMTAB` imports.
            let hasBundleLoadSelector = symbols.contains { sym in
                sym == "load" || sym == "loadAndReturnError:" || sym == "classNamed:" || sym == "principalClass"
            }
            let hasDynamicLibraryLoader = symbols.contains { sym in
                let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
                return clean == "dlopen"
                    || clean == "CFBundleLoadExecutable"
                    || clean == "CFBundleLoadExecutableAndReturnError"
                    || sym == "bundleWithPath:" || sym == "bundleWithURL:"
                    || sym.contains("bundleWithPath:") || sym.contains("bundleWithURL:")
                    || (hasBundleLoadSelector && (sym == "initWithPath:" || sym == "initWithURL:" || sym.contains("initWithPath:") || sym.contains("initWithURL:")))
            }
            if hasDynamicLibraryLoader {
                let dynamicFrameworks = [
                    IOCTokenArmor.tPhotoLibFw,
                    IOCTokenArmor.tAssetsLibFw,
                    IOCTokenArmor.tAccSetupFw,
                    IOCTokenArmor.tMobileBackupFw,
                    IOCTokenArmor.tTCCPrivFw
                ]
                for fw in dynamicFrameworks {
                    let matchedInSlice = inspectableBuffers.contains { Self.containsStandaloneFrameworkPathCString(in: $0, frameworkPattern: fw) }
                    let matchedInRaw = checkRawToo && rawData != nil && Self.containsStandaloneFrameworkPathCString(in: rawData!, frameworkPattern: fw)
                    if (matchedInSlice || matchedInRaw), dylibSet.insert(fw).inserted {
                        linkedDylibs.append(fw)
                    }
                }
            }

            let hasObjCClassResolver = symbols.contains { sym in
                let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
                return clean == "NSClassFromString"
                    || clean == "objc_getClass"
                    || clean == "objc_lookUpClass"
                    || clean == "objc_getRequiredClass"
                    || clean == "objc_getMetaClass"
                    || sym == "classNamed:" || sym.contains("classNamed:")
            }
            let hasDynamicSymbolResolver = symbols.contains { sym in
                let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
                return clean == "dlsym"
                    || sym.contains("dlsym")
                    || clean == "CFBundleGetFunctionPointerForName"
                    || clean == "CFBundleGetFunctionPointersForNames"
                    || clean == "CFBundleGetDataPointerForName"
            }
            if hasObjCClassResolver || hasDynamicSymbolResolver {
                let dynamicClasses = [
                    IOCTokenArmor.tPLPhotoLib,
                    IOCTokenArmor.tASAccSess,
                    IOCTokenArmor.tUIPasteboard,
                    IOCTokenArmor.tMBManager
                ]
                for cls in dynamicClasses {
                    let needle = Data(cls.utf8)
                    let allowPlainClassName = hasObjCClassResolver
                    let matchedInSlice = inspectableBuffers.contains {
                        Self.containsExactCStringSymbol(in: $0, symbolUTF8: needle, allowPlainSymbol: allowPlainClassName, allowObjCClassABIPrefix: true)
                    }
                    let matchedInRaw = checkRawToo && rawData != nil && Self.containsExactCStringSymbol(
                        in: rawData!,
                        symbolUTF8: needle,
                        allowPlainSymbol: allowPlainClassName,
                        allowObjCClassABIPrefix: true
                    )
                    if (matchedInSlice || matchedInRaw), symbolSet.insert(cls).inserted {
                        symbols.append(cls)
                    }
                }
            }

            let hasObjCSelectorResolver = symbols.contains { sym in
                let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
                return clean == "NSSelectorFromString"
                    || clean == "sel_registerName"
                    || clean == "sel_getUid"
            }
            if hasObjCSelectorResolver {
                let dynamicSelectors = [
                    IOCTokenArmor.tSysPhotoLib,
                    IOCTokenArmor.tGenPasteboard
                ]
                for sel in dynamicSelectors {
                    let needle = Data(sel.utf8)
                    let matchedInSlice = inspectableBuffers.contains { Self.containsExactCStringSymbol(in: $0, symbolUTF8: needle) }
                    let matchedInRaw = checkRawToo && rawData != nil && Self.containsExactCStringSymbol(in: rawData!, symbolUTF8: needle)
                    if (matchedInSlice || matchedInRaw), symbolSet.insert(sel).inserted {
                        symbols.append(sel)
                    }
                }
            }
        }
        
        return ParsedBinaryDetails(
            cryptid: cryptid,
            linkedDylibs: linkedDylibs,
            symbols: symbols,
            textStrings: textStrings,
            isFairPlayEncrypted: isFairPlayEncrypted,
            directSyscallSites: directSyscallSites,
            directSyscallCount: directSyscallCount,
            corruptedSliceCount: corruptedSliceCount,
            hasUnencryptedSegments: sawPartialUnencryptedContent
        )
    }
    
    /// Executes Layer 2 scan against binary details and context.
    public func scan(
        details: ParsedBinaryDetails,
        context: ScanContext
    ) -> ScanFinding {
        let hasAppGroups = !context.appGroups.isEmpty

        // Pre-gating checks for App-Group-independent primitives:
        // - APFS inode enumeration (`bad_query` / CM-05 `fsgetpath`, `container_object_get_path`)
        // - Inline ARM64 `svc #0x80` direct syscalls
        // - Corrupted / unparseable Universal FAT sibling slices
        // - Standalone 2026 exploit dylibs, symbols, and strings (audiomxd, BookRestore, MobileGestalt)
        let standalonePathEnumMatches: [SignatureCatalog.Rule] = details.symbols.compactMap { sym in
            let cleanSym = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            return SignatureCatalog.pathEnumerationSymbols[cleanSym] ?? SignatureCatalog.pathEnumerationSymbols[sym]
        }
        let hasDirectSyscalls = details.directSyscallCount > 0
        let hasCorruptedSlices = details.corruptedSliceCount > 0
        let hasDlopenImport = details.symbols.contains { sym in
            let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            return clean == "dlopen" || sym.contains("dlopen")
        }
        let hasDlsymImport = details.symbols.contains { sym in
            let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            return clean == "dlsym" || sym.contains("dlsym")
        }
        let hasObjCBundleInit = details.symbols.contains { sym in
            sym == "bundleWithPath:" || sym == "bundleWithURL:" || sym == "initWithPath:" || sym == "initWithURL:"
                || sym.contains("bundleWithPath:") || sym.contains("bundleWithURL:")
        }
        let hasObjCBundleLoad = details.symbols.contains { sym in
            sym == "load" || sym == "loadAndReturnError:" || sym == "classNamed:" || sym == "principalClass"
        }
        let hasLibraryLoaderImport = hasDlopenImport || (hasObjCBundleInit && hasObjCBundleLoad) || details.symbols.contains { sym in
            let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            return clean == "CFBundleLoadExecutable" || clean == "CFBundleLoadExecutableAndReturnError"
        }
        let hasSymbolResolverImport = hasDlsymImport || details.symbols.contains { sym in
            let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            return clean == "CFBundleGetFunctionPointerForName"
                || clean == "CFBundleGetFunctionPointersForNames"
                || clean == "CFBundleGetDataPointerForName"
        }

        let hasInspectableCodeOrStrings = !details.isFairPlayEncrypted || details.hasUnencryptedSegments || !details.textStrings.isEmpty || context.installChannel != .appStore || context.disqualifyAppStoreExemption

        var standaloneDylibMatches: [(rule: SignatureCatalog.Rule, dylib: String)] = []
        let sortedDylibRules = SignatureCatalog.standaloneExploitDylibRules.sorted { $0.key < $1.key }
        if !details.isFairPlayEncrypted || details.hasUnencryptedSegments || context.installChannel != .appStore || context.disqualifyAppStoreExemption {
            for dylib in details.linkedDylibs {
                for (pattern, rule) in sortedDylibRules {
                    if Self.matchesStandaloneFrameworkPath(dylib, frameworkPattern: pattern) {
                        standaloneDylibMatches.append((rule: rule, dylib: dylib))
                    }
                }
            }
        }

        var standaloneSymbolMatches: [(rule: SignatureCatalog.Rule, symbol: String)] = []
        var standaloneStringMatches: [(rule: SignatureCatalog.Rule, pattern: String)] = []
        var standaloneCStringMatches: [(rule: SignatureCatalog.Rule, pattern: String)] = []
        var dynamicPathEnumMatches: [String] = []
        if hasInspectableCodeOrStrings {
            for sym in details.symbols {
                let cleanSym = Self.stripSymbolAndObjCClassPrefix(sym)
                if let rule = SignatureCatalog.standaloneExploitSymbolRules[cleanSym] ?? SignatureCatalog.standaloneExploitSymbolRules[sym] {
                    if !standaloneSymbolMatches.contains(where: { $0.rule.pattern == rule.pattern }) {
                        standaloneSymbolMatches.append((rule: rule, symbol: sym))
                    }
                }
            }

            let sortedStringRules = SignatureCatalog.standaloneExploitStringRules.sorted { $0.key < $1.key }
            for str in details.textStrings {
                for (pattern, rule) in sortedStringRules {
                    let matched: Bool
                    if str == pattern {
                        matched = true
                    } else if pattern == IOCTokenArmor.tTCCDaemon && str == IOCTokenArmor.tTCCDaemonSys {
                        matched = false
                    } else {
                        matched = str.contains(pattern)
                    }
                    if matched && !standaloneStringMatches.contains(where: { $0.rule.pattern == rule.pattern }) {
                        standaloneStringMatches.append((rule: rule, pattern: pattern))
                    }
                }
            }

            // Detect private frameworks resolved via dlopen/CFBundleLoadExecutable/NSBundle C-strings,
            // and private symbols resolved via dlsym(RTLD_DEFAULT, name) / CFBundleGetFunctionPointerForName C-strings.
            if hasLibraryLoaderImport {
                for str in details.textStrings {
                    for (pattern, rule) in sortedDylibRules {
                        if (str.caseInsensitiveCompare(pattern) == .orderedSame || Self.matchesStandaloneFrameworkPath(str, frameworkPattern: pattern)),
                           !standaloneDylibMatches.contains(where: { $0.rule.pattern == rule.pattern }),
                           !standaloneCStringMatches.contains(where: { $0.rule.pattern == rule.pattern }) {
                            standaloneCStringMatches.append((rule: rule, pattern: pattern))
                        }
                    }
                }
            }
            if hasSymbolResolverImport {
                let sortedSymbolRules = SignatureCatalog.standaloneExploitSymbolRules.sorted { $0.key < $1.key }
                let sortedPathEnumRules = SignatureCatalog.pathEnumerationSymbols.sorted { $0.key < $1.key }
                for str in details.textStrings {
                    let cleanStr = Self.stripSymbolAndObjCClassPrefix(str)
                    for (symKey, rule) in sortedSymbolRules {
                        if (str == symKey || cleanStr == symKey),
                           !standaloneSymbolMatches.contains(where: { $0.rule.pattern == rule.pattern }),
                           !standaloneCStringMatches.contains(where: { $0.rule.pattern == rule.pattern }) {
                            standaloneCStringMatches.append((rule: rule, pattern: symKey))
                        }
                    }
                    for (symKey, rule) in sortedPathEnumRules {
                        if (str == symKey || cleanStr == symKey), !dynamicPathEnumMatches.contains(rule.pattern) {
                            dynamicPathEnumMatches.append(rule.pattern)
                        }
                    }
                }
            }
        }

        let hasStandaloneExploits = !standalonePathEnumMatches.isEmpty
            || !dynamicPathEnumMatches.isEmpty
            || hasDirectSyscalls
            || hasCorruptedSlices
            || !standaloneDylibMatches.isEmpty
            || !standaloneSymbolMatches.isEmpty
            || !standaloneStringMatches.isEmpty
            || !standaloneCStringMatches.isEmpty
        
        // 1. Layer 1 Gating Check (only fast-paths when both App Groups AND all App-Group-independent exploits are absent)
        let gating = EntitlementGating.evaluate(hasAppGroups: hasAppGroups, appGroups: context.appGroups)
        if gating.isGatedOut && !hasStandaloneExploits {
            let emptyEvidence = AuditEvidence(
                matchedSymbols: [],
                linkedDylibs: details.linkedDylibs,
                hasAppGroups: false,
                appGroups: [],
                installChannel: context.installChannel,
                cryptid: details.cryptid,
                isFairPlayEncrypted: details.isFairPlayEncrypted,
                escapingSymlinks: [],
                dynamicLoadingPresent: false,
                pathEnumerationPresent: false,
                remediationGuidance: gating.reason
            )
            return ScanFinding(
                bundleId: context.bundleId ?? "unknown",
                displayName: context.displayName,
                version: context.version,
                teamId: context.teamId,
                executablePath: context.executablePath,
                bundlePath: context.bundlePath,
                installChannel: context.installChannel,
                riskTier: .safe,
                isWhitelisted: false,
                whitelistedToolName: nil,
                indicators: [],
                evidence: emptyEvidence,
                scanTimestamp: Date()
            )
        }
        
        var indicators: [ThreatIndicator] = []
        var seenIndicatorKeys: Set<String> = []
        func appendUniqueIndicator(_ indicator: ThreatIndicator) {
            let key = "\(indicator.signature)\u{0}\(indicator.location)"
            if seenIndicatorKeys.insert(key).inserted {
                indicators.append(indicator)
            }
        }
        var matchedSymbols: [String] = []
        var pathEnumerationDetected = false
        var dynamicLoadingDetected = false
        var symlinkDetected = false

        // 1b. App-Group-Independent Direct Syscalls (`svc #0x80`), Corrupted Slices & Standalone 2026 Exploit Indicators
        if hasCorruptedSlices {
            appendUniqueIndicator(ThreatIndicator(
                signature: "CorruptMachO:UnparseableSlice",
                description: WQLocale.pick(
                    en: "Universal FAT binary contains \(details.corruptedSliceCount) corrupted or header-mismatched architecture slice(s) concealing uninspected bytes",
                    zh: "Universal FAT 二进制包含 \(details.corruptedSliceCount) 个损坏或架构头伪造的切片，可能隐藏未受检载荷"
                ),
                category: "Binary Integrity Anomaly",
                location: "FAT Header (\(details.corruptedSliceCount)x unparseable slice)",
                severity: .highRisk
            ))
            matchedSymbols.append("CorruptMachO:UnparseableSlice")
        }

        for dynPathSym in dynamicPathEnumMatches {
            if !matchedSymbols.contains(dynPathSym) {
                matchedSymbols.append(dynPathSym)
            }
            pathEnumerationDetected = true
        }

        if hasDirectSyscalls {
            let syscallLocation: String
            if let site = details.directSyscallSites.first {
                syscallLocation = "\(site.segmentName),\(site.sectionName) @ \(String(format: "0x%llx", site.virtualAddress)) (\(details.directSyscallCount)x svc #0x80)"
            } else {
                syscallLocation = "__TEXT,__text (\(details.directSyscallCount)x svc #0x80)"
            }
            appendUniqueIndicator(SignatureCatalog.directSyscallRule.toIndicator(at: syscallLocation))
            matchedSymbols.append(SignatureCatalog.directSyscallRule.pattern)
        }

        for match in standaloneDylibMatches {
            appendUniqueIndicator(match.rule.toIndicator(at: "LC_LOAD_DYLIB: \(match.dylib)"))
            matchedSymbols.append(match.rule.pattern)
        }

        for match in standaloneSymbolMatches {
            appendUniqueIndicator(match.rule.toIndicator(at: "LC_SYMTAB: \(match.symbol)"))
            matchedSymbols.append(match.rule.pattern)
        }

        for match in standaloneStringMatches {
            appendUniqueIndicator(match.rule.toIndicator(at: "__TEXT: \(match.pattern)"))
            matchedSymbols.append(match.rule.pattern)
        }

        for match in standaloneCStringMatches {
            appendUniqueIndicator(match.rule.toIndicator(at: "__TEXT,__cstring: \(match.pattern)"))
            matchedSymbols.append(match.rule.pattern)
        }
        
        // 2. Scan Linked Dylibs (requires App Group precondition)
        if !gating.isGatedOut {
            for dylib in details.linkedDylibs {
                let lowerDylib = dylib.lowercased()
                for (pattern, rule) in SignatureCatalog.dylibRules {
                    let lowerPat = pattern.lowercased()
                    if lowerDylib.contains(lowerPat) || lowerDylib.hasSuffix(lowerPat) {
                        appendUniqueIndicator(rule.toIndicator(at: "LC_LOAD_DYLIB: \(dylib)"))
                        matchedSymbols.append(pattern)
                    }
                }
            }
        }
        
        // 3. Scan Symbol Table
        for sym in details.symbols {
            let cleanSym = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            
            // Check Private containermanager APIs (requires App Group precondition)
            if !gating.isGatedOut,
               let rule = SignatureCatalog.privateContainerSymbols[cleanSym] ?? SignatureCatalog.privateContainerSymbols[sym] {
                appendUniqueIndicator(rule.toIndicator(at: "LC_SYMTAB: \(sym)"))
                matchedSymbols.append(rule.pattern)
            }
            
            // Check Path Enumeration Symbols (fsgetpath / container_object_get_path - independent of App Groups)
            if let rule = SignatureCatalog.pathEnumerationSymbols[cleanSym] ?? SignatureCatalog.pathEnumerationSymbols[sym] {
                matchedSymbols.append(rule.pattern)
                pathEnumerationDetected = true
            }
            
            // Check Dynamic Loading (dlopen/dlsym)
            if !gating.isGatedOut,
               SignatureCatalog.dynamicLoadingSymbols.contains(cleanSym) || SignatureCatalog.dynamicLoadingSymbols.contains(sym) {
                matchedSymbols.append(cleanSym)
            }
            
            // Check Symlink APIs
            if !gating.isGatedOut,
               SignatureCatalog.symlinkPrimitives.contains(cleanSym) || SignatureCatalog.symlinkPrimitives.contains(sym) {
                symlinkDetected = true
                matchedSymbols.append(cleanSym)
            }
        }
        
        if !gating.isGatedOut {
            let hasDlopen = matchedSymbols.contains("dlopen") || details.symbols.contains { $0.contains("dlopen") }
            let hasDlsym = matchedSymbols.contains("dlsym") || details.symbols.contains { $0.contains("dlsym") }
            if hasDlopen && hasDlsym {
                dynamicLoadingDetected = true
            }
            
            // 4. Scan String Signatures (Direct XPC, MCM Metadata)
            for str in details.textStrings {
                // Direct XPC
                for (pattern, rule) in SignatureCatalog.directXPCRules {
                    if str.contains(pattern) {
                        appendUniqueIndicator(rule.toIndicator(at: "__TEXT: \(pattern)"))
                        matchedSymbols.append(pattern)
                    }
                }
                
                // Container metadata files
                for (pattern, rule) in SignatureCatalog.metadataFileRules {
                    if str.contains(pattern) {
                        appendUniqueIndicator(rule.toIndicator(at: "__TEXT: \(pattern)"))
                        matchedSymbols.append(pattern)
                    }
                }
            }

            // Dynamic C-string resolution of containermanager dylib / symbols via dlopen/CFBundleLoadExecutable/NSBundle or dlsym(RTLD_DEFAULT, ...)
            if hasInspectableCodeOrStrings && (hasLibraryLoaderImport || hasSymbolResolverImport) {
                let sortedContainerDylibRules = SignatureCatalog.dylibRules.sorted { $0.key < $1.key }
                let sortedContainerSymRules = SignatureCatalog.privateContainerSymbols.sorted { $0.key < $1.key }
                for str in details.textStrings {
                    if hasLibraryLoaderImport {
                        let lowerStr = str.lowercased()
                        for (pattern, rule) in sortedContainerDylibRules {
                            if lowerStr.contains(pattern.lowercased()) && !matchedSymbols.contains(pattern) {
                                appendUniqueIndicator(rule.toIndicator(at: "__TEXT,__cstring: \(pattern)"))
                                matchedSymbols.append(pattern)
                            }
                        }
                    }
                    if hasSymbolResolverImport {
                        for (symKey, rule) in sortedContainerSymRules {
                            if str.contains(symKey) && !matchedSymbols.contains(rule.pattern) {
                                appendUniqueIndicator(rule.toIndicator(at: "__TEXT,__cstring: \(symKey)"))
                                matchedSymbols.append(rule.pattern)
                            }
                        }
                    }
                }
            }
        }
        
        // Check Path Leak Combination: fsgetpath / container_object_get_path + /Containers/Data/ or /Containers/Shared/
        let hasContainerPathStr = details.textStrings.contains { str in
            SignatureCatalog.containerPathSubstrings.contains { str.contains($0) }
        }
        if pathEnumerationDetected {
            let fsgetpathSym = IOCTokenArmor.tFsgetpath
            let containerObjPathSym = IOCTokenArmor.tContainerObjGetPath
            let hasFsgetpath = matchedSymbols.contains(fsgetpathSym)
            let hasContainerObjGetPath = matchedSymbols.contains(containerObjPathSym)
            let primarySym = hasFsgetpath ? fsgetpathSym : containerObjPathSym
            if hasContainerPathStr {
                let targetSub = details.textStrings.first { s in SignatureCatalog.containerPathSubstrings.contains { s.contains($0) } } ?? "/Containers/Data/"
                let sig = "\(primarySym):\(targetSub)"
                appendUniqueIndicator(ThreatIndicator(
                    signature: sig,
                    description: WQLocale.pick(
                        en: "Path leak brute-force targeting application containers (\(primarySym) combined with container prefix)",
                        zh: "针对应用容器的路径枚举暴力探测（\(primarySym) 配合容器路径前缀）"
                    ),
                    category: "Sandbox Enumeration",
                    location: "Mach-O (Symbol + String)",
                    severity: .highRisk
                ))
            } else {
                if hasFsgetpath {
                    appendUniqueIndicator(ThreatIndicator(
                        signature: fsgetpathSym,
                        description: WQLocale.pick(
                            en: "APFS file system inode brute-force primitive",
                            zh: "底层 APFS 文件系统 inode 路径枚举遍历原语 (\(fsgetpathSym))"
                        ),
                        category: "Sandbox Enumeration",
                        location: "LC_SYMTAB",
                        severity: .highRisk
                    ))
                }
                if hasContainerObjGetPath, let objRule = SignatureCatalog.pathEnumerationSymbols[containerObjPathSym] {
                    appendUniqueIndicator(objRule.toIndicator(at: "LC_SYMTAB"))
                }
            }
        }
        
        // 5. Evaluate Behavioral Tuple:
        // (cryptid == 0 || hasUnencryptedSegments || non-App-Store / unverified App Store sig) + application-groups + (dlopen && dlsym, or dlsym/CFBundle symbol resolver) + (symlink || sandbox_extension_consume || fsgetpath)
        let sbxConsumeSym = IOCTokenArmor.tSbxConsume
        let hasSandboxConsume = matchedSymbols.contains(sbxConsumeSym) || details.symbols.contains { $0.contains(sbxConsumeSym) }
        let canEvaluateBehavioralTuple = details.cryptid == 0
            || details.hasUnencryptedSegments
            || context.installChannel.isSideloadedOrEnterprise
            || context.disqualifyAppStoreExemption
        if canEvaluateBehavioralTuple && !gating.isGatedOut && (dynamicLoadingDetected || hasSymbolResolverImport) && (symlinkDetected || hasSandboxConsume || pathEnumerationDetected) {
            let alreadyHasExplicitExploit = indicators.contains { $0.severity == .highRisk && $0.category == "Private API Symbol" }
            if !alreadyHasExplicitExploit {
                appendUniqueIndicator(SignatureCatalog.behavioralTupleRule.toIndicator())
                matchedSymbols.append(SignatureCatalog.behavioralTupleRule.pattern)
            }
        }
        
        // 6. Evaluate Dynamic Loading Alone Heuristic:
        // App Groups + dlopen + dlsym without high risk exploit APIs -> Caution
        let hasHighRisk = indicators.contains { $0.severity == .highRisk }
        if !hasHighRisk && dynamicLoadingDetected && !gating.isGatedOut {
            appendUniqueIndicator(SignatureCatalog.dynamicLoadingCautionRule.toIndicator())
        }
        
        // 7. Determine Final Risk Tier and Whitelist Status
        var provisionalRisk: RiskTier = .safe
        if indicators.contains(where: { $0.severity == .highRisk }) {
            provisionalRisk = .highRisk
        } else if indicators.contains(where: { $0.severity == .caution }) {
            provisionalRisk = .caution
        }
        
        var isWhitelisted = false
        var whitelistedToolName: String? = nil
        var finalRisk = provisionalRisk
        
        if !hasCorruptedSlices && (provisionalRisk == .highRisk || provisionalRisk == .caution) {
            let whitelistResult = whitelistEngine.isWhitelisted(
                bundleId: context.bundleId ?? "",
                appGroups: context.appGroups,
                matchedSignatures: matchedSymbols,
                teamId: context.teamId
            )
            if whitelistResult.isWhitelisted {
                isWhitelisted = true
                whitelistedToolName = whitelistResult.toolName
                finalRisk = .knownTool
            }
        }
        
        var remediation = ""
        if finalRisk == .highRisk {
            remediation = WQLocale.pick(
                en: "Unauthorized high-risk exploit indicators detected (containermanagerd sandbox escape, inline svc #0x80 direct syscalls, or local privacy/system bypass primitives). Immediately uninstall or isolate this application.",
                zh: "检测到未经授权的高危利用特征（containermanagerd 跨沙盒逃逸、内联 svc #0x80 直接系统调用或本地隐私/系统绕过原语），建议立即卸载或隔离该应用。"
            )
        } else if finalRisk == .knownTool {
            remediation = WQLocale.pick(
                en: "Matched trusted whitelist rule (\(whitelistedToolName ?? "Known Tool")) signed by an authorized developer.",
                zh: "该应用匹配已知开源安全审计工具白名单（\(whitelistedToolName ?? "Known Tool")），由授权开发者签署。"
            )
        } else if finalRisk == .caution {
            remediation = WQLocale.pick(
                en: "The application declares App Group shared containers alongside dynamic symbol resolution capabilities. Review source before trusting.",
                zh: "应用声明了 App Group 共享容器权限并包含动态符号解析能力，建议持续关注。"
            )
        } else {
            if details.isFairPlayEncrypted && (context.installChannel == .appStore || context.installChannel == .testFlight) {
                remediation = WQLocale.pick(
                    en: "Official App Store / TestFlight package protected by FairPlay DRM. No escape indicators found across unencrypted segments; safe.",
                    zh: "App Store / TestFlight 官方发布应用，FairPlay DRM 加密。未在非加密段发现越权特征，状态安全。"
                )
            } else {
                remediation = WQLocale.pick(
                    en: "No cross-container sandbox escape indicators detected; safe.",
                    zh: "未发现任何跨容器越权特征，状态安全。"
                )
            }
        }
        
        let evidence = AuditEvidence(
            matchedSymbols: Array(Set(matchedSymbols)).sorted(),
            linkedDylibs: details.linkedDylibs,
            hasAppGroups: hasAppGroups,
            appGroups: context.appGroups,
            installChannel: context.installChannel,
            cryptid: details.cryptid,
            isFairPlayEncrypted: details.isFairPlayEncrypted,
            escapingSymlinks: [],
            dynamicLoadingPresent: dynamicLoadingDetected,
            pathEnumerationPresent: pathEnumerationDetected,
            remediationGuidance: remediation,
            isWhitelistEligible: !hasCorruptedSlices
        )
        
        return ScanFinding(
            bundleId: context.bundleId ?? "unknown",
            displayName: context.displayName,
            version: context.version,
            teamId: context.teamId,
            executablePath: context.executablePath,
            bundlePath: context.bundlePath,
            installChannel: context.installChannel,
            riskTier: finalRisk,
            isWhitelisted: isWhitelisted,
            whitelistedToolName: whitelistedToolName,
            indicators: indicators,
            evidence: evidence,
            scanTimestamp: Date()
        )
    }
    
    /// Complete scan from binary data (100% read-only).
    public func scan(binaryData: Data, context: ScanContext) throws -> ScanFinding {
        let details = try parseMachO(data: binaryData)
        return scan(details: details, context: context)
    }
    
    /// Complete scan from binary URL (100% read-only, `O_NOFOLLOW` regular-file guarded).
    public func scan(binaryURL: URL, context: ScanContext) throws -> ScanFinding {
        let data = try IPAPackageScanner.readBoundedRegularFileDirectNoFollow(at: binaryURL)
        return try scan(binaryData: data, context: context)
    }

    internal static func stripSymbolAndObjCClassPrefix(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        // Extract Objective-C class name from method/category symbols: `_?[-+][ClassName selector]` or `_?[-+][ClassName(Cat) selector]`
        let methodBody: Substring?
        if s.hasPrefix("-[") || s.hasPrefix("+[") {
            methodBody = s.dropFirst(2)
        } else if s.hasPrefix("_-[") || s.hasPrefix("_+[") {
            methodBody = s.dropFirst(3)
        } else {
            methodBody = nil
        }
        if let body = methodBody, body.hasSuffix("]") {
            if let delimIdx = body.firstIndex(where: { $0 == " " || $0 == "(" }) {
                let cls = String(body[..<delimIdx])
                if !cls.isEmpty {
                    return cls
                }
            }
        }
        for ivarPrefix in ["_OBJC_IVAR_$_", "OBJC_IVAR_$_"] where s.hasPrefix(ivarPrefix) {
            let rest = s.dropFirst(ivarPrefix.count)
            if let dotIdx = rest.firstIndex(of: ".") {
                let cls = String(rest[..<dotIdx])
                if !cls.isEmpty {
                    return cls
                }
            }
            return String(rest)
        }
        if s.hasPrefix("_OBJC_CLASS_$_") {
            return String(s.dropFirst("_OBJC_CLASS_$_".count))
        }
        if s.hasPrefix("OBJC_CLASS_$_") {
            return String(s.dropFirst("OBJC_CLASS_$_".count))
        }
        if s.hasPrefix("_OBJC_METACLASS_$_") {
            return String(s.dropFirst("_OBJC_METACLASS_$_".count))
        }
        if s.hasPrefix("OBJC_METACLASS_$_") {
            return String(s.dropFirst("OBJC_METACLASS_$_".count))
        }
        if s.hasPrefix("_") {
            s = String(s.dropFirst())
        }
        return s
    }

    /// Matches a linked dylib or framework path against `frameworkPattern` on normalized `/` path-component boundaries,
    /// exempting genuine bundle-local `@rpath/`, `@executable_path/`, and `@loader_path/` references while catching
    /// `//`, `/./`, `dir/..`, and `@rpath/../../System/Library/PrivateFrameworks/...` traversal evasions.
    internal static func matchesStandaloneFrameworkPath(_ candidate: String, frameworkPattern: String) -> Bool {
        let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        let lowerPat = frameworkPattern.lowercased()
        guard !lower.isEmpty, !lowerPat.isEmpty else { return false }

        let patComps = lowerPat.split(separator: "/", omittingEmptySubsequences: true)
            .map(String.init)
            .filter { $0 != "." }
        guard !patComps.isEmpty else { return false }

        let rawComps = lower.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard !rawComps.isEmpty else { return false }

        let loaderMacros: Set<String> = ["@rpath", "@executable_path", "@loader_path"]
        let leadingMacro: String? = loaderMacros.contains(rawComps[0]) ? rawComps[0] : nil
        let bodySlice = leadingMacro != nil ? Array(rawComps.dropFirst()) : rawComps

        var stack: [String] = []
        for comp in bodySlice {
            if comp.isEmpty || comp == "." {
                continue
            }
            if comp == ".." {
                if !stack.isEmpty {
                    stack.removeLast()
                }
            } else {
                stack.append(comp)
            }
        }
        guard stack.count >= patComps.count else { return false }

        // Contiguous component subsequence match (`patComps` inside `stack`)
        let maxStart = stack.count - patComps.count
        for startIdx in 0...maxStart {
            var allMatch = true
            for k in 0..<patComps.count where stack[startIdx + k] != patComps[k] {
                allMatch = false
                break
            }
            if allMatch {
                return true
            }
        }
        return false
    }

    private static func containsStandaloneFrameworkPathCString(in rawInput: Data, frameworkPattern: String) -> Bool {
        let lowerPat = frameworkPattern.lowercased()
        guard !lowerPat.isEmpty, rawInput.count >= lowerPat.utf8.count else { return false }
        let maxPathLen = Int(PATH_MAX)
        return rawInput.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            let n = raw.count
            var i = 0
            while i < n {
                while i < n && base[i] == 0 { i += 1 }
                if i >= n { break }
                let start = i
                var hasSpaceOrCtrl = false
                while i < n && base[i] != 0 {
                    let b = base[i]
                    if b <= 0x20 || b >= 0x7F {
                        hasSpaceOrCtrl = true
                    }
                    i += 1
                }
                let len = i - start
                if !hasSpaceOrCtrl && len >= lowerPat.utf8.count && len <= maxPathLen {
                    let s = String(decoding: UnsafeBufferPointer(start: base.advanced(by: start), count: len), as: UTF8.self)
                    if matchesStandaloneFrameworkPath(s, frameworkPattern: frameworkPattern) {
                        return true
                    }
                }
            }
            return false
        }
    }

    /// Checks whether `rawInput` contains `serviceName` as an ASCII Mach service / plist C-string token
    /// (avoiding English & CJK prose sentences, scanning all occurrences within a C-string, and distinguishing `com.apple.tccd` from `com.apple.tccd.system`).
    private static func containsDaemonServiceTokenCString(in rawInput: Data, serviceName: String) -> Bool {
        let needle = Array(serviceName.utf8)
        let m = needle.count
        guard m > 0, rawInput.count >= m else { return false }
        let isIdentifierByte: (UInt8) -> Bool = { b in
            (b >= 0x30 && b <= 0x39)
                || (b >= 0x41 && b <= 0x5A)
                || (b >= 0x61 && b <= 0x7A)
                || b == 0x2E || b == 0x2D || b == 0x5F
        }
        return rawInput.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            let n = raw.count
            var i = 0
            while i < n {
                while i < n && base[i] == 0 { i += 1 }
                if i >= n { break }
                let start = i
                while i < n && base[i] != 0 {
                    i += 1
                }
                let end = i
                let len = end - start
                if len >= m && len <= 260 {
                    var lo = start
                    var hi = end
                    while lo < hi && (base[lo] == 0x20 || base[lo] == 0x09) { lo += 1 }
                    while hi > lo && (base[hi - 1] == 0x20 || base[hi - 1] == 0x09) { hi -= 1 }
                    let tLen = hi - lo
                    if tLen >= m {
                        var isPurePrintableTokenASCII = true
                        for p in lo..<hi {
                            let b = base[p]
                            if b <= 0x20 || b >= 0x7F {
                                isPurePrintableTokenASCII = false
                                break
                            }
                        }
                        if isPurePrintableTokenASCII {
                            if tLen == m {
                                var exact = true
                                for k in 0..<m where base[lo + k] != needle[k] {
                                    exact = false
                                    break
                                }
                                if exact { return true }
                            } else {
                                let lastPos = hi - m
                                var pos = lo
                                while pos <= lastPos {
                                    var hit = true
                                    for k in 0..<m where base[pos + k] != needle[k] {
                                        hit = false
                                        break
                                    }
                                    if hit {
                                        let beforeOK = (pos == lo) || !isIdentifierByte(base[pos - 1])
                                        let hasPlistSuffix: Bool = {
                                            let after = pos + m
                                            guard after + 6 <= hi else { return false }
                                            let plistLower: [UInt8] = [0x2E, 0x70, 0x6C, 0x69, 0x73, 0x74] // ".plist"
                                            for pIdx in 0..<6 {
                                                var ch = base[after + pIdx]
                                                if ch >= 0x41 && ch <= 0x5A { ch &+= 0x20 }
                                                if ch != plistLower[pIdx] { return false }
                                            }
                                            return (after + 6 == hi) || !isIdentifierByte(base[after + 6])
                                        }()
                                        let afterOK = (pos + m == hi) || !isIdentifierByte(base[pos + m]) || hasPlistSuffix
                                        if beforeOK && afterOK {
                                            return true
                                        }
                                    }
                                    pos += 1
                                }
                            }
                        }
                    }
                }
            }
            return false
        }
    }

    /// Checks whether `data` contains a NUL-terminated filesystem/bundle path C-string (`<= 260` bytes, no spaces/newlines)
    /// referencing `frameworkName` case-insensitively (e.g. `/System/Library/PrivateFrameworks/PhotoLibraryServices.framework/PhotoLibraryServices`),
    /// avoiding false positives on human-readable prose sentences.
    private static func containsFrameworkPathCString(in rawInput: Data, frameworkName: String) -> Bool {
        let lowerFw = frameworkName.lowercased()
        guard !lowerFw.isEmpty, rawInput.count >= lowerFw.utf8.count else { return false }
        return rawInput.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            let n = raw.count
            var i = 0
            while i < n {
                while i < n && base[i] == 0 { i += 1 }
                if i >= n { break }
                let start = i
                var hasSpaceOrCtrl = false
                while i < n && base[i] != 0 {
                    let b = base[i]
                    if b <= 0x20 || b == 0x7F {
                        hasSpaceOrCtrl = true
                    }
                    i += 1
                }
                let len = i - start
                if !hasSpaceOrCtrl && len >= lowerFw.utf8.count && len <= 260 {
                    let s = String(decoding: UnsafeBufferPointer(start: base.advanced(by: start), count: len), as: UTF8.self)
                    if s.lowercased().contains(lowerFw) {
                        return true
                    }
                }
            }
            return false
        }
    }

    /// Zero-allocation case-insensitive ASCII byte-slice search (`needle` must already be lowercased ASCII bytes).
    private static func containsASCIIBytesCaseInsensitive(_ needle: [UInt8], in data: Data) -> Bool {
        let m = needle.count
        guard m > 0, data.count >= m else { return false }
        return data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            let limit = raw.count - m
            var i = 0
            while i <= limit {
                var matched = true
                var j = 0
                while j < m {
                    var b = base[i + j]
                    if b >= 0x41 && b <= 0x5A { b &+= 0x20 }
                    if b != needle[j] {
                        matched = false
                        break
                    }
                    j += 1
                }
                if matched { return true }
                i += 1
            }
            return false
        }
    }

    /// Checks whether `data` contains `symbolUTF8` as a NUL-terminated C-string (`(^|\0)_?<symbol>\0` or `(^|\0)_?OBJC_(META)?CLASS_$_<symbol>\0`),
    /// avoiding false positives on prose sentences mentioning a symbol name in parentheses or messages.
    private static func containsExactCStringSymbol(
        in rawInput: Data,
        symbolUTF8: Data,
        allowPlainSymbol: Bool = true,
        allowObjCClassABIPrefix: Bool = true
    ) -> Bool {
        guard !symbolUTF8.isEmpty, rawInput.count >= symbolUTF8.count else { return false }
        let data = rawInput.startIndex == 0 ? rawInput : Data(rawInput)
        let objcClassPfx: [UInt8] = Array("OBJC_CLASS_$_".utf8)
        let objcMetaPfx: [UInt8] = Array("OBJC_METACLASS_$_".utf8)

        func matchesOptionalUnderscoreBoundary(at p: Int) -> Bool {
            if p == 0 || data[p - 1] == 0x00 {
                return true
            }
            if data[p - 1] == 0x5F && (p - 1 == 0 || data[p - 2] == 0x00) {
                return true
            }
            return false
        }

        func hasExactPrefix(_ pfx: [UInt8], endingAt endPos: Int) -> Bool {
            guard endPos >= pfx.count else { return false }
            let startPos = endPos - pfx.count
            for k in 0..<pfx.count where data[startPos + k] != pfx[k] {
                return false
            }
            return matchesOptionalUnderscoreBoundary(at: startPos)
        }

        var searchStart = 0
        while searchStart <= data.count - symbolUTF8.count {
            guard let found = data.range(of: symbolUTF8, options: [], in: searchStart..<data.count) else {
                return false
            }
            let idx = found.lowerBound
            let endIdx = found.upperBound
            let validEnd = (endIdx == data.count) || (data[endIdx] == 0x00)
            if validEnd {
                if allowPlainSymbol && matchesOptionalUnderscoreBoundary(at: idx) {
                    return true
                }
                if allowObjCClassABIPrefix && (hasExactPrefix(objcClassPfx, endingAt: idx) || hasExactPrefix(objcMetaPfx, endingAt: idx)) {
                    return true
                }
            }
            searchStart = idx + 1
        }
        return false
    }
}
