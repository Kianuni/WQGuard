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
        var inspectableGoRanges: [[Range<Int>]] = []
        var sawPartialUnencryptedContent = false
        for f in targetFiles {
            if !f.isFairPlayEncrypted || f.hasForgedPlaintextFairPlayRange {
                inspectableBuffers.append(f.sliceData)
                inspectableGoRanges.append(Self.extractGoReadOnlySectionRanges(in: f))
                sawPartialUnencryptedContent = true
            } else if let er = f.encryptionInfo?.encryptedRange {
                let headerSize = f.is64Bit ? MemoryLayout<mach_header_64>.size : MemoryLayout<mach_header>.size
                let postHeaderStart = min(f.sliceData.count, headerSize + Int(f.sizeofcmds))
                let isSigDisqualified = f.codeSignatures.isEmpty
                    || f.allCodeSignatureData.isEmpty
                    || f.codeSignatures.contains { $0.datasize < 12 || UInt64($0.dataoff) + UInt64($0.datasize) > UInt64(f.sliceData.count) }
                    || f.allCodeSignatureData.contains { CSBlobParser.shared.inspectCodeSignatureTrust(from: $0, sliceData: f.sliceData) != .appleAppStoreVerified }
                let hasExposedExecOrText = f.segments.contains { seg in
                    guard seg.name == "__TEXT" || (seg.initialProtection & 0x04) != 0 else { return false }
                    for sect in seg.sections where sect.size > 0 {
                        if let sOff = Int(exactly: sect.offset), let sSz = Int(exactly: sect.size),
                           sOff >= 0, !sOff.addingReportingOverflow(sSz).overflow, sOff + sSz <= f.sliceData.count {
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
                let hasExposedDisqualifiedDataSections = isSigDisqualified && f.segments.contains { seg in
                    guard seg.name != "__TEXT" && seg.name != "__LINKEDIT" && seg.name != "__PAGEZERO" else { return false }
                    for sect in seg.sections where sect.size > 0 {
                        if let sOff = Int(exactly: sect.offset), let sSz = Int(exactly: sect.size),
                           sOff >= 0, !sOff.addingReportingOverflow(sSz).overflow, sOff + sSz <= f.sliceData.count {
                            if sOff < er.lowerBound || (sOff + sSz) > er.upperBound {
                                return true
                            }
                        }
                    }
                    return false
                }
                if hasExposedExecOrText || hasExposedDisqualifiedDataSections {
                    var masked = f.sliceData
                    let clampLo = max(0, min(er.lowerBound, masked.count))
                    let clampHi = max(clampLo, min(er.upperBound, masked.count))
                    if clampHi > clampLo {
                        masked.resetBytes(in: clampLo..<clampHi)
                    }
                    inspectableBuffers.append(masked)
                    inspectableGoRanges.append(Self.extractGoReadOnlySectionRanges(in: f))
                    sawPartialUnencryptedContent = true
                }
            } else {
                // `cryptid != 0` with `cryptsize == 0` (`encryptedRange == nil`): zero encrypted bytes, so full slice is plaintext.
                inspectableBuffers.append(f.sliceData)
                inspectableGoRanges.append(Self.extractGoReadOnlySectionRanges(in: f))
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
            let localMitmEndpointTokens: [String] = [
                IOCTokenArmor.tLmLocPath,
                IOCTokenArmor.tLmLocHostA,
                IOCTokenArmor.tLmLocHostB
            ]
            for extra in localMitmEndpointTokens where !candidateStrings.contains(extra) {
                candidateStrings.append(extra)
            }
            let structuredLocalMitmKeys: Set<String> = [
                IOCTokenArmor.tLmSubject,
                IOCTokenArmor.tLmTag,
                IOCTokenArmor.tLmArchive,
                IOCTokenArmor.tLmTbsErr,
                IOCTokenArmor.tLmBfCert,
                IOCTokenArmor.tLmBfOpt,
                IOCTokenArmor.tLmLocPath,
                IOCTokenArmor.tLmLocHostA,
                IOCTokenArmor.tLmLocHostB
            ]
            let caseInsensitiveFwKeys = Set(SignatureCatalog.standaloneExploitDylibRules.keys).union([SignatureCatalog.targetDylibName])
            let standaloneSymKeys = Set(SignatureCatalog.standaloneExploitSymbolRules.keys)
            let exactTokenDaemonKeys: Set<String> = [
                IOCTokenArmor.tBackupDaemon,
                IOCTokenArmor.tMobileBackupDaemon,
                IOCTokenArmor.tTCCDaemon,
                IOCTokenArmor.tTCCDaemonSys,
                IOCTokenArmor.tVoiceShortcutsXPC,
                IOCTokenArmor.tSiriActionsd,
                IOCTokenArmor.tPhotosFileProviderId,
                IOCTokenArmor.tLocalStorageProviderId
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

            let forgedFPProviderKeys: Set<String> = [
                IOCTokenArmor.tPhotosFileProviderId,
                IOCTokenArmor.tLocalStorageProviderId
            ]
            var matchedStandaloneSymbolPatterns = Set<String>()
            for sym in symbols {
                if let rule = Self.matchesStandaloneExploitSymbol(sym) {
                    matchedStandaloneSymbolPatterns.insert(rule.pattern)
                }
            }
            // Also inspect NUL-bounded Swift mangled `@objc protocol` / `@objc class` runtime names in `__TEXT,__objc_classname`
            // (`_TtP<ModLen><Mod>34VCVoiceShortcutManagerXPCInterface_\0`), which survive `STRIP_STYLE=all` Swift Release builds
            // even when `LC_SYMTAB` is stripped and no dynamic symbol resolver (`dlsym` / `NSProtocolFromString`) is imported.
            for entry in Self.cachedVoiceShortcutSwiftMangledTargets {
                let inSliceMangled = inspectableBuffers.contains {
                    Self.containsSwiftMangledStandaloneCString(
                        in: $0,
                        lenPrefixedUTF8: entry.lenPrefixedUTF8,
                        expectedRulePattern: entry.rule.pattern
                    )
                }
                let inRawMangled = checkRawToo && rawData != nil && Self.containsSwiftMangledStandaloneCString(
                    in: rawData!,
                    lenPrefixedUTF8: entry.lenPrefixedUTF8,
                    expectedRulePattern: entry.rule.pattern
                )
                if inSliceMangled || inRawMangled {
                    matchedStandaloneSymbolPatterns.insert(entry.rule.pattern)
                    if symbolSet.insert(entry.target).inserted {
                        symbols.append(entry.target)
                    }
                }
            }
            var textStringSet = Set<String>()
            func appendTextStringOnce(_ value: String) {
                if textStringSet.insert(value).inserted {
                    textStrings.append(value)
                }
            }
            for target in candidateStrings {
                let needle = Data(target.utf8)
                if pathEnumKeys.contains(target) || standaloneSymKeys.contains(target) {
                    let inSliceExact = inspectableBuffers.contains { Self.containsExactCStringSymbol(in: $0, symbolUTF8: needle) }
                    let inRawExact = checkRawToo && rawData != nil && Self.containsExactCStringSymbol(in: rawData!, symbolUTF8: needle)
                    let symMatched = symbolSet.contains(target)
                        || (SignatureCatalog.standaloneExploitSymbolRules[target].map { matchedStandaloneSymbolPatterns.contains($0.pattern) } ?? false)
                    if inSliceExact || inRawExact || symMatched {
                        appendTextStringOnce(target)
                    }
                } else if exactTokenDaemonKeys.contains(target) {
                    var inSliceToken = inspectableBuffers.contains { Self.containsDaemonServiceTokenCString(in: $0, serviceName: target) }
                    var inRawToken = checkRawToo && rawData != nil && Self.containsDaemonServiceTokenCString(in: rawData!, serviceName: target)
                    if !inSliceToken && !inRawToken && forgedFPProviderKeys.contains(target) {
                        inSliceToken = inspectableBuffers.contains { Self.containsForgedFileProviderBookmarkTarget(in: $0, providerId: target) }
                        inRawToken = checkRawToo && rawData != nil && Self.containsForgedFileProviderBookmarkTarget(in: rawData!, providerId: target)
                    }
                    if inSliceToken || inRawToken || symbolSet.contains(target) {
                        appendTextStringOnce(target)
                    }
                } else if structuredLocalMitmKeys.contains(target) {
                    var inSliceMitm = false
                    for bufIdx in 0..<inspectableBuffers.count {
                        let goRanges = bufIdx < inspectableGoRanges.count ? inspectableGoRanges[bufIdx] : []
                        if Self.containsStructuredLocalMitmToken(in: inspectableBuffers[bufIdx], goSectionRanges: goRanges, token: target) {
                            inSliceMitm = true
                            break
                        }
                    }
                    let rawGoRanges: [Range<Int>] = {
                        guard checkRawToo, let rData = rawData else { return [] }
                        let totalU64 = UInt64(rData.count)
                        let sliceLenU64 = UInt64(primary.sliceData.count)
                        guard let matchedSlice = primary.slicesInContainer.first(where: {
                            $0.cpuType == primary.cpuType
                                && $0.cpuSubtype == primary.cpuSubtype
                                && $0.size == sliceLenU64
                                && $0.size <= totalU64
                                && $0.offset <= totalU64 - $0.size
                        }), let shift = Int(exactly: matchedSlice.offset) else {
                            return []
                        }
                        return Self.extractGoReadOnlySectionRanges(in: primary).compactMap { r in
                            let (lo, loOv) = r.lowerBound.addingReportingOverflow(shift)
                            let (hi, hiOv) = r.upperBound.addingReportingOverflow(shift)
                            guard !loOv, !hiOv, lo >= 0, hi <= rData.count, lo < hi else { return nil }
                            return lo..<hi
                        }
                    }()
                    let inRawMitm = checkRawToo && rawData != nil && Self.containsStructuredLocalMitmToken(
                        in: rawData!,
                        goSectionRanges: rawGoRanges,
                        token: target
                    )
                    if inSliceMitm || inRawMitm || symbolSet.contains(target) {
                        appendTextStringOnce(target)
                    }
                } else if caseInsensitiveFwKeys.contains(target) && target != SignatureCatalog.targetDylibName {
                    let inSliceFw = inspectableBuffers.contains { Self.containsStandaloneFrameworkPathCString(in: $0, frameworkPattern: target) }
                    let inRawFw = checkRawToo && rawData != nil && Self.containsStandaloneFrameworkPathCString(in: rawData!, frameworkPattern: target)
                    if inSliceFw || inRawFw || symbolSet.contains(target) {
                        appendTextStringOnce(target)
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
                        appendTextStringOnce(target)
                    }
                }
            }

            // Record exact NUL-terminated C-string occurrences of dynamic runtime resolvers, tuple C-symbols,
            // Objective-C classes (distinguishing `OBJC_CLASS_$_` ABI symbols from plain class names), and selectors
            // into `textStrings` so multi-binary bundles splitting `dlsym` / `NSClassFromString` / `NSSelectorFromString`
            // from their C-string operands across separate Mach-Os are promoted accurately at bundle correlation time.
            for entry in Self.cachedDynamicCSymbolTokens {
                let inSlice = inspectableBuffers.contains { Self.containsExactCStringSymbol(in: $0, symbolUTF8: entry.utf8) }
                let inRaw = checkRawToo && rawData != nil && Self.containsExactCStringSymbol(in: rawData!, symbolUTF8: entry.utf8)
                if inSlice || inRaw {
                    appendTextStringOnce(entry.token)
                }
            }
            for entry in Self.cachedDynamicClassTokens {
                let abiInSlice = inspectableBuffers.contains {
                    Self.containsExactCStringSymbol(in: $0, symbolUTF8: entry.utf8, allowPlainSymbol: false, allowObjCClassABIPrefix: true)
                }
                let abiInRaw = checkRawToo && rawData != nil && Self.containsExactCStringSymbol(
                    in: rawData!,
                    symbolUTF8: entry.utf8,
                    allowPlainSymbol: false,
                    allowObjCClassABIPrefix: true
                )
                if abiInSlice || abiInRaw {
                    appendTextStringOnce("OBJC_CLASS_$_\(entry.token)")
                }
                let plainInSlice = inspectableBuffers.contains {
                    Self.containsExactCStringSymbol(in: $0, symbolUTF8: entry.utf8, allowPlainSymbol: true, allowObjCClassABIPrefix: false)
                }
                let plainInRaw = checkRawToo && rawData != nil && Self.containsExactCStringSymbol(
                    in: rawData!,
                    symbolUTF8: entry.utf8,
                    allowPlainSymbol: true,
                    allowObjCClassABIPrefix: false
                )
                if plainInSlice || plainInRaw {
                    appendTextStringOnce(entry.token)
                }
            }
            for entry in Self.cachedDynamicSelectorTokens {
                let inSlice = inspectableBuffers.contains {
                    Self.containsExactCStringSymbol(in: $0, symbolUTF8: entry.utf8, allowPlainSymbol: true, allowObjCClassABIPrefix: false)
                }
                let inRaw = checkRawToo && rawData != nil && Self.containsExactCStringSymbol(
                    in: rawData!,
                    symbolUTF8: entry.utf8,
                    allowPlainSymbol: true,
                    allowObjCClassABIPrefix: false
                )
                if inSlice || inRaw {
                    appendTextStringOnce(entry.token)
                }
            }

            // Surface dynamically loaded framework paths (`dlopen` / `CFBundleLoadExecutable` / `NSBundle`) and
            // Objective-C runtime class/selector resolution (`NSClassFromString`, `objc_getClass`, `dlsym` `OBJC_CLASS_$_*`, `NSSelectorFromString`, `sel_registerName`)
            // so `ExpandedThreatCatalog` evaluators cannot be bypassed by avoiding static `LC_LOAD_DYLIB` / `LC_SYMTAB` imports.
            // 0. Two-stage `dlsym` / `CFBundleGetFunctionPointerForName` promotion: promote dynamically looked-up
            // loader, ObjC runtime, and Seatbelt/bookmark C-symbols FIRST so chained `dlsym("objc_getClass")` /
            // `dlsym("sel_registerName")` / `dlsym("dlopen")` resolutions activate downstream framework/class/selector passes.
            let hasDynamicSymbolResolver = symbols.contains { sym in
                let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
                return clean == "dlsym"
                    || sym.contains("dlsym")
                    || clean == "CFBundleGetFunctionPointerForName"
                    || clean == "CFBundleGetFunctionPointersForNames"
                    || clean == "CFBundleGetDataPointerForName"
            }
            if hasDynamicSymbolResolver {
                for entry in Self.cachedDynamicCSymbolTokens where textStringSet.contains(entry.token) {
                    if symbolSet.insert(entry.token).inserted {
                        symbols.append(entry.token)
                    }
                }
            }

            let hasBundleLoadSelector = symbols.contains { sym in
                sym == "load" || sym == "loadAndReturnError:" || sym == "classNamed:" || sym == "principalClass"
            }
            let dlopenToken = IOCTokenArmor.tDlopenSym
            let cfLoadToken = IOCTokenArmor.tCFBundleLoadExec
            let cfLoadErrToken = IOCTokenArmor.tCFBundleLoadExecErr
            let hasDynamicLibraryLoader = symbols.contains { sym in
                let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
                return clean == dlopenToken
                    || clean == cfLoadToken
                    || clean == cfLoadErrToken
                    || sym == "bundleWithPath:" || sym == "bundleWithURL:"
                    || sym.contains("bundleWithPath:") || sym.contains("bundleWithURL:")
                    || (hasBundleLoadSelector && (sym == "initWithPath:" || sym == "initWithURL:" || sym.contains("initWithPath:") || sym.contains("initWithURL:")))
            }
            if hasDynamicLibraryLoader {
                let privFwPfx = String(IOCTokenArmor.tTCCPrivFw.prefix(18))
                let dynamicFrameworks = [
                    IOCTokenArmor.tPhotoLibFw,
                    IOCTokenArmor.tAssetsLibFw,
                    IOCTokenArmor.tAccSetupFw,
                    IOCTokenArmor.tNEFw,
                    "\(privFwPfx)\(IOCTokenArmor.tMobileBackupFw)",
                    IOCTokenArmor.tTCCPrivFw,
                    "\(privFwPfx)\(IOCTokenArmor.tVoiceShortcutsFw)"
                ]
                for fw in dynamicFrameworks {
                    let matchedInSlice = inspectableBuffers.contains { Self.containsStandaloneFrameworkPathCString(in: $0, frameworkPattern: fw) }
                    let matchedInRaw = checkRawToo && rawData != nil && Self.containsStandaloneFrameworkPathCString(in: rawData!, frameworkPattern: fw)
                    if (matchedInSlice || matchedInRaw), dylibSet.insert(fw).inserted {
                        linkedDylibs.append(fw)
                    }
                }
            }

            let nsClsFromStr = IOCTokenArmor.tNSClassFromStr
            let nsProtoFromStr = IOCTokenArmor.tNSProtoFromStr
            let objcGetCls = IOCTokenArmor.tObjcGetClass
            let objcGetProto = IOCTokenArmor.tObjcGetProto
            let objcLookUpCls = IOCTokenArmor.tObjcLookUpClass
            let objcGetReqCls = IOCTokenArmor.tObjcGetReqClass
            let objcGetMetaCls = IOCTokenArmor.tObjcGetMetaClass
            let hasObjCClassResolver = symbols.contains { sym in
                let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
                return clean == nsClsFromStr
                    || clean == nsProtoFromStr
                    || clean == objcGetCls
                    || clean == objcGetProto
                    || clean == objcLookUpCls
                    || clean == objcGetReqCls
                    || clean == objcGetMetaCls
                    || sym == "classNamed:" || sym.contains("classNamed:")
            }
            if hasObjCClassResolver || hasDynamicSymbolResolver {
                for entry in Self.cachedDynamicClassTokens {
                    let matchedABI = textStringSet.contains("OBJC_CLASS_$_\(entry.token)")
                    let matchedPlain = hasObjCClassResolver && textStringSet.contains(entry.token)
                    if (matchedABI || matchedPlain), symbolSet.insert(entry.token).inserted {
                        symbols.append(entry.token)
                    }
                }
            }

            let nsSelFromStr = IOCTokenArmor.tNSSelFromStr
            let selRegName = IOCTokenArmor.tSelRegName
            let selGetUid = IOCTokenArmor.tSelGetUid
            let hasObjCSelectorResolver = symbols.contains { sym in
                let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
                return clean == nsSelFromStr
                    || clean == selRegName
                    || clean == selGetUid
            }
            if hasObjCSelectorResolver {
                for entry in Self.cachedDynamicSelectorTokens where textStringSet.contains(entry.token) {
                    if symbolSet.insert(entry.token).inserted {
                        symbols.append(entry.token)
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
        let hasDlsymImport = details.symbols.contains { sym in
            let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            return clean == "dlsym" || sym.contains("dlsym")
        }
        let hasLibraryLoaderImport = Self.hasDynamicLibraryLoaderInSymbols(details.symbols)
        let hasSymbolResolverImport = hasDlsymImport || Self.hasDynamicSymbolOrRuntimeResolverInSymbols(details.symbols)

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
                if let rule = Self.matchesStandaloneExploitSymbol(sym) {
                    if !standaloneSymbolMatches.contains(where: { $0.rule.pattern == rule.pattern }) {
                        standaloneSymbolMatches.append((rule: rule, symbol: sym))
                    }
                }
            }

            let sortedStringRules = SignatureCatalog.standaloneExploitStringRules.sorted { $0.key < $1.key }
            let structuredMitmStringRuleKeys = Self.cachedStructuredLocalMitmStringRuleKeys
            for str in details.textStrings {
                for (pattern, rule) in sortedStringRules {
                    let matched: Bool
                    if str == pattern {
                        matched = true
                    } else if pattern == IOCTokenArmor.tTCCDaemon && str == IOCTokenArmor.tTCCDaemonSys {
                        matched = false
                    } else if structuredMitmStringRuleKeys.contains(pattern) {
                        matched = Self.containsStructuredLocalMitmToken(in: Data(str.utf8), goSectionRanges: [], token: pattern)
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
                let sortedPathEnumRules = SignatureCatalog.pathEnumerationSymbols.sorted { $0.key < $1.key }
                for str in details.textStrings {
                    let cleanStr = Self.stripSymbolAndObjCClassPrefix(str)
                    if let rule = Self.matchesStandaloneExploitSymbol(str),
                       !standaloneSymbolMatches.contains(where: { $0.rule.pattern == rule.pattern }),
                       !standaloneCStringMatches.contains(where: { $0.rule.pattern == rule.pattern }) {
                        standaloneCStringMatches.append((rule: rule, pattern: cleanStr))
                    }
                    for (symKey, rule) in sortedPathEnumRules {
                        if (str == symKey || cleanStr == symKey), !dynamicPathEnumMatches.contains(rule.pattern) {
                            dynamicPathEnumMatches.append(rule.pattern)
                        }
                    }
                }
            }
        }

        let canEvaluatePreGateTuple = !details.isFairPlayEncrypted
            || details.hasUnencryptedSegments
            || context.installChannel.isSideloadedOrEnterprise
            || context.disqualifyAppStoreExemption
        let hasHotd0gObfuscatedTuple = canEvaluatePreGateTuple && Self.matchesHotd0gObfuscatedSymbolTuple(details.symbols)
        let hasLocalTunnelMitmTuple = (canEvaluatePreGateTuple || (!details.textStrings.isEmpty && context.installChannel != .appStore))
            && Self.matchesLocalTunnelMitmTuple(
                linkedDylibs: details.linkedDylibs,
                symbols: details.symbols,
                textStrings: details.textStrings
            )

        let hasStandaloneExploits = !standalonePathEnumMatches.isEmpty
            || !dynamicPathEnumMatches.isEmpty
            || hasDirectSyscalls
            || hasCorruptedSlices
            || !standaloneDylibMatches.isEmpty
            || !standaloneSymbolMatches.isEmpty
            || !standaloneStringMatches.isEmpty
            || !standaloneCStringMatches.isEmpty
            || hasHotd0gObfuscatedTuple
            || hasLocalTunnelMitmTuple
        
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

        if hasHotd0gObfuscatedTuple {
            let alreadyHasExplicitHotd0g = indicators.contains { $0.signature.hasPrefix("0day:hotd0g:") }
            if !alreadyHasExplicitHotd0g {
                appendUniqueIndicator(SignatureCatalog.hotd0gObfuscatedTupleRule.toIndicator())
                matchedSymbols.append(SignatureCatalog.hotd0gObfuscatedTupleRule.pattern)
            }
        }

        if hasLocalTunnelMitmTuple {
            let alreadyHasLocalMitm = indicators.contains { $0.signature == SignatureCatalog.localTunnelMitmTupleRule.pattern }
            if !alreadyHasLocalMitm {
                appendUniqueIndicator(SignatureCatalog.localTunnelMitmTupleRule.toIndicator())
                matchedSymbols.append(SignatureCatalog.localTunnelMitmTupleRule.pattern)
            }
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
        for protoPrefix in [
            "__OBJC_LABEL_PROTOCOL_$_",
            "_OBJC_LABEL_PROTOCOL_$_",
            "OBJC_LABEL_PROTOCOL_$_",
            "__OBJC_PROTOCOL_REFERENCE_$_",
            "_OBJC_PROTOCOL_REFERENCE_$_",
            "OBJC_PROTOCOL_REFERENCE_$_",
            "__OBJC_PROTOCOL_$_",
            "_OBJC_PROTOCOL_$_",
            "OBJC_PROTOCOL_$_",
            "__OBJC_CLASS_RO_$_",
            "_OBJC_CLASS_RO_$_",
            "__OBJC_METACLASS_RO_$_",
            "_OBJC_METACLASS_RO_$_"
        ] where s.hasPrefix(protoPrefix) {
            return String(s.dropFirst(protoPrefix.count))
        }
        if s.hasPrefix("_") && !s.hasPrefix("_Tt") && !s.hasPrefix("_T0") {
            s = String(s.dropFirst())
        }
        return s
    }

    private static let cachedVoiceShortcutSwiftMangledTargets: [(target: String, lenPrefixed: String, lenPrefixedUTF8: Data, rule: SignatureCatalog.Rule)] = {
        [
            IOCTokenArmor.tVCVoiceShortcutIface,
            IOCTokenArmor.tVCVoiceShortcutWrapper,
            IOCTokenArmor.tLmStart,
            IOCTokenArmor.tLmTarget
        ].compactMap { target in
            guard let rule = SignatureCatalog.standaloneExploitSymbolRules[target] else { return nil }
            let lp = "\(target.utf8.count)\(target)"
            return (target: target, lenPrefixed: lp, lenPrefixedUTF8: Data(lp.utf8), rule: rule)
        }
    }()

    private static let cachedStructuredLocalMitmStringRuleKeys: Set<String> = [
        IOCTokenArmor.tLmSubject,
        IOCTokenArmor.tLmTag,
        IOCTokenArmor.tLmArchive,
        IOCTokenArmor.tLmTbsErr,
        IOCTokenArmor.tLmBfCert,
        IOCTokenArmor.tLmBfOpt
    ]

    private static let cachedNetworkExtensionTunnelClasses: [String] = [
        IOCTokenArmor.tNEPktProv,
        IOCTokenArmor.tNEPktSet,
        IOCTokenArmor.tNEAppProv,
        IOCTokenArmor.tNEFltData,
        IOCTokenArmor.tNEFltPkt,
        IOCTokenArmor.tNEDnsProv,
        IOCTokenArmor.tNETrnProv,
        IOCTokenArmor.tNETunMgr,
        IOCTokenArmor.tNETunProto,
        IOCTokenArmor.tNEVpnMgr,
        IOCTokenArmor.tNEPrxSet,
        IOCTokenArmor.tNEPrxSrv
    ]

    private static let cachedNETunnelClassSet: Set<String> = Set(cachedNetworkExtensionTunnelClasses)
    private static let cachedNETunnelLenPrefixedClasses: [(cls: String, lp: String)] = cachedNetworkExtensionTunnelClasses.map {
        (cls: $0, lp: "\($0.utf8.count)\($0)")
    }
    private static let cachedSetTunSel: String = IOCTokenArmor.tSetTunSel
    private static let cachedSetPrxSel: String = IOCTokenArmor.tSetPrxSel
    private static let cachedNEFwLower: String = IOCTokenArmor.tNEFw.lowercased()

    private enum LocalMitmTokenKind {
        case exactPhrase
        case logTag
        case flagOpt
        case libOrModule
        case locPath
        case locHost
    }

    private static let cachedLocalMitmTokenSpecs: [String: (kind: LocalMitmTokenKind, lowerBytes: [UInt8])] = {
        let entries: [(String, LocalMitmTokenKind)] = [
            (IOCTokenArmor.tLmSubject, .exactPhrase),
            (IOCTokenArmor.tLmTbsErr, .exactPhrase),
            (IOCTokenArmor.tLmTag, .logTag),
            (IOCTokenArmor.tLmBfOpt, .flagOpt),
            (IOCTokenArmor.tLmArchive, .libOrModule),
            (IOCTokenArmor.tLmBfCert, .libOrModule),
            (IOCTokenArmor.tLmLocPath, .locPath),
            (IOCTokenArmor.tLmLocHostA, .locHost),
            (IOCTokenArmor.tLmLocHostB, .locHost)
        ]
        var dict: [String: (kind: LocalMitmTokenKind, lowerBytes: [UInt8])] = [:]
        for (tok, kind) in entries {
            dict[tok] = (kind: kind, lowerBytes: Array(tok.lowercased().utf8))
        }
        return dict
    }()

    private static let cachedLocHostALower: String = IOCTokenArmor.tLmLocHostA.lowercased()
    private static let cachedLocHostBLower: String = IOCTokenArmor.tLmLocHostB.lowercased()
    private static let cachedDotLocHostALower: String = "." + IOCTokenArmor.tLmLocHostA.lowercased()
    private static let cachedDotLocHostBLower: String = "." + IOCTokenArmor.tLmLocHostB.lowercased()
    private static let cachedLocPathLower: String = IOCTokenArmor.tLmLocPath.lowercased()

    private static let cachedDynamicCSymbolTokens: [(token: String, utf8: Data)] = {
        [
            IOCTokenArmor.tDlopenSym,
            IOCTokenArmor.tCFBundleLoadExec,
            IOCTokenArmor.tCFBundleLoadExecErr,
            IOCTokenArmor.tNSClassFromStr,
            IOCTokenArmor.tNSProtoFromStr,
            IOCTokenArmor.tNSSelFromStr,
            IOCTokenArmor.tObjcGetClass,
            IOCTokenArmor.tObjcLookUpClass,
            IOCTokenArmor.tObjcGetReqClass,
            IOCTokenArmor.tObjcGetMetaClass,
            IOCTokenArmor.tObjcGetProto,
            IOCTokenArmor.tSelRegName,
            IOCTokenArmor.tSelGetUid,
            IOCTokenArmor.tSbxConsume,
            IOCTokenArmor.tXpcCreateMachSvc,
            IOCTokenArmor.tSyscallSym,
            IOCTokenArmor.tCFURLCreateBm,
            IOCTokenArmor.tCFURLCreateBmFile,
            IOCTokenArmor.tCFURLResolveBm,
            IOCTokenArmor.tLmStart,
            IOCTokenArmor.tLmTarget
        ].map { (token: $0, utf8: Data($0.utf8)) }
    }()

    private static let cachedDynamicClassTokens: [(token: String, utf8: Data)] = {
        ([
            IOCTokenArmor.tPLPhotoLib,
            IOCTokenArmor.tASAccSess,
            IOCTokenArmor.tUIPasteboard,
            IOCTokenArmor.tMBManager,
            IOCTokenArmor.tVCVoiceShortcutIface,
            IOCTokenArmor.tVCVoiceShortcutWrapper,
            IOCTokenArmor.tXPCConnCls,
            IOCTokenArmor.tFPSbxWrapperCls
        ] + cachedNetworkExtensionTunnelClasses).map { (token: $0, utf8: Data($0.utf8)) }
    }()

    private static let cachedDynamicSelectorTokens: [(token: String, utf8: Data)] = {
        [
            IOCTokenArmor.tSysPhotoLib,
            IOCTokenArmor.tGenPasteboard,
            IOCTokenArmor.tResolveBookmarkSel,
            IOCTokenArmor.tInitMachSvcOptsSel,
            IOCTokenArmor.tInitMachSvcSel,
            IOCTokenArmor.tBmDataWithOptsSel,
            IOCTokenArmor.tBmDataContentsSel,
            IOCTokenArmor.tURLResolveBmSel,
            IOCTokenArmor.tInitResolveBmSel,
            IOCTokenArmor.tSetTunSel,
            IOCTokenArmor.tSetPrxSel
        ].map { (token: $0, utf8: Data($0.utf8)) }
    }()

    /// Extracts the Objective-C selector from `_?[-+][ClassName(Category)? selector]` or Clang block helpers (`___44-[Class (Cat) sel]_block_invoke`).
    internal static func extractObjCMethodSelector(_ raw: String) -> String? {
        guard raw.utf8.contains(0x5B) else { return nil } // fast-path '[' check
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        var idx = s.startIndex
        var bracketBodyStart: String.Index?
        while idx < s.endIndex {
            let ch = s[idx]
            if ch == "-" || ch == "+" {
                let nextIdx = s.index(after: idx)
                if nextIdx < s.endIndex && s[nextIdx] == "[" {
                    bracketBodyStart = s.index(after: nextIdx)
                    break
                }
            }
            if !(ch == "_" || (ch.isASCII && ch.isNumber)) {
                return nil
            }
            idx = s.index(after: idx)
        }
        guard let bodyStart = bracketBodyStart,
              let closeBracket = s[bodyStart...].firstIndex(of: "]") else {
            return nil
        }
        var cursor = bodyStart
        while cursor < closeBracket && s[cursor] == " " {
            cursor = s.index(after: cursor)
        }
        let classStart = cursor
        while cursor < closeBracket && s[cursor] != " " && s[cursor] != "(" {
            cursor = s.index(after: cursor)
        }
        guard cursor > classStart else { return nil }
        var sawSpace = false
        while cursor < closeBracket && s[cursor] == " " {
            sawSpace = true
            cursor = s.index(after: cursor)
        }
        var hadCategoryParen = false
        if cursor < closeBracket && s[cursor] == "(" {
            guard let closeParen = s[cursor..<closeBracket].firstIndex(of: ")") else {
                return nil
            }
            cursor = s.index(after: closeParen)
            hadCategoryParen = true
            sawSpace = false
        }
        while cursor < closeBracket && s[cursor] == " " {
            sawSpace = true
            cursor = s.index(after: cursor)
        }
        guard (sawSpace || hadCategoryParen), cursor < closeBracket else { return nil }
        let selSlice = s[cursor..<closeBracket]
        guard !selSlice.isEmpty else { return nil }
        for b in selSlice.utf8 {
            let ok = (b >= 0x30 && b <= 0x39)
                || (b >= 0x41 && b <= 0x5A)
                || (b >= 0x61 && b <= 0x7A)
                || b == 0x5F || b == 0x24 || b == 0x3A
            if !ok { return nil }
        }
        return String(selSlice)
    }

    /// Verifies that `targetLowerBound` sits at a genuine Swift `<len><ident>` segment boundary inside `s`
    /// (handling both non-digit prefixes like `So34...` / `6Hotd0g34...` and digit-ending module/type names like `4App134...`,
    /// while rejecting mismatched length prefixes like `134...`).
    private static func hasValidSwiftLengthPrefixedBoundary(in s: String, before targetLowerBound: String.Index) -> Bool {
        guard targetLowerBound > s.startIndex else { return true }
        let prev = s[s.index(before: targetLowerBound)]
        if !(prev.isASCII && prev.isNumber) {
            return true
        }
        let prefixBytes = Array(s[..<targetLowerBound].utf8)
        let m = prefixBytes.count
        for k in 0..<m {
            let b = prefixBytes[k]
            guard b >= 0x31 && b <= 0x39 else { continue }
            var p = k - 1
            var precededByNonZeroDigitInRun = false
            while p >= 0 && prefixBytes[p] >= 0x30 && prefixBytes[p] <= 0x39 {
                if prefixBytes[p] >= 0x31 {
                    precededByNonZeroDigitInRun = true
                    break
                }
                p -= 1
            }
            if precededByNonZeroDigitInRun {
                continue
            }
            var pos = k
            while pos < m && prefixBytes[pos] >= 0x31 && prefixBytes[pos] <= 0x39 {
                var segLen = 0
                while pos < m && prefixBytes[pos] >= 0x30 && prefixBytes[pos] <= 0x39 {
                    segLen = segLen * 10 + Int(prefixBytes[pos] - 0x30)
                    if segLen > m { break }
                    pos += 1
                }
                guard segLen > 0, pos + segLen <= m else { break }
                pos += segLen
                if pos == m {
                    return true
                }
            }
        }
        return false
    }

    /// Matches a symbol (including ObjC `-[Class(Cat) selector]` / Clang block symbols and Swift `_Tt` / `$s` / `$S` / `_T0` length-prefixed mangled identifiers)
    /// against `SignatureCatalog.standaloneExploitSymbolRules` with exact identifier boundaries and zero per-symbol `IOCTokenArmor` allocations.
    internal static func matchesStandaloneExploitSymbol(_ sym: String) -> SignatureCatalog.Rule? {
        let cleanSym = stripSymbolAndObjCClassPrefix(sym)
        if let direct = SignatureCatalog.standaloneExploitSymbolRules[cleanSym] ?? SignatureCatalog.standaloneExploitSymbolRules[sym] {
            return direct
        }
        if let sel = extractObjCMethodSelector(sym),
           let selRule = SignatureCatalog.standaloneExploitSymbolRules[sel] {
            return selRule
        }
        let isSwiftMangled = sym.contains("_Tt")
            || sym.contains("$s")
            || sym.contains("$S")
            || sym.contains("_T0")
            || cleanSym.hasPrefix("$s")
            || cleanSym.hasPrefix("$S")
            || cleanSym.hasPrefix("_Tt")
            || cleanSym.hasPrefix("_T0")
        if isSwiftMangled {
            for entry in Self.cachedVoiceShortcutSwiftMangledTargets {
                var searchStart = cleanSym.startIndex
                while searchStart < cleanSym.endIndex,
                      let range = cleanSym.range(of: entry.lenPrefixed, range: searchStart..<cleanSym.endIndex) {
                    if hasValidSwiftLengthPrefixedBoundary(in: cleanSym, before: range.lowerBound) {
                        return entry.rule
                    }
                    searchStart = cleanSym.index(after: range.lowerBound)
                }
            }
        }
        return nil
    }

    /// Promotes dynamically resolved C-symbols, Objective-C classes, and selectors from bundle-aggregated `textStrings`
    /// into `symbols` whenever any binary in the bundle imports the corresponding dynamic resolver (`dlsym`, `NSClassFromString`, `NSSelectorFromString`, etc.),
    /// including multi-stage `dlsym` -> `"objc_getClass"` / `"sel_registerName"` / `"dlopen"` resolution split across separate binaries.
    internal static func augmentSymbolsWithDynamicTextStrings(symbols: [String], textStrings: [String]) -> [String] {
        guard !textStrings.isEmpty else { return symbols }
        var aug = symbols
        var augSet = Set(symbols)
        let textSet = Set(textStrings)

        let hasCSymbolResolver = aug.contains { sym in
            let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            return clean == "dlsym"
                || sym.contains("dlsym")
                || clean == "CFBundleGetFunctionPointerForName"
                || clean == "CFBundleGetFunctionPointersForNames"
                || clean == "CFBundleGetDataPointerForName"
        }
        if hasCSymbolResolver {
            for entry in Self.cachedDynamicCSymbolTokens where textSet.contains(entry.token) {
                if augSet.insert(entry.token).inserted {
                    aug.append(entry.token)
                }
            }
            for entry in Self.cachedDynamicClassTokens where textSet.contains("OBJC_CLASS_$_\(entry.token)") {
                if augSet.insert(entry.token).inserted {
                    aug.append(entry.token)
                }
            }
        }

        let nsClsFromStr = IOCTokenArmor.tNSClassFromStr
        let nsProtoFromStr = IOCTokenArmor.tNSProtoFromStr
        let objcGetCls = IOCTokenArmor.tObjcGetClass
        let objcGetProto = IOCTokenArmor.tObjcGetProto
        let objcLookUpCls = IOCTokenArmor.tObjcLookUpClass
        let objcGetReqCls = IOCTokenArmor.tObjcGetReqClass
        let objcGetMetaCls = IOCTokenArmor.tObjcGetMetaClass
        let hasObjCClassResolver = aug.contains { sym in
            let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            let sel = extractObjCMethodSelector(sym) ?? sym
            return clean == nsClsFromStr
                || clean == nsProtoFromStr
                || clean == objcGetCls
                || clean == objcGetProto
                || clean == objcLookUpCls
                || clean == objcGetReqCls
                || clean == objcGetMetaCls
                || sel == "classNamed:" || sym.contains("classNamed:")
        }
        if hasObjCClassResolver {
            for entry in Self.cachedDynamicClassTokens where textSet.contains(entry.token) || textSet.contains("OBJC_CLASS_$_\(entry.token)") {
                if augSet.insert(entry.token).inserted {
                    aug.append(entry.token)
                }
            }
        }

        let nsSelFromStr = IOCTokenArmor.tNSSelFromStr
        let selRegName = IOCTokenArmor.tSelRegName
        let selGetUid = IOCTokenArmor.tSelGetUid
        let hasObjCSelectorResolver = aug.contains { sym in
            let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            return clean == nsSelFromStr
                || clean == selRegName
                || clean == selGetUid
        }
        if hasObjCSelectorResolver {
            for entry in Self.cachedDynamicSelectorTokens where textSet.contains(entry.token) {
                if augSet.insert(entry.token).inserted {
                    aug.append(entry.token)
                }
            }
        }

        return aug
    }

    internal static func hasDynamicLibraryLoaderInSymbols(_ symbols: [String]) -> Bool {
        let dlopenToken = IOCTokenArmor.tDlopenSym
        let cfLoadToken = IOCTokenArmor.tCFBundleLoadExec
        let cfLoadErrToken = IOCTokenArmor.tCFBundleLoadExecErr
        let hasBundleInit = symbols.contains { sym in
            let sel = extractObjCMethodSelector(sym) ?? sym
            return sel == "bundleWithPath:" || sel == "bundleWithURL:" || sel == "initWithPath:" || sel == "initWithURL:"
                || sym.contains("bundleWithPath:") || sym.contains("bundleWithURL:")
        }
        let hasBundleLoad = symbols.contains { sym in
            let sel = extractObjCMethodSelector(sym) ?? sym
            return sel == "load" || sel == "loadAndReturnError:" || sel == "classNamed:" || sel == "principalClass"
        }
        if hasBundleInit && hasBundleLoad {
            return true
        }
        return symbols.contains { sym in
            let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            return clean == dlopenToken || sym.contains(dlopenToken)
                || clean == cfLoadToken || clean == cfLoadErrToken
        }
    }

    internal static func hasDynamicSymbolOrRuntimeResolverInSymbols(_ symbols: [String]) -> Bool {
        let resolvers: Set<String> = [
            "dlsym",
            "CFBundleGetFunctionPointerForName",
            "CFBundleGetFunctionPointersForNames",
            "CFBundleGetDataPointerForName",
            IOCTokenArmor.tNSClassFromStr,
            IOCTokenArmor.tNSProtoFromStr,
            IOCTokenArmor.tNSSelFromStr,
            IOCTokenArmor.tObjcGetClass,
            IOCTokenArmor.tObjcLookUpClass,
            IOCTokenArmor.tObjcGetReqClass,
            IOCTokenArmor.tObjcGetMetaClass,
            IOCTokenArmor.tObjcGetProto,
            IOCTokenArmor.tSelRegName,
            IOCTokenArmor.tSelGetUid
        ]
        return symbols.contains { sym in
            let clean = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            let sel = extractObjCMethodSelector(sym) ?? sym
            return resolvers.contains(clean) || sym.contains("dlsym") || sel == "classNamed:" || sym.contains("classNamed:")
        }
    }

    /// Evaluates the App-Group-independent `0day:hotd0g` obfuscation-resistant symbol tuple across single-binary or bundle-aggregated symbols.
    internal static func matchesHotd0gObfuscatedSymbolTuple(_ symbols: [String]) -> Bool {
        let sbxConsumeToken = IOCTokenArmor.tSbxConsume
        let nsxpcConnToken = IOCTokenArmor.tXPCConnCls
        let xpcCreateMachToken = IOCTokenArmor.tXpcCreateMachSvc
        let fpSbxWrapperToken = IOCTokenArmor.tFPSbxWrapperCls
        let syscallToken = IOCTokenArmor.tSyscallSym
        let fsgetpathToken = IOCTokenArmor.tFsgetpath
        let cfCreateBm = IOCTokenArmor.tCFURLCreateBm
        let cfCreateBmFile = IOCTokenArmor.tCFURLCreateBmFile
        let cfResolveBm = IOCTokenArmor.tCFURLResolveBm
        let initMachOptsSel = IOCTokenArmor.tInitMachSvcOptsSel
        let initMachSel = IOCTokenArmor.tInitMachSvcSel
        let bmOptsSel = IOCTokenArmor.tBmDataWithOptsSel
        let bmContentsSel = IOCTokenArmor.tBmDataContentsSel
        let urlResolveSel = IOCTokenArmor.tURLResolveBmSel
        let initResolveSel = IOCTokenArmor.tInitResolveBmSel
        let bmOptsPfx = String(bmOptsSel.prefix(24))
        let bmContentsPfx = String(bmContentsSel.prefix(30))
        let urlResolvePfx = String(urlResolveSel.prefix(25))
        let initResolvePfx = String(initResolveSel.prefix(28))
        let swiftURLBm = IOCTokenArmor.tSwiftURLBmSub
        let swiftURLResBm = IOCTokenArmor.tSwiftURLResBmSub

        var hasConsume = false
        var hasXPC = false
        var hasBookmarkOrSyscallOrWrapper = false

        for sym in symbols {
            let clean = stripSymbolAndObjCClassPrefix(sym)
            let sel = extractObjCMethodSelector(sym) ?? sym
            if !hasConsume && (clean == sbxConsumeToken || sym.contains(sbxConsumeToken)) {
                hasConsume = true
            }
            if !hasXPC && (
                clean == nsxpcConnToken
                || clean == xpcCreateMachToken
                || sel == initMachOptsSel
                || sel == initMachSel
                || sym.contains(initMachSel)
            ) {
                hasXPC = true
            }
            if !hasBookmarkOrSyscallOrWrapper && (
                clean == syscallToken
                || clean == fsgetpathToken
                || clean == fpSbxWrapperToken
                || clean == cfCreateBm
                || clean == cfCreateBmFile
                || clean == cfResolveBm
                || sel == bmOptsSel
                || sel == bmContentsSel
                || sel == urlResolveSel
                || sel == initResolveSel
                || sym.contains(bmOptsPfx)
                || sym.contains(bmContentsPfx)
                || sym.contains(urlResolvePfx)
                || sym.contains(initResolvePfx)
                || sym.contains(swiftURLBm)
                || sym.contains(swiftURLResBm)
            ) {
                hasBookmarkOrSyscallOrWrapper = true
            }
            if hasConsume && hasXPC && hasBookmarkOrSyscallOrWrapper {
                return true
            }
        }
        return false
    }

    /// Detects NetworkExtension full-traffic tunnel, proxy, or VPN provider/manager classes & selectors in binary symbols,
    /// deliberately excluding Wi-Fi SSID / Hotspot helpers (`NEHotspotNetwork`, `NEHotspotConfigurationManager`) to avoid IoT false positives.
    internal static func hasNetworkExtensionTunnelBinarySignals(
        linkedDylibs: [String],
        symbols: [String]
    ) -> (matched: Bool, detail: String?) {
        let linksNEFramework = linkedDylibs.contains { $0.lowercased().contains(Self.cachedNEFwLower) }

        for sym in symbols {
            let clean = stripSymbolAndObjCClassPrefix(sym)
            if Self.cachedNETunnelClassSet.contains(clean) {
                return (true, clean)
            }
            let sel = extractObjCMethodSelector(sym) ?? sym
            if sel == Self.cachedSetTunSel || clean == Self.cachedSetTunSel {
                return (true, Self.cachedSetTunSel)
            }
            if linksNEFramework && (sel == Self.cachedSetPrxSel || clean == Self.cachedSetPrxSel) {
                return (true, Self.cachedSetPrxSel)
            }
            let isSwiftMangled = sym.contains("_Tt")
                || sym.contains("$s")
                || sym.contains("$S")
                || sym.contains("_T0")
                || clean.hasPrefix("$s")
                || clean.hasPrefix("$S")
                || clean.hasPrefix("_Tt")
                || clean.hasPrefix("_T0")
            if isSwiftMangled && Self.containsContiguousNEBytes(clean) {
                for entry in Self.cachedNETunnelLenPrefixedClasses {
                    var searchStart = clean.startIndex
                    while searchStart < clean.endIndex,
                          let range = clean.range(of: entry.lp, range: searchStart..<clean.endIndex) {
                        if hasValidSwiftLengthPrefixedBoundary(in: clean, before: range.lowerBound) {
                            return (true, entry.cls)
                        }
                        searchStart = clean.index(after: range.lowerBound)
                    }
                }
            }
        }
        return (false, nil)
    }

    @inline(__always)
    private static func containsContiguousNEBytes(_ s: String) -> Bool {
        var prevWasN = false
        for b in s.utf8 {
            if prevWasN && b == 0x45 { return true }
            prevWasN = (b == 0x4E)
        }
        return false
    }

    /// Evaluates whether an unencrypted binary or bundle combines NetworkExtension tunnel/proxy interception capabilities
    /// with Apple CoreLocation wireless-location HTTPS MITM endpoint targeting (`/clls/wloc`).
    internal static func matchesLocalTunnelMitmTuple(
        linkedDylibs: [String],
        symbols: [String],
        textStrings: [String],
        hasExternalTunnelDeclaration: Bool = false
    ) -> Bool {
        let hasLocTarget = textStrings.contains(IOCTokenArmor.tLmLocPath)
            || textStrings.contains { $0.lowercased().contains(Self.cachedLocPathLower) }
        guard hasLocTarget else {
            return false
        }
        if hasExternalTunnelDeclaration {
            return true
        }
        let augmented = augmentSymbolsWithDynamicTextStrings(symbols: symbols, textStrings: textStrings)
        return hasNetworkExtensionTunnelBinarySignals(linkedDylibs: linkedDylibs, symbols: augmented).matched
    }

    /// Extracts slice-relative byte ranges of Go & Rust read-only string/constant sections (`__rodata`, `__const`, `__noptrdata`, `__go_buildinfo`, `__gopclntab`)
    /// so non-NUL-delimited Go `go:string.*` and Rust `&str` literals (including `ld -rename_section` builds) are accurately scanned.
    private static func extractGoReadOnlySectionRanges(in file: MachOFile) -> [Range<Int>] {
        let packedReadOnlySections: Set<String> = ["__rodata", "__const", "__noptrdata", "__go_buildinfo", "__gopclntab"]
        var ranges: [Range<Int>] = []
        for seg in file.segments {
            for sect in seg.sections where sect.size > 0 && packedReadOnlySections.contains(sect.sectionName) {
                if let off = Int(exactly: sect.offset),
                   let sz = Int(exactly: sect.size),
                   off >= 0,
                   !off.addingReportingOverflow(sz).overflow {
                    let end = off + sz
                    if end <= file.sliceData.count && off < end {
                        ranges.append(off..<end)
                    }
                }
            }
        }
        return ranges
    }

    /// Validates that any URL/host/format prefix preceding `/clls/wloc` (`base[spanStart..<matchPos]`) is empty, a regex/format anchor (`^`, `%s`, `%@`, `%v`),
    /// or an Apple `gs-loc` / local loopback authority (`gs-loc*.apple.com`, `127.0.0.1`, `localhost`, `[::1]`, `0.0.0.0`) with `/clls/wloc` at the path root,
    /// rejecting unrelated third-party URLs such as `https://blog.example.com/2026/12/clls/wloc`.
    private static func isValidWlocEndpointPrefix(
        base: UnsafePointer<UInt8>,
        spanStart: Int,
        matchPos: Int
    ) -> Bool {
        if spanStart == matchPos {
            return true
        }
        var cur = spanStart
        if base[cur] == 0x5E { // '^'
            cur += 1
            if cur == matchPos { return true }
        }
        let len = matchPos - cur
        guard len > 0 && len <= 128 else { return false }

        var lowerSlice = [UInt8]()
        lowerSlice.reserveCapacity(len)
        for p in cur..<matchPos {
            var ch = base[p]
            if ch >= 0x41 && ch <= 0x5A { ch &+= 0x20 }
            lowerSlice.append(ch)
        }
        let prefixStr = String(decoding: lowerSlice, as: UTF8.self)
        if prefixStr == "%s" || prefixStr == "%@" || prefixStr == "%v" || prefixStr == "%1$@" || prefixStr == "%1$s" {
            return true
        }

        var authority = prefixStr
        if authority.hasPrefix("https://") {
            authority = String(authority.dropFirst(8))
        } else if authority.hasPrefix("http://") {
            authority = String(authority.dropFirst(7))
        } else if authority.hasPrefix("//") {
            authority = String(authority.dropFirst(2))
        }
        // Reject any extra path segment before `/clls/wloc` (e.g. `example.com/2026/12` + `/clls/wloc`)
        guard !authority.isEmpty, !authority.contains("/") else {
            return false
        }

        func isValidWlocPortToken(_ portPart: Substring) -> Bool {
            guard !portPart.isEmpty else { return false }
            if portPart.allSatisfy({ $0.isASCII && $0.isNumber }) { return true }
            let p = String(portPart)
            return p == "%d" || p == "%u" || p == "%i" || p == "%s" || p == "%v" || p == "%@"
                || p == "%hu" || p == "%ld" || p == "%lu" || p == "{port}"
        }

        let hostOnly: String
        if authority.hasPrefix("[") {
            if let closeBracket = authority.firstIndex(of: "]") {
                let hostPart = String(authority[...closeBracket])
                let after = authority[authority.index(after: closeBracket)...]
                if !after.isEmpty {
                    guard after.hasPrefix(":"), isValidWlocPortToken(after.dropFirst()) else {
                        return false
                    }
                }
                hostOnly = hostPart
            } else {
                return false
            }
        } else if let colonIdx = authority.firstIndex(of: ":") {
            let portPart = authority[authority.index(after: colonIdx)...]
            guard isValidWlocPortToken(portPart) else {
                return false
            }
            hostOnly = String(authority[..<colonIdx])
        } else {
            hostOnly = authority
        }

        let cleanHost = hostOnly.hasSuffix(".") ? String(hostOnly.dropLast()) : hostOnly
        return cleanHost == Self.cachedLocHostALower
            || cleanHost == Self.cachedLocHostBLower
            || cleanHost.hasSuffix(Self.cachedDotLocHostALower)
            || cleanHost.hasSuffix(Self.cachedDotLocHostBLower)
            || cleanHost == "127.0.0.1"
            || cleanHost == "localhost"
            || cleanHost == "[::1]"
            || cleanHost == "[::]"
            || cleanHost == "[::ffff:127.0.0.1]"
            || cleanHost == "0.0.0.0"
            || cleanHost == "%s"
            || cleanHost == "%@"
            || cleanHost == "%v"
            || cleanHost == "{host}"
    }

    /// Scans `rawInput` for structured `CVE-2026-114015` / `wloc-mitm` / `boringfail` weaponization strings and `/clls/wloc` / `gs-loc` endpoints,
    /// using NEON-vectorized `memchr` first-byte search, ASCII case-insensitivity, and packed Go/Rust (`__rodata` / `__const`) + C/Swift (`__cstring`)
    /// boundary verification while rejecting English/Chinese prose sentences, third-party URLs, and routing-exclusion rules.
    internal static func containsStructuredLocalMitmToken(
        in rawInput: Data,
        goSectionRanges: [Range<Int>],
        token: String
    ) -> Bool {
        guard let spec = Self.cachedLocalMitmTokenSpecs[token] else { return false }
        let lowerNeedle = spec.lowerBytes
        let kind = spec.kind
        let m = lowerNeedle.count
        guard m > 0, rawInput.count >= m else { return false }

        let b0Lower = lowerNeedle[0]
        let b0Upper: UInt8 = (b0Lower >= 0x61 && b0Lower <= 0x7A) ? (b0Lower &- 0x20) : b0Lower

        let isASCIIProseLeftByte: (UInt8) -> Bool = { b in
            b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D
                || b == 0x22 || b == 0x27 || b == 0x60
                || b == 0x28 || b == 0x3C
        }
        let isValidUTF8CJKOrPunctTriple: (UInt8, UInt8, UInt8) -> Bool = { b0, b1, b2 in
            guard (b1 & 0xC0) == 0x80, (b2 & 0xC0) == 0x80 else { return false }
            if b0 == 0xE2 { return b1 == 0x80 }
            if b0 == 0xE3 { return b1 >= 0x80 }
            if b0 >= 0xE4 && b0 <= 0xE9 { return true }
            if b0 == 0xEF { return b1 >= 0xBC && b1 <= 0xBF }
            return false
        }
        let isURLOrPathSpanChar: (UInt8) -> Bool = { b in
            guard b > 0x20 && b < 0x7F else { return false }
            return b != 0x22 && b != 0x27 && b != 0x60
                && b != 0x28 && b != 0x29 && b != 0x3C && b != 0x3E
                && b != 0x2C && b != 0x3B
        }

        let targetLogSuffix: [UInt8] = Array(" target".utf8)
        let colonSlashSlash: [UInt8] = [0x3A, 0x2F, 0x2F]
        let httpsBytes: [UInt8] = Array("https".utf8)
        let httpBytes: [UInt8] = Array("http".utf8)
        let postSpace: [UInt8] = Array("post ".utf8)
        let getSpace: [UInt8] = Array("get ".utf8)
        let httpSlash: [UInt8] = Array(" http/".utf8)

        return rawInput.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            let n = raw.count
            let limit = n - m

            @inline(__always)
            func hasLowerPrefix(_ pfx: [UInt8], at idx: Int, end: Int) -> Bool {
                guard idx >= 0, idx + pfx.count <= end else { return false }
                for k in 0..<pfx.count {
                    var ch = base[idx + k]
                    if ch >= 0x41 && ch <= 0x5A { ch &+= 0x20 }
                    if ch != pfx[k] { return false }
                }
                return true
            }

            @inline(__always)
            func isProseLeftEndingAt(_ idx: Int, floorBound: Int) -> Bool {
                guard idx >= floorBound else { return false }
                let b = base[idx]
                if isASCIIProseLeftByte(b) { return true }
                if idx >= floorBound + 2 && isValidUTF8CJKOrPunctTriple(base[idx - 2], base[idx - 1], b) {
                    return true
                }
                return false
            }

            func isProseRightAt(_ idx: Int, limitEnd: Int) -> Bool {
                guard idx < limitEnd else { return false }
                let b = base[idx]
                if b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D
                    || b == 0x22 || b == 0x27 || b == 0x60
                    || b == 0x29 || b == 0x3E || b == 0x2C || b == 0x3B || b == 0x21 {
                    return true
                }
                if idx + 2 < limitEnd && isValidUTF8CJKOrPunctTriple(b, base[idx + 1], base[idx + 2]) {
                    return true
                }
                if b == 0x3F && kind != .locPath { // '?' is prose punctuation except `/clls/wloc?...`
                    return true
                }
                if b == 0x2E { // '.' is prose sentence end unless `.dylib`/`.a`/`.py` extension follows `libOrModule`
                    if kind != .libOrModule {
                        return true
                    }
                    if idx + 1 >= limitEnd || base[idx + 1] == 0x00 || isProseLeftEndingAt(idx + 1, floorBound: idx + 1) {
                        return true
                    }
                }
                return false
            }

            var pos = 0
            searchLoop: while pos <= limit {
                let searchLen = limit - pos + 1
                let ptrLower = memchr(base.advanced(by: pos), Int32(b0Lower), searchLen)
                let nextOff: Int
                if b0Upper != b0Lower {
                    let ptrUpper = memchr(base.advanced(by: pos), Int32(b0Upper), searchLen)
                    if let pL = ptrLower, let pU = ptrUpper {
                        let oL = base.distance(to: pL.assumingMemoryBound(to: UInt8.self))
                        let oU = base.distance(to: pU.assumingMemoryBound(to: UInt8.self))
                        nextOff = min(oL, oU)
                    } else if let pL = ptrLower {
                        nextOff = base.distance(to: pL.assumingMemoryBound(to: UInt8.self))
                    } else if let pU = ptrUpper {
                        nextOff = base.distance(to: pU.assumingMemoryBound(to: UInt8.self))
                    } else {
                        return false
                    }
                } else if let pL = ptrLower {
                    nextOff = base.distance(to: pL.assumingMemoryBound(to: UInt8.self))
                } else {
                    return false
                }
                pos = nextOff

                var hit = true
                for k in 1..<m {
                    var ch = base[pos + k]
                    if ch >= 0x41 && ch <= 0x5A { ch &+= 0x20 }
                    if ch != lowerNeedle[k] {
                        hit = false
                        break
                    }
                }

                if hit {
                    if let goSect = goSectionRanges.first(where: { pos >= $0.lowerBound && pos + m <= $0.upperBound }) {
                        // Packed Go (`__rodata` / `__noptrdata`) or Rust / `ld` (`__const`) section:
                        if kind == .locHost && pos > goSect.lowerBound {
                            let prev = base[pos - 1]
                            if prev == 0x2D || prev == 0x21 || prev == 0x2C || prev == 0x2E {
                                pos += 1
                                continue searchLoop
                            }
                        }

                        // Expand across contiguous non-whitespace URL/path characters (`urlLo..<urlHi`) to detect prose-wrapped URLs/paths
                        // (e.g. `"intercepts https://gs-loc.apple.com/clls/wloc on iOS"` or `"Analysis of huami1314/libwloc_mitm in Go."`)
                        // as well as standalone third-party URLs (`"https://blog.example.com/2026/12/clls/wloc"`),
                        // while preserving packed adjacent Go/Rust string literals (`"Keep-Alive/clls/wloc?http/1.1"`).
                        var urlLo = pos
                        let urlBackFloor = max(goSect.lowerBound, pos - 256)
                        while urlLo > urlBackFloor && isURLOrPathSpanChar(base[urlLo - 1]) {
                            urlLo -= 1
                        }
                        var urlHi = pos + m
                        let urlFwdCeil = min(goSect.upperBound, pos + m + 256)
                        let shouldAdvanceUrlHi: Bool = {
                            guard urlHi < urlFwdCeil else { return false }
                            if kind == .locPath {
                                let nb = base[urlHi]
                                return nb == 0x3F || nb == 0x2F || nb == 0x23 || nb == 0x2E
                            }
                            return true
                        }()
                        if shouldAdvanceUrlHi {
                            while urlHi < urlFwdCeil && isURLOrPathSpanChar(base[urlHi]) {
                                urlHi += 1
                            }
                        }

                        if kind == .locPath && urlLo < pos {
                            // 1. If `urlLo..<pos` contains an explicit `http://` or `https://` URL scheme, enforce Apple `gs-loc` / loopback authority
                            var schemeCheck = pos - 3
                            var foundHTTPURLScheme = false
                            var rejectedPrefix = false
                            while schemeCheck >= urlLo {
                                if hasLowerPrefix(colonSlashSlash, at: schemeCheck, end: pos) {
                                    let s5 = schemeCheck - 5
                                    let s4 = schemeCheck - 4
                                    if s5 >= urlLo && hasLowerPrefix(httpsBytes, at: s5, end: schemeCheck) {
                                        foundHTTPURLScheme = true
                                        if !isValidWlocEndpointPrefix(base: base, spanStart: s5, matchPos: pos) {
                                            rejectedPrefix = true
                                        }
                                        break
                                    } else if s4 >= urlLo && hasLowerPrefix(httpBytes, at: s4, end: schemeCheck) {
                                        foundHTTPURLScheme = true
                                        if !isValidWlocEndpointPrefix(base: base, spanStart: s4, matchPos: pos) {
                                            rejectedPrefix = true
                                        }
                                        break
                                    }
                                }
                                schemeCheck -= 1
                            }
                            if rejectedPrefix {
                                pos += 1
                                continue searchLoop
                            }
                            if !foundHTTPURLScheme {
                                if pos >= urlLo + 2 && base[urlLo] == 0x2F && base[urlLo + 1] == 0x2F {
                                    // Protocol-relative `//host/.../clls/wloc`
                                    if !isValidWlocEndpointPrefix(base: base, spanStart: urlLo, matchPos: pos) {
                                        pos += 1
                                        continue searchLoop
                                    }
                                } else {
                                    // Reject standalone multi-segment relative or rooted subpaths (`"docs/2026/clls/wloc"`, `"/docs/2026/clls/wloc"`)
                                    // when `urlLo..<pos` contains `'/'`, while allowing slash-free adjacent packed literals
                                    // (`"Keep-Alive/clls/wloc"`, `"Header/clls/wloc"`, `"core::result::Result/CLLS/WLOC"`).
                                    var hasAnySlashBeforeMatch = false
                                    for p in urlLo..<pos where base[p] == 0x2F {
                                        hasAnySlashBeforeMatch = true
                                        break
                                    }
                                    if hasAnySlashBeforeMatch {
                                        let cleanStart = (urlLo == goSect.lowerBound)
                                            || base[urlLo - 1] == 0x00
                                            || isProseLeftEndingAt(urlLo - 1, floorBound: goSect.lowerBound)
                                        let cleanEnd = (urlHi == goSect.upperBound)
                                            || base[urlHi] == 0x00
                                            || isProseRightAt(urlHi, limitEnd: goSect.upperBound)
                                        if cleanStart && cleanEnd {
                                            pos += 1
                                            continue searchLoop
                                        }
                                    }
                                }
                            }
                        }

                        let atDirectStart = (pos == goSect.lowerBound)
                            || base[pos - 1] == 0x00
                            || base[pos - 1] == 0x0A
                            || base[pos - 1] == 0x0D
                        let directPrevProse = (pos > goSect.lowerBound) && isProseLeftEndingAt(pos - 1, floorBound: goSect.lowerBound)
                        let directNextProse = isProseRightAt(pos + m, limitEnd: goSect.upperBound)
                        let directAtEndOrNul = (pos + m == goSect.upperBound) || base[pos + m] == 0x00

                        let spanPrevProse = (urlLo > goSect.lowerBound) && isProseLeftEndingAt(urlLo - 1, floorBound: goSect.lowerBound)
                        let spanNextProse = isProseRightAt(urlHi, limitEnd: goSect.upperBound)
                            || (urlHi > pos + m && base[urlHi - 1] == 0x2E && (urlHi == goSect.upperBound || base[urlHi] == 0x00 || isProseRightAt(urlHi, limitEnd: goSect.upperBound)))
                        let spanStartsWithURLScheme = hasLowerPrefix(httpsBytes, at: urlLo, end: pos) && hasLowerPrefix(colonSlashSlash, at: urlLo + 5, end: pos)
                            || (hasLowerPrefix(httpBytes, at: urlLo, end: pos) && hasLowerPrefix(colonSlashSlash, at: urlLo + 4, end: pos))
                            || (pos >= urlLo + 2 && base[urlLo] == 0x2F && base[urlLo + 1] == 0x2F)
                        let isProseWrappedURL = (kind == .locPath || kind == .locHost)
                            && urlLo < pos
                            && spanStartsWithURLScheme
                            && spanPrevProse
                            && spanNextProse
                        let isProseWrappedBareLocPath = (kind == .locPath)
                            && urlLo == pos
                            && urlHi > pos + m
                            && directPrevProse
                            && spanNextProse
                        let isProseWrappedPathSlug = (kind == .libOrModule)
                            && pos > goSect.lowerBound
                            && base[pos - 1] == 0x2F
                            && spanPrevProse
                            && (directNextProse || spanNextProse)

                        if kind == .logTag {
                            let hasTargetFollow = hasLowerPrefix(targetLogSuffix, at: pos + m, end: goSect.upperBound)
                            let hasColonNonSpaceFollow = (pos + m < goSect.upperBound && base[pos + m] == 0x3A)
                                && (pos + m + 1 >= goSect.upperBound || base[pos + m + 1] != 0x20)
                            if hasTargetFollow || (!directPrevProse && (hasColonNonSpaceFollow || directAtEndOrNul || !directNextProse)) {
                                return true
                            }
                        } else if atDirectStart && directNextProse {
                            // Reject prose starting at offset 0 / newline / NUL (`"first certificate field is not TBSCertificate is..."`)
                        } else if directPrevProse && (directNextProse || directAtEndOrNul) {
                            // Reject mid-sentence or sentence-final prose (`"Advisory: MLoc uses --boringfail\0"`, `"support --boringfail?"`)
                        } else if isProseWrappedURL || isProseWrappedBareLocPath || isProseWrappedPathSlug {
                            // Reject prose-embedded URLs, query-string paths, or slash-slugs
                        } else {
                            return true
                        }
                    } else {
                        // Standard NUL-delimited C / Swift / ObjC `__TEXT,__cstring` literal:
                        var lo = pos
                        var hi = pos + m
                        var boundedOK = true
                        while lo > 0 && base[lo - 1] != 0x00 {
                            lo -= 1
                            if pos - lo > 512 {
                                boundedOK = false
                                break
                            }
                        }
                        if boundedOK {
                            while hi < n && base[hi] != 0x00 {
                                if hi - lo >= 512 {
                                    boundedOK = false
                                    break
                                }
                                hi += 1
                            }
                        }
                        if !boundedOK {
                            // Fast-skip past oversized NUL-less non-Go span (prevents O(N * 512) work on 32 MB NUL-less blobs)
                            let remAfterPos = n - (pos + 1)
                            let nextNulOffset: Int = {
                                guard remAfterPos > 0, let nulPtr = memchr(base.advanced(by: pos + 1), 0, remAfterPos) else {
                                    return n
                                }
                                return base.distance(to: nulPtr.assumingMemoryBound(to: UInt8.self))
                            }()
                            let nextGoStart = goSectionRanges
                                .filter { $0.lowerBound > pos }
                                .map(\.lowerBound)
                                .min() ?? n
                            let jumpTo = min(nextNulOffset, nextGoStart)
                            if jumpTo > pos + 1 {
                                pos = jumpTo
                                continue
                            }
                        } else {
                            var isCleanASCII = true
                            var hasAnySpace = false
                            for p in lo..<hi {
                                let b = base[p]
                                if (b < 0x20 && b != 0x0D && b != 0x0A) || b >= 0x7F {
                                    isCleanASCII = false
                                    break
                                }
                                if b == 0x20 || b == 0x0D || b == 0x0A {
                                    hasAnySpace = true
                                }
                            }
                            if isCleanASCII {
                                if kind == .exactPhrase {
                                    if lo == pos && hi == pos + m {
                                        return true
                                    }
                                } else if kind == .logTag {
                                    let hasColonNonSpace = (pos + m < hi && base[pos + m] == 0x3A)
                                        && (pos + m + 1 >= hi || base[pos + m + 1] != 0x20)
                                    if lo == pos && (
                                        hi == pos + m
                                        || hasColonNonSpace
                                        || hasLowerPrefix(targetLogSuffix, at: pos + m, end: hi)
                                    ) {
                                        return true
                                    }
                                } else if kind == .locPath && hasAnySpace && (hi - lo) <= 260 {
                                    // Raw HTTP request buffer (`"POST /clls/wloc HTTP/1.1\r\n..."` or `"POST /clls/wloc"`)
                                    let isPostOrGet = (pos == lo + 5 && hasLowerPrefix(postSpace, at: lo, end: pos))
                                        || (pos == lo + 4 && hasLowerPrefix(getSpace, at: lo, end: pos))
                                    if isPostOrGet {
                                        let after = pos + m
                                        let rightHTTP = (after == hi)
                                            || base[after] == 0x3F
                                            || base[after] == 0x23
                                            || base[after] == 0x0D
                                            || base[after] == 0x0A
                                            || hasLowerPrefix(httpSlash, at: after, end: hi)
                                        if rightHTTP { return true }
                                    }
                                } else if !hasAnySpace && (hi - lo) <= 260 {
                                    if kind == .flagOpt {
                                        let leftOK = (pos == lo) || base[pos - 1] == 0x3D || base[pos - 1] == 0x3A
                                        let rightOK = (pos + m == hi) || base[pos + m] == 0x3D
                                        if leftOK && rightOK { return true }
                                    } else if kind == .libOrModule {
                                        let leftOK = (pos == lo) || base[pos - 1] == 0x2F || base[pos - 1] == 0x3D || base[pos - 1] == 0x3A
                                        let rightOK = (pos + m == hi) || base[pos + m] == 0x2E || base[pos + m] == 0x2F
                                        if leftOK && rightOK { return true }
                                    } else if kind == .locPath {
                                        let leftOK = isValidWlocEndpointPrefix(base: base, spanStart: lo, matchPos: pos)
                                        let rightOK = (pos + m == hi)
                                            || base[pos + m] == 0x3F
                                            || base[pos + m] == 0x2F
                                            || base[pos + m] == 0x23
                                            || base[pos + m] == 0x24
                                        if leftOK && rightOK { return true }
                                    } else if kind == .locHost {
                                        let leftOK = (pos == lo)
                                            || (pos == lo + 2 && base[lo] == 0x2F && base[lo + 1] == 0x2F)
                                            || (pos >= lo + 3 && hasLowerPrefix(colonSlashSlash, at: pos - 3, end: pos))
                                        let rightOK = (pos + m == hi) || base[pos + m] == 0x2F || base[pos + m] == 0x3A
                                        if leftOK && rightOK { return true }
                                    }
                                }
                            }
                        }
                    }
                }
                pos += 1
            }
            return false
        }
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

    /// Detects forged FileProvider bookmark identifiers (`fp:/<blob>/<providerId>/<domain>/<item>`, including empty `<blob>` `fp:/<providerId>/...`
    /// and split-format `snprintf` relative traversal / `fid=` path literals `<providerId>/.../../../...` or `<providerId>/.../fid=...`)
    /// up to `PATH_MAX` (1024) printable ASCII bytes, including spaces in item paths and non-NUL binary `"book"` records,
    /// while never matching prose sentences containing whitespace prior to `<providerId>/`.
    private static func containsForgedFileProviderBookmarkTarget(in rawInput: Data, providerId: String) -> Bool {
        let bareSlashed = Array("\(providerId)/".utf8)
        let m = bareSlashed.count
        guard !providerId.isEmpty, rawInput.count >= m else { return false }
        let fpPrefix: [UInt8] = [0x66, 0x70, 0x3A, 0x2F] // "fp:/"
        let fidToken: [UInt8] = [0x66, 0x69, 0x64, 0x3D] // "fid="
        let maxWindow = Int(PATH_MAX)
        return rawInput.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            let n = raw.count
            let limit = n - m
            var j = 0
            while j <= limit {
                if base[j] == bareSlashed[0] {
                    var hit = true
                    for k in 1..<m where base[j + k] != bareSlashed[k] {
                        hit = false
                        break
                    }
                    if hit {
                        // Mode A: Preceded by `/` and `"fp:/"` within `maxWindow` non-whitespace printable ASCII bytes (`fp:/<blob>/<providerId>/...` or `fp:/<providerId>/...`)
                        if j >= 4 && base[j - 1] == 0x2F {
                            let backFloor = max(0, j - maxWindow)
                            var p = j - 1
                            while p >= backFloor {
                                let b = base[p]
                                if b <= 0x20 || b >= 0x7F {
                                    break
                                }
                                if p + 4 <= j
                                    && base[p] == fpPrefix[0]
                                    && base[p + 1] == fpPrefix[1]
                                    && base[p + 2] == fpPrefix[2]
                                    && base[p + 3] == fpPrefix[3] {
                                    return true
                                }
                                p -= 1
                            }
                        }
        // Mode B: NUL-terminated split-format relative path literal (`<providerId>/...`) with zero preceding whitespace
                        // and either directory traversal (`/../` or trailing `/..`) or FileProvider inode specifier (`fid=`).
                        if j == 0 || base[j - 1] == 0x00 || base[j - 1] == 0x2F {
                            let leftFloor = max(0, j - maxWindow)
                            var q = j - 1
                            var cleanNonSpacePrefix = true
                            while q >= 0 && base[q] != 0x00 {
                                if q < leftFloor || base[q] <= 0x20 || base[q] >= 0x7F {
                                    cleanNonSpacePrefix = false
                                    break
                                }
                                q -= 1
                            }
                            if cleanNonSpacePrefix {
                                let slashIdx = j + m - 1 // `base[slashIdx] == 0x2F`
                                let rightCeil = min(n, j + maxWindow)
                                var r = slashIdx
                                while r < rightCeil && base[r] >= 0x20 && base[r] < 0x7F {
                                    r += 1
                                }
                                if r == n || base[r] == 0x00 {
                                    // Scan `base[slashIdx..<r]` for `/..` boundary or `fid=`
                                    var sIdx = slashIdx
                                    while sIdx + 3 <= r {
                                        if base[sIdx] == 0x2F && base[sIdx + 1] == 0x2E && base[sIdx + 2] == 0x2E {
                                            if sIdx + 3 == r || base[sIdx + 3] == 0x2F {
                                                return true
                                            }
                                        }
                                        if sIdx + 4 <= r
                                            && base[sIdx] == fidToken[0]
                                            && base[sIdx + 1] == fidToken[1]
                                            && base[sIdx + 2] == fidToken[2]
                                            && base[sIdx + 3] == fidToken[3] {
                                            return true
                                        }
                                        sIdx += 1
                                    }
                                }
                            }
                        }
                    }
                }
                j += 1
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
        let objcProtoPfx: [UInt8] = Array("OBJC_PROTOCOL_$_".utf8)

        func matchesOptionalUnderscoreBoundary(at p: Int) -> Bool {
            if p == 0 || data[p - 1] == 0x00 {
                return true
            }
            if data[p - 1] == 0x5F && (p - 1 == 0 || data[p - 2] == 0x00) {
                return true
            }
            if data[p - 1] == 0x5F && p >= 2 && data[p - 2] == 0x5F && (p - 2 == 0 || data[p - 3] == 0x00) {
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
                if allowObjCClassABIPrefix && (hasExactPrefix(objcClassPfx, endingAt: idx) || hasExactPrefix(objcMetaPfx, endingAt: idx) || hasExactPrefix(objcProtoPfx, endingAt: idx)) {
                    return true
                }
            }
            searchStart = idx + 1
        }
        return false
    }

    /// Scans `rawInput` for NUL-bounded non-whitespace Swift mangled `@objc protocol` / `@objc class` runtime names
    /// (e.g. `_TtP<ModLen><Mod>34VCVoiceShortcutManagerXPCInterface_\0` in `__TEXT,__objc_classname` of `STRIP_STYLE=all` Release binaries)
    /// while rejecting prose sentences containing whitespace.
    private static func containsSwiftMangledStandaloneCString(
        in rawInput: Data,
        lenPrefixedUTF8: Data,
        expectedRulePattern: String
    ) -> Bool {
        guard !lenPrefixedUTF8.isEmpty, rawInput.count >= lenPrefixedUTF8.count else { return false }
        let data = rawInput.startIndex == 0 ? rawInput : Data(rawInput)
        let maxTokenLen = Int(PATH_MAX)
        var searchStart = 0
        while searchStart <= data.count - lenPrefixedUTF8.count {
            guard let found = data.range(of: lenPrefixedUTF8, options: [], in: searchStart..<data.count) else {
                return false
            }
            var lo = found.lowerBound
            var hi = found.upperBound
            var cleanToken = true
            while lo > 0 && data[lo - 1] != 0x00 {
                lo -= 1
                if found.upperBound - lo > maxTokenLen || data[lo] <= 0x20 || data[lo] >= 0x7F {
                    cleanToken = false
                    break
                }
            }
            if cleanToken {
                for p in found.lowerBound..<found.upperBound {
                    if data[p] <= 0x20 || data[p] >= 0x7F {
                        cleanToken = false
                        break
                    }
                }
            }
            if cleanToken {
                while hi < data.count && data[hi] != 0x00 {
                    if hi - lo >= maxTokenLen || data[hi] <= 0x20 || data[hi] >= 0x7F {
                        cleanToken = false
                        break
                    }
                    hi += 1
                }
            }
            if cleanToken && hi > lo {
                let token = String(decoding: data[lo..<hi], as: UTF8.self)
                let hasValidMangledRoot = token.hasPrefix("_Tt")
                    || token.hasPrefix("__Tt")
                    || token.hasPrefix("$s")
                    || token.hasPrefix("_$s")
                    || token.hasPrefix("$S")
                    || token.hasPrefix("_$S")
                    || token.hasPrefix("_T0")
                    || token.hasPrefix("__T0")
                    || token.hasPrefix("_PROTOCOL__Tt")
                    || token.hasPrefix("OBJC_PROTOCOL_$_")
                    || token.hasPrefix("_OBJC_PROTOCOL_$_")
                    || token.hasPrefix("__OBJC_PROTOCOL_$_")
                    || token.hasPrefix("OBJC_LABEL_PROTOCOL_$_")
                    || token.hasPrefix("_OBJC_LABEL_PROTOCOL_$_")
                    || token.hasPrefix("__OBJC_LABEL_PROTOCOL_$_")
                    || token.hasPrefix("OBJC_CLASS_$_")
                    || token.hasPrefix("_OBJC_CLASS_$_")
                if hasValidMangledRoot,
                   matchesStandaloneExploitSymbol(token)?.pattern == expectedRulePattern {
                    return true
                }
            }
            searchStart = found.lowerBound + 1
        }
        return false
    }
}
