//
//  ExpandedThreatCatalog.swift
//  WQGuardCore
//
//  Feature 27: Expanded Local Binary & Bundle Threat Signatures.
//  Detects Private Photos bypass, libbrotli CVE-2026-111497 supply chain notice,
//  repackaged crypto wallet/messenger impersonation, injected dylib/tweak enumeration,
//  background clipboard snooping tuples, and fake supervision inspection.
//

import Foundation

public enum ExpandedThreatCatalog {

    // MARK: - 1. Repackaged Crypto Wallet & Messenger Impersonation
    public struct ImpersonatedBrand: Sendable, Equatable {
        public let name: String
        public let bundleIdPatterns: [String]
        public let displayNames: [String]
        public let description: String
        public let descriptionEn: String

        public init(
            name: String,
            bundleIdPatterns: [String],
            displayNames: [String],
            description: String,
            descriptionEn: String = ""
        ) {
            self.name = name
            self.bundleIdPatterns = bundleIdPatterns
            self.displayNames = displayNames
            self.description = description
            self.descriptionEn = descriptionEn.isEmpty ? description : descriptionEn
        }

        public var localizedDescription: String {
            WQLocale.pick(en: descriptionEn, zh: description)
        }
    }

    public static let targetBrands: [ImpersonatedBrand] = [
        ImpersonatedBrand(
            name: "MetaMask",
            bundleIdPatterns: ["io.metamask", "metamask"],
            displayNames: ["metamask", "小狐狸"],
            description: "主流 Web3 以太坊钱包，常见伪造版本用于窃取助记词与私钥",
            descriptionEn: "Major Web3 Ethereum wallet; fake builds commonly harvest seed phrases and private keys"
        ),
        ImpersonatedBrand(
            name: "Trust Wallet",
            bundleIdPatterns: ["com.sixdays.trust", "trustwallet"],
            displayNames: ["trust wallet", "trustwallet"],
            description: "多链加密货币钱包，常见侧载重打包用于注入资产划转后门",
            descriptionEn: "Multi-chain crypto wallet; sideloaded clones frequently embed asset-draining backdoors"
        ),
        ImpersonatedBrand(
            name: "Phantom",
            bundleIdPatterns: ["app.phantom", "phantom"],
            displayNames: ["phantom"],
            description: "Solana / 多链钱包，钓鱼重打包高发目标",
            descriptionEn: "Solana / multi-chain wallet; frequent target of phishing repackages"
        ),
        ImpersonatedBrand(
            name: "OKX",
            bundleIdPatterns: ["com.okex.ios", "com.okinc.okx", "com.okx.ios"],
            displayNames: ["okx", "欧易", "歐易"],
            description: "加密货币交易所，钓鱼包通常伪装为企业版以盗取登录令牌与资金",
            descriptionEn: "Crypto exchange app; phishing builds pose as enterprise apps to steal login tokens and funds"
        ),
        ImpersonatedBrand(
            name: "Binance",
            bundleIdPatterns: ["com.binance.binance", "com.binance.ios"],
            displayNames: ["binance", "币安", "幣安"],
            description: "全球最大加密资产平台，非法分发包极高概率为账户凭证嗅探木马",
            descriptionEn: "Global crypto exchange; unofficial sideload builds are very likely credential-stealing trojans"
        ),
        ImpersonatedBrand(
            name: "TokenPocket",
            bundleIdPatterns: ["vip.mytokenpocket", "tokenpocket"],
            displayNames: ["tokenpocket", "tp钱包", "tp錢包"],
            description: "多链移动钱包，侧载伪装常用于自动签名恶意合约",
            descriptionEn: "Multi-chain mobile wallet; sideloaded clones are often used to auto-sign malicious contracts"
        ),
        ImpersonatedBrand(
            name: "imToken",
            bundleIdPatterns: ["im.token.app", "org.consenlabs.token"],
            displayNames: ["imtoken"],
            description: "去中心化钱包，二次打包常见后门",
            descriptionEn: "Decentralized crypto wallet; repackaged builds frequently carry backdoors"
        ),
        ImpersonatedBrand(
            name: "Bitget",
            bundleIdPatterns: ["com.bitkeep.wallet", "com.bitget.ios"],
            displayNames: ["bitget", "bitkeep"],
            description: "Web3 钱包与交易所应用",
            descriptionEn: "Web3 wallet and exchange app"
        ),
        ImpersonatedBrand(
            name: "Telegram",
            bundleIdPatterns: ["org.telegram.messenger", "org.telegram.telegram-ios"],
            displayNames: ["telegram", "纸飞机", "紙飛機", "tg"],
            description: "加密通讯软件，非官方重打包包常内嵌会话历史记录上传后门",
            descriptionEn: "Encrypted messenger; unofficial repackages often embed session token and chat exfiltration backdoors"
        )
    ]

    /// Additional major domestic / global messenger & payment apps frequently repackaged on sideload channels.
    public static let extraSideloadImpersonationTargets: [ImpersonatedBrand] = [
        ImpersonatedBrand(
            name: "WeChat (微信)",
            bundleIdPatterns: ["com.tencent.xin", "com.tencent.wx"],
            displayNames: ["微信", "wechat"],
            description: "国民级社交通讯与支付应用，第三方多开/防撤回重打包版本常见聊天记录与账密窃取插件",
            descriptionEn: "Major messaging & payment app; unofficial clone/tweak repackages frequently bundle credential or chat-history stealers"
        ),
        ImpersonatedBrand(
            name: "Alipay (支付宝)",
            bundleIdPatterns: ["com.alipay.iphoneclient"],
            displayNames: ["支付宝", "alipay"],
            description: "核心移动支付应用，严禁安装任何非 App Store 侧载篡改版本",
            descriptionEn: "Critical mobile payment app; never install any non-App Store sideloaded or modified build"
        ),
        ImpersonatedBrand(
            name: "WhatsApp",
            bundleIdPatterns: ["net.whatsapp.whatsapp"],
            displayNames: ["whatsapp"],
            description: "端到端加密通讯软件，非官方企业签/自签包常见会话劫持木马",
            descriptionEn: "End-to-end encrypted messenger; unofficial enterprise/sideloaded builds frequently carry session-hijacking trojans"
        )
    ]

    private static let extraProtectedVictimAppGroupTokens: [String] = [
        "sixdays", "okex", "okinc", "im.token", "consenlabs",
        "tencent.xin", "tencent.wx", "iphoneclient", "mytokenpocket",
        "coinbase", "bybit", "ledger", "onekey", "trustwallet",
        "metamask", "phantom", "imtoken", "tokenpocket", "bitkeep",
        "bitget", "okx", "binance", "telegram", "whatsapp",
        "alipay", "wechat"
    ]

    private static let protectedVictimAppGroupTokens: [String] = {
        var tokens = Set(extraProtectedVictimAppGroupTokens)
        for brand in targetBrands + extraSideloadImpersonationTargets {
            for pat in brand.bundleIdPatterns {
                let lower = pat.lowercased()
                if !lower.isEmpty { tokens.insert(lower) }
            }
            for dn in brand.displayNames {
                let lower = dn.lowercased()
                let isASCII = lower.unicodeScalars.allSatisfy { $0.isASCII }
                // Skip ultra-short 2-char ASCII acronyms like "tg" to avoid substring false positives ("netguard"),
                // while preserving 2-char CJK brand names ("微信", "币安", "欧易").
                if !isASCII || lower.count >= 3 {
                    tokens.insert(lower)
                }
            }
        }
        return tokens.sorted()
    }()

    /// Returns `true` when an App Group targets Apple system/first-party namespaces or known protected wallet/messenger/exchange brands
    /// (applying zero-width/NFKD/combining-mark/homoglyph folding). Empty strings, control characters, and enclosing marks fail closed (`true`).
    public static func isProtectedVictimOrAppleSystemAppGroup(_ rawGroup: String) -> Bool {
        let trimmed = rawGroup.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        let hasDisallowedScalar: (String) -> Bool = { text in
            text.unicodeScalars.contains { scalar in
                let v = scalar.value
                if v == 0x3164 || v == 0xFFA0 || v == 0x2800 || v == 0x180E || v == 0x115F || v == 0x1160 {
                    return true
                }
                if scalar.properties.isWhitespace {
                    return true
                }
                let cat = scalar.properties.generalCategory
                return cat == .control
                    || cat == .enclosingMark
                    || cat == .spaceSeparator
                    || cat == .lineSeparator
                    || cat == .paragraphSeparator
                    || cat == .privateUse
                    || cat == .surrogate
                    || cat == .unassigned
            }
        }
        guard !hasDisallowedScalar(trimmed) else { return true }
        let foldedLower = foldConfusablesToASCII(trimmed)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        guard !foldedLower.isEmpty, !hasDisallowedScalar(foldedLower) else { return true }
        if foldedLower == "group.com.apple"
            || foldedLower == "systemgroup.com.apple"
            || foldedLower.hasPrefix("group.com.apple.")
            || foldedLower.hasPrefix("systemgroup.com.apple.")
            || InstalledAppRegistryScanner.isAppleOwnedAppGroup(foldedLower) {
            return true
        }
        return protectedVictimAppGroupTokens.contains { foldedLower.contains($0) }
    }

    // MARK: - 2. Private Photos Bypass Signatures
    public static let photosFrameworks: Set<String> = [
        IOCTokenArmor.tPhotoLibFw,
        IOCTokenArmor.tAssetsLibFw
    ]

    public static let photosSymbols: Set<String> = [
        IOCTokenArmor.tPLPhotoLib,
        "_OBJC_CLASS_$_\(IOCTokenArmor.tPLPhotoLib)",
        "-[\(IOCTokenArmor.tPLPhotoLib)",
        "+[\(IOCTokenArmor.tPLPhotoLib)",
        IOCTokenArmor.tPhotoLibSvc,
        IOCTokenArmor.tSysPhotoLib,
        "sharedPhotoLibrary"
    ]

    /// Canonical deterministic evaluation order for `photosSymbols` (preferring `IOCTokenArmor.tPLPhotoLib` first)
    /// so emitted `ThreatIndicator.signature` and `matchedSymbols` never fluctuate across processes.
    public static let orderedPhotosSymbols: [String] = [
        IOCTokenArmor.tPLPhotoLib,
        "_OBJC_CLASS_$_\(IOCTokenArmor.tPLPhotoLib)",
        "-[\(IOCTokenArmor.tPLPhotoLib)",
        "+[\(IOCTokenArmor.tPLPhotoLib)",
        IOCTokenArmor.tPhotoLibSvc,
        IOCTokenArmor.tSysPhotoLib
    ]

    public static let photosEntitlementPrefix = "com.apple.private.photos."
    public static let photosBourgeoisieEntitlement = "com.apple.photos.bourgeoisie"

    // MARK: - 3. Bundled libbrotli Signatures
    public static let brotliDylibPatterns: [String] = [
        "libbrotli",
        "brotli.framework",
        "libbrotlidec"
    ]

    public static let brotliSymbols: Set<String> = [
        "BrotliDecoderDecompressStream",
        "BrotliDecoderCreateInstance",
        "BrotliDecoderDecompress"
    ]

    // MARK: - 4. Injected Hooking Frameworks & Tweaks
    public static let knownHookingFrameworks: [String] = [
        "CydiaSubstrate",
        "libsubstitute",
        "ElleKit",
        "libhooker",
        "FridaGadget",
        "Shadow",
        "Choicy"
    ]

    public static let suspiciousTweakPatterns: [String] = [
        "inject",
        "hook",
        "tweak",
        "patch",
        "crack",
        "substitute"
    ]

    // MARK: - 5. Clipboard Snooping Signatures
    public static let backgroundModesRequiringInspection: Set<String> = [
        "audio",
        "location",
        "voip"
    ]

    public static let pasteboardSymbols: Set<String> = [
        IOCTokenArmor.tUIPasteboard,
        IOCTokenArmor.tGenPasteboard,
        "\(IOCTokenArmor.tUIPasteboard)NameGeneral",
        "_OBJC_CLASS_$_\(IOCTokenArmor.tUIPasteboard)",
        "-[\(IOCTokenArmor.tUIPasteboard) string]",
        "-[\(IOCTokenArmor.tUIPasteboard) strings]"
    ]

    // MARK: - Evaluators

    /// 1. Evaluates Private Photos Bypass indicators.
    public static func evaluatePhotosBypass(
        linkedDylibs: [String],
        symbols: [String],
        entitlements: [String: Any],
        cryptid: UInt32
    ) -> [ThreatIndicator] {
        var indicators: [ThreatIndicator] = []

        // Framework checks (case-insensitive for case-altered filesystem or re-linked paths)
        for dylib in linkedDylibs {
            let lowerDylib = dylib.lowercased()
            for fw in photosFrameworks {
                if lowerDylib.contains(fw.lowercased()) {
                    indicators.append(ThreatIndicator(
                        signature: fw,
                        description: WQLocale.pick(
                            en: "Unauthorized linkage to private Apple Photos framework \(fw), enabling silent photo library access without TCC consent (CVE-2026-112676 vector).",
                            zh: "应用非法链接了 Apple 内部相册私有框架 \(fw)。可在未经 TCC 提示下直接读取用户相册 (CVE-2026-112676 攻击向量)。"
                        ),
                        category: "Private Photos Bypass",
                        location: "LC_LOAD_DYLIB: \(dylib)",
                        severity: .highRisk
                    ))
                }
            }
        }

        // Symbol checks (deterministic canonical order so signature never depends on Set hash randomization)
        let privateSelectorsOnly: Set<String> = [IOCTokenArmor.tSysPhotoLib]
        for sym in symbols {
            for targetSym in orderedPhotosSymbols {
                let matched = privateSelectorsOnly.contains(targetSym) ? (sym == targetSym || sym.contains(" \(targetSym)]")) : sym.contains(targetSym)
                if matched {
                    indicators.append(ThreatIndicator(
                        signature: targetSym,
                        description: WQLocale.pick(
                            en: "Binary imports private Apple Photos symbol \(sym), indicating potential unauthorized photo exfiltration.",
                            zh: "二进制包含私有相册调用符号 \(sym)，疑似利用私有接口窃取系统照片。"
                        ),
                        category: "Private Photos Bypass",
                        location: "LC_SYMTAB: \(sym)",
                        severity: .highRisk
                    ))
                    break
                }
            }
        }

        // Entitlement checks (ignore inactive `false` / `0` / empty collection or string placeholders)
        for (key, val) in entitlements {
            if isInactiveEntitlementValue(val) {
                continue
            }
            if key.hasPrefix(photosEntitlementPrefix) || key == photosBourgeoisieEntitlement {
                indicators.append(ThreatIndicator(
                    signature: key,
                    description: WQLocale.pick(
                        en: "Declares restricted Apple private Photos entitlement (\(key)), bypassing TCC privacy protections.",
                        zh: "声明了 Apple 内部相册私有 Entitlement (\(key))，可规避相册隐私受控保护。"
                    ),
                    category: "Private Photos Bypass",
                    location: "CSBlob Entitlements",
                    severity: .highRisk
                ))
            }
        }

        return indicators
    }

    /// 2. Evaluates bundled libbrotli supply chain risk.
    public static func evaluateBrotliSupplyChain(
        linkedDylibs: [String],
        symbols: [String]
    ) -> [ThreatIndicator] {
        var indicators: [ThreatIndicator] = []

        for dylib in linkedDylibs {
            let lower = dylib.lowercased()
            for pattern in brotliDylibPatterns {
                if lower.contains(pattern) {
                    indicators.append(ThreatIndicator(
                        signature: pattern,
                        description: WQLocale.pick(
                            en: "Bundles embedded libbrotli library (\(dylib)). Verify bundled version is >= 1.2.1; earlier versions suffer from a CVSS 9.2 heap OOB write RCE (CVE-2026-111497 / HTTP2Shell).",
                            zh: "应用内嵌打包了 libbrotli 动态库 (\(dylib))。请核验版本是否 >= 1.2.1，早期版本存在 CVSS 9.2 堆溢出远程代码执行高危漏洞 (CVE-2026-111497 / HTTP2Shell)。"
                        ),
                        category: "Supply Chain Notice (libbrotli)",
                        location: "LC_LOAD_DYLIB: \(dylib)",
                        severity: .caution
                    ))
                    break
                }
            }
        }

        for sym in symbols {
            let cleanSym = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
            if brotliSymbols.contains(cleanSym) || brotliSymbols.contains(sym) {
                indicators.append(ThreatIndicator(
                    signature: cleanSym,
                    description: WQLocale.pick(
                        en: "Binary contains libbrotli decoder symbol \(sym). Unpatched static builds may be exposed to CVE-2026-111497.",
                        zh: "二进制包含 libbrotli 解码符号 \(sym)。若内嵌库未打补丁，可能受 CVE-2026-111497 漏洞威胁。"
                    ),
                    category: "Supply Chain Notice (libbrotli)",
                    location: "LC_SYMTAB: \(sym)",
                    severity: .caution
                ))
                break
            }
        }

        return indicators
    }

    private static let confusableScalarToASCII: [UInt32: Character] = [
        // Latin Extended / IPA visual lookalikes not folded by NFKC
        0x0131: "i", 0x0141: "L", 0x0142: "l", 0x0251: "a", 0x0261: "g", 0x026A: "i",
        0x0274: "n", 0x0280: "r", 0x028F: "y", 0x0299: "b", 0x029C: "h", 0x029F: "l",
        0x1D00: "a", 0x1D04: "c", 0x1D05: "d", 0x1D07: "e", 0x1D0D: "m", 0x1D0F: "o",
        0x1D18: "p", 0x1D1B: "t", 0x1D1C: "u", 0x1D20: "v", 0x1D21: "w", 0x1D22: "z",
        // Cyrillic uppercase -> Latin uppercase (preserves CamelCase splits like "МеtаМаsk")
        0x0410: "A", 0x0412: "B", 0x0421: "C", 0x0415: "E", 0x0405: "S", 0x0406: "I",
        0x0408: "J", 0x041A: "K", 0x041C: "M", 0x041D: "H", 0x041E: "O", 0x0420: "P",
        0x0422: "T", 0x0425: "X", 0x0423: "Y", 0x04C0: "I", 0x050C: "G", 0x051C: "W",
        // Cyrillic lowercase -> Latin lowercase
        0x0430: "a", 0x0435: "e", 0x0455: "s", 0x0456: "i", 0x0458: "j", 0x043A: "k",
        0x043C: "m", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0442: "t", 0x0443: "y",
        0x0445: "x", 0x04BB: "h", 0x04CF: "l", 0x0501: "d", 0x051D: "w",
        // Greek uppercase & lowercase confusables (including micro sign 0x00B5 -> 0x03BC after NFKC)
        0x00B5: "m",
        0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H", 0x0399: "I",
        0x039A: "K", 0x039C: "M", 0x039D: "N", 0x039F: "O", 0x03A1: "P", 0x03A4: "T",
        0x03A5: "Y", 0x03A7: "X",
        0x03B1: "a", 0x03B5: "e", 0x03B9: "i", 0x03BA: "k", 0x03BC: "m", 0x03BD: "v",
        0x03BF: "o", 0x03C1: "p", 0x03C4: "t", 0x03C5: "u", 0x03C7: "x",
        // Armenian confusables commonly abused in wallet phishing
        0x054D: "U", 0x0555: "O", 0x0570: "h", 0x0578: "n", 0x057D: "u", 0x0584: "p", 0x0585: "o",
        // Cherokee lookalikes
        0x13AA: "A", 0x13AC: "E", 0x13B7: "M", 0x13C2: "h", 0x13DA: "S", 0x13DE: "L",
        0x13DF: "C", 0x13E2: "P", 0x13E6: "K", 0x13F4: "B"
    ]

    /// Strips zero-width/format/variation-selector characters, applies NFKD decomposition before stripping combining marks
    /// (so combining diacritics on Latin vowels like `e\u{0301}` or precomposed `é` fold to ASCII `e` rather than recomposing),
    /// re-normalizes via NFKC, and maps Cyrillic/Greek/Armenian/Latin-Extended visual homoglyphs to ASCII while leaving CJK characters untouched.
    public static func foldConfusablesToASCII(_ input: String) -> String {
        let strippedScalars = input.unicodeScalars.filter { scalar in
            let v = scalar.value
            if v == 0x00AD || (v >= 0x200B && v <= 0x200F) || (v >= 0x2060 && v <= 0x206F)
                || (v >= 0xFE00 && v <= 0xFE0F) || v == 0xFEFF || (v >= 0xE0100 && v <= 0xE01EF) {
                return false
            }
            return scalar.properties.generalCategory != .format
        }
        let nfkd = String(String.UnicodeScalarView(strippedScalars)).decomposedStringWithCompatibilityMapping
        let strippedMarks = nfkd.unicodeScalars.filter { scalar in
            let cat = scalar.properties.generalCategory
            return cat != .nonspacingMark && cat != .enclosingMark && cat != .spacingMark
        }
        let nfkc = String(String.UnicodeScalarView(strippedMarks)).precomposedStringWithCompatibilityMapping
        var out: [Character] = []
        out.reserveCapacity(nfkc.count)
        for scalar in nfkc.unicodeScalars {
            if let mapped = confusableScalarToASCII[scalar.value] {
                out.append(mapped)
            } else {
                let cat = scalar.properties.generalCategory
                if cat != .nonspacingMark && cat != .enclosingMark && cat != .spacingMark {
                    out.append(Character(scalar))
                }
            }
        }
        return String(out)
    }

    /// Extracts lowercase ASCII brand tokens from an original-case display name, splitting on:
    /// - Non-ASCII boundaries (e.g. `"WeChat多开"` -> `"WeChat"`),
    /// - Punctuation / whitespace,
    /// - CamelCase transitions (`"TelegramX"` -> `"telegram"`, `"x"`; `"MetaMaskWallet"` -> `"meta"`, `"mask"`, `"wallet"`, `"metamask"`),
    /// - Acronym-to-word transitions (`"OKXWallet"` -> `"okx"`, `"wallet"`; `"TGPro"` -> `"tg"`, `"pro"`),
    /// as well as NFKC/homoglyph-folded visual lookalikes (`"МеtаМаsk"`, `"ＭｅｔａＭａｓｋ"`).
    public static func extractBrandTokens(from rawDisplayName: String) -> Set<String> {
        var tokens = extractASCIIBrandTokensSinglePass(from: rawDisplayName)
        let folded = foldConfusablesToASCII(rawDisplayName)
        if folded != rawDisplayName {
            tokens.formUnion(extractASCIIBrandTokensSinglePass(from: folded))
        }
        return tokens
    }

    private static func extractASCIIBrandTokensSinglePass(from text: String) -> Set<String> {
        var tokens: Set<String> = []
        let asciiWords = text.split { !$0.isASCII || (!$0.isLetter && !$0.isNumber) }

        var lowerWords: [String] = []
        for wordSub in asciiWords {
            let chars = Array(wordSub)
            guard !chars.isEmpty else { continue }
            let wholeLower = String(chars).lowercased()
            tokens.insert(wholeLower)
            lowerWords.append(wholeLower)

            var subTokens: [String] = []
            var current: [Character] = [chars[0]]
            for i in 1..<chars.count {
                let prev = chars[i - 1]
                let cur = chars[i]
                let lowerToUpper = prev.isLowercase && cur.isUppercase
                let acronymToWord = prev.isUppercase && cur.isUppercase && (i + 1 < chars.count && chars[i + 1].isLowercase)
                let letterDigitSplit = (prev.isLetter && cur.isNumber) || (prev.isNumber && cur.isLetter)

                if lowerToUpper || acronymToWord || letterDigitSplit {
                    subTokens.append(String(current).lowercased())
                    current = [cur]
                } else {
                    current.append(cur)
                }
            }
            subTokens.append(String(current).lowercased())

            for t in subTokens where !t.isEmpty {
                tokens.insert(t)
            }
            // Include contiguous camel-pair bigrams (e.g. Meta+Mask -> metamask, Trust+Wallet -> trustwallet, We+Chat -> wechat)
            if subTokens.count >= 2 {
                for i in 0..<(subTokens.count - 1) {
                    tokens.insert(subTokens[i] + subTokens[i + 1])
                }
            }
        }
        // Include adjacent separated-word bigrams >= 6 chars (e.g. "Meta Mask" / "Meta-Mask" -> "metamask", "Token Pocket" -> "tokenpocket")
        if lowerWords.count >= 2 {
            for i in 0..<(lowerWords.count - 1) {
                let joined = lowerWords[i] + lowerWords[i + 1]
                if joined.count >= 6 {
                    tokens.insert(joined)
                }
            }
        }

        return tokens
    }

    /// 3. Evaluates repackaged crypto wallet and messenger impersonation.
    public static func evaluateImpersonation(
        bundleId: String?,
        displayName: String?,
        installChannel: InstallChannel,
        cryptid: UInt32
    ) -> [ThreatIndicator] {
        // Only sideloaded or enterprise packages (cryptid == 0) can be unauthorized repackages
        guard cryptid == 0, installChannel == .developerSideloaded || installChannel == .enterpriseInHouse else {
            return []
        }

        var indicators: [ThreatIndicator] = []
        let rawBid = foldConfusablesToASCII((bundleId ?? "").trimmingCharacters(in: .whitespacesAndNewlines)).lowercased()
        let trimmedOrigName = (displayName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rawName = trimmedOrigName.lowercased()
        let foldedName = foldConfusablesToASCII(trimmedOrigName).lowercased()
        let asciiTokens = extractBrandTokens(from: trimmedOrigName)

        for brand in targetBrands {
            let matchBid = !rawBid.isEmpty && brand.bundleIdPatterns.contains { pat in
                rawBid == pat
                    || rawBid.hasPrefix(pat + ".")
                    || rawBid.contains("." + pat + ".")
                    || rawBid.hasSuffix("." + pat)
            }
            let matchName = (!rawName.isEmpty || !foldedName.isEmpty) && brand.displayNames.contains { pat in
                let isASCII = pat.unicodeScalars.allSatisfy { $0.isASCII }
                if isASCII && !pat.contains(" ") {
                    // Single-word ASCII brand/alias (e.g., "tg", "okx", "telegram", "metamask"): require exact word/camel token boundary
                    // so substrings inside unrelated words ("NetGuard", "PostgREST", "GitGraph", "ZeroTrust") never false-positive.
                    return rawName == pat || foldedName == pat || asciiTokens.contains(pat)
                }
                return rawName == pat || rawName.contains(pat) || foldedName == pat || foldedName.contains(pat)
            }

            if matchBid || matchName {
                indicators.append(ThreatIndicator(
                    signature: "IMPERSONATION:\(brand.name)",
                    description: WQLocale.pick(
                        en: "HIGH RISK: Sideloaded unencrypted package impersonates '\(brand.name)'. Official releases ship exclusively via the App Store; unofficial repackages are prime vectors for seed-phrase/fund drainers. \(brand.localizedDescription).",
                        zh: "高危告警：侧载未加密软件包冒充知名应用 '\(brand.name)'。官方应用仅通过 App Store 发行，非官方重打包版本为高危助记词/资金窃取木马（Drainer）！\(brand.description)。"
                    ),
                    category: "Wallet/Messenger Impersonation",
                    location: "BundleID: \(bundleId ?? "nil"), Name: \(displayName ?? "nil")",
                    severity: .highRisk
                ))
            }
        }

        return indicators
    }

    /// 4. Enumerates injected dylibs and modded tweak frameworks.
    public static func evaluateInjectedDylibs(
        linkedDylibs: [String]
    ) -> [ThreatIndicator] {
        var indicators: [ThreatIndicator] = []
        var flaggedFiles: Set<String> = []

        for dylib in linkedDylibs {
            let lowerDylib = dylib.lowercased()
            var matchedKnownHooker = false
            // Check for explicit hooking frameworks (case-insensitive)
            for hooker in knownHookingFrameworks {
                if lowerDylib.contains(hooker.lowercased()) {
                    indicators.append(ThreatIndicator(
                        signature: hooker,
                        description: WQLocale.pick(
                            en: "Binary links hooking/injection framework \(hooker), indicating third-party tampering and runtime method-swizzling capabilities.",
                            zh: "二进制加载了越狱挂钩与注入框架 \(hooker)，表明该软件包已被第三方二次篡改并具备动态方法挂钩能力。"
                        ),
                        category: "Injected Tweak / Modded IPA",
                        location: "LC_LOAD_DYLIB: \(dylib)",
                        severity: .caution
                    ))
                    matchedKnownHooker = true
                }
            }
            if matchedKnownHooker {
                continue
            }

            let filename = (dylib as NSString).lastPathComponent.lowercased()
            guard !filename.isEmpty else { continue }

            // Dedicated sideload tweak injection folders (.app/Dylibs/* or .app/DynamicLibraries/*)
            let isInSideloadTweakFolder =
                lowerDylib.hasPrefix("@executable_path/dylibs/") ||
                lowerDylib.hasPrefix("@executable_path/dynamiclibraries/") ||
                lowerDylib.hasPrefix("@loader_path/dylibs/") ||
                lowerDylib.hasPrefix("@loader_path/dynamiclibraries/") ||
                lowerDylib.contains("/dylibs/") ||
                lowerDylib.contains("/dynamiclibraries/")

            if isInSideloadTweakFolder && filename.hasSuffix(".dylib") {
                if flaggedFiles.insert(filename).inserted {
                    indicators.append(ThreatIndicator(
                        signature: filename,
                        description: WQLocale.pick(
                            en: "Detected dynamic library in sideload tweak folder: \(filename) (commonly injected by Feather / Cyan / Azule). Verify origin before installing.",
                            zh: "检测到侧载注入目录动态库: \(filename)（常见于 Feather / Cyan / Azule 第三方插件注入），请核实注入组件来源。"
                        ),
                        category: "Injected Tweak / Modded IPA",
                        location: "Embedded Dylib: \(dylib)",
                        severity: .caution
                    ))
                }
                continue
            }

            // Check non-system @executable_path/, @loader_path/, or @rpath/ tweaks
            if lowerDylib.hasPrefix("@executable_path/") || lowerDylib.hasPrefix("@loader_path/") || lowerDylib.hasPrefix("@rpath/") {
                for pattern in suspiciousTweakPatterns {
                    if filename.contains(pattern) {
                        if flaggedFiles.insert(filename).inserted {
                            indicators.append(ThreatIndicator(
                                signature: filename,
                                description: WQLocale.pick(
                                    en: "Detected embedded tweak or suspicious injected dynamic library: \(filename)",
                                    zh: "检测到内嵌可疑注入插件或外挂动态库: \(filename)"
                                ),
                                category: "Injected Tweak / Modded IPA",
                                location: "LC_LOAD_DYLIB: \(dylib)",
                                severity: .caution
                            ))
                        }
                        break
                    }
                }
            }
        }

        return indicators
    }

    /// 5. Evaluates background clipboard snooping behavioral tuple.
    public static func evaluateClipboardSnooping(
        backgroundModes: [String],
        symbols: [String],
        cryptid: UInt32
    ) -> ThreatIndicator? {
        // App must have persistent background mode and be unencrypted
        guard cryptid == 0 else { return nil }
        let normalizedModes = backgroundModes.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        let matchedModes = normalizedModes.filter { backgroundModesRequiringInspection.contains($0) }
        guard !matchedModes.isEmpty else { return nil }

        // Binary references UIPasteboard
        let hasPasteboard = symbols.contains { sym in
            pasteboardSymbols.contains { sym.contains($0) }
        }

        if hasPasteboard {
            let modesStr = matchedModes.joined(separator: ", ")
            return ThreatIndicator(
                signature: "UIBackgroundModes(\(modesStr))+UIPasteboard",
                description: WQLocale.pick(
                    en: "Background clipboard snooping tuple detected: persistent background modes (\(modesStr)) combined with UIPasteboard symbols. High probability of silently harvesting copied seed phrases or passwords.",
                    zh: "检测到后台剪贴板监听特征元组：应用声明了常驻后台模式 (\(modesStr)) 且二进制引用了 UIPasteboard 读取接口。极高概率用于在后台持续轮询窃取用户复制的助记词或密码凭证。"
                ),
                category: "Background Clipboard Snooping",
                location: "Info.plist + LC_SYMTAB",
                severity: .highRisk
            )
        }

        return nil
    }

    /// 6. Inspects system configuration profiles for fake supervision in 100% read-only mode (strict O_NOFOLLOW).
    public static func evaluateSupervision(
        containerRoot: URL
    ) -> [ThreatIndicator] {
        var indicators: [ThreatIndicator] = []
        let cloudConfigURL = containerRoot
            .appendingPathComponent("systemgroup.com.apple.configurationprofiles")
            .appendingPathComponent("Library")
            .appendingPathComponent("ConfigurationProfiles")
            .appendingPathComponent("CloudConfigurationDetails.plist")

        switch ContainerScanner.readBoundedRegularFileNoFollow(
            rootURL: containerRoot,
            relativeComponents: [
                "systemgroup.com.apple.configurationprofiles",
                "Library",
                "ConfigurationProfiles",
                "CloudConfigurationDetails.plist"
            ]
        ) {
        case .success(let maybeData):
            guard let data = maybeData,
                  let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
                return []
            }
            let isSupervised = (plist["IsSupervised"] as? Bool == true) ||
                ((plist["IsSupervised"] as? NSNumber)?.int64Value ?? 0) != 0
            if isSupervised {
                indicators.append(ThreatIndicator(
                    signature: "CloudConfigurationDetails.IsSupervised=true",
                    description: WQLocale.pick(
                        en: "HIGH RISK: Spoofed corporate supervision state (IsSupervised == true) detected. On un-enrolled retail devices this can cause an Infinite Setup Assistant Loop or unauthorized MDM policy enforcement.",
                        zh: "高危告警：检测到当前设备处于伪装企业受监管状态 (IsSupervised == true)。零售设备若未授权注册 Apple Business Manager，将引发无限设置向导死锁（Infinite Setup Assistant Loop）或被第三方 MDM 远程下发恶意策略。"
                    ),
                    category: "Fake Supervision / Rogue Profile",
                    location: cloudConfigURL.path,
                    severity: .highRisk
                ))
            } else {
                indicators.append(ThreatIndicator(
                    signature: "CloudConfigurationDetails.plist (Residual)",
                    description: WQLocale.pick(
                        en: "Residual non-standard CloudConfigurationDetails.plist file detected, which may trigger configuration validation errors.",
                        zh: "检测到系统残留的非标准 CloudConfigurationDetails.plist 文件。可能导致后续系统配置文件校验报错。"
                    ),
                    category: "Fake Supervision / Rogue Profile",
                    location: cloudConfigURL.path,
                    severity: .caution
                ))
            }
        case .failure(let hazard):
            switch hazard {
            case .symlinkDetected(let symPath):
                indicators.append(ThreatIndicator(
                    signature: "CloudConfigurationDetails.SymlinkHazard",
                    description: WQLocale.pick(
                        en: "HIGH RISK: ConfigurationProfiles supervision path '\(symPath)' has been replaced with a symbolic link, indicating symlink redirect tampering.",
                        zh: "高危告警：监管配置路径 '\(symPath)' 被替换为符号链接，存在跨容器符号链接重定向篡改风险。"
                    ),
                    category: "Fake Supervision / Rogue Profile",
                    location: symPath,
                    severity: .highRisk
                ))
            case .specialFileDetected(let specPath):
                indicators.append(ThreatIndicator(
                    signature: "CloudConfigurationDetails.SpecialFileHazard",
                    description: WQLocale.pick(
                        en: "Non-regular or oversized file detected at '\(specPath)' inside ConfigurationProfiles.",
                        zh: "在 ConfigurationProfiles 路径 '\(specPath)' 检测到非常规特殊文件或超大文件。"
                    ),
                    category: "Fake Supervision / Rogue Profile",
                    location: specPath,
                    severity: .caution
                ))
            }
        }

        return indicators
    }

    /// Returns `true` when an entitlement value is an explicit boolean `false` or numeric integer `0` placeholder
    /// (e.g. `Bool(false)`, `Int(0)`, `Int64(0)`, `UInt64(0)`, or non-CFBoolean `NSNumber(value: 0)` from XML/DER blobs).
    private static func isExplicitFalseOrZeroEntitlementValue(_ val: Any?) -> Bool {
        guard let val else { return false }
        if let boolVal = val as? Bool {
            return !boolVal
        }
        if let intVal = val as? Int {
            return intVal == 0
        }
        if let int64Val = val as? Int64 {
            return int64Val == 0
        }
        if let uint64Val = val as? UInt64 {
            return uint64Val == 0
        }
        if let int32Val = val as? Int32 {
            return int32Val == 0
        }
        if let numVal = val as? NSNumber {
            return numVal.int64Value == 0 && numVal.doubleValue == 0.0
        }
        return false
    }

    /// Returns `true` when an entitlement value carries no active grant (`nil`, `NSNull`, `false`, `0`,
    /// empty/whitespace `String`, empty `[Any]` / `[String: Any]`, or nested collections of inactive placeholders).
    internal static func isInactiveEntitlementValue(_ val: Any?, depth: Int = 0) -> Bool {
        guard depth < 32 else { return false }
        guard let val else { return true }
        if val is NSNull {
            return true
        }
        if isExplicitFalseOrZeroEntitlementValue(val) {
            return true
        }
        if let str = val as? String {
            return str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        if let arr = val as? [Any] {
            return arr.isEmpty || arr.allSatisfy { isInactiveEntitlementValue($0, depth: depth + 1) }
        }
        if let dict = val as? [String: Any] {
            return dict.isEmpty || dict.values.allSatisfy { isInactiveEntitlementValue($0, depth: depth + 1) }
        }
        return false
    }

    /// 7. Evaluates AudioMxd Microphone TCC Bypass (CVE-2026-65339) indicators.
    public static func evaluateAudioMxdBypass(
        linkedDylibs: [String],
        symbols: [String],
        entitlements: [String: Any],
        cryptid: UInt32
    ) -> [ThreatIndicator] {
        var indicators: [ThreatIndicator] = []
        var emittedSignatures: Set<String> = []

        // Entitlement checks (ignore inactive placeholders)
        for key in entitlements.keys.sorted() {
            if isInactiveEntitlementValue(entitlements[key]) {
                continue
            }
            if key.hasPrefix("com.apple.private.mediaexperience") || key.hasPrefix("com.apple.private.cmsession") {
                let sig = "CVE-2026-65339:\(key)"
                if emittedSignatures.insert(sig).inserted {
                    indicators.append(ThreatIndicator(
                        signature: sig,
                        description: WQLocale.pick(
                            en: "Declares restricted Apple private AudioMxd / MediaExperience entitlement (\(key)), enabling microphone TCC privacy bypass (CVE-2026-65339).",
                            zh: "声明了 Apple 私有 AudioMxd / MediaExperience 权限 (\(key))，可绕过系统麦克风 TCC 隐私授权保护 (CVE-2026-65339)。"
                        ),
                        category: "AudioMxd Mic TCC Bypass (CVE-2026-65339)",
                        location: "CSBlob Entitlements",
                        severity: .highRisk
                    ))
                }
            }
        }

        // Binary checks on unencrypted images (never flag AudioToolbox/AVFAudio/AURemoteIO)
        if cryptid == 0 {
            let mediaFwToken = IOCTokenArmor.tMediaExpFw
            let lowerMediaFw = mediaFwToken.lowercased()
            if let mediaRule = SignatureCatalog.standaloneExploitDylibRules[mediaFwToken] {
                for dylib in linkedDylibs where dylib.lowercased().contains(lowerMediaFw) {
                    if emittedSignatures.insert(mediaRule.pattern).inserted {
                        indicators.append(mediaRule.toIndicator(at: "LC_LOAD_DYLIB: \(dylib)"))
                    }
                }
            }

            let targetSymbolKeys = [IOCTokenArmor.tCMSessionSetProp, IOCTokenArmor.tAudioSessionSetCMProp]
            for targetKey in targetSymbolKeys {
                guard let rule = SignatureCatalog.standaloneExploitSymbolRules[targetKey] else { continue }
                for sym in symbols {
                    let cleanSym = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
                    if cleanSym == targetKey || sym.contains(targetKey) {
                        if emittedSignatures.insert(rule.pattern).inserted {
                            indicators.append(rule.toIndicator(at: "LC_SYMTAB: \(sym)"))
                        }
                        break
                    }
                }
            }
        }

        return indicators
    }

    /// 8. Evaluates BookRestore / bl_sbx escape and MobileGestalt system tampering indicators.
    public static func evaluateBookRestoreAndGestalt(
        linkedDylibs: [String],
        textStrings: [String],
        entitlements: [String: Any],
        cryptid: UInt32
    ) -> [ThreatIndicator] {
        var indicators: [ThreatIndicator] = []
        var emittedSignatures: Set<String> = []

        // Entitlement checks (ignore inactive placeholders)
        for key in entitlements.keys.sorted() {
            if isInactiveEntitlementValue(entitlements[key]) {
                continue
            }
            if key.hasPrefix("com.apple.private.bookassetd") || key.hasPrefix(IOCTokenArmor.tStorePrivPrefix) {
                let sig = "BookRestore:\(key)"
                if emittedSignatures.insert(sig).inserted {
                    indicators.append(ThreatIndicator(
                        signature: sig,
                        description: WQLocale.pick(
                            en: "Declares restricted Apple private bookstore/asset daemon entitlement (\(key)), associated with BookRestore / bl_sbx sandbox escape primitives.",
                            zh: "声明了 Apple 私有图书资源守护进程权限 (\(key))，与 BookRestore / bl_sbx 沙盒逃逸利用特征关联。"
                        ),
                        category: "BookRestore / bl_sbx Escape",
                        location: "CSBlob Entitlements",
                        severity: .highRisk
                    ))
                }
            } else if key.hasPrefix("com.apple.private.MobileGestalt") {
                let sig = "MobileGestaltTamper:\(key)"
                if emittedSignatures.insert(sig).inserted {
                    indicators.append(ThreatIndicator(
                        signature: sig,
                        description: WQLocale.pick(
                            en: "Declares restricted Apple private MobileGestalt entitlement (\(key)), enabling system device-capability plist tampering.",
                            zh: "声明了 Apple 私有 MobileGestalt 特权 (\(key))，可用于篡改系统设备配置属性列表。"
                        ),
                        category: "MobileGestalt System Tampering",
                        location: "CSBlob Entitlements",
                        severity: .highRisk
                    ))
                }
            }
        }

        // Binary dylib & string checks on unencrypted images
        if cryptid == 0 {
            let bookFwToken = IOCTokenArmor.tBookPrivFw
            let lowerBookFw = bookFwToken.lowercased()
            if let bookRule = SignatureCatalog.standaloneExploitDylibRules[bookFwToken] {
                for dylib in linkedDylibs where dylib.lowercased().contains(lowerBookFw) {
                    if emittedSignatures.insert(bookRule.pattern).inserted {
                        indicators.append(bookRule.toIndicator(at: "LC_LOAD_DYLIB: \(dylib)"))
                    }
                }
            }

            for key in SignatureCatalog.standaloneExploitStringRules.keys.sorted() {
                guard let rule = SignatureCatalog.standaloneExploitStringRules[key],
                      rule.pattern.hasPrefix("BookRestore:") || rule.pattern.hasPrefix("MobileGestaltTamper:") else {
                    continue
                }
                for str in textStrings where str.contains(key) {
                    if emittedSignatures.insert(rule.pattern).inserted {
                        indicators.append(rule.toIndicator(at: "__TEXT: \(str)"))
                    }
                    break
                }
            }
        }

        return indicators
    }

    /// 9. Evaluates AccessorySetupKit Bluetooth TCC Bypass (CVE-2026-84493) indicators.
    public static func evaluateAccessorySetupBypass(
        linkedDylibs: [String],
        symbols: [String],
        infoPlist: [String: Any],
        entitlements: [String: Any],
        installChannel: InstallChannel,
        cryptid: UInt32,
        codeSignatureTrust: CodeSignatureTrustDisposition = .appleAppStoreVerified,
        hasMissingCodeSignature: Bool = false
    ) -> [ThreatIndicator] {
        let effectiveEntChannel: InstallChannel = (installChannel == .appStore && hasMissingCodeSignature)
            ? .developerSideloaded
            : installChannel

        var indicators: [ThreatIndicator] = []

        // 1. Private AccessorySetupKit entitlements on non-App Store builds
        if effectiveEntChannel != .appStore {
            let matchedAccessoryEntKeys = entitlements.keys.sorted().filter { key in
                if isInactiveEntitlementValue(entitlements[key]) {
                    return false
                }
                return key.hasPrefix("com.apple.private.accessorysetupkit")
            }
            if !matchedAccessoryEntKeys.isEmpty {
                let joined = matchedAccessoryEntKeys.joined(separator: ", ")
                indicators.append(ThreatIndicator(
                    signature: "CVE-2026-84493:PrivateAccessoryEntitlement",
                    description: WQLocale.pick(
                        en: "Declares restricted Apple private AccessorySetupKit entitlement (\(joined)) on non-App Store build, enabling Bluetooth pairing TCC bypass (CVE-2026-84493).",
                        zh: "非 App Store 应用声明了 Apple 私有 AccessorySetupKit 特权 (\(joined))，可绕过蓝牙配对 TCC 隐私授权检查 (CVE-2026-84493)。"
                    ),
                    category: "AccessorySetupKit Bluetooth TCC Bypass (CVE-2026-84493)",
                    location: "CSBlob Entitlements",
                    severity: .highRisk
                ))
            }
        }

        // 2. Non-App Store or cryptographically unverified binaries invoking AccessorySetupKit without required Info.plist keys
        let canInspectAccessoryLinkage = (effectiveEntChannel != .appStore && cryptid == 0)
            || hasMissingCodeSignature
            || (codeSignatureTrust != .appleAppStoreVerified)
        if canInspectAccessoryLinkage {
            let accFwLower = IOCTokenArmor.tAccSetupFw.lowercased()
            let accSessSym = IOCTokenArmor.tASAccSess
            let linksAccessorySetup = linkedDylibs.contains { $0.lowercased().contains(accFwLower) }
            let usesAccessorySession = symbols.contains { $0.contains(accSessSym) }

            if linksAccessorySetup || usesAccessorySession {
                let btUsageDesc = (infoPlist["NSBluetoothAlwaysUsageDescription"] as? String)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let hasValidBluetoothDesc = !btUsageDesc.isEmpty

                let supportsList = (infoPlist["NSAccessorySetupKitSupports"] as? [Any] ?? [])
                    .compactMap { $0 as? String }
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                let hasValidSupports = !supportsList.isEmpty

                if !hasValidBluetoothDesc || !hasValidSupports {
                    indicators.append(ThreatIndicator(
                        signature: "CVE-2026-84493:AccessorySetupKitBypass",
                        description: WQLocale.pick(
                            en: "Uses AccessorySetupKit / \(accSessSym) while omitting required Info.plist declarations (NSBluetoothAlwaysUsageDescription and non-empty NSAccessorySetupKitSupports), matching CVE-2026-84493 silent Bluetooth TCC bypass.",
                            zh: "应用调用了 AccessorySetupKit / \(accSessSym) 但缺失必须的 Info.plist 声明（NSBluetoothAlwaysUsageDescription 或非空 NSAccessorySetupKitSupports），符合 CVE-2026-84493 静默蓝牙 TCC 隐私绕过特征。"
                        ),
                        category: "AccessorySetupKit Bluetooth TCC Bypass (CVE-2026-84493)",
                        location: "Info.plist + Mach-O",
                        severity: .highRisk
                    ))
                }
            }
        }

        return indicators
    }

    /// Parses boolean or numeric (0/1) entitlement scalars from XML Slot 5 / DER Slot 7 dictionaries.
    /// Returns `nil` for non-boolean values (e.g., container identifier strings).
    private static func parseEntitlementBool(_ val: Any?) -> Bool? {
        guard let val else { return nil }
        if let boolVal = val as? Bool {
            return boolVal
        }
        if let intVal = val as? Int {
            return intVal != 0
        }
        if let int64Val = val as? Int64 {
            return int64Val != 0
        }
        if let uint64Val = val as? UInt64 {
            return uint64Val != 0
        }
        if let int32Val = val as? Int32 {
            return int32Val != 0
        }
        if let numVal = val as? NSNumber {
            return numVal.int64Value != 0 || numVal.doubleValue != 0.0
        }
        return nil
    }

    private static func extractNonEmptyEntitlementStrings(_ val: Any?) -> [String] {
        guard let val else { return [] }
        if let strArr = val as? [String] {
            return strArr
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
        }
        if let anyArr = val as? [Any] {
            return anyArr
                .compactMap { $0 as? String }
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
        }
        if let single = val as? String {
            let trimmed = single.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? [] : [trimmed]
        }
        return []
    }

    /// Returns `true` when `raw` is a syntactically valid 10-character ASCII alphanumeric Apple Team ID
    /// (excluding the sentinel placeholder `"0000000000"`).
    public static func isStrictTenCharTeamId(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 10, trimmed != "0000000000" else {
            return false
        }
        return trimmed.utf8.allSatisfy { b in
            (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) || (b >= 0x30 && b <= 0x39)
        }
    }

    /// Extracts lowercased valid 10-character Apple Team ID / App ID prefix strings owned by this binary/record.
    public static func extractOwnTeamPrefixes(
        from entitlements: [String: Any],
        explicitTeamId: String? = nil
    ) -> Set<String> {
        var prefixes: Set<String> = []
        if let explicitTeamId, isStrictTenCharTeamId(explicitTeamId) {
            prefixes.insert(explicitTeamId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
        }
        if let entTeam = entitlements["com.apple.developer.team-identifier"] as? String,
           isStrictTenCharTeamId(entTeam) {
            prefixes.insert(entTeam.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
        }
        if let appId = entitlements["application-identifier"] as? String {
            let trimmedAppId = appId.trimmingCharacters(in: .whitespacesAndNewlines)
            if let dotIdx = trimmedAppId.firstIndex(of: ".") {
                let prefix = String(trimmedAppId[..<dotIdx])
                if isStrictTenCharTeamId(prefix) {
                    prefixes.insert(prefix.lowercased())
                }
            }
        }
        return prefixes
    }

    /// Filters `keychain-access-groups` to only dangerous cross-team or Apple-targeted wildcards,
    /// permitting Apple's standard team-scoped `<OwnTeamID>.*` (`$(AppIdentifierPrefix)*`) when verified.
    public static func dangerousWildcardKeychainGroups(
        _ keychainGroups: [String],
        allowedOwnTeamPrefixes: Set<String>
    ) -> [String] {
        let normalizedAllowed = Set(
            allowedOwnTeamPrefixes
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { isStrictTenCharTeamId($0) }
                .map { $0.lowercased() }
        )
        var dangerous: [String] = []
        for rawGroup in keychainGroups {
            let group = rawGroup.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !group.isEmpty else { continue }
            if group == "*" {
                dangerous.append(group)
                continue
            }
            guard group.hasSuffix(".*") || group.contains("*") else {
                continue
            }
            let lower = group.lowercased()
            let foldedLower = foldConfusablesToASCII(group).lowercased()
            let isAppleTargetedWildcard = foldedLower.hasPrefix("com.apple.")
                || foldedLower.contains(".com.apple.")
                || foldedLower.hasPrefix("apple.")
                || foldedLower.contains(".apple.")
            if isAppleTargetedWildcard {
                dangerous.append(group)
                continue
            }
            if group.hasSuffix(".*") {
                let prefixLower = String(lower.dropLast(2))
                let hasValidASCIIPrefix = !prefixLower.isEmpty
                    && !prefixLower.contains("*")
                    && !prefixLower.contains("?")
                    && prefixLower.utf8.allSatisfy { $0 >= 0x21 && $0 < 0x7F }
                if hasValidASCIIPrefix
                    && (normalizedAllowed.contains(prefixLower)
                        || normalizedAllowed.contains(where: { prefixLower.hasPrefix($0 + ".") })) {
                    continue
                }
                dangerous.append(group)
            } else {
                dangerous.append(group)
            }
        }
        return dangerous
    }

    /// 10. Shared evaluator for sandbox-escape, platform-privilege, TCC bypass, and wildcard keychain entitlements
    /// across `.ipa` archives (`IPAPackageScanner`) and `.app` bundles (`SecurityPipeline`).
    public static func evaluateDangerousEntitlements(
        bundleId: String,
        installChannel: InstallChannel,
        entitlements: [String: Any],
        hasUnencryptedBinary: Bool = false,
        location: String = "CSBlob Entitlements",
        allowedOwnTeamPrefixes: Set<String>? = nil
    ) -> [ThreatIndicator] {
        var indicators: [ThreatIndicator] = []
        let trimmedBundleId = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)

        let sandboxEscapeRules: [(key: String, expectedBool: Bool, allowNonEmptyCollection: Bool, descEn: String, descZh: String)] = [
            (
                "com.apple.private.security.no-container",
                true,
                false,
                "Declares no-container entitlement, permitting direct cross-sandbox read/write access to other applications' data.",
                "声明了无容器隔离私有权限 (no-container)，可直接跨沙盒读写全机应用数据。"
            ),
            (
                "com.apple.private.security.no-sandbox",
                true,
                false,
                "Declares no-sandbox entitlement, bypassing iOS Seatbelt sandbox confinement completely.",
                "声明了关闭 Seatbelt 沙盒私有权限 (no-sandbox)，完全脱离 iOS 沙盒隔离控制。"
            ),
            (
                "com.apple.private.security.container-required",
                false,
                false,
                "Explicitly disables container enforcement (container-required=false), enabling unsandboxed execution.",
                "显式关闭了容器强制约束 (container-required=false)，具备沙盒逃逸执行能力。"
            ),
            (
                "com.apple.private.MobileContainerManager.allowed",
                true,
                true,
                "Declares direct private MobileContainerManager daemon privilege for querying or manipulating containers across applications.",
                "声明了 MobileContainerManager 私有守护进程直连特权，可跨应用查询或操作容器。"
            ),
            (
                "com.apple.private.security.storage.AppDataContainers",
                true,
                true,
                "Declares internal Apple AppDataContainers cross-application filesystem access entitlement.",
                "声明了 Apple 内部跨应用数据容器直接访问权限 (AppDataContainers)。"
            )
        ]

        for rule in sandboxEscapeRules {
            guard let rawVal = entitlements[rule.key] else { continue }
            let matchedBool = (parseEntitlementBool(rawVal) == rule.expectedBool)
            let matchedCollection = rule.allowNonEmptyCollection && !extractNonEmptyEntitlementStrings(rawVal).isEmpty
            if matchedBool || matchedCollection {
                indicators.append(ThreatIndicator(
                    signature: rule.key,
                    description: WQLocale.pick(en: rule.descEn, zh: rule.descZh),
                    category: "Sandbox Escape Entitlement",
                    location: location,
                    severity: .highRisk
                ))
            }
        }

        if parseEntitlementBool(entitlements["platform-application"]) == true && !trimmedBundleId.lowercased().hasPrefix("com.apple.") {
            indicators.append(ThreatIndicator(
                signature: "platform-application",
                description: WQLocale.pick(
                    en: "Third-party application declares Apple system platform privilege (platform-application=true).",
                    zh: "第三方应用声明了 Apple 平台级系统应用特权 (platform-application=true)。"
                ),
                category: "Privilege Escalation Entitlement",
                location: location,
                severity: .highRisk
            ))
        } else if parseEntitlementBool(entitlements["platform-application"]) == true && (installChannel != .appStore || hasUnencryptedBinary) {
            indicators.append(ThreatIndicator(
                signature: "platform-application",
                description: WQLocale.pick(
                    en: "Sideloaded or unencrypted package declares Apple system platform privilege (platform-application=true).",
                    zh: "侧载或未加密软件包声明了 Apple 平台级系统应用特权 (platform-application=true)。"
                ),
                category: "Privilege Escalation Entitlement",
                location: location,
                severity: .highRisk
            ))
        }

        for tccKey in entitlements.keys.sorted() where tccKey.hasPrefix(IOCTokenArmor.tTCCPrivPrefix) {
            guard let rawVal = entitlements[tccKey] else { continue }
            if isInactiveEntitlementValue(rawVal) {
                continue
            }
            let services = extractNonEmptyEntitlementStrings(rawVal)
            let detail = services.isEmpty ? tccKey : services.joined(separator: ", ")
            indicators.append(ThreatIndicator(
                signature: tccKey,
                description: WQLocale.pick(
                    en: "Declares private TCC privacy/manager entitlement \(tccKey) (\(detail)), enabling unauthorized TCC daemon access or silent consent bypass (CVE-2026-132413).",
                    zh: "声明了私有 TCC 隐私或管理特权 \(tccKey) (\(detail))，可非授权访问 TCC 守护进程或绕过系统隐私弹窗 (CVE-2026-132413)。"
                ),
                category: "TCC Privacy Bypass",
                location: location,
                severity: .highRisk
            ))
        }

        let keychainGroups = extractNonEmptyEntitlementStrings(entitlements["keychain-access-groups"])
        let effectiveOwnPrefixes: Set<String> = allowedOwnTeamPrefixes ?? extractOwnTeamPrefixes(from: entitlements)
        let dangerousKC = dangerousWildcardKeychainGroups(keychainGroups, allowedOwnTeamPrefixes: effectiveOwnPrefixes)
        if !dangerousKC.isEmpty {
            let joined = dangerousKC.joined(separator: ", ")
            indicators.append(ThreatIndicator(
                signature: "keychain-access-groups(*)",
                description: WQLocale.pick(
                    en: "Declares wildcard keychain access groups (\(joined)), exposing cross-application credentials and private keys.",
                    zh: "声明了通配符钥匙串访问组 (\(joined))，可跨应用读取 Keychain 敏感登录凭证与私钥。"
                ),
                category: "Keychain Credential Exposure",
                location: location,
                severity: .highRisk
            ))
        }

        return indicators
    }

    // MARK: - 11. MobileBackup (CVE-2026-145459) & TCC Race/SPI (CVE-2026-132413) Evaluators

    /// Evaluates restricted MobileBackup (`CVE-2026-145459`) and private TCC (`CVE-2026-132413`) entitlements,
    /// framework linkages, private SPI symbols, and XPC Mach service references.
    public static func evaluateMobileBackupAndTCCBypass(
        linkedDylibs: [String],
        symbols: [String],
        textStrings: [String],
        entitlements: [String: Any],
        cryptid: UInt32
    ) -> [ThreatIndicator] {
        var indicators: [ThreatIndicator] = []
        var emittedSignatures: Set<String> = []

        func appendOnce(_ indicator: ThreatIndicator) {
            if emittedSignatures.insert(indicator.signature).inserted {
                indicators.append(indicator)
            }
        }

        let mbPrivPrefix = IOCTokenArmor.tMobileBackupPrivPrefix
        let bdPrivPrefix = IOCTokenArmor.tBackupdPrivPrefix
        let vsPrivPrefix = IOCTokenArmor.tVoiceShortcutsPrivPrefix
        let siriVSPrefix = IOCTokenArmor.tSiriVoiceShortcutsPrefix
        for key in entitlements.keys.sorted() {
            if key.hasPrefix(mbPrivPrefix) || key.hasPrefix(bdPrivPrefix) {
                if isInactiveEntitlementValue(entitlements[key]) {
                    continue
                }
                appendOnce(ThreatIndicator(
                    signature: "CVE-2026-145459:\(key)",
                    description: WQLocale.pick(
                        en: "Declares restricted Apple private MobileBackup entitlement (\(key)), enabling privileged backupd restore or SQLite payload staging (CVE-2026-145459).",
                        zh: "声明了 Apple 私有 MobileBackup 备份恢复特权 (\(key))，可用于驱动 backupd 执行越权恢复或投递 CVE-2026-145459 SQLite 载荷。"
                    ),
                    category: "MobileBackup SQLite Exploit (CVE-2026-145459)",
                    location: "CSBlob Entitlements",
                    severity: .highRisk
                ))
            } else if key.hasPrefix(vsPrivPrefix) || key.hasPrefix(siriVSPrefix) {
                if isInactiveEntitlementValue(entitlements[key]) {
                    continue
                }
                appendOnce(ThreatIndicator(
                    signature: "0day:hotd0g:\(key)",
                    description: WQLocale.pick(
                        en: "Declares restricted Apple private VoiceShortcuts / siriactionsd entitlement (\(key)), associated with the hotd0g bookmark-resolution sandbox escape.",
                        zh: "声明了 Apple 私有 VoiceShortcuts / siriactionsd 书签解析特权 (\(key))，与 hotd0g 跨沙盒逃逸利用特征关联。"
                    ),
                    category: "Hotd0g Sandbox Escape (0day:hotd0g)",
                    location: "CSBlob Entitlements",
                    severity: .highRisk
                ))
            }
        }

        guard cryptid == 0 else {
            return indicators
        }

        let privFwPfx = String(IOCTokenArmor.tTCCPrivFw.prefix(18))
        let mbFullPat = "\(privFwPfx)\(IOCTokenArmor.tMobileBackupFw)"
        let vsFullPat = "\(privFwPfx)\(IOCTokenArmor.tVoiceShortcutsFw)"
        for dylib in linkedDylibs {
            if MachOScanner.matchesStandaloneFrameworkPath(dylib, frameworkPattern: mbFullPat),
               let rule = SignatureCatalog.standaloneExploitDylibRules[mbFullPat] {
                appendOnce(rule.toIndicator(at: "LC_LOAD_DYLIB (\(dylib))"))
            }
            if MachOScanner.matchesStandaloneFrameworkPath(dylib, frameworkPattern: IOCTokenArmor.tTCCPrivFw),
               let rule = SignatureCatalog.standaloneExploitDylibRules[IOCTokenArmor.tTCCPrivFw] {
                appendOnce(rule.toIndicator(at: "LC_LOAD_DYLIB (\(dylib))"))
            }
            if MachOScanner.matchesStandaloneFrameworkPath(dylib, frameworkPattern: vsFullPat),
               let rule = SignatureCatalog.standaloneExploitDylibRules[vsFullPat] {
                appendOnce(rule.toIndicator(at: "LC_LOAD_DYLIB (\(dylib))"))
            }
        }

        for sym in symbols {
            if let rule = MachOScanner.matchesStandaloneExploitSymbol(sym) {
                appendOnce(rule.toIndicator(at: "LC_SYMTAB (\(sym))"))
            }
        }

        let daemonTargets = [
            IOCTokenArmor.tBackupDaemon,
            IOCTokenArmor.tMobileBackupDaemon,
            IOCTokenArmor.tTCCDaemonSys,
            IOCTokenArmor.tTCCDaemon,
            IOCTokenArmor.tVoiceShortcutsXPC,
            IOCTokenArmor.tSiriActionsd,
            IOCTokenArmor.tPhotosFileProviderId,
            IOCTokenArmor.tLocalStorageProviderId
        ]
        for str in textStrings {
            for target in daemonTargets {
                if target == IOCTokenArmor.tTCCDaemon && str == IOCTokenArmor.tTCCDaemonSys {
                    continue
                }
                if (str == target || str.contains(target)),
                   let rule = SignatureCatalog.standaloneExploitStringRules[target] {
                    appendOnce(rule.toIndicator(at: "__TEXT,__cstring"))
                }
            }
        }

        // Cross-binary / split-component dynamic resolution across the bundle (`dlopen` in Binary A + C-string path in Binary B,
        // or `dlsym`/`NSProtocolFromString`/`NSClassFromString`/`NSSelectorFromString` in Binary A + symbol/tuple C-strings in Binary B)
        let augmentedBundleSymbols = MachOScanner.augmentSymbolsWithDynamicTextStrings(symbols: symbols, textStrings: textStrings)
        for augSym in augmentedBundleSymbols {
            if let rule = MachOScanner.matchesStandaloneExploitSymbol(augSym) {
                appendOnce(rule.toIndicator(at: "LC_SYMTAB / Dynamic Runtime (\(augSym))"))
            }
        }
        if MachOScanner.hasDynamicLibraryLoaderInSymbols(augmentedBundleSymbols) {
            for str in textStrings {
                for pat in [mbFullPat, IOCTokenArmor.tTCCPrivFw, vsFullPat] {
                    if (str.caseInsensitiveCompare(pat) == .orderedSame || MachOScanner.matchesStandaloneFrameworkPath(str, frameworkPattern: pat)),
                       let rule = SignatureCatalog.standaloneExploitDylibRules[pat] {
                        appendOnce(rule.toIndicator(at: "__TEXT,__cstring (\(str))"))
                    }
                }
            }
        }
        if MachOScanner.hasDynamicSymbolOrRuntimeResolverInSymbols(augmentedBundleSymbols) {
            for str in textStrings {
                if let rule = MachOScanner.matchesStandaloneExploitSymbol(str) {
                    appendOnce(rule.toIndicator(at: "__TEXT,__cstring (\(str))"))
                }
            }
        }

        // Cross-binary / split-component `0day:hotd0g` obfuscated behavioral tuple across aggregated + dynamically-promoted bundle symbols
        if MachOScanner.matchesHotd0gObfuscatedSymbolTuple(augmentedBundleSymbols) {
            let alreadyHasExplicitHotd0g = indicators.contains { $0.signature.hasPrefix("0day:hotd0g:") }
            if !alreadyHasExplicitHotd0g {
                appendOnce(SignatureCatalog.hotd0gObfuscatedTupleRule.toIndicator())
            }
        }

        return indicators
    }

    // MARK: - 11b. Sideloaded NetworkExtension Tunnel & On-Device CVE-2026-114015 Local MITM Evaluators

    /// Returns `true` when `key` belongs to Apple's restricted private NECP / NEAgent / NetworkExtension / VPN entitlement families.
    public static func matchesPrivateNetworkEntitlementKey(_ key: String) -> Bool {
        let trimmed = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let prefixes = [
            IOCTokenArmor.tNecpPriv,
            IOCTokenArmor.tNeagPriv,
            IOCTokenArmor.tNePriv,
            IOCTokenArmor.tVpnPriv
        ]
        return prefixes.contains { pfx in
            trimmed == pfx || trimmed.hasPrefix(pfx + ".") || trimmed.hasPrefix(pfx + "-")
        }
    }

    /// Extracts a `com.apple.networkextension.*` extension-point identifier from an `.appex`, ExtensionKit, or registry `Info.plist`.
    public static func extractNetworkExtensionPointIdentifier(from infoPlist: [String: Any]) -> String? {
        let nsExt = infoPlist["NSExtension"] as? [String: Any]
        let nsExtAttrs = nsExt?["NSExtensionAttributes"] as? [String: Any]
        let exAttrs = infoPlist["EXAppExtensionAttributes"] as? [String: Any]
        let candidates: [String?] = [
            nsExt?["NSExtensionPointIdentifier"] as? String,
            nsExtAttrs?["NSExtensionPointIdentifier"] as? String,
            nsExt?["EXExtensionPointIdentifier"] as? String,
            exAttrs?["EXExtensionPointIdentifier"] as? String,
            infoPlist["NSExtensionPointIdentifier"] as? String,
            infoPlist["EXExtensionPointIdentifier"] as? String,
            infoPlist["ExtensionPointIdentifier"] as? String,
            infoPlist["extensionPointIdentifier"] as? String
        ]
        let pfx = IOCTokenArmor.tNEPtPfx.lowercased()
        for raw in candidates {
            guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !trimmed.isEmpty else {
                continue
            }
            let lower = trimmed.lowercased()
            if lower.hasPrefix(pfx) && lower.count > pfx.count {
                return trimmed
            }
        }
        return nil
    }

    /// Extracts active public NetworkExtension / VPN / SystemExtension capability tokens from an entitlement dictionary,
    /// ignoring inactive `false`, `0`, `""`, `[]`, or `{}` placeholders (such as TestFlight beta stub entitlements).
    public static func extractActivePublicTunnelEntitlements(from entitlements: [String: Any]) -> [String] {
        var capabilities: Set<String> = []
        let neKey = IOCTokenArmor.tNEEnt
        let vpnKey = IOCTokenArmor.tVPNEnt
        let sysExtKey = IOCTokenArmor.tSysExtEnt

        for key in [neKey, vpnKey] {
            guard let rawVal = entitlements[key], !isInactiveEntitlementValue(rawVal) else { continue }
            let strings = extractNonEmptyEntitlementStrings(rawVal)
            if !strings.isEmpty {
                for s in strings { capabilities.insert(s) }
            } else if parseEntitlementBool(rawVal) == true {
                capabilities.insert(key)
            }
        }
        if let rawSysExt = entitlements[sysExtKey], !isInactiveEntitlementValue(rawSysExt) {
            let strings = extractNonEmptyEntitlementStrings(rawSysExt)
            if !strings.isEmpty {
                for s in strings { capabilities.insert(s) }
            } else if parseEntitlementBool(rawSysExt) == true {
                capabilities.insert("system-extension.install")
            }
        }
        return capabilities.sorted()
    }

    /// Evaluates 3-tier NetworkExtension full-traffic tunnel & on-device `CVE-2026-114015` malformed-leaf local MITM indicators:
    /// - Tier 0 (`.safe`): Verified App Store and TestFlight apps are exempted from public `NetworkExtension` `.caution` warnings.
    /// - Tier 1 (`.caution`): Sideloaded / enterprise / ad-hoc / unsigned packages declaring or embedding full-traffic `NetworkExtension` tunnels (even with zero App Groups).
    /// - Tier 2 (`.highRisk`): Restricted Apple private NECP/NEAgent/NetworkExtension entitlements, explicit `wloc-mitm` / `boringfail` weaponization markers, or local tunnel + `/clls/wloc` HTTPS MITM hijacking.
    public static func evaluateNetworkExtensionAndLocalMITM(
        linkedDylibs: [String],
        symbols: [String],
        textStrings: [String],
        infoPlist: [String: Any],
        entitlements: [String: Any],
        installChannel: InstallChannel,
        cryptid: UInt32,
        codeSignatureTrust: CodeSignatureTrustDisposition = .appleAppStoreVerified,
        hasMissingCodeSignature: Bool = false,
        hasEmbeddedTunnelExtension: Bool = false
    ) -> [ThreatIndicator] {
        var indicators: [ThreatIndicator] = []
        var emittedSignatures: Set<String> = []

        func appendOnce(_ indicator: ThreatIndicator) {
            if emittedSignatures.insert(indicator.signature).inserted {
                indicators.append(indicator)
            }
        }

        // 1. Tier 2A (.highRisk): Restricted Apple private NECP / NEAgent / NetworkExtension / VPN entitlements
        for key in entitlements.keys.sorted() where matchesPrivateNetworkEntitlementKey(key) {
            if isInactiveEntitlementValue(entitlements[key]) {
                continue
            }
            appendOnce(ThreatIndicator(
                signature: "CVE-2026-114015:\(key)",
                description: WQLocale.pick(
                    en: "Declares restricted Apple private network-interception entitlement (\(key)), enabling unauthorized kernel NECP policy control or system-wide traffic hijacking.",
                    zh: "声明了 Apple 私有网络控制与流量劫持特权 (\(key))，可越权操控内核 NECP 路由策略或拦截系统全局流量。"
                ),
                category: "AirDrop / Local Tunnel TLS MITM (CVE-2026-114015)",
                location: "CSBlob Entitlements",
                severity: .highRisk
            ))
        }

        let isVerifiedStoreOrTestFlight = (installChannel == .appStore || installChannel == .testFlight)
            && codeSignatureTrust == .appleAppStoreVerified
            && !hasMissingCodeSignature
            && cryptid != 0

        let extPoint = extractNetworkExtensionPointIdentifier(from: infoPlist)
        let publicTunnelCaps = extractActivePublicTunnelEntitlements(from: entitlements)
        let canInspectBinaries = (cryptid == 0)
            || hasMissingCodeSignature
            || (codeSignatureTrust != .appleAppStoreVerified)
            || installChannel.isSideloadedOrEnterprise

        var binaryTunnelMatch: (matched: Bool, detail: String?) = (false, nil)
        if canInspectBinaries {
            let augmentedSymbols = MachOScanner.augmentSymbolsWithDynamicTextStrings(symbols: symbols, textStrings: textStrings)
            binaryTunnelMatch = MachOScanner.hasNetworkExtensionTunnelBinarySignals(
                linkedDylibs: linkedDylibs,
                symbols: augmentedSymbols
            )

            // 2. Tier 2B (.highRisk): Explicit CVE-2026-114015 / wloc-mitm / boringfail symbols & strings
            let localMitmSymTargets: Set<String> = [IOCTokenArmor.tLmStart, IOCTokenArmor.tLmTarget]
            for sym in augmentedSymbols {
                if let rule = MachOScanner.matchesStandaloneExploitSymbol(sym),
                   localMitmSymTargets.contains(where: { rule.pattern == "CVE-2026-114015:\($0)" }) {
                    appendOnce(rule.toIndicator(at: "LC_SYMTAB (\(sym))"))
                }
            }
            if MachOScanner.hasDynamicSymbolOrRuntimeResolverInSymbols(augmentedSymbols) {
                for str in textStrings {
                    if let rule = MachOScanner.matchesStandaloneExploitSymbol(str),
                       localMitmSymTargets.contains(where: { rule.pattern == "CVE-2026-114015:\($0)" }) {
                        appendOnce(rule.toIndicator(at: "__TEXT,__cstring (\(str))"))
                    }
                }
            }

            let localMitmStringKeys = [
                IOCTokenArmor.tLmSubject,
                IOCTokenArmor.tLmTag,
                IOCTokenArmor.tLmArchive,
                IOCTokenArmor.tLmTbsErr,
                IOCTokenArmor.tLmBfCert,
                IOCTokenArmor.tLmBfOpt
            ]
            for str in textStrings {
                for key in localMitmStringKeys {
                    let matched = (str == key)
                        || MachOScanner.containsStructuredLocalMitmToken(in: Data(str.utf8), goSectionRanges: [], token: key)
                    if matched, let rule = SignatureCatalog.standaloneExploitStringRules[key] {
                        appendOnce(rule.toIndicator(at: "__TEXT"))
                    }
                }
            }

            // 3. Tier 2C (.highRisk): Structural / Split-Component Local Tunnel + Apple CoreLocation `/clls/wloc` HTTPS MITM Hijack
            let hasAnyTunnelSurface = hasEmbeddedTunnelExtension
                || (extPoint != nil)
                || !publicTunnelCaps.isEmpty
                || binaryTunnelMatch.matched
            let hasLocMitmPath = textStrings.contains { str in
                str == IOCTokenArmor.tLmLocPath
                    || MachOScanner.containsStructuredLocalMitmToken(in: Data(str.utf8), goSectionRanges: [], token: IOCTokenArmor.tLmLocPath)
            }
            if hasAnyTunnelSurface && hasLocMitmPath {
                var targetEndpoints: [String] = []
                for hostKey in [IOCTokenArmor.tLmLocHostA, IOCTokenArmor.tLmLocHostB] {
                    let hasHost = textStrings.contains { str in
                        str == hostKey
                            || MachOScanner.containsStructuredLocalMitmToken(in: Data(str.utf8), goSectionRanges: [], token: hostKey)
                    }
                    if hasHost {
                        targetEndpoints.append(hostKey)
                    }
                }
                targetEndpoints.append(IOCTokenArmor.tLmLocPath)
                let endpointSummary = targetEndpoints.joined(separator: " + ")
                appendOnce(ThreatIndicator(
                    signature: SignatureCatalog.localTunnelMitmTupleRule.pattern,
                    description: WQLocale.pick(
                        en: "Unencrypted NetworkExtension tunnel package targets Apple CoreLocation wireless-location HTTPS service (\(endpointSummary)) for on-device loopback TLS MITM interception and payload rewriting without a user-installed CA (CVE-2026-114015).",
                        zh: "未加密的侧载 NetworkExtension 隧道组件内嵌针对 Apple 系统无线定位 HTTPS 服务 (\(endpointSummary)) 的本机回环 TLS 中间人劫持与响应篡改逻辑，可在未修复 CVE-2026-114015 的系统上免装根证书接管系统服务加密通信。"
                    ),
                    category: SignatureCatalog.localTunnelMitmTupleRule.category,
                    location: SignatureCatalog.localTunnelMitmTupleRule.defaultLocation,
                    severity: .highRisk
                ))
            }
        }

        // 4. Tier 1 (.caution): Sideloaded / Enterprise / Unsigned NetworkExtension Tunnel Capability (zero App Groups needed)
        if !isVerifiedStoreOrTestFlight {
            var evidenceParts: [String] = []
            var locationParts: [String] = []
            if let extPoint {
                evidenceParts.append(extPoint)
                locationParts.append("Info.plist")
            }
            if !publicTunnelCaps.isEmpty {
                evidenceParts.append(contentsOf: publicTunnelCaps)
                locationParts.append("CSBlob Entitlements")
            }
            if binaryTunnelMatch.matched, let symDetail = binaryTunnelMatch.detail {
                if !evidenceParts.contains(symDetail) {
                    evidenceParts.append(symDetail)
                }
                locationParts.append("Mach-O")
            }
            if !evidenceParts.isEmpty {
                let detailStr = evidenceParts.joined(separator: ", ")
                let locStr = locationParts.joined(separator: " + ")
                appendOnce(ThreatIndicator(
                    signature: "NetworkExtension:SideloadedTunnel",
                    description: WQLocale.pick(
                        en: "Sideloaded or non-App Store package embeds full-device NetworkExtension tunnel/proxy capabilities (\(detailStr)). Even without App Groups, a local tunnel intercepts device network flows and, on firmware vulnerable to CVE-2026-114015 (< 27.3.1 / 26.7.5 / 18.7.13 / 17.7.12), can decrypt HTTPS without installing a root CA certificate. Verify build origin before enabling VPN.",
                        zh: "非 App Store 侧载应用内嵌了全机流量隧道或代理拦截能力 (\(detailStr))。即便未声明 App Group，该隧道启用后也可接管本机网络流量；在未修复 CVE-2026-114015（低于 27.3.1 / 26.7.5 / 18.7.13 / 17.7.12）的系统上甚至无需安装 CA 根证书即可在本机实施 HTTPS 中间人解密，启用 VPN 前请严格核验构建来源。"
                    ),
                    category: "Sideloaded Network Tunnel Surface",
                    location: locStr,
                    severity: .caution
                ))
            }
        }

        return indicators
    }

    // MARK: - 12. Weaponized SQLite 3 / WAL / Journal Exploit Seed Scanner (CVE-2026-145459 & BookRestore)

    private static let sqlite3HeaderMagic: [UInt8] = [
        0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66,
        0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00
    ]
    private static let sqliteRollbackJournalMagic: [UInt8] = [
        0xD9, 0xD5, 0x05, 0xF9, 0x20, 0xA1, 0x63, 0xD7
    ]

    public static let maxFullInMemorySQLiteBytes: Int = 32 * 1024 * 1024
    public static let maxStreamedSQLiteBytes: Int = 1024 * 1024 * 1024
    public static let maxSQLiteFilesPerScanTarget: Int = 256

    /// Fast O(1) 16-byte header check identifying SQLite 3 main databases, Write-Ahead Logs (`-wal`), and Rollback Journals (`-journal`).
    public static func isSQLiteOrJournalHeader(_ prefix: Data, fileSize: Int) -> Bool {
        if fileSize >= 100 && prefix.count >= 16 {
            let matchesMain = prefix.withUnsafeBytes { raw -> Bool in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
                for i in 0..<16 where base[i] != sqlite3HeaderMagic[i] {
                    return false
                }
                return true
            }
            if matchesMain { return true }
        }
        if fileSize >= 32 && prefix.count >= 4 {
            let walMagic = prefix.withUnsafeBytes { raw -> UInt32 in
                raw.loadUnaligned(fromByteOffset: 0, as: UInt32.self).bigEndian
            }
            if walMagic == 0x377F_0682 || walMagic == 0x377F_0683 {
                return true
            }
        }
        if fileSize >= 28 && prefix.count >= 8 {
            let matchesJournal = prefix.withUnsafeBytes { raw -> Bool in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
                for i in 0..<8 where base[i] != sqliteRollbackJournalMagic[i] {
                    return false
                }
                return true
            }
            if matchesJournal { return true }
        }
        return false
    }

    /// Inspects an on-disk regular file strictly with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` for weaponized SQLite exploit payloads,
    /// streaming files larger than 32 MB in bounded 1 MB chunks so large benign offline dictionaries/maps use `< 5 MB` RAM with zero false positives.
    public static func evaluateSQLiteFileNoFollow(
        at fileURL: URL,
        location: String,
        isEmbeddedInAppOrContainer: Bool = true
    ) -> [ThreatIndicator] {
        evaluateSQLiteFileNoFollowWithContext(
            at: fileURL,
            location: location,
            forceManifestSchemaPresent: false,
            isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
        ).indicators
    }

    /// Inspects an in-memory SQLite 3 database, `-wal`, or `-journal` buffer for CVE-2026-145459 and BookRestore exploit primitives,
    /// including B-tree record column extraction, UTF-8 / UTF-16LE / UTF-16BE encodings, SQL comment obfuscation, concatenation folding, and overflow chains.
    public static func evaluateSQLiteExploitPayload(
        data: Data,
        location: String,
        isEmbeddedInAppOrContainer: Bool = true
    ) -> [ThreatIndicator] {
        evaluateSQLitePayloadWithContext(
            data: data,
            location: location,
            forceManifestSchemaPresent: false,
            isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
        ).indicators
    }

    internal enum BookRestoreSchemaKind: Sendable, Equatable {
        case none
        case itunesDownloads
        case blDatabaseManager
        case both

        internal func merged(with other: BookRestoreSchemaKind) -> BookRestoreSchemaKind {
            if self == other || other == .none { return self }
            if self == .none { return other }
            return .both
        }
    }

    internal static func evaluateSQLitePayloadWithContext(
        data: Data,
        location: String,
        forceManifestSchemaPresent: Bool,
        forceBookRestoreSchema: BookRestoreSchemaKind = .none,
        isEmbeddedInAppOrContainer: Bool = true
    ) -> (indicators: [ThreatIndicator], hasManifestSchema: Bool, bookRestoreSchemaKind: BookRestoreSchemaKind) {
        guard isSQLiteOrJournalHeader(data, fileSize: data.count) else {
            return ([], false, .none)
        }

        let btreeExtracted = extractStructuredSQLiteColumnRuns(from: data)
        var runs = btreeExtracted
        let rawRuns = extractAllPrintableRuns(from: data)
        runs.append(contentsOf: rawRuns)
        var localPendingPrefix: String? = nil
        var localPendingBytes = 0
        stitchCrossChunkSQLBlockComments(
            rawRuns: rawRuns,
            chunkByteCount: data.count,
            pendingPrefix: &localPendingPrefix,
            pendingElapsedBytes: &localPendingBytes,
            into: &runs
        )

        let hasSchema = forceManifestSchemaPresent || hasMobileBackupFilesSchema(in: runs)
        let brSchema = forceBookRestoreSchema.merged(with: detectBookRestoreSchemaKind(inRuns: runs))
        let inds = evaluateSQLiteTextRuns(
            runs,
            decodedColumnValues: btreeExtracted,
            location: location,
            forceManifestSchemaPresent: hasSchema,
            forceBookRestoreSchema: brSchema,
            isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
        )
        return (inds, hasSchema, brSchema)
    }

    internal struct BookRestoreStreamingTargets: Sendable, Equatable {
        internal var strictTarget: String? = nil
        internal var broadTarget: String? = nil
        internal init() {}
    }

    internal static func evaluateSQLiteAlignedStreamWindow(
        alignedChunk: Data,
        chunkFileOffset: Int,
        overlapPrefix: Data,
        header100: Data?,
        location: String,
        manifestContextSeen: inout Bool,
        bookRestoreSchemaSeen: inout BookRestoreSchemaKind,
        bookRestoreTargetsSeen: inout BookRestoreStreamingTargets,
        sawPrivilegedDomainAcrossChunks: inout Bool,
        pendingCommentPrefix: inout String?,
        pendingCommentElapsedBytes: inout Int,
        isEmbeddedInAppOrContainer: Bool
    ) -> [ThreatIndicator] {
        var decodedCols: [String] = []
        if chunkFileOffset == 0 {
            decodedCols = extractStructuredSQLiteColumnRuns(from: alignedChunk)
        } else if let hdr = header100, hdr.count >= 100, hdr.prefix(16).elementsEqual(sqlite3HeaderMagic) {
            let rawPS = (Int(hdr[16]) << 8) | Int(hdr[17])
            let ps = (rawPS == 1) ? 65_536 : rawPS
            let resv = Int(hdr[20])
            let enc = Int(readBEUInt32(hdr, at: 56) ?? 1)
            let textEnc = (enc >= 1 && enc <= 3) ? enc : 1
            if ps >= 512 && ps <= 65_536 && (ps & (ps - 1)) == 0 && (ps - resv) >= 480 {
                decodedCols = extractLocalLeafPageColumns(
                    fromPageAlignedChunk: alignedChunk,
                    chunkFileOffset: chunkFileOffset,
                    pageSize: ps,
                    usableSize: ps - resv,
                    dbTextEncoding: textEnc
                )
            }
        }

        let rawSource: Data
        if overlapPrefix.isEmpty {
            rawSource = alignedChunk
        } else {
            var combined = Data()
            combined.reserveCapacity(overlapPrefix.count + alignedChunk.count)
            combined.append(overlapPrefix)
            combined.append(alignedChunk)
            rawSource = combined
        }

        var runs = decodedCols
        let rawRuns = extractAllPrintableRuns(from: rawSource)
        runs.append(contentsOf: rawRuns)
        stitchCrossChunkSQLBlockComments(
            rawRuns: rawRuns,
            chunkByteCount: alignedChunk.count,
            pendingPrefix: &pendingCommentPrefix,
            pendingElapsedBytes: &pendingCommentElapsedBytes,
            into: &runs
        )
        if !manifestContextSeen && hasMobileBackupFilesSchema(in: runs) {
            manifestContextSeen = true
        }
        bookRestoreSchemaSeen = bookRestoreSchemaSeen.merged(with: detectBookRestoreSchemaKind(inRuns: runs))
        if bookRestoreTargetsSeen.strictTarget == nil {
            bookRestoreTargetsSeen.strictTarget = detectBookRestoreTargetToken(
                inRuns: runs,
                decodedCols: decodedCols,
                schemaKind: .blDatabaseManager,
                isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
            )
        }
        if bookRestoreTargetsSeen.broadTarget == nil {
            bookRestoreTargetsSeen.broadTarget = detectBookRestoreTargetToken(
                inRuns: runs,
                decodedCols: decodedCols,
                schemaKind: .itunesDownloads,
                isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
            )
        }
        if isEmbeddedInAppOrContainer && !sawPrivilegedDomainAcrossChunks && containsPrivilegedBackupDomainToken(inRuns: runs) {
            sawPrivilegedDomainAcrossChunks = true
        }
        if isEmbeddedInAppOrContainer && manifestContextSeen && sawPrivilegedDomainAcrossChunks {
            runs.append(IOCTokenArmor.tSysPrefsDomain)
        }
        if bookRestoreSchemaSeen != .none {
            let applicableTarget = (!isEmbeddedInAppOrContainer && bookRestoreSchemaSeen == .blDatabaseManager)
                ? bookRestoreTargetsSeen.strictTarget
                : (bookRestoreTargetsSeen.strictTarget ?? bookRestoreTargetsSeen.broadTarget)
            if let brTarget = applicableTarget {
                runs.append(brTarget)
            }
        }
        return evaluateSQLiteTextRuns(
            runs,
            decodedColumnValues: decodedCols,
            location: location,
            forceManifestSchemaPresent: manifestContextSeen,
            forceBookRestoreSchema: bookRestoreSchemaSeen,
            isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
        )
    }

    internal static func evaluateSQLiteFileNoFollowWithContext(
        at fileURL: URL,
        location: String,
        forceManifestSchemaPresent: Bool,
        forceBookRestoreSchema: BookRestoreSchemaKind = .none,
        isEmbeddedInAppOrContainer: Bool = true
    ) -> (indicators: [ThreatIndicator], hasManifestSchema: Bool, bookRestoreSchemaKind: BookRestoreSchemaKind, isSQLiteMagic: Bool) {
        var st = stat()
        guard lstat(fileURL.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size >= 28 else {
            return ([], false, .none, false)
        }
        let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return ([], false, .none, false) }
        defer { Darwin.close(fd) }

        var fst = stat()
        guard fstat(fd, &fst) == 0,
              (fst.st_mode & S_IFMT) == S_IFREG,
              fst.st_dev == st.st_dev,
              fst.st_ino == st.st_ino,
              fst.st_size >= 28 else {
            return ([], false, .none, false)
        }
        let totalSize = Int(fst.st_size)

        func readWindow(offset: off_t, length: Int) -> Data? {
            guard length > 0 else { return Data() }
            var out = Data(count: length)
            let got = out.withUnsafeMutableBytes { ptr -> Int in
                guard let base = ptr.baseAddress else { return -1 }
                var readSoFar = 0
                while readSoFar < length {
                    let n = Darwin.pread(fd, base.advanced(by: readSoFar), length - readSoFar, offset + off_t(readSoFar))
                    if n > 0 {
                        readSoFar += n
                    } else if n == 0 {
                        break
                    } else if errno == EINTR {
                        continue
                    } else {
                        return -1
                    }
                }
                return readSoFar
            }
            guard got >= 0 else { return nil }
            if got < length {
                out.removeSubrange(got..<length)
            }
            return out
        }

        guard let headerData = readWindow(offset: 0, length: min(100, totalSize)),
              headerData.count >= 8,
              isSQLiteOrJournalHeader(headerData, fileSize: totalSize) else {
            return ([], false, .none, false)
        }

        if totalSize <= maxFullInMemorySQLiteBytes {
            guard let full = readWindow(offset: 0, length: totalSize), !full.isEmpty else {
                return ([], forceManifestSchemaPresent, forceBookRestoreSchema, true)
            }
            let res = evaluateSQLitePayloadWithContext(
                data: full,
                location: location,
                forceManifestSchemaPresent: forceManifestSchemaPresent,
                forceBookRestoreSchema: forceBookRestoreSchema,
                isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
            )
            return (res.indicators, res.hasManifestSchema, res.bookRestoreSchemaKind, true)
        }

        // Parse main DB page configuration from 100-byte header for page-aligned B-tree record column extraction during streaming
        let isMainDB = headerData.count >= 100 && headerData.prefix(16).elementsEqual(sqlite3HeaderMagic)
        let streamPageSize: Int
        let streamUsableSize: Int
        let streamTextEncoding: Int
        if isMainDB {
            let rawPS = (Int(headerData[16]) << 8) | Int(headerData[17])
            let ps = (rawPS == 1) ? 65_536 : rawPS
            let resv = Int(headerData[20])
            let enc = Int(readBEUInt32(headerData, at: 56) ?? 1)
            if ps >= 512 && ps <= 65_536 && (ps & (ps - 1)) == 0 && (ps - resv) >= 480 {
                streamPageSize = ps
                streamUsableSize = ps - resv
            } else {
                streamPageSize = 0
                streamUsableSize = 0
            }
            streamTextEncoding = (enc >= 1 && enc <= 3) ? enc : 1
        } else {
            streamPageSize = 0
            streamUsableSize = 0
            streamTextEncoding = 1
        }

        var found: [ThreatIndicator] = []
        var seenSigs: Set<String> = []
        var manifestContextSeen = forceManifestSchemaPresent
        var sawPrivilegedDomainAcrossChunks = false
        var sawStandaloneTamperAcrossChunks: String? = nil
        var bookRestoreSchemaKindAcrossChunks: BookRestoreSchemaKind = forceBookRestoreSchema
        var bookRestoreTargetsAcrossChunks = BookRestoreStreamingTargets()
        var pendingPreCommentPrefix: String? = nil
        var pendingCommentBytesElapsed = 0
        let streamMaxPageNumber = streamPageSize > 0 ? max(1, totalSize / streamPageSize) : 0

        func merge(_ inds: [ThreatIndicator]) {
            for ind in inds where seenSigs.insert(ind.signature).inserted {
                found.append(ind)
            }
        }

        // Inspect head 4 MB window first (covers Page 1 sqlite_master + early schema/overflow chains)
        let headLen = min(4 * 1024 * 1024, totalSize)
        if let headData = readWindow(offset: 0, length: headLen) {
            let headBTree = extractStructuredSQLiteColumnRuns(from: headData)
            var headRuns = headBTree
            let headRawRuns = extractAllPrintableRuns(from: headData)
            headRuns.append(contentsOf: headRawRuns)
            stitchCrossChunkSQLBlockComments(
                rawRuns: headRawRuns,
                chunkByteCount: headData.count,
                pendingPrefix: &pendingPreCommentPrefix,
                pendingElapsedBytes: &pendingCommentBytesElapsed,
                into: &headRuns
            )
            if !manifestContextSeen && hasMobileBackupFilesSchema(in: headRuns) {
                manifestContextSeen = true
            }
            if isEmbeddedInAppOrContainer && containsPrivilegedBackupDomainToken(inRuns: headRuns) {
                sawPrivilegedDomainAcrossChunks = true
            }
            if !isEmbeddedInAppOrContainer && sawStandaloneTamperAcrossChunks == nil {
                sawStandaloneTamperAcrossChunks = detectStandaloneManifestTamperToken(inRuns: headRuns, decodedCols: headBTree)
            }
            bookRestoreSchemaKindAcrossChunks = bookRestoreSchemaKindAcrossChunks.merged(
                with: detectBookRestoreSchemaKind(inRuns: headRuns)
            )
            if bookRestoreTargetsAcrossChunks.strictTarget == nil {
                bookRestoreTargetsAcrossChunks.strictTarget = detectBookRestoreTargetToken(
                    inRuns: headRuns,
                    decodedCols: headBTree,
                    schemaKind: .blDatabaseManager,
                    isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
                )
            }
            if bookRestoreTargetsAcrossChunks.broadTarget == nil {
                bookRestoreTargetsAcrossChunks.broadTarget = detectBookRestoreTargetToken(
                    inRuns: headRuns,
                    decodedCols: headBTree,
                    schemaKind: .itunesDownloads,
                    isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
                )
            }
            merge(evaluateSQLiteTextRuns(
                headRuns,
                decodedColumnValues: headBTree,
                location: location,
                forceManifestSchemaPresent: manifestContextSeen,
                forceBookRestoreSchema: bookRestoreSchemaKindAcrossChunks,
                isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
            ))
        }

        let scanLimit = min(totalSize, maxStreamedSQLiteBytes)
        let alignedStep = 1024 * 1024 // Exact multiple of every SQLite pageSize (512 .. 65,536)
        let overlap = 8192
        var pageAlignedCursor = (headLen / alignedStep) * alignedStep
        if pageAlignedCursor == 0 && headLen < totalSize {
            pageAlignedCursor = headLen
        }

        while pageAlignedCursor < scanLimit && found.isEmpty {
            let mainLen = min(alignedStep, scanLimit - pageAlignedCursor)
            guard let alignedChunk = readWindow(offset: off_t(pageAlignedCursor), length: mainLen), !alignedChunk.isEmpty else {
                break
            }
            let currentChunkStart = pageAlignedCursor
            var decodedCols: [String] = []
            if streamPageSize > 0 {
                decodedCols = extractLocalLeafPageColumns(
                    fromPageAlignedChunk: alignedChunk,
                    chunkFileOffset: currentChunkStart,
                    pageSize: streamPageSize,
                    usableSize: streamUsableSize,
                    dbTextEncoding: streamTextEncoding,
                    maxPageNumber: streamMaxPageNumber,
                    getPage: { pNum in
                        guard pNum >= 1, pNum <= streamMaxPageNumber else { return nil }
                        let pStart = (pNum - 1) * streamPageSize
                        if pStart >= currentChunkStart && pStart + streamPageSize <= currentChunkStart + alignedChunk.count {
                            let rel = pStart - currentChunkStart
                            return alignedChunk.subdata(in: (alignedChunk.startIndex + rel)..<(alignedChunk.startIndex + rel + streamPageSize))
                        }
                        return readWindow(offset: off_t(pStart), length: streamPageSize)
                    }
                )
            }
            let rawWindowStart = max(0, pageAlignedCursor - overlap)
            let rawWindowLen = (pageAlignedCursor + alignedChunk.count) - rawWindowStart
            let rawChunk: Data
            if rawWindowStart == pageAlignedCursor {
                rawChunk = alignedChunk
            } else {
                rawChunk = readWindow(offset: off_t(rawWindowStart), length: rawWindowLen) ?? alignedChunk
            }
            var runs = decodedCols
            let rawRuns = extractAllPrintableRuns(from: rawChunk)
            runs.append(contentsOf: rawRuns)

            // Cross-chunk `/* ... */` block-comment stitcher so multi-megabyte SQL comments never drop pre-comment verbs
            stitchCrossChunkSQLBlockComments(
                rawRuns: rawRuns,
                chunkByteCount: alignedChunk.count,
                pendingPrefix: &pendingPreCommentPrefix,
                pendingElapsedBytes: &pendingCommentBytesElapsed,
                into: &runs
            )

            if !manifestContextSeen && hasMobileBackupFilesSchema(in: runs) {
                manifestContextSeen = true
            }
            if isEmbeddedInAppOrContainer && !sawPrivilegedDomainAcrossChunks && containsPrivilegedBackupDomainToken(inRuns: runs) {
                sawPrivilegedDomainAcrossChunks = true
            }
            if !isEmbeddedInAppOrContainer && sawStandaloneTamperAcrossChunks == nil {
                sawStandaloneTamperAcrossChunks = detectStandaloneManifestTamperToken(inRuns: runs, decodedCols: decodedCols)
            }
            bookRestoreSchemaKindAcrossChunks = bookRestoreSchemaKindAcrossChunks.merged(
                with: detectBookRestoreSchemaKind(inRuns: runs)
            )
            if bookRestoreTargetsAcrossChunks.strictTarget == nil {
                bookRestoreTargetsAcrossChunks.strictTarget = detectBookRestoreTargetToken(
                    inRuns: runs,
                    decodedCols: decodedCols,
                    schemaKind: .blDatabaseManager,
                    isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
                )
            }
            if bookRestoreTargetsAcrossChunks.broadTarget == nil {
                bookRestoreTargetsAcrossChunks.broadTarget = detectBookRestoreTargetToken(
                    inRuns: runs,
                    decodedCols: decodedCols,
                    schemaKind: .itunesDownloads,
                    isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
                )
            }
            if isEmbeddedInAppOrContainer && manifestContextSeen && sawPrivilegedDomainAcrossChunks {
                runs.append(IOCTokenArmor.tSysPrefsDomain)
            } else if !isEmbeddedInAppOrContainer && manifestContextSeen, let tamperTok = sawStandaloneTamperAcrossChunks {
                runs.append(tamperTok)
            }
            if bookRestoreSchemaKindAcrossChunks != .none {
                let applicableTarget = (!isEmbeddedInAppOrContainer && bookRestoreSchemaKindAcrossChunks == .blDatabaseManager)
                    ? bookRestoreTargetsAcrossChunks.strictTarget
                    : (bookRestoreTargetsAcrossChunks.strictTarget ?? bookRestoreTargetsAcrossChunks.broadTarget)
                if let brTarget = applicableTarget {
                    runs.append(brTarget)
                }
            }

            merge(evaluateSQLiteTextRuns(
                runs,
                decodedColumnValues: decodedCols,
                location: location,
                forceManifestSchemaPresent: manifestContextSeen,
                forceBookRestoreSchema: bookRestoreSchemaKindAcrossChunks,
                isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
            ))
            pageAlignedCursor += mainLen
        }

        if totalSize > maxStreamedSQLiteBytes {
            let tailOffset = max(0, ((totalSize - 4 * 1024 * 1024) / 65_536) * 65_536)
            if found.isEmpty, let tailData = readWindow(offset: off_t(tailOffset), length: totalSize - tailOffset) {
                var tailCols: [String] = []
                if streamPageSize > 0 {
                    tailCols = extractLocalLeafPageColumns(
                        fromPageAlignedChunk: tailData,
                        chunkFileOffset: tailOffset,
                        pageSize: streamPageSize,
                        usableSize: streamUsableSize,
                        dbTextEncoding: streamTextEncoding,
                        maxPageNumber: streamMaxPageNumber,
                        getPage: { pNum in
                            guard pNum >= 1, pNum <= streamMaxPageNumber else { return nil }
                            let pStart = (pNum - 1) * streamPageSize
                            if pStart >= tailOffset && pStart + streamPageSize <= tailOffset + tailData.count {
                                let rel = pStart - tailOffset
                                return tailData.subdata(in: (tailData.startIndex + rel)..<(tailData.startIndex + rel + streamPageSize))
                            }
                            return readWindow(offset: off_t(pStart), length: streamPageSize)
                        }
                    )
                }
                var tailRuns = tailCols
                let tailRaw = extractAllPrintableRuns(from: tailData)
                tailRuns.append(contentsOf: tailRaw)
                stitchCrossChunkSQLBlockComments(
                    rawRuns: tailRaw,
                    chunkByteCount: tailData.count,
                    pendingPrefix: &pendingPreCommentPrefix,
                    pendingElapsedBytes: &pendingCommentBytesElapsed,
                    into: &tailRuns
                )
                if !manifestContextSeen && hasMobileBackupFilesSchema(in: tailRuns) {
                    manifestContextSeen = true
                }
                if isEmbeddedInAppOrContainer && !sawPrivilegedDomainAcrossChunks && containsPrivilegedBackupDomainToken(inRuns: tailRuns) {
                    sawPrivilegedDomainAcrossChunks = true
                }
                if !isEmbeddedInAppOrContainer && sawStandaloneTamperAcrossChunks == nil {
                    sawStandaloneTamperAcrossChunks = detectStandaloneManifestTamperToken(inRuns: tailRuns, decodedCols: tailCols)
                }
                bookRestoreSchemaKindAcrossChunks = bookRestoreSchemaKindAcrossChunks.merged(
                    with: detectBookRestoreSchemaKind(inRuns: tailRuns)
                )
                if bookRestoreTargetsAcrossChunks.strictTarget == nil {
                    bookRestoreTargetsAcrossChunks.strictTarget = detectBookRestoreTargetToken(
                        inRuns: tailRuns,
                        decodedCols: tailCols,
                        schemaKind: .blDatabaseManager,
                        isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
                    )
                }
                if bookRestoreTargetsAcrossChunks.broadTarget == nil {
                    bookRestoreTargetsAcrossChunks.broadTarget = detectBookRestoreTargetToken(
                        inRuns: tailRuns,
                        decodedCols: tailCols,
                        schemaKind: .itunesDownloads,
                        isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
                    )
                }
                if isEmbeddedInAppOrContainer && manifestContextSeen && sawPrivilegedDomainAcrossChunks {
                    tailRuns.append(IOCTokenArmor.tSysPrefsDomain)
                } else if !isEmbeddedInAppOrContainer && manifestContextSeen, let tamperTok = sawStandaloneTamperAcrossChunks {
                    tailRuns.append(tamperTok)
                }
                if bookRestoreSchemaKindAcrossChunks != .none {
                    let applicableTarget = (!isEmbeddedInAppOrContainer && bookRestoreSchemaKindAcrossChunks == .blDatabaseManager)
                        ? bookRestoreTargetsAcrossChunks.strictTarget
                        : (bookRestoreTargetsAcrossChunks.strictTarget ?? bookRestoreTargetsAcrossChunks.broadTarget)
                    if let brTarget = applicableTarget {
                        tailRuns.append(brTarget)
                    }
                }
                merge(evaluateSQLiteTextRuns(
                    tailRuns,
                    decodedColumnValues: tailCols,
                    location: location,
                    forceManifestSchemaPresent: manifestContextSeen,
                    forceBookRestoreSchema: bookRestoreSchemaKindAcrossChunks,
                    isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
                ))
            }
            if found.isEmpty {
                found.append(ThreatIndicator(
                    signature: "CVE-2026-145459:OversizedSQLiteDatabase",
                    description: WQLocale.pick(
                        en: "SQLite database exceeds 1 GB static streaming budget (\(totalSize) bytes); verify database provenance before device restore or installation.",
                        zh: "SQLite 数据库体积超出 1 GB 静态流式审查上限（\(totalSize) 字节），在安装或执行设备备份恢复前请核验数据库来源。"
                    ),
                    category: "MobileBackup SQLite Exploit (CVE-2026-145459)",
                    location: location,
                    severity: .caution
                ))
            }
        }

        return (found, manifestContextSeen, bookRestoreSchemaKindAcrossChunks, true)
    }

    /// Extracts `(domain, relativePath)` rows from a MobileBackup `Manifest.db` (plus any uncommitted `-wal`/`-journal` sidecars,
    /// supporting `> 32 MB` `Manifest.db` files via 1 MB page-aligned streaming) for correlating hashed `<BackupDir>/<2-hex>/<40-hex>` sidecars.
    internal static func extractMobileBackupFilesDomainPaths(at manifestURL: URL) -> [(fileID: String, domain: String, relativePath: String)] {
        func extractColumnsFromRegularSQLiteFile(at targetURL: URL) -> [String] {
            var st = stat()
            guard lstat(targetURL.path, &st) == 0,
                  (st.st_mode & S_IFMT) == S_IFREG,
                  st.st_size >= 28 else {
                return []
            }
            let fd = Darwin.open(targetURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { return [] }
            defer { Darwin.close(fd) }
            var fst = stat()
            guard fstat(fd, &fst) == 0,
                  (fst.st_mode & S_IFMT) == S_IFREG,
                  fst.st_dev == st.st_dev,
                  fst.st_ino == st.st_ino,
                  fst.st_size >= 28 else {
                return []
            }
            let total = Int(fst.st_size)
            func preadSlice(offset: Int, length: Int) -> Data? {
                guard length > 0 else { return Data() }
                var buf = Data(count: length)
                let got = buf.withUnsafeMutableBytes { ptr -> Int in
                    guard let base = ptr.baseAddress else { return -1 }
                    var soFar = 0
                    while soFar < length {
                        let n = Darwin.pread(fd, base.advanced(by: soFar), length - soFar, off_t(offset + soFar))
                        if n > 0 { soFar += n } else if n == 0 { break } else if errno == EINTR { continue } else { return -1 }
                    }
                    return soFar
                }
                guard got >= 0 else { return nil }
                if got < length { buf.removeSubrange(got..<length) }
                return buf
            }

            if total <= maxFullInMemorySQLiteBytes {
                guard let full = preadSlice(offset: 0, length: total),
                      isSQLiteOrJournalHeader(full, fileSize: total) else {
                    return []
                }
                return extractStructuredSQLiteColumnRuns(from: full)
            }

            guard let hdr = preadSlice(offset: 0, length: 100),
                  hdr.count == 100,
                  hdr.prefix(16).elementsEqual(sqlite3HeaderMagic) else {
                return []
            }
            let rawPS = (Int(hdr[16]) << 8) | Int(hdr[17])
            let ps = (rawPS == 1) ? 65_536 : rawPS
            let resv = Int(hdr[20])
            let enc = Int(readBEUInt32(hdr, at: 56) ?? 1)
            let textEnc = (enc >= 1 && enc <= 3) ? enc : 1
            guard ps >= 512, ps <= 65_536, (ps & (ps - 1)) == 0, (ps - resv) >= 480 else {
                return []
            }

            var streamedCols: [String] = []
            let limit = min(total, maxStreamedSQLiteBytes)
            let step = 1024 * 1024
            var cursor = 0
            while cursor < limit && streamedCols.count < 500_000 {
                let chunkLen = min(step, limit - cursor)
                guard let chunk = preadSlice(offset: cursor, length: chunkLen), !chunk.isEmpty else { break }
                streamedCols.append(contentsOf: extractLocalLeafPageColumns(
                    fromPageAlignedChunk: chunk,
                    chunkFileOffset: cursor,
                    pageSize: ps,
                    usableSize: ps - resv,
                    dbTextEncoding: textEnc
                ))
                cursor += chunkLen
            }
            return streamedCols
        }

        let cleanMainPath = manifestURL.path
        var allCols = extractColumnsFromRegularSQLiteFile(at: manifestURL)
        for suffix in ["-wal", "-journal"] {
            let sideURL = URL(fileURLWithPath: cleanMainPath + suffix)
            allCols.append(contentsOf: extractColumnsFromRegularSQLiteFile(at: sideURL))
        }

        func isBackupDomainName(_ s: String) -> Bool {
            s.hasSuffix("Domain") || s.contains("Domain-")
        }

        var results: [(fileID: String, domain: String, relativePath: String)] = []
        if allCols.count >= 3 {
            var i = 0
            while i + 2 < allCols.count {
                let c0 = allCols[i].trimmingCharacters(in: .whitespacesAndNewlines)
                let c1 = allCols[i + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                let c2 = allCols[i + 2].trimmingCharacters(in: .whitespacesAndNewlines)
                // Guard against 2-column empty-`relativePath` directory rows (`[fileID_A, Domain_A, fileID_B, Domain_B, relPath_B]`)
                // where `c2` is actually the next row's `fileID` followed at `i + 3` by `Domain_B`.
                let nextIsDomain = (i + 3 < allCols.count)
                    && isBackupDomainName(allCols[i + 3].trimmingCharacters(in: .whitespacesAndNewlines))
                if !c0.isEmpty && !c0.contains(" ") && !isBackupDomainName(c0)
                    && isBackupDomainName(c1)
                    && !c2.isEmpty && !isBackupDomainName(c2) && !nextIsDomain {
                    results.append((c0, c1, c2))
                }
                i += 1
            }
        }
        return results
    }

    internal static func stitchCrossChunkSQLBlockComments(
        rawRuns: [String],
        chunkByteCount: Int,
        pendingPrefix: inout String?,
        pendingElapsedBytes: inout Int,
        into runs: inout [String]
    ) {
        var closedInThisChunk = false
        var openedInThisChunk = false
        for run in rawRuns {
            var cursor = run.startIndex
            while cursor < run.endIndex {
                if let activePrefix = pendingPrefix {
                    if let closeRange = run.range(of: "*/", range: cursor..<run.endIndex) {
                        let remainder = String(run[closeRange.upperBound...])
                        let trimmedRem = remainder.trimmingCharacters(in: .whitespacesAndNewlines)
                        let stitched = trimmedRem.isEmpty ? activePrefix : (activePrefix + " " + trimmedRem)
                        runs.append(stitched)
                        pendingPrefix = nil
                        pendingElapsedBytes = 0
                        closedInThisChunk = true
                        // Scan `remainder` forward skipping any closed `/* ... */` pairs to find the first unclosed `/*`
                        var remCursor = remainder.startIndex
                        while remCursor < remainder.endIndex,
                              let nextOpen = remainder.range(of: "/*", range: remCursor..<remainder.endIndex) {
                            if let nextClose = remainder.range(of: "*/", range: nextOpen.upperBound..<remainder.endIndex) {
                                remCursor = nextClose.upperBound
                                continue
                            } else {
                                let mid = String(remainder[..<nextOpen.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
                                let newBefore = mid.isEmpty ? activePrefix : (activePrefix + " " + mid)
                                let trimmedNew = String(newBefore.suffix(512)).trimmingCharacters(in: .whitespacesAndNewlines)
                                if !trimmedNew.isEmpty {
                                    pendingPrefix = trimmedNew
                                    pendingElapsedBytes = 0
                                    openedInThisChunk = true
                                }
                                break
                            }
                        }
                        break
                    } else {
                        break
                    }
                } else {
                    if let openRange = run.range(of: "/*", range: cursor..<run.endIndex) {
                        if let closeRange = run.range(of: "*/", range: openRange.upperBound..<run.endIndex) {
                            cursor = closeRange.upperBound
                            continue
                        } else {
                            let beforeOpen = run[..<openRange.lowerBound]
                            let trimmedPrefix = String(beforeOpen.suffix(512)).trimmingCharacters(in: .whitespacesAndNewlines)
                            if !trimmedPrefix.isEmpty {
                                pendingPrefix = trimmedPrefix
                                pendingElapsedBytes = 0
                                openedInThisChunk = true
                            }
                            break
                        }
                    } else {
                        break
                    }
                }
            }
        }
        if pendingPrefix != nil && !closedInThisChunk && !openedInThisChunk {
            pendingElapsedBytes += chunkByteCount
            if pendingElapsedBytes > 32 * 1024 * 1024 {
                pendingPrefix = nil
                pendingElapsedBytes = 0
            }
        }
    }

    private static func containsPrivilegedBackupDomainToken(inRuns runs: [String]) -> Bool {
        let lowerNeedles = [
            IOCTokenArmor.tSysPrefsDomain.lowercased(),
            IOCTokenArmor.tRootDomain.lowercased(),
            IOCTokenArmor.tKeychainDomain.lowercased(),
            IOCTokenArmor.tWirelessDomain.lowercased(),
            IOCTokenArmor.tSysContainerDomain.lowercased(),
            IOCTokenArmor.tSysSharedContainerDomain.lowercased(),
            "managedpreferencesdomain",
            "databasedomain"
        ]
        for run in runs {
            let lower = run.lowercased()
            if lowerNeedles.contains(where: { lower.contains($0) }) {
                return true
            }
        }
        return false
    }

    private static func detectStandaloneManifestTamperToken(inRuns runs: [String], decodedCols: [String]) -> String? {
        for col in decodedCols {
            let lowerCol = col.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if lowerCol == ".." || lowerCol.contains("../") || lowerCol.contains("..\\")
                || lowerCol.hasSuffix("/..") || lowerCol.hasSuffix("\\..") {
                return "../"
            }
            if lowerCol.hasPrefix("/var/") || lowerCol.hasPrefix("/private/") || lowerCol.hasPrefix("/system/")
                || lowerCol.hasPrefix("/library/") || lowerCol.hasPrefix("/etc/") || lowerCol.hasPrefix("//") {
                return "/var/db/TCC/" + IOCTokenArmor.tTCCDatabaseFile
            }
            if hasInjectedPathInBackupContainerDomain(lowerCol, requireQuotedOrLeadingSlash: false) {
                return "SysContainerDomain-../"
            }
        }
        for run in runs {
            let lower = run.lowercased()
            if lower.contains("../") || lower.contains("..\\") {
                return "../"
            }
            if hasInjectedPathInBackupContainerDomain(lower, requireQuotedOrLeadingSlash: true) {
                return "SysContainerDomain-../"
            }
            if lower.contains(IOCTokenArmor.tGestaltPlist.lowercased()) {
                return IOCTokenArmor.tGestaltPlist
            }
        }
        return nil
    }

    private static func hasInjectedPathInBackupContainerDomain(
        _ lowerText: String,
        requireQuotedOrLeadingSlash: Bool
    ) -> Bool {
        let prefixes = [
            IOCTokenArmor.tSysContainerDomain.lowercased(),
            IOCTokenArmor.tSysSharedContainerDomain.lowercased()
        ]
        for pfx in prefixes {
            var searchRange = lowerText.startIndex..<lowerText.endIndex
            while let hit = lowerText.range(of: pfx, range: searchRange) {
                let tail = lowerText[hit.upperBound...]
                if requireQuotedOrLeadingSlash {
                    let isQuotedStart: Bool = {
                        guard hit.lowerBound > lowerText.startIndex else { return false }
                        let prev = lowerText[lowerText.index(before: hit.lowerBound)]
                        return prev == "'" || prev == "\""
                    }()
                    let startsWithPathSep: Bool = {
                        guard let first = tail.first else { return false }
                        return first == "/" || first == "\\" || first == "."
                    }()
                    if !isQuotedStart && !startsWithPathSep {
                        searchRange = hit.upperBound..<lowerText.endIndex
                        continue
                    }
                }
                var idx = tail.startIndex
                var prevDot = false
                while idx < tail.endIndex {
                    let ch = tail[idx]
                    if ch == " " || ch == "\t" || ch == "\n" || ch == "\r"
                        || ch == "'" || ch == "\"" || ch == "`"
                        || ch == "," || ch == ")" || ch == ";" {
                        break
                    }
                    if ch == "/" || ch == "\\" {
                        return true
                    }
                    if ch == "." {
                        if prevDot { return true }
                        prevDot = true
                    } else {
                        prevDot = false
                    }
                    idx = tail.index(after: idx)
                }
                searchRange = hit.upperBound..<lowerText.endIndex
            }
        }
        return false
    }

    internal static func baseSQLitePathForJournalOrWAL(_ path: String) -> String? {
        let lower = path.lowercased()
        if lower.hasSuffix("-wal") && path.count > 4 {
            return String(path.dropLast(4))
        }
        if lower.hasSuffix("-journal") && path.count > 8 {
            return String(path.dropLast(8))
        }
        return nil
    }

    private static func readBEUInt16(_ data: Data, at offset: Int) -> Int? {
        let base = data.startIndex + offset
        guard offset >= 0, offset + 2 <= data.count else { return nil }
        return (Int(data[base]) << 8) | Int(data[base + 1])
    }

    private static func readBEUInt32(_ data: Data, at offset: Int) -> UInt32? {
        let base = data.startIndex + offset
        guard offset >= 0, offset + 4 <= data.count else { return nil }
        let b0 = UInt32(data[base]) << 24
        let b1 = UInt32(data[base + 1]) << 16
        let b2 = UInt32(data[base + 2]) << 8
        let b3 = UInt32(data[base + 3])
        return b0 | b1 | b2 | b3
    }

    private static func readSQLiteVarint(_ data: Data, at start: Int, limit: Int) -> (value: Int, next: Int)? {
        guard start >= 0, start < limit, limit <= data.count else { return nil }
        let base = data.startIndex
        var v: UInt64 = 0
        let maxBytes = min(9, limit - start)
        for idx in 0..<maxBytes {
            let byte = data[base + start + idx]
            if idx == 8 {
                v = (v << 8) | UInt64(byte)
                guard v <= UInt64(Int.max) else { return nil }
                return (Int(v), start + 9)
            }
            v = (v << 7) | UInt64(byte & 0x7F)
            if (byte & 0x80) == 0 {
                guard v <= UInt64(Int.max) else { return nil }
                return (Int(v), start + idx + 1)
            }
        }
        return nil
    }

    /// Advances past any 1..9-byte SQLite varint, including negative 64-bit two's-complement `rowid` values (`bit 63 == 1`).
    private static func skipSQLiteVarint(_ data: Data, at start: Int, limit: Int) -> Int? {
        guard start >= 0, start < limit, limit <= data.count else { return nil }
        let base = data.startIndex
        let maxBytes = min(9, limit - start)
        for idx in 0..<maxBytes {
            if idx == 8 || (data[base + start + idx] & 0x80) == 0 {
                return start + idx + 1
            }
        }
        return nil
    }

    /// Decodes a SQLite 3 record payload (`[header_size, serial_type_0, ..., col_0, ...]`) into clean column strings and integer column values,
    /// eliminating printable ASCII `serial_type` prefix bytes (`10..56` char strings -> `0x21..0x7D`) from adjacent column text.
    private static func decodeSQLiteRecordColumns(
        from cellPayload: Data,
        dbTextEncoding: Int
    ) -> (strings: [String], intColumns: [Int: Int]) {
        guard !cellPayload.isEmpty,
              let (headerLen, firstSerialOff) = readSQLiteVarint(cellPayload, at: 0, limit: cellPayload.count),
              headerLen >= 1,
              headerLen <= cellPayload.count,
              headerLen <= 4096 else {
            return ([], [:])
        }

        var serialTypes: [Int] = []
        serialTypes.reserveCapacity(16)
        var cur = firstSerialOff
        while cur < headerLen && serialTypes.count < 256 {
            guard let (st, nextCur) = readSQLiteVarint(cellPayload, at: cur, limit: headerLen) else {
                return ([], [:])
            }
            serialTypes.append(st)
            cur = nextCur
        }

        var bodyPos = headerLen
        var strings: [String] = []
        var intCols: [Int: Int] = [:]
        let base = cellPayload.startIndex

        for (colIdx, st) in serialTypes.enumerated() {
            switch st {
            case 0:
                continue
            case 1:
                guard bodyPos + 1 <= cellPayload.count else { return (strings, intCols) }
                intCols[colIdx] = Int(Int8(bitPattern: cellPayload[base + bodyPos]))
                bodyPos += 1
            case 2:
                guard bodyPos + 2 <= cellPayload.count else { return (strings, intCols) }
                let raw = (UInt16(cellPayload[base + bodyPos]) << 8) | UInt16(cellPayload[base + bodyPos + 1])
                intCols[colIdx] = Int(Int16(bitPattern: raw))
                bodyPos += 2
            case 3:
                guard bodyPos + 3 <= cellPayload.count else { return (strings, intCols) }
                var raw = (Int(cellPayload[base + bodyPos]) << 16)
                    | (Int(cellPayload[base + bodyPos + 1]) << 8)
                    | Int(cellPayload[base + bodyPos + 2])
                if (raw & 0x80_0000) != 0 {
                    raw |= ~0xFF_FFFF
                }
                intCols[colIdx] = raw
                bodyPos += 3
            case 4:
                guard bodyPos + 4 <= cellPayload.count,
                      let u32 = readBEUInt32(cellPayload, at: bodyPos) else { return (strings, intCols) }
                intCols[colIdx] = Int(Int32(bitPattern: u32))
                bodyPos += 4
            case 5:
                guard bodyPos + 6 <= cellPayload.count else { return (strings, intCols) }
                bodyPos += 6
            case 6, 7:
                guard bodyPos + 8 <= cellPayload.count else { return (strings, intCols) }
                bodyPos += 8
            case 8:
                intCols[colIdx] = 0
            case 9:
                intCols[colIdx] = 1
            case 10, 11:
                return (strings, intCols)
            default:
                let isText = (st & 1) == 1
                let byteLen = isText ? ((st - 13) / 2) : ((st - 12) / 2)
                guard byteLen >= 0, bodyPos <= cellPayload.count else {
                    return (strings, intCols)
                }
                let avail = min(byteLen, cellPayload.count - bodyPos)
                let minLen = isText ? 2 : 4
                if avail >= minLen {
                    let colSlice = cellPayload.subdata(in: (base + bodyPos)..<(base + bodyPos + avail))
                    if isText {
                        if dbTextEncoding == 2, let s16 = String(data: colSlice, encoding: .utf16LittleEndian), s16.count >= 2 {
                            strings.append(s16)
                        } else if dbTextEncoding == 3, let s16 = String(data: colSlice, encoding: .utf16BigEndian), s16.count >= 2 {
                            strings.append(s16)
                        }
                        if !colSlice.contains(0x00) {
                            strings.append(String(decoding: colSlice, as: UTF8.self))
                        } else {
                            strings.append(contentsOf: extractAllPrintableRuns(from: colSlice))
                        }
                    } else {
                        strings.append(contentsOf: extractAllPrintableRuns(from: colSlice))
                    }
                }
                guard byteLen <= cellPayload.count - bodyPos else {
                    return (strings, intCols)
                }
                bodyPos += byteLen
            }
        }
        return (strings, intCols)
    }

    /// Extracts local B-tree leaf (`0x0D` Table Leaf, `0x0A` Index / `WITHOUT ROWID` Leaf, and `0x02` Index Interior) record columns
    /// across a page-aligned streaming chunk without requiring the full multi-hundred-megabyte database in RAM.
    internal static func extractLocalLeafPageColumns(
        fromPageAlignedChunk chunk: Data,
        chunkFileOffset: Int,
        pageSize: Int,
        usableSize: Int,
        dbTextEncoding: Int,
        maxPageNumber: Int = 0,
        getPage: ((Int) -> Data?)? = nil
    ) -> [String] {
        guard pageSize >= 512, usableSize >= 480, usableSize <= pageSize, chunk.count >= pageSize else {
            return []
        }
        let pageCount = chunk.count / pageSize
        let tableMaxLocal = usableSize - 35
        let indexMaxLocal = ((usableSize - 12) * 64 / 255) - 23
        let minLocal = ((usableSize - 12) * 32 / 255) - 23
        guard tableMaxLocal > 0, indexMaxLocal > 0, minLocal >= 0, usableSize > 4 else { return [] }

        var out: [String] = []
        var budgetBytes = 0
        let maxChunkColumnBudget = 4 * 1024 * 1024

        for idx in 0..<pageCount {
            if budgetBytes >= maxChunkColumnBudget { break }
            let pageRelStart = idx * pageSize
            let pageFileStart = chunkFileOffset + pageRelStart
            let pageNumber = (pageFileStart / pageSize) + 1
            let pageSlice = chunk.subdata(in: (chunk.startIndex + pageRelStart)..<(chunk.startIndex + pageRelStart + usableSize))
            let hdrOffset = (pageFileStart == 0) ? 100 : 0
            guard hdrOffset + 8 <= pageSlice.count else { continue }
            let pType = pageSlice[pageSlice.startIndex + hdrOffset]
            guard pType == 0x0D || pType == 0x0A || pType == 0x02 else { continue }
            let ptrBase = (pType == 0x02) ? (hdrOffset + 12) : (hdrOffset + 8)
            guard ptrBase <= pageSlice.count, let cellCount = readBEUInt16(pageSlice, at: hdrOffset + 3) else { continue }
            let cappedCells = min(cellCount, max(512, pageSize / 3))
            let maxLocal = (pType == 0x0D) ? tableMaxLocal : indexMaxLocal
            var seenCellOffsets: Set<Int> = []

            for cIdx in 0..<cappedCells {
                if budgetBytes >= maxChunkColumnBudget { break }
                guard let cellRel = readBEUInt16(pageSlice, at: ptrBase + cIdx * 2),
                      seenCellOffsets.insert(cellRel).inserted else { continue }
                var cur = cellRel
                if pType == 0x02 {
                    cur += 4 // skip 4-byte leftChild pointer
                }
                guard cur >= ptrBase, cur < pageSlice.count else { continue }

                if let getPage, maxPageNumber >= 1,
                   let fullCell = assembleCellPayload(
                       page: pageSlice,
                       pageNumber: pageNumber,
                       cellOffset: cur,
                       hasRowId: (pType == 0x0D),
                       maxLocal: maxLocal,
                       minLocal: minLocal,
                       usableSize: usableSize,
                       maxPageNumber: maxPageNumber,
                       getPage: getPage
                   ) {
                    let decoded = decodeSQLiteRecordColumns(from: fullCell, dbTextEncoding: dbTextEncoding)
                    for s in decoded.strings {
                        budgetBytes += s.utf8.count
                        out.append(s)
                    }
                    if fullCell.count > maxLocal {
                        for r in extractAllPrintableRuns(from: fullCell) {
                            budgetBytes += r.utf8.count
                            out.append(r)
                        }
                    }
                    continue
                }

                guard let (payloadLen, afterLen) = readSQLiteVarint(pageSlice, at: cur, limit: pageSlice.count),
                      payloadLen > 0, payloadLen <= 512 * 1024 else {
                    continue
                }
                let payloadStart: Int
                if pType == 0x0D {
                    guard let afterRowId = skipSQLiteVarint(pageSlice, at: afterLen, limit: pageSlice.count) else {
                        continue
                    }
                    payloadStart = afterRowId
                } else {
                    payloadStart = afterLen
                }
                let localLen: Int
                if payloadLen <= maxLocal {
                    localLen = payloadLen
                } else {
                    let k = minLocal + ((payloadLen - minLocal) % (usableSize - 4))
                    localLen = (k <= maxLocal) ? k : minLocal
                }
                guard localLen > 0, payloadStart + localLen <= pageSlice.count else { continue }
                let localPayload = pageSlice.subdata(in: (pageSlice.startIndex + payloadStart)..<(pageSlice.startIndex + payloadStart + localLen))
                let decoded = decodeSQLiteRecordColumns(from: localPayload, dbTextEncoding: dbTextEncoding)
                for s in decoded.strings {
                    budgetBytes += s.utf8.count
                    out.append(s)
                }
            }
        }
        return out
    }

    /// Extracts decoded B-tree column strings and reconstructed multi-page overflow cell payloads across:
    /// 1) Main SQLite 3 databases (`SQLite format 3\0`), inspecting all B-tree pages and overflow chains,
    /// 2) Standalone Write-Ahead Logs (`-wal`, `0x377F0682` / `0x377F0683`), decoding every WAL frame and reconstructing multi-frame overflow chains,
    /// 3) Standalone Rollback Journals (`-journal`, `D9 D5 05 F9 20 A1 63 D7`), decoding multi-section journaled page records and overflow chains.
    private static func extractStructuredSQLiteColumnRuns(from rawInput: Data) -> [String] {
        guard rawInput.count >= 28 else { return [] }
        let data = rawInput.startIndex == 0 ? rawInput : Data(rawInput)

        func extractPage1Params(at page1Off: Int?, defaultPageSize: Int) -> (usableSize: Int, textEncoding: Int) {
            guard let off = page1Off, off >= 0, off + 100 <= data.count,
                  data[off..<(off + 16)].elementsEqual(sqlite3HeaderMagic) else {
                return (defaultPageSize, 1)
            }
            let reserved = Int(data[off + 20])
            let uSize = defaultPageSize - reserved
            let safeUsable = (uSize >= 480 && uSize <= defaultPageSize) ? uSize : defaultPageSize
            let rawEnc = Int(readBEUInt32(data, at: off + 56) ?? 1)
            let safeEnc = (rawEnc >= 1 && rawEnc <= 3) ? rawEnc : 1
            return (safeUsable, safeEnc)
        }

        // 1. Main SQLite 3 Database
        if data.count >= 100 && data.prefix(16).elementsEqual(sqlite3HeaderMagic) {
            let rawPageSize = (Int(data[16]) << 8) | Int(data[17])
            let pageSize = (rawPageSize == 1) ? 65_536 : rawPageSize
            guard pageSize >= 512, pageSize <= 65_536, (pageSize & (pageSize - 1)) == 0 else {
                return []
            }
            let reserved = Int(data[20])
            let usableSize = pageSize - reserved
            guard usableSize >= 480, usableSize <= pageSize else {
                return []
            }
            let rawEnc = Int(readBEUInt32(data, at: 56) ?? 1)
            let dbTextEncoding = (rawEnc >= 1 && rawEnc <= 3) ? rawEnc : 1
            let totalPages = data.count / pageSize
            guard totalPages >= 1 else { return [] }

            let allPages = Array(1...min(totalPages, 65_536))
            return decodeVirtualSQLitePages(
                seedPages: allPages,
                maxPageNumber: totalPages,
                pageSize: pageSize,
                usableSize: usableSize,
                dbTextEncoding: dbTextEncoding,
                getPage: { pNum in
                    guard pNum >= 1, pNum <= totalPages else { return nil }
                    let start = (pNum - 1) * pageSize
                    return data.subdata(in: start..<(start + pageSize))
                }
            )
        }

        // 2. Write-Ahead Log (-wal)
        if data.count >= 32, let walMagic = readBEUInt32(data, at: 0),
           (walMagic == 0x377F_0682 || walMagic == 0x377F_0683),
           let rawWalPS = readBEUInt32(data, at: 8) {
            let pageSize = (rawWalPS == 1) ? 65_536 : Int(rawWalPS)
            guard pageSize >= 512, pageSize <= 65_536, (pageSize & (pageSize - 1)) == 0 else {
                return []
            }
            let frameStep = 24 + pageSize
            guard data.count >= 32 + frameStep else { return [] }

            var latestPageOffsets: [Int: Int] = [:]
            var allFrames: [(pageNum: Int, pageOffset: Int)] = []
            var maxPageNum = 1
            var pos = 32
            while pos + frameStep <= data.count && allFrames.count < 65_536 {
                if let pNumU32 = readBEUInt32(data, at: pos), pNumU32 >= 1, pNumU32 <= 1_000_000 {
                    let pNum = Int(pNumU32)
                    latestPageOffsets[pNum] = pos + 24
                    allFrames.append((pNum, pos + 24))
                    if pNum > maxPageNum { maxPageNum = pNum }
                }
                pos += frameStep
            }
            guard !allFrames.isEmpty else { return [] }
            let walParams = extractPage1Params(at: latestPageOffsets[1], defaultPageSize: pageSize)

            var extracted = decodeVirtualSQLitePages(
                seedPages: latestPageOffsets.keys.sorted(),
                maxPageNumber: maxPageNum,
                pageSize: pageSize,
                usableSize: walParams.usableSize,
                dbTextEncoding: walParams.textEncoding,
                getPage: { pNum in
                    guard let off = latestPageOffsets[pNum] else { return nil }
                    return data.subdata(in: off..<(off + pageSize))
                }
            )
            // Also inspect any historical (earlier overwritten) frames in the WAL
            if allFrames.count > latestPageOffsets.count {
                for frame in allFrames where latestPageOffsets[frame.pageNum] != frame.pageOffset {
                    let pageSlice = data.subdata(in: frame.pageOffset..<(frame.pageOffset + pageSize))
                    extracted.append(contentsOf: extractLocalLeafPageColumns(
                        fromPageAlignedChunk: pageSlice,
                        chunkFileOffset: (frame.pageNum == 1) ? 0 : pageSize,
                        pageSize: pageSize,
                        usableSize: walParams.usableSize,
                        dbTextEncoding: walParams.textEncoding
                    ))
                }
            }
            return extracted
        }

        // 3. Multi-Section Rollback Journal (-journal)
        if data.count >= 28 && data.prefix(8).elementsEqual(sqliteRollbackJournalMagic),
           let rawSector = readBEUInt32(data, at: 20),
           let rawJournalPS = readBEUInt32(data, at: 24) {
            let pageSize = (rawJournalPS == 1) ? 65_536 : Int(rawJournalPS)
            guard pageSize >= 512, pageSize <= 65_536, (pageSize & (pageSize - 1)) == 0 else {
                return []
            }
            let firstSectorSize = (rawSector >= 28 && rawSector <= 65_536) ? Int(rawSector) : 512

            var journalPageOffsets: [Int: Int] = [:]
            var allJournalRecords: [(pageNum: Int, pageOffset: Int)] = []
            var maxPageNum = 1
            var hdrOff = 0
            var currentSectorSize = firstSectorSize

            while hdrOff + 28 <= data.count
                    && data[hdrOff..<(hdrOff + 8)].elementsEqual(sqliteRollbackJournalMagic)
                    && allJournalRecords.count < 65_536 {
                let nRecSigned = readBEUInt32(data, at: hdrOff + 8).map { Int(Int32(bitPattern: $0)) } ?? -1
                if let secRaw = readBEUInt32(data, at: hdrOff + 20), secRaw >= 28, secRaw <= 65_536 {
                    currentSectorSize = Int(secRaw)
                }
                let recStart: Int
                if data.count >= hdrOff + currentSectorSize + 4 + pageSize {
                    recStart = hdrOff + currentSectorSize
                } else if hdrOff == 0 && data.count >= 28 + 4 + pageSize {
                    recStart = 28
                } else {
                    break
                }

                var pos = recStart
                var readInSection = 0
                let sectionLimit = (nRecSigned >= 0) ? nRecSigned : Int.max
                while readInSection < sectionLimit && pos + 4 + pageSize <= data.count && allJournalRecords.count < 65_536 {
                    if let pNumU32 = readBEUInt32(data, at: pos), pNumU32 >= 1, pNumU32 <= 1_000_000 {
                        let pNum = Int(pNumU32)
                        if journalPageOffsets[pNum] == nil {
                            journalPageOffsets[pNum] = pos + 4
                        }
                        allJournalRecords.append((pNum, pos + 4))
                        if pNum > maxPageNum { maxPageNum = pNum }
                    }
                    let nextWithCksum = pos + 4 + pageSize + 4
                    pos = (nextWithCksum <= data.count) ? nextWithCksum : (pos + 4 + pageSize)
                    readInSection += 1
                }

                if nRecSigned >= 0 && currentSectorSize > 0 {
                    let alignedNext = ((pos + currentSectorSize - 1) / currentSectorSize) * currentSectorSize
                    if alignedNext <= hdrOff { break }
                    hdrOff = alignedNext
                } else {
                    break
                }
            }
            guard !journalPageOffsets.isEmpty else { return [] }
            let journalParams = extractPage1Params(at: journalPageOffsets[1], defaultPageSize: pageSize)

            var extracted = decodeVirtualSQLitePages(
                seedPages: journalPageOffsets.keys.sorted(),
                maxPageNumber: maxPageNum,
                pageSize: pageSize,
                usableSize: journalParams.usableSize,
                dbTextEncoding: journalParams.textEncoding,
                getPage: { pNum in
                    guard let off = journalPageOffsets[pNum] else { return nil }
                    return data.subdata(in: off..<(off + pageSize))
                }
            )
            if allJournalRecords.count > journalPageOffsets.count {
                for rec in allJournalRecords where journalPageOffsets[rec.pageNum] != rec.pageOffset {
                    let pageSlice = data.subdata(in: rec.pageOffset..<(rec.pageOffset + pageSize))
                    extracted.append(contentsOf: extractLocalLeafPageColumns(
                        fromPageAlignedChunk: pageSlice,
                        chunkFileOffset: (rec.pageNum == 1) ? 0 : pageSize,
                        pageSize: pageSize,
                        usableSize: journalParams.usableSize,
                        dbTextEncoding: journalParams.textEncoding
                    ))
                }
            }
            return extracted
        }

        return []
    }

    private static func decodeVirtualSQLitePages(
        seedPages: [Int],
        maxPageNumber: Int,
        pageSize: Int,
        usableSize: Int,
        dbTextEncoding: Int,
        getPage: (Int) -> Data?
    ) -> [String] {
        let tableMaxLocal = usableSize - 35
        let indexMaxLocal = ((usableSize - 12) * 64 / 255) - 23
        let minLocal = ((usableSize - 12) * 32 / 255) - 23
        guard tableMaxLocal > 0, indexMaxLocal > 0, minLocal >= 0, usableSize > 4 else {
            return []
        }

        var pageQueue: [Int] = seedPages
        var visitedPages: Set<Int> = []
        var globalVisitedOverflows: Set<Int> = []
        var outStrings: [String] = []
        var totalDecodedBytes = 0
        let maxVisitedPages = 65_536
        let maxDecodedBudget = 36 * 1024 * 1024
        let maxInteriorCells = max(256, pageSize / 4)
        let maxLeafCells = max(512, pageSize / 3)

        var qIdx = 0
        while qIdx < pageQueue.count && visitedPages.count < maxVisitedPages && totalDecodedBytes < maxDecodedBudget {
            let pNum = pageQueue[qIdx]
            qIdx += 1
            guard pNum >= 1, pNum <= maxPageNumber,
                  visitedPages.insert(pNum).inserted,
                  let fullPage = getPage(pNum), fullPage.count >= usableSize else {
                continue
            }
            let page = (fullPage.count == usableSize) ? fullPage : fullPage.prefix(usableSize)
            let hdrOffset = (pNum == 1) ? 100 : 0
            guard hdrOffset + 8 <= page.count else { continue }
            let pType = page[page.startIndex + hdrOffset]

            if pType == 0x05 || pType == 0x02 {
                guard hdrOffset + 12 <= page.count,
                      let cellCount = readBEUInt16(page, at: hdrOffset + 3),
                      let rightChildU32 = readBEUInt32(page, at: hdrOffset + 8) else {
                    continue
                }
                let cappedCells = min(cellCount, maxInteriorCells)
                let ptrBase = hdrOffset + 12
                var seenCellOffsets: Set<Int> = []
                for cIdx in 0..<cappedCells {
                    guard let cellRel = readBEUInt16(page, at: ptrBase + cIdx * 2),
                          seenCellOffsets.insert(cellRel).inserted else { continue }
                    if let leftChildU32 = readBEUInt32(page, at: cellRel) {
                        let leftChild = Int(leftChildU32)
                        if leftChild >= 1 && leftChild <= maxPageNumber && !visitedPages.contains(leftChild) {
                            pageQueue.append(leftChild)
                        }
                    }
                    if pType == 0x02 && totalDecodedBytes < maxDecodedBudget {
                        // Index / WITHOUT ROWID interior cells carry key record payload immediately after 4-byte leftChild
                        let keyOff = cellRel + 4
                        if let cellBuf = assembleCellPayload(
                            page: page,
                            pageNumber: pNum,
                            cellOffset: keyOff,
                            hasRowId: false,
                            maxLocal: indexMaxLocal,
                            minLocal: minLocal,
                            usableSize: usableSize,
                            maxPageNumber: maxPageNumber,
                            sharedVisitedOverflow: &globalVisitedOverflows,
                            getPage: getPage
                        ) {
                            let decoded = decodeSQLiteRecordColumns(from: cellBuf, dbTextEncoding: dbTextEncoding)
                            for s in decoded.strings {
                                totalDecodedBytes += s.utf8.count
                                outStrings.append(s)
                            }
                            if cellBuf.count > indexMaxLocal {
                                let ovRuns = extractAllPrintableRuns(from: cellBuf)
                                for r in ovRuns {
                                    totalDecodedBytes += r.utf8.count
                                    outStrings.append(r)
                                }
                            }
                        }
                    }
                }
                let rightChild = Int(rightChildU32)
                if rightChild >= 1 && rightChild <= maxPageNumber && !visitedPages.contains(rightChild) {
                    pageQueue.append(rightChild)
                }
            } else if pType == 0x0D || pType == 0x0A {
                guard let cellCount = readBEUInt16(page, at: hdrOffset + 3) else { continue }
                let cappedCells = min(cellCount, maxLeafCells)
                let ptrBase = hdrOffset + 8
                let isTableLeaf = (pType == 0x0D)
                let maxLocal = isTableLeaf ? tableMaxLocal : indexMaxLocal
                var seenCellOffsets: Set<Int> = []

                for cIdx in 0..<cappedCells {
                    if totalDecodedBytes >= maxDecodedBudget { break }
                    guard let cellRel = readBEUInt16(page, at: ptrBase + cIdx * 2),
                          cellRel >= ptrBase, cellRel < page.count,
                          seenCellOffsets.insert(cellRel).inserted,
                          let cellBuf = assembleCellPayload(
                              page: page,
                              pageNumber: pNum,
                              cellOffset: cellRel,
                              hasRowId: isTableLeaf,
                              maxLocal: maxLocal,
                              minLocal: minLocal,
                              usableSize: usableSize,
                              maxPageNumber: maxPageNumber,
                              sharedVisitedOverflow: &globalVisitedOverflows,
                              getPage: getPage
                          ) else {
                        continue
                    }

                    let decoded = decodeSQLiteRecordColumns(from: cellBuf, dbTextEncoding: dbTextEncoding)
                    for s in decoded.strings {
                        totalDecodedBytes += s.utf8.count
                        outStrings.append(s)
                    }
                    if isTableLeaf, let rootPage = decoded.intColumns[3],
                       rootPage >= 2, rootPage <= maxPageNumber, !visitedPages.contains(rootPage) {
                        pageQueue.append(rootPage)
                    }
                    if cellBuf.count > maxLocal {
                        let ovRuns = extractAllPrintableRuns(from: cellBuf)
                        for r in ovRuns {
                            totalDecodedBytes += r.utf8.count
                            outStrings.append(r)
                        }
                    }
                }
            }
        }

        return outStrings
    }

    private static func assembleCellPayload(
        page: Data,
        pageNumber: Int,
        cellOffset: Int,
        hasRowId: Bool,
        maxLocal: Int,
        minLocal: Int,
        usableSize: Int,
        maxPageNumber: Int,
        sharedVisitedOverflow: UnsafeMutablePointer<Set<Int>>? = nil,
        getPage: (Int) -> Data?
    ) -> Data? {
        guard cellOffset >= 0, cellOffset < page.count,
              let (payloadLen, afterLen) = readSQLiteVarint(page, at: cellOffset, limit: page.count),
              payloadLen > 0, payloadLen <= 512 * 1024 else {
            return nil
        }
        let payloadStart: Int
        if hasRowId {
            guard let afterRowId = skipSQLiteVarint(page, at: afterLen, limit: page.count) else {
                return nil
            }
            payloadStart = afterRowId
        } else {
            payloadStart = afterLen
        }

        if payloadLen <= maxLocal {
            guard payloadStart + payloadLen <= page.count else { return nil }
            return page.subdata(in: (page.startIndex + payloadStart)..<(page.startIndex + payloadStart + payloadLen))
        }

        let k = minLocal + ((payloadLen - minLocal) % (usableSize - 4))
        let localLen = (k <= maxLocal) ? k : minLocal
        guard localLen >= 0, payloadStart + localLen + 4 <= page.count,
              let firstOvU32 = readBEUInt32(page, at: payloadStart + localLen) else {
            return nil
        }

        var cellBuf = Data()
        cellBuf.reserveCapacity(min(payloadLen, 65_536))
        cellBuf.append(page.subdata(in: (page.startIndex + payloadStart)..<(page.startIndex + payloadStart + localLen)))

        var remaining = payloadLen - localLen
        var nextOverflow = Int(firstOvU32)
        var visitedOverflow: Set<Int> = [pageNumber]
        var hops = 0

        while remaining > 0 && nextOverflow >= 1 && nextOverflow <= maxPageNumber && hops < 1024 {
            if let shared = sharedVisitedOverflow, shared.pointee.contains(nextOverflow) {
                break
            }
            guard visitedOverflow.insert(nextOverflow).inserted,
                  let ovFull = getPage(nextOverflow), ovFull.count > 4 else {
                break
            }
            sharedVisitedOverflow?.pointee.insert(nextOverflow)
            let ovLimit = min(usableSize, ovFull.count)
            guard ovLimit > 4 else { break }
            let chunkAvail = min(remaining, ovLimit - 4)
            cellBuf.append(ovFull.subdata(in: (ovFull.startIndex + 4)..<(ovFull.startIndex + 4 + chunkAvail)))
            remaining -= chunkAvail
            nextOverflow = Int(readBEUInt32(ovFull, at: 0) ?? 0)
            hops += 1
        }
        return cellBuf
    }

    internal static func extractAllPrintableRuns(from rawInput: Data) -> [String] {
        guard rawInput.count >= 6 else { return [] }
        let isPrintableASCII: (UInt8) -> Bool = { b in
            (b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D
        }
        let windowCap = 65_536
        let windowOverlap = 8_192
        let windowStep = windowCap - windowOverlap

        return rawInput.withUnsafeBytes { raw -> [String] in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return [] }
            let n = raw.count
            var runs: [String] = []
            runs.reserveCapacity(32)

            // 1. UTF-8 / single-byte ASCII runs (chunked with 8 KB overlap so >64 KB runs never truncate tail bytes)
            var i = 0
            while i < n {
                if isPrintableASCII(base[i]) {
                    let start = i
                    i += 1
                    while i < n && isPrintableASCII(base[i]) {
                        i += 1
                    }
                    let len = i - start
                    if len >= 6 {
                        if len <= windowCap {
                            runs.append(String(decoding: UnsafeBufferPointer(start: base.advanced(by: start), count: len), as: UTF8.self))
                        } else {
                            var subOff = 0
                            while subOff < len {
                                let sliceLen = min(windowCap, len - subOff)
                                if sliceLen >= 6 {
                                    runs.append(String(decoding: UnsafeBufferPointer(start: base.advanced(by: start + subOff), count: sliceLen), as: UTF8.self))
                                }
                                if subOff + sliceLen >= len { break }
                                subOff += windowStep
                            }
                        }
                    }
                } else {
                    i += 1
                }
            }

            // 2. UTF-16LE `(ascii, 0x00)` runs across both even and odd alignments (with 8 KB overlap on >64 KB runs)
            for parity in 0...1 where n >= parity + 12 {
                var idx = parity
                while idx + 1 < n {
                    if isPrintableASCII(base[idx]) && base[idx + 1] == 0x00 {
                        var buf: [UInt8] = []
                        while idx + 1 < n && isPrintableASCII(base[idx]) && base[idx + 1] == 0x00 {
                            buf.append(base[idx])
                            idx += 2
                            if buf.count >= windowCap {
                                runs.append(String(decoding: buf, as: UTF8.self))
                                buf.removeFirst(windowStep)
                            }
                        }
                        if buf.count >= 6 {
                            runs.append(String(decoding: buf, as: UTF8.self))
                        }
                    } else {
                        idx += 2
                    }
                }
            }

            // 3. UTF-16BE `(0x00, ascii)` runs across both even and odd alignments (with 8 KB overlap on >64 KB runs)
            for parity in 0...1 where n >= parity + 12 {
                var idx = parity
                while idx + 1 < n {
                    if base[idx] == 0x00 && isPrintableASCII(base[idx + 1]) {
                        var buf: [UInt8] = []
                        while idx + 1 < n && base[idx] == 0x00 && isPrintableASCII(base[idx + 1]) {
                            buf.append(base[idx + 1])
                            idx += 2
                            if buf.count >= windowCap {
                                runs.append(String(decoding: buf, as: UTF8.self))
                                buf.removeFirst(windowStep)
                            }
                        }
                        if buf.count >= 6 {
                            runs.append(String(decoding: buf, as: UTF8.self))
                        }
                    } else {
                        idx += 2
                    }
                }
            }

            return runs
        }
    }

    /// Evaluates `raw` across all 3 possible initial SQL lexer quote-parity states (`outside`, `inSingleQuote`, `inDoubleQuote`)
    /// so any number of leading quote breakouts (`'`, `';';...`, `' UNION SELECT`, `"`) cannot invert comment or concatenation folding.
    private static func normalizedSQLCandidates(for raw: String) -> [String] {
        var out: [String] = []
        let primary = normalizeSQLRun(raw, initialSingleQuote: false, initialDoubleQuote: false)
        if !primary.isEmpty {
            out.append(primary)
        }
        if raw.contains("'") {
            let singleParity = normalizeSQLRun(raw, initialSingleQuote: true, initialDoubleQuote: false)
            if !singleParity.isEmpty && !out.contains(singleParity) {
                out.append(singleParity)
            }
        }
        if raw.contains("\"") {
            let doubleParity = normalizeSQLRun(raw, initialSingleQuote: false, initialDoubleQuote: true)
            if !doubleParity.isEmpty && !out.contains(doubleParity) {
                out.append(doubleParity)
            }
        }
        return out
    }

    private static func normalizeSQLRun(
        _ raw: String,
        initialSingleQuote: Bool = false,
        initialDoubleQuote: Bool = false
    ) -> String {
        let bytes = Array(raw.utf8)
        let n = bytes.count
        guard n > 0 else { return "" }

        var stripped = [UInt8]()
        stripped.reserveCapacity(n)
        var i = 0
        var inSingleQuote = initialSingleQuote
        var inDoubleQuote = initialDoubleQuote
        var lastWasSpace = true

        func appendSpace() {
            if !lastWasSpace {
                stripped.append(0x20)
                lastWasSpace = true
            }
        }

        func appendByte(_ b: UInt8) {
            let lower: UInt8 = (b >= 0x41 && b <= 0x5A) ? (b &+ 0x20) : b
            stripped.append(lower)
            lastWasSpace = false
        }

        func skipSQLWhitespaceAndClosedComments(from startIdx: Int) -> Int {
            var pos = startIdx
            while pos < n {
                let ch = bytes[pos]
                if ch == 0x20 || ch == 0x09 || ch == 0x0A || ch == 0x0D {
                    pos += 1
                    continue
                }
                if ch == 0x2F && pos + 1 < n && bytes[pos + 1] == 0x2A {
                    var closePos = pos + 2
                    var foundEnd = false
                    while closePos + 1 < n {
                        if bytes[closePos] == 0x2A && bytes[closePos + 1] == 0x2F {
                            foundEnd = true
                            break
                        }
                        closePos += 1
                    }
                    if foundEnd {
                        pos = closePos + 2
                        continue
                    }
                    break
                }
                if ch == 0x2D && pos + 1 < n && bytes[pos + 1] == 0x2D {
                    pos += 2
                    while pos < n && bytes[pos] != 0x0A && bytes[pos] != 0x0D {
                        pos += 1
                    }
                    continue
                }
                break
            }
            return pos
        }

        while i < n {
            let b = bytes[i]
            if inSingleQuote {
                if b == 0x27 {
                    if i + 1 < n && bytes[i + 1] == 0x27 {
                        appendByte(0x27)
                        i += 2
                        continue
                    }
                    // Fold `' || '` SQL string concatenation (even across inline `/*...*/` or `--...\n` comments) directly into contiguous literal text
                    var k = skipSQLWhitespaceAndClosedComments(from: i + 1)
                    if k + 1 < n && bytes[k] == 0x7C && bytes[k + 1] == 0x7C {
                        k = skipSQLWhitespaceAndClosedComments(from: k + 2)
                        if k < n && bytes[k] == 0x27 {
                            i = k + 1
                            continue
                        }
                    }
                    inSingleQuote = false
                }
                appendByte(b)
                i += 1
                continue
            }
            if inDoubleQuote {
                if b == 0x22 {
                    if i + 1 < n && bytes[i + 1] == 0x22 {
                        appendByte(0x22)
                        i += 2
                        continue
                    }
                    // Fold `" || "` SQL string concatenation (even across inline `/*...*/` or `--...\n` comments) directly into contiguous literal text
                    var k = skipSQLWhitespaceAndClosedComments(from: i + 1)
                    if k + 1 < n && bytes[k] == 0x7C && bytes[k + 1] == 0x7C {
                        k = skipSQLWhitespaceAndClosedComments(from: k + 2)
                        if k < n && bytes[k] == 0x22 {
                            i = k + 1
                            continue
                        }
                    }
                    inDoubleQuote = false
                }
                appendByte(b)
                i += 1
                continue
            }

            if b == 0x27 {
                inSingleQuote = true
                appendByte(b)
                i += 1
            } else if b == 0x22 {
                inDoubleQuote = true
                appendByte(b)
                i += 1
            } else if b == 0x2F && i + 1 < n && bytes[i + 1] == 0x2A {
                // Block comment `/* ... */`: only strip when a closing `*/` exists in this run so stray binary `/*` bytes never blind trailing SQL
                var closeIdx = i + 2
                var foundClose = false
                while closeIdx + 1 < n {
                    if bytes[closeIdx] == 0x2A && bytes[closeIdx + 1] == 0x2F {
                        foundClose = true
                        break
                    }
                    closeIdx += 1
                }
                if foundClose {
                    i = closeIdx + 2
                    appendSpace()
                } else {
                    appendSpace()
                    i += 2
                }
            } else if b == 0x2D && i + 1 < n && bytes[i + 1] == 0x2D {
                // Line comment `-- ... \n`
                i += 2
                while i < n && bytes[i] != 0x0A && bytes[i] != 0x0D {
                    i += 1
                }
                appendSpace()
            } else if b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D {
                appendSpace()
                i += 1
            } else {
                appendByte(b)
                i += 1
            }
        }

        if stripped.last == 0x20 {
            stripped.removeLast()
        }
        return String(decoding: stripped, as: UTF8.self)
    }

    private static let mobileBackupFilesDDLRegex: NSRegularExpression = {
        // Matches token-bounded `CREATE [TEMP|TEMPORARY] (TABLE|VIEW) [IF NOT EXISTS] [schema.] ("Files"|`Files`|[Files]|Files)`
        let pattern = #"\bcreate\s+(?:temp(?:orary)?\s+)?(?:table|view)\s+(?:if\s+not\s+exists\s+)?(?:(?:"[a-z0-9_]+"|`[a-z0-9_]+`|\[[a-z0-9_]+\]|[a-z0-9_]+)\s*\.\s*)?(?:"files"(?=\s|\(|;|[a-z]|$)|`files`(?=\s|\(|;|[a-z]|$)|\[files\](?=\s|\(|;|[a-z]|$)|files(?=\s|\(|;|$))"#
        return try! NSRegularExpression(pattern: pattern, options: [])
    }()

    private static let sqlInjectionBreakoutRegex: NSRegularExpression = {
        // Matches quote-breakout SQL injection (`'; SELECT ...`, `'); ATTACH ...`, `' UNION SELECT ...`) without matching English prose (`"don't; wait"`)
        let pattern = #"'\s*\)*\s*;\s*(?:select|insert|update|delete|drop|attach|create|pragma|alter|replace|with|vacuum|reindex)\b|'\s*\)*\s*union\s+(?:all\s+)?select\b"#
        return try! NSRegularExpression(pattern: pattern, options: [])
    }()

    private static func matchesMobileBackupFilesDDL(_ norm: String) -> Bool {
        guard norm.contains("create "), norm.contains("files"),
              containsSQLIdentifierToken(norm, token: "domain"),
              containsSQLIdentifierToken(norm, token: "relativepath") else {
            return false
        }
        let nsRange = NSRange(norm.startIndex..<norm.endIndex, in: norm)
        guard mobileBackupFilesDDLRegex.firstMatch(in: norm, options: [], range: nsRange) != nil else {
            return false
        }
        if norm.contains("view") {
            return true
        }
        return containsSQLIdentifierToken(norm, token: "fileid")
            || containsSQLIdentifierToken(norm, token: "flags")
            || containsSQLIdentifierToken(norm, token: "file")
    }

    private static func containsSQLIdentifierToken(_ norm: String, token: String) -> Bool {
        let isIdent: (UInt8) -> Bool = { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x7A) || b == 0x5F
        }
        let hay = Array(norm.utf8)
        let ndl = Array(token.utf8)
        guard !ndl.isEmpty, hay.count >= ndl.count else { return false }
        let limit = hay.count - ndl.count
        var i = 0
        while i <= limit {
            if hay[i] == ndl[0] {
                var ok = true
                for j in 1..<ndl.count where hay[i + j] != ndl[j] {
                    ok = false
                    break
                }
                if ok {
                    let beforeOK = (i == 0) || !isIdent(hay[i - 1])
                    let afterIdx = i + ndl.count
                    let afterOK = (afterIdx == hay.count) || !isIdent(hay[afterIdx])
                    if beforeOK && afterOK {
                        return true
                    }
                }
            }
            i += 1
        }
        return false
    }

    private static func hasMobileBackupFilesSchema(in runs: [String]) -> Bool {
        for run in runs {
            for norm in normalizedSQLCandidates(for: run) where matchesMobileBackupFilesDDL(norm) {
                return true
            }
        }
        return false
    }

    private static func containsSQLFunctionCall(_ norm: String, lowerFunctionName: String) -> Bool {
        let isIdent: (UInt8) -> Bool = { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x7A) || b == 0x5F
        }
        let haystack = Array(norm.utf8)
        let needle = Array(lowerFunctionName.utf8)
        guard !needle.isEmpty, haystack.count > needle.count else { return false }
        let limit = haystack.count - needle.count
        var i = 0
        while i <= limit {
            if haystack[i] == needle[0] {
                var ok = true
                for j in 1..<needle.count where haystack[i + j] != needle[j] {
                    ok = false
                    break
                }
                if ok {
                    var after = i + needle.count
                    var quoteBalanced = false
                    if i > 0 && after < haystack.count {
                        let openQ = haystack[i - 1]
                        let closeQ = haystack[after]
                        if (openQ == 0x22 && closeQ == 0x22)
                            || (openQ == 0x60 && closeQ == 0x60)
                            || (openQ == 0x5B && closeQ == 0x5D) {
                            quoteBalanced = true
                            after += 1
                        }
                    }
                    let unquotedOK = !quoteBalanced
                        && (i == 0 || (!isIdent(haystack[i - 1]) && haystack[i - 1] != 0x22 && haystack[i - 1] != 0x60 && haystack[i - 1] != 0x5B))
                    if quoteBalanced || unquotedOK {
                        while after < haystack.count && haystack[after] == 0x20 {
                            after += 1
                        }
                        if after < haystack.count && haystack[after] == 0x28 {
                            return true
                        }
                    }
                }
            }
            i += 1
        }
        return false
    }

    private static func percentDecodeURIPath(_ input: String) -> String {
        guard input.contains("%") else { return input }
        let utf8 = Array(input.utf8)
        var out: [UInt8] = []
        out.reserveCapacity(utf8.count)
        func hexVal(_ b: UInt8) -> UInt8? {
            if b >= 0x30 && b <= 0x39 { return b - 0x30 }
            if b >= 0x61 && b <= 0x66 { return b - 0x61 + 10 }
            if b >= 0x41 && b <= 0x46 { return b - 0x41 + 10 }
            return nil
        }
        var i = 0
        while i < utf8.count {
            if utf8[i] == 0x25, i + 2 < utf8.count,
               let hi = hexVal(utf8[i + 1]), let lo = hexVal(utf8[i + 2]) {
                out.append((hi << 4) | lo)
                i += 3
            } else {
                out.append(utf8[i])
                i += 1
            }
        }
        return String(decoding: out, as: UTF8.self).lowercased()
    }

    /// Grammar-aware SQLite `ATTACH [DATABASE] <target_expr> AS <schema>` detector covering parenthesized literals,
    /// adjacent delimiters (`'path'AS`, `('path')AS`), arbitrary SQL functions/subqueries/CASE/concatenation expressions,
    /// percent-encoded `file:` URIs, and any out-of-sandbox absolute/traversal/protected-system path.
    private static func containsMaliciousSQLiteAttach(_ norm: String) -> Bool {
        guard norm.contains("attach") else { return false }
        let isIdent: (UInt8) -> Bool = { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x7A) || b == 0x5F
        }
        let isAttachRightDelim: (UInt8) -> Bool = { b in
            b == 0x20 || b == 0x27 || b == 0x22 || b == 0x60 || b == 0x5B || b == 0x28 || b == 0x2B
                || b == 0x3F || b == 0x3A || b == 0x40 || b == 0x24
        }
        let utf8 = Array(norm.utf8)
        let attachBytes = Array("attach".utf8)
        guard utf8.count > attachBytes.count + 4 else { return false }

        let protectedFileNeedles = [
            IOCTokenArmor.tTCCDatabaseFile.lowercased(),
            IOCTokenArmor.tGestaltPlist.lowercased(),
            IOCTokenArmor.tBookSQLite.lowercased(),
            IOCTokenArmor.tDownloadsSQLite.lowercased(),
            "keychain-", "manifest.db", "sms.db", "addressbook.sqlitedb",
            "callhistory.storedata", "notes.sqlite", "cloudconfigurationdetails.plist"
        ]

        var idx = 0
        while idx <= utf8.count - attachBytes.count {
            var matched = true
            for j in 0..<attachBytes.count where utf8[idx + j] != attachBytes[j] {
                matched = false
                break
            }
            guard matched else {
                idx += 1
                continue
            }
            let beforeOK = (idx == 0) || !isIdent(utf8[idx - 1])
            let afterIdx = idx + attachBytes.count
            let afterOK = (afterIdx < utf8.count) && isAttachRightDelim(utf8[afterIdx])
            guard beforeOK && afterOK else {
                idx += 1
                continue
            }

            // Skip optional `DATABASE` keyword
            var cur = afterIdx
            while cur < utf8.count && utf8[cur] == 0x20 { cur += 1 }
            let dbBytes = Array("database".utf8)
            if cur + dbBytes.count < utf8.count {
                var isDB = true
                for j in 0..<dbBytes.count where utf8[cur + j] != dbBytes[j] {
                    isDB = false
                    break
                }
                if isDB && isAttachRightDelim(utf8[cur + dbBytes.count]) {
                    cur += dbBytes.count
                    while cur < utf8.count && utf8[cur] == 0x20 { cur += 1 }
                }
            }

            // Scan `<target_expr>` tracking quotes and `parenDepth` to locate outer `AS <schema>` at `parenDepth == 0`
            let exprStart = cur
            var parenDepth = 0
            var inSQ = false
            var inDQ = false
            var inBT = false
            var inBR = false
            var asStart: Int? = nil

            var scan = exprStart
            while scan < utf8.count {
                let c = utf8[scan]
                if inSQ {
                    if c == 0x27 {
                        if scan + 1 < utf8.count && utf8[scan + 1] == 0x27 {
                            scan += 2
                            continue
                        }
                        inSQ = false
                    }
                    scan += 1
                    continue
                }
                if inDQ {
                    if c == 0x22 {
                        if scan + 1 < utf8.count && utf8[scan + 1] == 0x22 {
                            scan += 2
                            continue
                        }
                        inDQ = false
                    }
                    scan += 1
                    continue
                }
                if inBT {
                    if c == 0x60 { inBT = false }
                    scan += 1
                    continue
                }
                if inBR {
                    if c == 0x5D { inBR = false }
                    scan += 1
                    continue
                }

                if c == 0x27 {
                    inSQ = true
                    scan += 1
                    continue
                } else if c == 0x22 {
                    inDQ = true
                    scan += 1
                    continue
                } else if c == 0x60 {
                    inBT = true
                    scan += 1
                    continue
                } else if c == 0x5B {
                    inBR = true
                    scan += 1
                    continue
                } else if c == 0x28 {
                    parenDepth += 1
                    scan += 1
                    continue
                } else if c == 0x29 {
                    if parenDepth > 0 { parenDepth -= 1 }
                    scan += 1
                    continue
                } else if c == 0x3B && parenDepth == 0 {
                    break
                }

                // Check token `as` at `parenDepth == 0`
                if parenDepth == 0 && scan > exprStart && scan + 2 < utf8.count
                    && utf8[scan] == 0x61 && utf8[scan + 1] == 0x73 {
                    let prev = utf8[scan - 1]
                    let next = utf8[scan + 2]
                    let leftDelimOK = (prev == 0x20 || prev == 0x27 || prev == 0x22 || prev == 0x60 || prev == 0x29 || prev == 0x5D || prev == 0x3F)
                    let rightDelimOK = (next == 0x20 || next == 0x27 || next == 0x22 || next == 0x60 || next == 0x5B || next == 0x28 || next == 0x2B || next == 0x3F || next == 0x3A || next == 0x40 || next == 0x24)
                    if leftDelimOK && rightDelimOK {
                        var schemaCur = scan + 2
                        while schemaCur < utf8.count && utf8[schemaCur] == 0x20 { schemaCur += 1 }
                        if schemaCur < utf8.count && utf8[schemaCur] != 0x3B && isPlausibleAttachSchemaClause(utf8, from: schemaCur) {
                            asStart = scan
                            break
                        }
                    }
                }
                scan += 1
            }

            if let foundAs = asStart, foundAs > exprStart {
                var expr = String(decoding: utf8[exprStart..<foundAs], as: UTF8.self)
                    .trimmingCharacters(in: .whitespaces)

                // Peel outer unary `+`, trailing `COLLATE <name>`, and outer balanced parentheses `(...)`
                var hadOuterParens = false
                var peeled = true
                while peeled && !expr.isEmpty {
                    peeled = false
                    if expr.hasPrefix("+") {
                        expr = String(expr.dropFirst()).trimmingCharacters(in: .whitespaces)
                        peeled = true
                    }
                    if let collateRange = expr.range(
                        of: #"(?:\s+|(?<=['"\)\]`]))collate(?:\s+(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|'[^']+'|[a-z0-9_]+)|(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|'[^']+'))$"#,
                        options: .regularExpression
                    ) {
                        expr = String(expr[..<collateRange.lowerBound]).trimmingCharacters(in: .whitespaces)
                        peeled = true
                    }
                    if expr.hasPrefix("(") && expr.hasSuffix(")") && expr.count >= 2 {
                        let eBytes = Array(expr.utf8)
                        var d = 0
                        var qS = false
                        var qD = false
                        var enclosesAll = true
                        for p in 0..<eBytes.count {
                            let ch = eBytes[p]
                            if qS {
                                if ch == 0x27 { qS = false }
                            } else if qD {
                                if ch == 0x22 { qD = false }
                            } else if ch == 0x27 {
                                qS = true
                            } else if ch == 0x22 {
                                qD = true
                            } else if ch == 0x28 {
                                d += 1
                            } else if ch == 0x29 {
                                d -= 1
                                if d == 0 && p < eBytes.count - 1 {
                                    enclosesAll = false
                                    break
                                }
                            }
                        }
                        if enclosesAll && d == 0 {
                            expr = String(expr.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                            hadOuterParens = true
                            peeled = true
                        }
                    }
                }

                if isMaliciousAttachTargetExpression(expr, hadOuterParens: hadOuterParens, protectedFileNeedles: protectedFileNeedles) {
                    return true
                }
            }
            idx += 1
        }
        return false
    }

    /// Validates that the `<schema>` token after `ATTACH <expr> AS` conforms to SQLite grammar
    /// (`<ident>`, quoted literal/ident, unary `+`, parenthesized/concatenated expression, optionally followed by `;`, `KEY <expr>`, or EOS),
    /// rejecting multi-word English prose sentences (`"... as requested by the user"`).
    private static func isPlausibleAttachSchemaClause(_ utf8: [UInt8], from start: Int) -> Bool {
        let isIdent: (UInt8) -> Bool = { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x7A) || b == 0x5F || b == 0x3F || b == 0x3A || b == 0x40 || b == 0x24
        }
        var cur = start
        while cur < utf8.count && (utf8[cur] == 0x20 || utf8[cur] == 0x2B) { cur += 1 }
        guard cur < utf8.count else { return false }

        func consumeOneTerm(_ pos: inout Int) -> Bool {
            while pos < utf8.count && (utf8[pos] == 0x20 || utf8[pos] == 0x2B) { pos += 1 }
            guard pos < utf8.count else { return false }
            let ch = utf8[pos]
            if ch == 0x27 || ch == 0x22 || ch == 0x60 {
                let q = ch
                pos += 1
                while pos < utf8.count {
                    if utf8[pos] == q {
                        if pos + 1 < utf8.count && utf8[pos + 1] == q {
                            pos += 2
                            continue
                        }
                        pos += 1
                        return true
                    }
                    pos += 1
                }
                return false
            } else if ch == 0x5B {
                pos += 1
                while pos < utf8.count {
                    if utf8[pos] == 0x5D {
                        pos += 1
                        return true
                    }
                    pos += 1
                }
                return false
            } else if ch == 0x28 {
                var depth = 0
                var qS = false
                var qD = false
                while pos < utf8.count {
                    let b = utf8[pos]
                    if qS {
                        if b == 0x27 { qS = false }
                    } else if qD {
                        if b == 0x22 { qD = false }
                    } else if b == 0x27 {
                        qS = true
                    } else if b == 0x22 {
                        qD = true
                    } else if b == 0x28 {
                        depth += 1
                    } else if b == 0x29 {
                        depth -= 1
                        if depth == 0 {
                            pos += 1
                            return true
                        }
                    }
                    pos += 1
                }
                return false
            } else if isIdent(ch) {
                while pos < utf8.count && isIdent(utf8[pos]) { pos += 1 }
                while pos < utf8.count && utf8[pos] == 0x20 { pos += 1 }
                if pos < utf8.count && utf8[pos] == 0x28 {
                    return consumeOneTerm(&pos)
                }
                return true
            }
            return false
        }

        guard consumeOneTerm(&cur) else { return false }
        while true {
            while cur < utf8.count && utf8[cur] == 0x20 { cur += 1 }
            if cur + 1 < utf8.count && utf8[cur] == 0x7C && utf8[cur + 1] == 0x7C {
                cur += 2
                guard consumeOneTerm(&cur) else { return false }
            } else {
                break
            }
        }
        while cur < utf8.count && utf8[cur] == 0x20 { cur += 1 }
        if cur >= utf8.count || utf8[cur] == 0x3B {
            return true
        }
        // SQLite SEE / SQLCipher optional `KEY <expr>`
        if cur + 3 < utf8.count && utf8[cur] == 0x6B && utf8[cur + 1] == 0x65 && utf8[cur + 2] == 0x79 {
            let next = utf8[cur + 3]
            if next == 0x20 || next == 0x27 || next == 0x22 || next == 0x28 {
                return true
            }
        }
        return false
    }

    private static func isMaliciousAttachTargetExpression(
        _ expr: String,
        hadOuterParens: Bool,
        protectedFileNeedles: [String]
    ) -> Bool {
        guard !expr.isEmpty else { return false }

        // Check if `expr` is a single pure string literal `'...'` or `"..."`
        if (expr.hasPrefix("'") && expr.hasSuffix("'") && expr.count >= 2)
            || (expr.hasPrefix("\"") && expr.hasSuffix("\"") && expr.count >= 2) {
            let quoteByte: UInt8 = expr.hasPrefix("'") ? 0x27 : 0x22
            let eBytes = Array(expr.utf8)
            var i = 1
            var isSingleLiteral = true
            var unescaped: [UInt8] = []
            while i < eBytes.count - 1 {
                if eBytes[i] == quoteByte {
                    if i + 1 < eBytes.count - 1 && eBytes[i + 1] == quoteByte {
                        unescaped.append(quoteByte)
                        i += 2
                        continue
                    } else {
                        isSingleLiteral = false
                        break
                    }
                }
                unescaped.append(eBytes[i])
                i += 1
            }
            if isSingleLiteral {
                let rawLiteral = String(decoding: unescaped, as: UTF8.self).trimmingCharacters(in: .whitespaces)
                if rawLiteral.isEmpty || rawLiteral == ":memory:" {
                    return false
                }
                let decoded = percentDecodeURIPath(rawLiteral).replacingOccurrences(of: "\\", with: "/")
                if decoded.hasPrefix("/")
                    || decoded.hasPrefix("~/")
                    || decoded.hasPrefix("file:/")
                    || decoded.contains("../")
                    || decoded.hasSuffix("/..")
                    || protectedFileNeedles.contains(where: { decoded.contains($0) }) {
                    return true
                }
                return false
            }
        }

        // Bound SQL parameter (`?`, `?1`, `:path`, `@path`, `$path`) supplying dynamic path to `ATTACH`
        if let firstByte = expr.utf8.first,
           (firstByte == 0x3F || firstByte == 0x3A || firstByte == 0x40 || firstByte == 0x24) {
            return true
        }

        // Dynamic / obfuscated SQL expressions (`||`, JSON `->`/`->>`, `X'...'`, `0x...`, `(SELECT ...)`, `(WITH ...)`, `CASE ... WHEN ... THEN ... END`)
        if expr.contains("||")
            || expr.contains("->>")
            || expr.contains("->")
            || expr.hasPrefix("x'")
            || expr.contains(" x'")
            || expr.contains("(x'")
            || expr.hasPrefix("0x")
            || (hadOuterParens && (expr.hasPrefix("select ") || expr.hasPrefix("with ") || expr.hasPrefix("values ") || expr.hasPrefix("values(")))
            || expr.contains("(select ")
            || expr.contains("(with ") {
            return true
        }
        if (expr.hasPrefix("case ") || expr.hasPrefix("case("))
            && containsSQLIdentifierToken(expr, token: "when")
            && containsSQLIdentifierToken(expr, token: "then")
            && containsSQLIdentifierToken(expr, token: "end") {
            return true
        }

        // Leading SQL function call `<ident>(...)` (with no bare English words preceding `<ident>`) whose arguments contain
        // string/hex/parameter/subquery tokens or numeric `char(...)` / `unhex(...)` synthesis
        let eBytes = Array(expr.utf8)
        let isIdent: (UInt8) -> Bool = { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x7A) || b == 0x5F
        }
        var fnStart = 0
        if eBytes[0] == 0x22 || eBytes[0] == 0x60 || eBytes[0] == 0x5B {
            let closeQ: UInt8 = (eBytes[0] == 0x5B) ? 0x5D : eBytes[0]
            fnStart = 1
            let nameBegin = fnStart
            while fnStart < eBytes.count && eBytes[fnStart] != closeQ { fnStart += 1 }
            guard fnStart > nameBegin, fnStart < eBytes.count else { return false }
            let fnName = String(decoding: eBytes[nameBegin..<fnStart], as: UTF8.self)
            fnStart += 1
            while fnStart < eBytes.count && eBytes[fnStart] == 0x20 { fnStart += 1 }
            guard fnStart < eBytes.count && eBytes[fnStart] == 0x28 else { return false }
            return isSuspiciousAttachFunctionBody(fnName: fnName, argsSlice: Array(eBytes[(fnStart + 1)...]))
        } else if isIdent(eBytes[0]) {
            while fnStart < eBytes.count && isIdent(eBytes[fnStart]) { fnStart += 1 }
            let fnName = String(decoding: eBytes[0..<fnStart], as: UTF8.self)
            while fnStart < eBytes.count && eBytes[fnStart] == 0x20 { fnStart += 1 }
            guard fnStart < eBytes.count && eBytes[fnStart] == 0x28 else { return false }
            return isSuspiciousAttachFunctionBody(fnName: fnName, argsSlice: Array(eBytes[(fnStart + 1)...]))
        }
        return false
    }

    private static func isSuspiciousAttachFunctionBody(fnName: String, argsSlice: [UInt8]) -> Bool {
        if fnName == "char" || fnName == "unhex" || fnName == "printf" || fnName == "format" {
            return argsSlice.contains { ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x27 || $0 == 0x22 }
        }
        // Any other SQL string-transforming function (`lower`, `trim`, `replace`, `substr`, `cast`, `coalesce`, `iif`, `concat`, etc.)
        // requires at least a string quote, parameter marker, nested call `(`, or empty `()`
        for i in 0..<argsSlice.count {
            let b = argsSlice[i]
            if b == 0x27 || b == 0x22 || b == 0x3F || b == 0x3A || b == 0x40 || b == 0x24 || b == 0x28 {
                return true
            }
        }
        return false
    }

    private static func evaluateSQLiteTextRuns(
        _ runs: [String],
        decodedColumnValues: [String] = [],
        location: String,
        forceManifestSchemaPresent: Bool,
        forceBookRestoreSchema: BookRestoreSchemaKind = .none,
        isEmbeddedInAppOrContainer: Bool = true
    ) -> [ThreatIndicator] {
        guard !runs.isEmpty else { return [] }

        var indicators: [ThreatIndicator] = []
        var emitted: Set<String> = []
        func emit(signature: String, en: String, zh: String) {
            if emitted.insert(signature).inserted {
                indicators.append(ThreatIndicator(
                    signature: signature,
                    description: WQLocale.pick(en: en, zh: zh),
                    category: "MobileBackup SQLite Exploit (CVE-2026-145459)",
                    location: location,
                    severity: .highRisk
                ))
            }
        }

        let lowerFts3 = IOCTokenArmor.tFts3Tokenizer.lowercased()
        let lowerLoadExt = IOCTokenArmor.tLoadExtension.lowercased()
        let privilegedBackupDomains = [
            IOCTokenArmor.tSysPrefsDomain.lowercased(),
            IOCTokenArmor.tRootDomain.lowercased(),
            IOCTokenArmor.tKeychainDomain.lowercased(),
            IOCTokenArmor.tWirelessDomain.lowercased(),
            IOCTokenArmor.tSysContainerDomain.lowercased(),
            IOCTokenArmor.tSysSharedContainerDomain.lowercased(),
            "managedpreferencesdomain",
            "databasedomain"
        ]
        let embeddedOnlyManifestDomains = [
            IOCTokenArmor.tSysContainerDomain.lowercased(),
            IOCTokenArmor.tSysSharedContainerDomain.lowercased()
        ]
        let protectedSystemTargets = [
            IOCTokenArmor.tGestaltPlist.lowercased(),
            "/library/tcc/" + IOCTokenArmor.tTCCDatabaseFile.lowercased(),
            "/var/db/tcc/" + IOCTokenArmor.tTCCDatabaseFile.lowercased(),
            "tcc/" + IOCTokenArmor.tTCCDatabaseFile.lowercased(),
            IOCTokenArmor.tBookSQLite.lowercased(),
            IOCTokenArmor.tDownloadsSQLite.lowercased(),
            "cloudconfigurationdetails.plist"
        ]
        let standaloneNonBackupSystemTargets = [
            IOCTokenArmor.tGestaltPlist.lowercased(),
            IOCTokenArmor.tGestaltGroup.lowercased(),
            "/library/tcc/" + IOCTokenArmor.tTCCDatabaseFile.lowercased(),
            "/var/db/tcc/" + IOCTokenArmor.tTCCDatabaseFile.lowercased(),
            "com.apple.tcc/" + IOCTokenArmor.tTCCDatabaseFile.lowercased()
        ]

        var hasManifestFilesSchema = forceManifestSchemaPresent
        var sawPrivilegedBackupDomain: String? = nil
        var sawManifestTamperDetail: String? = nil
        var bookRestoreSchemaKind = forceBookRestoreSchema.merged(with: detectBookRestoreSchemaKind(inRuns: runs))
        var sawBookRestoreTarget: String? = detectBookRestoreTargetToken(
            inRuns: runs,
            decodedCols: decodedColumnValues,
            schemaKind: bookRestoreSchemaKind,
            isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
        )

        for col in decodedColumnValues {
            let trimmedCol = col.trimmingCharacters(in: .whitespacesAndNewlines)
            let lowerCol = trimmedCol.lowercased()
            if lowerCol == ".."
                || lowerCol.contains("../")
                || lowerCol.contains("..\\")
                || lowerCol.hasSuffix("/..")
                || lowerCol.hasSuffix("\\..") {
                sawManifestTamperDetail = sawManifestTamperDetail ?? "path-traversal"
            } else if lowerCol.hasPrefix("/var/")
                || lowerCol.hasPrefix("/private/")
                || lowerCol.hasPrefix("/system/")
                || lowerCol.hasPrefix("/library/")
                || lowerCol.hasPrefix("/etc/")
                || lowerCol.hasPrefix("/usr/")
                || lowerCol.hasPrefix("//") {
                sawManifestTamperDetail = sawManifestTamperDetail ?? "absolute-path-injection"
            } else if hasInjectedPathInBackupContainerDomain(lowerCol, requireQuotedOrLeadingSlash: false) {
                sawManifestTamperDetail = sawManifestTamperDetail ?? "domain-path-injection"
            } else if isEmbeddedInAppOrContainer,
                      let sysDom = embeddedOnlyManifestDomains.first(where: { lowerCol.hasPrefix($0) }) {
                sawManifestTamperDetail = sawManifestTamperDetail ?? sysDom
            }
        }

        for run in runs {
            let lowerRun = run.lowercased()
            if sawPrivilegedBackupDomain == nil,
               let dom = privilegedBackupDomains.first(where: { lowerRun.contains($0) }) {
                sawPrivilegedBackupDomain = dom
            }
            if sawManifestTamperDetail == nil && hasInjectedPathInBackupContainerDomain(lowerRun, requireQuotedOrLeadingSlash: true) {
                sawManifestTamperDetail = "domain-path-injection"
            }
            if isEmbeddedInAppOrContainer && sawManifestTamperDetail == nil,
               let sysDom = embeddedOnlyManifestDomains.first(where: { lowerRun.contains($0) }) {
                sawManifestTamperDetail = sysDom
            }

            for norm in normalizedSQLCandidates(for: run) {
                guard !norm.isEmpty else { continue }

                if !hasManifestFilesSchema && matchesMobileBackupFilesDDL(norm) {
                    hasManifestFilesSchema = true
                }
                let ddlKind = matchesBookRestoreDownloadDDLKind(norm)
                if ddlKind != .none {
                    bookRestoreSchemaKind = bookRestoreSchemaKind.merged(with: ddlKind)
                }
                if sawBookRestoreTarget == nil,
                   let brNormHit = detectBookRestoreTargetToken(
                       inRuns: [norm],
                       decodedCols: [],
                       schemaKind: bookRestoreSchemaKind,
                       isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
                   ) {
                    sawBookRestoreTarget = brNormHit
                }

                if containsSQLFunctionCall(norm, lowerFunctionName: lowerFts3) {
                    emit(
                        signature: "CVE-2026-145459:SQLiteFTS3TokenizerRCE",
                        en: "SQLite database contains weaponized \(IOCTokenArmor.tFts3Tokenizer)() pointer-overwrite invocation, enabling arbitrary code execution in privileged system daemons (CVE-2026-145459).",
                        zh: "SQLite 数据库内含恶意 \(IOCTokenArmor.tFts3Tokenizer)() 函数指针覆写调用，可在系统高权限守护进程中触发任意代码执行 (CVE-2026-145459)。"
                    )
                }

                if containsSQLFunctionCall(norm, lowerFunctionName: lowerLoadExt) {
                    emit(
                        signature: "CVE-2026-145459:SQLiteLoadExtensionRCE",
                        en: "SQLite database invokes \(IOCTokenArmor.tLoadExtension)() to load unauthorized dynamic code into the host daemon process (CVE-2026-145459).",
                        zh: "SQLite 数据库包含 \(IOCTokenArmor.tLoadExtension)() 动态扩展加载指令，可向宿主守护进程注入执行任意代码 (CVE-2026-145459)。"
                    )
                }

                if containsMaliciousSQLiteAttach(norm) {
                    emit(
                        signature: "CVE-2026-145459:SQLiteAttachEscape",
                        en: "SQLite database embeds an out-of-sandbox or obfuscated ATTACH DATABASE directive targeting system/traversal paths (CVE-2026-145459).",
                        zh: "SQLite 数据库内嵌指向沙盒外系统路径或混淆表达式的 ATTACH DATABASE 挂载指令，可用于跨沙盒任意文件篡改 (CVE-2026-145459)。"
                    )
                }

                let isSchemaDDL = norm.contains("create trigger")
                    || norm.contains("create temp trigger")
                    || norm.contains("create temporary trigger")
                    || norm.contains("create view")
                    || norm.contains("create virtual table")
                if isSchemaDDL, let hitTarget = protectedSystemTargets.first(where: { norm.contains($0) }) {
                    emit(
                        signature: "CVE-2026-145459:SQLiteSystemTargetTrigger",
                        en: "SQLite schema object (TRIGGER/VIEW/VIRTUAL TABLE) references protected iOS system asset '\(hitTarget)' (CVE-2026-145459 / BookRestore).",
                        zh: "SQLite 模式定义（TRIGGER/VIEW/VIRTUAL TABLE）直接引用受保护系统文件 '\(hitTarget)'，符合 CVE-2026-145459 / BookRestore 越权利用特征。"
                    )
                }

                if sawManifestTamperDetail == nil {
                    let applicableTargets = isEmbeddedInAppOrContainer ? protectedSystemTargets : standaloneNonBackupSystemTargets
                    if norm.contains("../") || norm.contains("..\\") {
                        sawManifestTamperDetail = "path-traversal"
                    } else if hasInjectedPathInBackupContainerDomain(norm, requireQuotedOrLeadingSlash: true) {
                        sawManifestTamperDetail = "domain-path-injection"
                    } else if let targetHit = applicableTargets.first(where: { norm.contains($0) }) {
                        sawManifestTamperDetail = targetHit
                    } else {
                        let nsRange = NSRange(norm.startIndex..<norm.endIndex, in: norm)
                        if sqlInjectionBreakoutRegex.firstMatch(in: norm, options: [], range: nsRange) != nil {
                            sawManifestTamperDetail = "sql-injection"
                        }
                    }
                }
            }
        }

        if hasManifestFilesSchema {
            if isEmbeddedInAppOrContainer, let hijackDetail = sawManifestTamperDetail ?? sawPrivilegedBackupDomain {
                emit(
                    signature: "CVE-2026-145459:MobileBackupManifestHijack",
                    en: "Embedded MobileBackup Manifest.db database targets privileged system backup domain or path traversal (\(hijackDetail)), enabling arbitrary system file overwrite or backupd code execution (CVE-2026-145459).",
                    zh: "内嵌的 MobileBackup Manifest.db 备份数据库指向系统特权备份域或路径穿越目标 (\(hijackDetail))，可劫持 backupd 覆盖系统文件或执行代码 (CVE-2026-145459)。"
                )
            } else if !isEmbeddedInAppOrContainer, let tamperDetail = sawManifestTamperDetail {
                emit(
                    signature: "CVE-2026-145459:MobileBackupManifestHijack",
                    en: "MobileBackup Manifest.db contains path traversal, SQL injection, or restricted system-container tampering (\(tamperDetail)) matching CVE-2026-145459.",
                    zh: "MobileBackup Manifest.db 备份清单存在路径穿越、SQL 注入或受限系统容器篡改特征 (\(tamperDetail))，符合 CVE-2026-145459 利用向量。"
                )
            }
        }

        if bookRestoreSchemaKind != .none,
           let brTarget = sawBookRestoreTarget ?? detectBookRestoreTargetToken(
               inRuns: runs,
               decodedCols: decodedColumnValues,
               schemaKind: bookRestoreSchemaKind,
               isEmbeddedInAppOrContainer: isEmbeddedInAppOrContainer
           ) {
            indicators.append(ThreatIndicator(
                signature: "BookRestore:WeaponizedSQLiteSeed",
                description: WQLocale.pick(
                    en: "BookRestore / bl_sbx SQLite download database redirects asset destination path to protected iOS system target (\(brTarget)), enabling arbitrary system file overwrite outside sandbox.",
                    zh: "BookRestore / bl_sbx 图书或下载 SQLite 数据库将本地落盘路径重定向至受保护系统目标 (\(brTarget))，可跨沙盒覆写系统配置文件。"
                ),
                category: "BookRestore / bl_sbx Escape",
                location: location,
                severity: .highRisk
            ))
        }

        return indicators
    }

    private static func matchesBookRestoreDownloadDDLKind(_ norm: String) -> BookRestoreSchemaKind {
        var kind: BookRestoreSchemaKind = .none
        if norm.contains("zbldownloadinfo") || norm.contains("zlocalpath") {
            kind = kind.merged(with: .blDatabaseManager)
        }
        if norm.contains("create ") && norm.contains("table")
            && containsSQLIdentifierToken(norm, token: "local_path")
            && (containsSQLIdentifierToken(norm, token: "asset") || containsSQLIdentifierToken(norm, token: "download")) {
            kind = kind.merged(with: .itunesDownloads)
        }
        return kind
    }

    private static func detectBookRestoreSchemaKind(inRuns runs: [String]) -> BookRestoreSchemaKind {
        var kind: BookRestoreSchemaKind = .none
        for run in runs {
            let lower = run.lowercased()
            if lower.contains("zbldownloadinfo") || lower.contains("zlocalpath") {
                kind = kind.merged(with: .blDatabaseManager)
            }
            for norm in normalizedSQLCandidates(for: run) {
                kind = kind.merged(with: matchesBookRestoreDownloadDDLKind(norm))
            }
            if kind == .both { return .both }
        }
        return kind
    }

    /// Checks whether `lower` contains a `/var/containers/shared/systemgroup/<container>/...` target that is NOT
    /// `bookassetd`'s own legitimate Apple Books staging directory (`Documents/BLDownloadQueue/...` or `Documents/BLDatabaseManager/...`).
    private static func detectSuspiciousSystemGroupPath(_ lower: String, allowOwnBooksStaging: Bool) -> String? {
        let marker = "/var/containers/shared/systemgroup/"
        guard lower.contains(marker) else { return nil }
        var searchRange = lower.startIndex..<lower.endIndex
        while let hit = lower.range(of: marker, range: searchRange) {
            let afterMarker = lower[hit.upperBound...]
            var endIdx = afterMarker.startIndex
            while endIdx < afterMarker.endIndex {
                let ch = afterMarker[endIdx]
                if ch == " " || ch == "\t" || ch == "\n" || ch == "\r"
                    || ch == "'" || ch == "\"" || ch == "`" || ch == "," || ch == ")" || ch == ";" {
                    break
                }
                endIdx = afterMarker.index(after: endIdx)
            }
            let subpath = String(afterMarker[..<endIdx])
            let fullHitPath = marker + subpath
            if !allowOwnBooksStaging {
                return fullHitPath
            }
            if let slashIdx = subpath.firstIndex(of: "/") {
                let containerSeg = String(subpath[..<slashIdx])
                let rest = String(subpath[subpath.index(after: slashIdx)...])
                let bookGroupLower = "systemgroup." + IOCTokenArmor.tBookDaemon.lowercased()
                let blDirLower = String(IOCTokenArmor.tBookSQLite.split(separator: ".").first ?? "").lowercased()
                let isForbiddenNamedSysGroup = containerSeg.hasPrefix("systemgroup.com.apple.")
                    && containerSeg != bookGroupLower
                let isOwnBooksStaging = !containerSeg.isEmpty
                    && !containerSeg.contains("..")
                    && !isForbiddenNamedSysGroup
                    && (rest.hasPrefix("documents/bldownloadqueue") || (!blDirLower.isEmpty && rest.hasPrefix("documents/" + blDirLower)))
                if !isOwnBooksStaging {
                    return fullHitPath
                }
            } else {
                return fullHitPath
            }
            searchRange = hit.upperBound..<lower.endIndex
        }
        return nil
    }

    private static func detectBookRestoreTargetToken(
        inRuns runs: [String],
        decodedCols: [String],
        schemaKind: BookRestoreSchemaKind,
        isEmbeddedInAppOrContainer: Bool
    ) -> String? {
        let allowOwnBooksMetadataAndStaging = (!isEmbeddedInAppOrContainer && schemaKind == .blDatabaseManager)
        var protectedNeedles: [String] = [
            IOCTokenArmor.tGestaltPlist.lowercased(),
            IOCTokenArmor.tGestaltGroup.lowercased(),
            "/" + IOCTokenArmor.tTCCDatabaseFile.lowercased(),
            "tcc/" + IOCTokenArmor.tTCCDatabaseFile.lowercased(),
            "cloudconfigurationdetails.plist",
            "/var/containers/bundle/",
            "/private/var/containers/bundle/",
            "/var/db/",
            "/private/var/db/",
            "/system/library/"
        ]
        if !allowOwnBooksMetadataAndStaging {
            protectedNeedles.append(IOCTokenArmor.tBookSQLite.lowercased())
            protectedNeedles.append(IOCTokenArmor.tBookDaemon.lowercased())
        }

        for col in decodedCols {
            let lowerCol = col.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if lowerCol == ".." || lowerCol.contains("../") || lowerCol.contains("..\\")
                || lowerCol.hasSuffix("/..") || lowerCol.hasSuffix("\\..") {
                return "../"
            }
            if let hit = protectedNeedles.first(where: { lowerCol.contains($0) }) {
                return hit
            }
            if let sgHit = detectSuspiciousSystemGroupPath(lowerCol, allowOwnBooksStaging: allowOwnBooksMetadataAndStaging) {
                return sgHit
            }
        }
        for run in runs {
            let lower = run.lowercased()
            if lower.contains("../") || lower.contains("..\\") {
                return "../"
            }
            if let hit = protectedNeedles.first(where: { lower.contains($0) }) {
                return hit
            }
            if let sgHit = detectSuspiciousSystemGroupPath(lower, allowOwnBooksStaging: allowOwnBooksMetadataAndStaging) {
                return sgHit
            }
        }
        return nil
    }
}
