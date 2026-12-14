//
//  CSStore2Parser.swift
//  WQGuardCore
//
//  Production-grade, memory-safe parser for Apple LaunchServices CSStore2 ("bdsl") database.
//  Supports iOS 26 (0x23c), iOS 27.0 (0x250), iOS 27.2+ (0x25c) unit tables,
//  Unicode sanitization, container UUID mapping, and localized app name resolution.
//

import Darwin
import Foundation

/// Snapshot representing parsed LaunchServices application, plugin, and App Group mappings.
public struct CSStoreSnapshot: Sendable, Equatable {
    public let storePath: String?
    public let layoutLabel: String
    public let appContainers: [String: String]      // "/var/mobile/Containers/Data/Application/<UUID>" -> bundleID
    public let pluginContainers: [String: String]   // "/var/mobile/Containers/Data/PluginKitPlugin/<UUID>" -> bundleID
    public let appGroups: [String]                  // "/var/mobile/Containers/Shared/AppGroup/<UUID>"
    public let displayNames: [String: String]       // bundleID -> displayName
    public let bundleNames: [String: String]        // bundleID -> bundleName
    public let bundlePaths: [String: String]        // bundleID -> "/var/containers/Bundle/Application/<UUID>/<App>.app"
    public let discoveredAppBundles: [String]       // All discovered "/var/containers/Bundle/Application/<UUID>[/<App>.app]" paths
    public let loadedAt: Date

    public init(
        storePath: String? = nil,
        layoutLabel: String,
        appContainers: [String: String],
        pluginContainers: [String: String],
        appGroups: [String],
        displayNames: [String: String],
        bundleNames: [String: String],
        bundlePaths: [String: String] = [:],
        discoveredAppBundles: [String] = [],
        loadedAt: Date = Date()
    ) {
        self.storePath = storePath
        self.layoutLabel = layoutLabel
        self.appContainers = appContainers
        self.pluginContainers = pluginContainers
        self.appGroups = appGroups
        self.displayNames = displayNames
        self.bundleNames = bundleNames
        self.bundlePaths = bundlePaths
        self.discoveredAppBundles = discoveredAppBundles
        self.loadedAt = loadedAt
    }
}

/// Layout specification for a LaunchServices CSStore2 database schema version.
public struct CSLayoutSpec: Sendable, Equatable {
    public let label: String
    public let bundleSize: UInt32
    public let bundleIDOffset: UInt32
    public let containerOffset: UInt32
    public let nameOffset: UInt32
    public let displayNameOffset: UInt32
    public let bundlePathOffset: UInt32
    public let pluginSize: UInt32
    public let pluginBundleIDOffset: UInt32
    public let pluginContainerOffset: UInt32

    public init(
        label: String,
        bundleSize: UInt32,
        bundleIDOffset: UInt32,
        containerOffset: UInt32,
        nameOffset: UInt32,
        displayNameOffset: UInt32,
        bundlePathOffset: UInt32 = 0x00,
        pluginSize: UInt32,
        pluginBundleIDOffset: UInt32,
        pluginContainerOffset: UInt32
    ) {
        self.label = label
        self.bundleSize = bundleSize
        self.bundleIDOffset = bundleIDOffset
        self.containerOffset = containerOffset
        self.nameOffset = nameOffset
        self.displayNameOffset = displayNameOffset
        self.bundlePathOffset = bundlePathOffset
        self.pluginSize = pluginSize
        self.pluginBundleIDOffset = pluginBundleIDOffset
        self.pluginContainerOffset = pluginContainerOffset
    }
}

public enum CSStore2ParserError: Error, Sendable, Equatable, CustomStringConvertible {
    case dataTooSmall(size: Int, minRequired: Int)
    case dataTooLarge(size: Int, maxAllowed: Int)
    case invalidMagic(found: String)
    case memoryAllocationFailed
    case noValidLayoutMatched
    case fileReadFailed(String)

    public var description: String {
        switch self {
        case .dataTooSmall(let size, let min):
            return "CSStore data size (\(size) bytes) is below minimum valid size (\(min) bytes)."
        case .dataTooLarge(let size, let max):
            return "CSStore data size (\(size) bytes) exceeds safe maximum limit (\(max) bytes)."
        case .invalidMagic(let found):
            return "CSStore magic header mismatch: expected 'bdsl', found '\(found)'."
        case .memoryAllocationFailed:
            return "Failed to allocate memory for string ID index bitmap."
        case .noValidLayoutMatched:
            return "No supported CSStore2 layout matched database structure (0x23c, 0x250, 0x25c)."
        case .fileReadFailed(let reason):
            return "Failed to read CSStore file: \(reason)"
        }
    }
}

/// 100% read-only parser for Apple LaunchServices CSStore2 databases.
public final class CSStore2Parser: Sendable {
    public static let shared = CSStore2Parser()

    public static let minStoreBytes: Int = 0x1000            // 4 KB
    public static let maxStoreBytes: Int = 64 * 1024 * 1024  // 64 MB
    public static let maxStringID: UInt32 = 0x01000000       // 16M IDs max
    public static let maxBundleRecords: Int = 100_000
    public static let maxDecodedStrings: Int = 200_000
    public static let maxDecodedStringBytes: Int = 8 * 1024 * 1024

    /// Supported CSStore2 layout specifications covering iOS 26, 26.5, 27.0, and 27.2+.
    public static let supportedLayouts: [CSLayoutSpec] = [
        CSLayoutSpec(label: "27.0",  bundleSize: 0x250, bundleIDOffset: 0x0c, containerOffset: 0x68, nameOffset: 0x6c, displayNameOffset: 0x74, bundlePathOffset: 0x00, pluginSize: 0x118, pluginBundleIDOffset: 0x00, pluginContainerOffset: 0x54),
        CSLayoutSpec(label: "26",    bundleSize: 0x23c, bundleIDOffset: 0x0c, containerOffset: 0x64, nameOffset: 0x68, displayNameOffset: 0x70, bundlePathOffset: 0x00, pluginSize: 0x104, pluginBundleIDOffset: 0x00, pluginContainerOffset: 0x50),
        CSLayoutSpec(label: "26.5",  bundleSize: 0x23c, bundleIDOffset: 0x0c, containerOffset: 0x60, nameOffset: 0x64, displayNameOffset: 0x6c, bundlePathOffset: 0x00, pluginSize: 0x104, pluginBundleIDOffset: 0x00, pluginContainerOffset: 0x4c),
        CSLayoutSpec(label: "26.5b", bundleSize: 0x23c, bundleIDOffset: 0x08, containerOffset: 0x60, nameOffset: 0x64, displayNameOffset: 0x6c, bundlePathOffset: 0x00, pluginSize: 0x104, pluginBundleIDOffset: 0x00, pluginContainerOffset: 0x4c),
        CSLayoutSpec(label: "27.2",  bundleSize: 0x25c, bundleIDOffset: 0x0c, containerOffset: 0x6c, nameOffset: 0x70, displayNameOffset: 0x78, bundlePathOffset: 0x00, pluginSize: 0x120, pluginBundleIDOffset: 0x00, pluginContainerOffset: 0x58),
        CSLayoutSpec(label: "27.2b", bundleSize: 0x25c, bundleIDOffset: 0x10, containerOffset: 0x6c, nameOffset: 0x70, displayNameOffset: 0x78, bundlePathOffset: 0x00, pluginSize: 0x120, pluginBundleIDOffset: 0x04, pluginContainerOffset: 0x58),
        CSLayoutSpec(label: "27.2c", bundleSize: 0x25c, bundleIDOffset: 0x0c, containerOffset: 0x6c, nameOffset: 0x70, displayNameOffset: 0x78, bundlePathOffset: 0x00, pluginSize: 0x120, pluginBundleIDOffset: 0x04, pluginContainerOffset: 0x58),
        CSLayoutSpec(label: "27.2d", bundleSize: 0x25c, bundleIDOffset: 0x10, containerOffset: 0x6c, nameOffset: 0x70, displayNameOffset: 0x78, bundlePathOffset: 0x00, pluginSize: 0x120, pluginBundleIDOffset: 0x00, pluginContainerOffset: 0x58),
    ]

    private static let pluginIndices0x104: [Int] = supportedLayouts.enumerated().compactMap { $0.element.pluginSize == 0x104 ? $0.offset : nil }
    private static let pluginIndices0x118: [Int] = supportedLayouts.enumerated().compactMap { $0.element.pluginSize == 0x118 ? $0.offset : nil }
    private static let pluginIndices0x120: [Int] = supportedLayouts.enumerated().compactMap { $0.element.pluginSize == 0x120 ? $0.offset : nil }
    private static let bundleIndices0x23c: [Int] = supportedLayouts.enumerated().compactMap { $0.element.bundleSize == 0x23c ? $0.offset : nil }
    private static let bundleIndices0x250: [Int] = supportedLayouts.enumerated().compactMap { $0.element.bundleSize == 0x250 ? $0.offset : nil }
    private static let bundleIndices0x25c: [Int] = supportedLayouts.enumerated().compactMap { $0.element.bundleSize == 0x25c ? $0.offset : nil }

    /// Built-in localized Chinese display names for system and popular third-party applications.
    public static let builtInChineseNames: [String: String] = [
        "com.apple.AppStore": "App Store",
        "com.apple.MobileStore": "iTunes Store",
        "com.apple.mobilesafari": "Safari 浏览器",
        "com.apple.weather": "天气",
        "com.apple.news": "Apple News",
        "com.apple.stocks": "股市",
        "com.apple.mobilemail": "邮件",
        "com.apple.MobileSMS": "信息",
        "com.apple.mobilephone": "电话",
        "com.apple.mobileslideshow": "照片",
        "com.apple.Photos": "照片",
        "com.apple.camera": "相机",
        "com.apple.mobilecal": "日历",
        "com.apple.mobilenotes": "备忘录",
        "com.apple.reminders": "提醒事项",
        "com.apple.Maps": "地图",
        "com.apple.Music": "Apple 音乐",
        "com.apple.tv": "Apple TV",
        "com.apple.podcasts": "播客",
        "com.apple.iBooks": "图书",
        "com.apple.Health": "健康",
        "com.apple.Passbook": "钱包",
        "com.apple.Preferences": "设置",
        "com.apple.mobiletimer": "时钟",
        "com.apple.calculator": "计算器",
        "com.apple.compass": "指南针",
        "com.apple.VoiceMemos": "语音备忘录",
        "com.apple.facetime": "FaceTime 通话",
        "com.apple.MobileAddressBook": "通讯录",
        "com.apple.DocumentsApp": "文件",
        "com.apple.findmy": "查找",
        "com.apple.Home": "家庭",
        "com.apple.shortcuts": "快捷指令",
        "com.apple.Translate": "翻译",
        "com.apple.Fitness": "健身",
        "com.apple.Bridge": "Watch",
        "com.apple.freeform": "无边记",
        "com.apple.journal": "手记",
        "com.apple.Passwords": "密码",
        "com.apple.measure": "测距仪",
        "com.apple.tips": "提示",
        "com.apple.siri": "Siri",
        "com.tencent.xin": "微信",
        "com.tencent.mqq": "QQ",
        "com.ss.iphone.ugc.Aweme": "抖音",
        "tv.danmaku.bilianime": "哔哩哔哩",
        "com.xingin.discover": "小红书",
        "com.taobao.taobao4iphone": "淘宝",
        "com.alipay.iphoneclient": "支付宝",
        "com.jingdong.app.mall": "京东",
        "com.meituan.imeituan": "美团",
        "com.netease.cloudmusic": "网易云音乐",
        "com.tencent.QQMusic": "QQ音乐",
        "com.zhihu.ios": "知乎",
        "com.sina.weibo": "微博",
        "com.autonavi.amap": "高德地图",
        "org.telegram.Telegram-iOS": "Telegram",
        "com.openai.chat": "ChatGPT",
        "com.NSSurge.inc.surge-ios": "Surge",
        "com.nssurge.inc.surge-ios": "Surge",
        "com.luo.quantumult-x": "Quantumult X",
        "com.liguangming.Shadowrocket": "Shadowrocket",
        "com.loon.loon": "Loon",
        "ws.stash.app": "Stash"
    ]

    public init() {}

    /// Parses CSStore2 data directly from a file URL with strict `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `S_IFREG`, and size pre-checks.
    public func parse(at fileURL: URL) throws -> CSStoreSnapshot {
        let cleanPath = IPAPackageScanner.stripTrailingSlashes(fileURL.path)
        var lst = stat()
        guard lstat(cleanPath, &lst) == 0 else {
            throw CSStore2ParserError.fileReadFailed("File not found at \(cleanPath)")
        }
        let mode = lst.st_mode & S_IFMT
        if mode == S_IFLNK {
            throw CSStore2ParserError.fileReadFailed("Refused symbolic link at \(cleanPath)")
        }
        guard mode == S_IFREG else {
            throw CSStore2ParserError.fileReadFailed("Target is not a regular file at \(cleanPath)")
        }
        if lst.st_size < off_t(Self.minStoreBytes) {
            throw CSStore2ParserError.dataTooSmall(size: Int(max(0, lst.st_size)), minRequired: Self.minStoreBytes)
        }
        if lst.st_size > off_t(Self.maxStoreBytes) {
            let clamped = Int(min(off_t(Int.max), lst.st_size))
            throw CSStore2ParserError.dataTooLarge(size: clamped, maxAllowed: Self.maxStoreBytes)
        }

        let fd = Darwin.open(cleanPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            throw CSStore2ParserError.fileReadFailed("Unable to open regular file at \(cleanPath) (errno=\(errno))")
        }
        defer { Darwin.close(fd) }

        var fst = stat()
        guard fstat(fd, &fst) == 0,
              (fst.st_mode & S_IFMT) == S_IFREG,
              fst.st_dev == lst.st_dev,
              fst.st_ino == lst.st_ino else {
            throw CSStore2ParserError.fileReadFailed("File changed type or inode during open at \(cleanPath)")
        }
        if fst.st_size < off_t(Self.minStoreBytes) {
            throw CSStore2ParserError.dataTooSmall(size: Int(max(0, fst.st_size)), minRequired: Self.minStoreBytes)
        }
        if fst.st_size > off_t(Self.maxStoreBytes) {
            let clamped = Int(min(off_t(Int.max), fst.st_size))
            throw CSStore2ParserError.dataTooLarge(size: clamped, maxAllowed: Self.maxStoreBytes)
        }

        let expected = Int(fst.st_size)
        var data = Data(count: expected)
        var total = 0
        try data.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            while total < expected {
                let n = Darwin.read(fd, base.advanced(by: total), expected - total)
                if n > 0 {
                    total += n
                } else if n == 0 {
                    break
                } else if errno == EINTR {
                    continue
                } else {
                    throw CSStore2ParserError.fileReadFailed("Read error at \(cleanPath) (errno=\(errno))")
                }
            }
        }
        let finalData = total < expected ? Data(data.prefix(total)) : data
        return try parse(data: finalData, storePath: cleanPath)
    }

    /// Parses CSStore2 data directly from memory.
    public func parse(data rawInput: Data, storePath: String? = nil) throws -> CSStoreSnapshot {
        let data = rawInput.startIndex == 0 ? rawInput : Data(rawInput)
        guard data.count >= Self.minStoreBytes else {
            throw CSStore2ParserError.dataTooSmall(size: data.count, minRequired: Self.minStoreBytes)
        }
        guard data.count <= Self.maxStoreBytes else {
            throw CSStore2ParserError.dataTooLarge(size: data.count, maxAllowed: Self.maxStoreBytes)
        }

        // Check magic bytes "bdsl" (0x62 0x64 0x73 0x6c)
        let magicData = data.prefix(4)
        guard magicData.elementsEqual([0x62, 0x64, 0x73, 0x6c]) else {
            let found = String(decoding: magicData, as: UTF8.self)
            throw CSStore2ParserError.invalidMagic(found: found)
        }

        // Find string heap anchor ("<string>")
        let heapMarker = Data([0x3c, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e])
        let heapOffset = data.range(of: heapMarker)?.lowerBound ?? 0

        let bitsetBytes = Int(Self.maxStringID / 8)
        var need = [UInt8](repeating: 0, count: bitsetBytes)
        var inHeap = [UInt8](repeating: 0, count: bitsetBytes)

        let layouts = Self.supportedLayouts
        var layoutRecs = [[UInt32]](repeating: [], count: layouts.count)
        var layoutPlugins = [[UInt32]](repeating: [], count: layouts.count)

        // Read unit records across all layouts (checking exact per-layout record size bounds so trailing plugins/smaller layouts near EOF are never truncated)
        let totalCount = data.count
        let minRecordSize = layouts.reduce(Int.max) { acc, l in
            min(acc, min(Int(l.pluginSize), Int(l.bundleSize)))
        }
        let maxBundleRecEntries = Self.maxBundleRecords * 5
        let maxPluginEntries = Self.maxBundleRecords * 2
        let p0x104 = Self.pluginIndices0x104
        let p0x118 = Self.pluginIndices0x118
        let p0x120 = Self.pluginIndices0x120
        let b0x23c = Self.bundleIndices0x23c
        let b0x250 = Self.bundleIndices0x250
        let b0x25c = Self.bundleIndices0x25c

        data.withUnsafeBytes { rawBuffer in
            let bytes = rawBuffer.bindMemory(to: UInt8.self).baseAddress!
            var o = 0
            while o + 8 + minRecordSize <= totalCount {
                let size = readUInt32(from: bytes + o + 4)
                switch size {
                case 0x104, 0x118, 0x120:
                    let indices = size == 0x104 ? p0x104 : (size == 0x118 ? p0x118 : p0x120)
                    let u = bytes + o + 8
                    let remainingPayload = totalCount - (o + 8)
                    for lIdx in indices {
                        let layout = layouts[lIdx]
                        let plugSz = Int(layout.pluginSize)
                        if plugSz <= remainingPayload,
                           layoutPlugins[lIdx].count < maxPluginEntries,
                           Int(layout.pluginBundleIDOffset) + 4 <= plugSz,
                           Int(layout.pluginContainerOffset) + 4 <= plugSz {
                            let p0 = readUInt32(from: u + Int(layout.pluginBundleIDOffset))
                            let p1 = readUInt32(from: u + Int(layout.pluginContainerOffset))
                            if p0 != 0 && (p0 & 3) == 0 && (p0 >> 2) < Self.maxStringID &&
                               p1 != 0 && (p1 & 3) == 0 && (p1 >> 2) < Self.maxStringID {
                                layoutPlugins[lIdx].append(p0)
                                layoutPlugins[lIdx].append(p1)
                                let sid0 = Int(p0 >> 2)
                                let sid1 = Int(p1 >> 2)
                                need[sid0 >> 3] |= UInt8(1 << (sid0 & 7))
                                need[sid1 >> 3] |= UInt8(1 << (sid1 & 7))
                            }
                        }
                    }
                case 0x23c, 0x250, 0x25c:
                    let indices = size == 0x23c ? b0x23c : (size == 0x250 ? b0x250 : b0x25c)
                    let u = bytes + o + 8
                    let remainingPayload = totalCount - (o + 8)
                    for lIdx in indices {
                        let layout = layouts[lIdx]
                        let bndSz = Int(layout.bundleSize)
                        if bndSz <= remainingPayload,
                           layoutRecs[lIdx].count < maxBundleRecEntries,
                           Int(layout.bundleIDOffset) + 4 <= bndSz,
                           Int(layout.nameOffset) + 4 <= bndSz,
                           Int(layout.displayNameOffset) + 4 <= bndSz,
                           Int(layout.containerOffset) + 4 <= bndSz,
                           Int(layout.bundlePathOffset) + 4 <= bndSz {
                            let bid = readUInt32(from: u + Int(layout.bundleIDOffset))
                            if bid != 0 && (bid & 3) == 0 && (bid >> 2) < Self.maxStringID {
                                let name = readUInt32(from: u + Int(layout.nameOffset))
                                let disp = readUInt32(from: u + Int(layout.displayNameOffset))
                                let cont = readUInt32(from: u + Int(layout.containerOffset))
                                let bpath = readUInt32(from: u + Int(layout.bundlePathOffset))
                                layoutRecs[lIdx].append(bid)
                                layoutRecs[lIdx].append(name)
                                layoutRecs[lIdx].append(disp)
                                layoutRecs[lIdx].append(cont)
                                layoutRecs[lIdx].append(bpath)
                                let bidSid = Int(bid >> 2)
                                need[bidSid >> 3] |= UInt8(1 << (bidSid & 7))
                                if name != 0 && (name & 3) == 0 && (name >> 2) < Self.maxStringID {
                                    let sid = Int(name >> 2); need[sid >> 3] |= UInt8(1 << (sid & 7))
                                }
                                if disp != 0 && (disp & 3) == 0 && (disp >> 2) < Self.maxStringID {
                                    let sid = Int(disp >> 2); need[sid >> 3] |= UInt8(1 << (sid & 7))
                                }
                                if cont != 0 && (cont & 3) == 0 && (cont >> 2) < Self.maxStringID {
                                    let sid = Int(cont >> 2); need[sid >> 3] |= UInt8(1 << (sid & 7))
                                }
                                if bpath != 0 && (bpath & 3) == 0 && (bpath >> 2) < Self.maxStringID {
                                    let sid = Int(bpath >> 2); need[sid >> 3] |= UInt8(1 << (sid & 7))
                                }
                            }
                        }
                    }
                default:
                    break
                }
                o += 4
            }
        }

        if layoutRecs.allSatisfy({ $0.isEmpty }) && layoutPlugins.allSatisfy({ $0.isEmpty }) {
            throw CSStore2ParserError.noValidLayoutMatched
        }

        // Decode string table
        var strings: [UInt32: String] = [:]
        var pathStrings: [UInt32: String?] = [:]
        var appPathStrings: [UInt32: String?] = [:]
        var decodedStringBytes = 0

        data.withUnsafeBytes { rawBuffer in
            let bytes = rawBuffer.bindMemory(to: UInt8.self).baseAddress!
            var o = 0
            while o <= totalCount - 8 {
                let sid = readUInt32(from: bytes + o)
                if sid != 0 && sid < Self.maxStringID {
                    let sidInt = Int(sid)
                    if (need[sidInt / 8] & UInt8(1 << (sidInt % 8))) != 0 {
                        let isHereInHeap = o >= heapOffset
                        let hasExisting = strings[sid] != nil
                        let keepGeneral = !hasExisting || (isHereInHeap && (inHeap[sidInt / 8] & UInt8(1 << (sidInt % 8))) == 0)

                        let peekLen = (o + 8 <= totalCount) ? readUInt32(from: bytes + o + 4) : 0
                        let maybePath = peekLen >= 6 && peekLen < 0x400 && o + 8 < totalCount && bytes[o + 8] == 0x2f // '/'

                        if keepGeneral || maybePath {
                            if let s = readString(bytes: bytes, totalLength: totalCount, offset: o) {
                                if maybePath {
                                    if s.contains("/mobile/Containers/Data/") {
                                        if case .some(let existingOpt) = pathStrings[sid] {
                                            if existingOpt != s {
                                                pathStrings[sid] = Optional<String>.none // Ambiguous path collision
                                            }
                                        } else {
                                            pathStrings[sid] = s
                                        }
                                    } else if s.hasSuffix(".app") || s.hasSuffix(".app/") {
                                        if case .some(let existingOpt) = appPathStrings[sid] {
                                            if existingOpt != s {
                                                appPathStrings[sid] = Optional<String>.none
                                            }
                                        } else {
                                            appPathStrings[sid] = s
                                        }
                                    }
                                }
                                if keepGeneral {
                                    let oldBytes = strings[sid]?.utf8.count ?? 0
                                    let withinCountQuota = hasExisting || strings.count < Self.maxDecodedStrings
                                    let withinByteQuota = (decodedStringBytes - oldBytes + s.utf8.count) < Self.maxDecodedStringBytes
                                    if withinCountQuota && withinByteQuota {
                                        strings[sid] = s
                                        decodedStringBytes += (s.utf8.count - oldBytes)
                                        if isHereInHeap { inHeap[sidInt / 8] |= UInt8(1 << (sidInt % 8)) }
                                    }
                                }
                            }
                        }
                    }
                }
                o += 4
            }
        }

        func pathFor(ref: UInt32) -> String? {
            let sid = ref >> 2
            if let p = pathStrings[sid] {
                return p
            }
            return strings[sid]
        }

        func bundlePathFor(ref: UInt32) -> String? {
            let sid = ref >> 2
            if let p = appPathStrings[sid] {
                return p
            }
            if let general = strings[sid], general.hasPrefix("/"), (general.hasSuffix(".app") || general.hasSuffix(".app/")) {
                return general
            }
            return nil
        }

        // Score and select best layout
        var bestApps: [String: String]?
        var bestPlugins: [String: String]?
        var bestDisplay: [String: String]?
        var bestBundle: [String: String]?
        var bestBundlePaths: [String: String]?
        var bestLayoutLabel = ""
        var bestTotalMapped = 0

        for (lIdx, layout) in layouts.enumerated() {
            var appMap: [String: String] = [:]
            var pluginMap: [String: String] = [:]
            var dispMap: [String: String] = [:]
            var bnMap: [String: String] = [:]
            var bpMap: [String: String] = [:]

            let plugins = layoutPlugins[lIdx]
            var pi = 0
            while pi + 1 < plugins.count {
                let bidRef = plugins[pi]
                let contRef = plugins[pi + 1]
                pi += 2

                if let bid = strings[bidRef >> 2], looksLikeBundleID(bid),
                   let rawPath = pathFor(ref: contRef),
                   let varPath = normalizeVarPath(rawPath),
                   isValidUUIDContainer(varPath, prefix: "/var/mobile/Containers/Data/PluginKitPlugin/") {
                    pluginMap[varPath] = bid
                }
            }

            let recs = layoutRecs[lIdx]
            var ri = 0
            while ri + 4 < recs.count {
                let bidRef = recs[ri]
                let nameRef = recs[ri + 1]
                let dispRef = recs[ri + 2]
                let contRef = recs[ri + 3]
                let bpathRef = recs[ri + 4]
                ri += 5

                guard let bid = strings[bidRef >> 2], looksLikeBundleID(bid) else { continue }

                if contRef != 0 && (contRef & 3) == 0 {
                    if let rawPath = pathFor(ref: contRef),
                       let varPath = normalizeVarPath(rawPath),
                       isValidUUIDContainer(varPath, prefix: "/var/mobile/Containers/Data/Application/") {
                        appMap[varPath] = bid
                    }
                }

                if (nameRef & 3) == 0, let rawName = strings[nameRef >> 2], let nm = sanitizeUnicodeName(rawName) {
                    if bnMap[bid] == nil { bnMap[bid] = nm }
                }
                if (dispRef & 3) == 0, let rawDisp = strings[dispRef >> 2], let dn = sanitizeUnicodeName(rawDisp) {
                    if dispMap[bid] == nil { dispMap[bid] = dn }
                }
                if bpathRef != 0 && (bpathRef & 3) == 0 {
                    if let rawBundlePath = bundlePathFor(ref: bpathRef),
                       !rawBundlePath.contains(".."),
                       !hasUnsafePathScalar(rawBundlePath),
                       let normBundlePath = normalizeVarPath(rawBundlePath),
                       isValidDiscoveredBundlePath(normBundlePath),
                       bpMap[bid] == nil {
                        bpMap[bid] = normBundlePath
                    }
                }
            }

            let totalMapped = appMap.count + pluginMap.count
            if bestApps == nil || totalMapped > bestTotalMapped || (totalMapped == bestTotalMapped && dispMap.count > (bestDisplay?.count ?? 0)) {
                bestApps = appMap
                bestPlugins = pluginMap
                bestDisplay = dispMap
                bestBundle = bnMap
                bestBundlePaths = bpMap
                bestTotalMapped = totalMapped
                bestLayoutLabel = layout.label
            }
        }

        guard bestTotalMapped > 0, let finalApps = bestApps, let finalPlugins = bestPlugins else {
            throw CSStore2ParserError.noValidLayoutMatched
        }

        // AppGroup UUID scanning
        var appGroupSet: Set<String> = []
        let groupNeedle = Data("/mobile/Containers/Shared/AppGroup/".utf8)
        var searchRange = 0..<data.count
        while appGroupSet.count < Self.maxBundleRecords,
              let match = data.range(of: groupNeedle, options: [], in: searchRange) {
            let uuidStart = match.upperBound
            let uuidEnd = uuidStart + 36
            if uuidEnd <= data.count {
                let uuidSubdata = data.subdata(in: uuidStart..<uuidEnd)
                if let uuidStr = String(data: uuidSubdata, encoding: .ascii), UUID(uuidString: uuidStr) != nil {
                    appGroupSet.insert("/var/mobile/Containers/Shared/AppGroup/" + uuidStr.uppercased())
                }
            }
            searchRange = uuidStart..<data.count
        }

        // Installed App Bundle path scanning (layout-independent safety net for /var/containers/Bundle/Application/<UUID>[/<Name>.app])
        var discoveredBundleSet: Set<String> = Set((bestBundlePaths ?? [:]).values)
        let bundleNeedle = Data("/containers/Bundle/Application/".utf8)
        var bundleSearchRange = 0..<data.count
        while discoveredBundleSet.count < Self.maxBundleRecords,
              let match = data.range(of: bundleNeedle, options: [], in: bundleSearchRange) {
            let uuidStart = match.upperBound
            let uuidEnd = uuidStart + 36
            if uuidEnd <= data.count {
                let uuidSubdata = data.subdata(in: uuidStart..<uuidEnd)
                if let uuidStr = String(data: uuidSubdata, encoding: .ascii), UUID(uuidString: uuidStr) != nil {
                    let containerRoot = "/var/containers/Bundle/Application/" + uuidStr.uppercased()
                    var extractedFullAppPath: String? = nil
                    if uuidEnd < data.count && data[uuidEnd] == 0x2f { // '/'
                        let nameStart = uuidEnd + 1
                        let maxNameEnd = min(nameStart + 256, data.count)
                        var nameEnd = nameStart
                        while nameEnd < maxNameEnd {
                            let b = data[nameEnd]
                            if b == 0 || b == 0x2f || b < 0x20 || b == 0x7f { break }
                            nameEnd += 1
                        }
                        if nameEnd > nameStart,
                           let comp = String(data: data.subdata(in: nameStart..<nameEnd), encoding: .utf8),
                           comp.count > 4,
                           comp.lowercased().hasSuffix(".app"),
                           !comp.contains(".."),
                           !hasUnsafePathScalar(comp) {
                            extractedFullAppPath = containerRoot + "/" + comp
                        }
                    }
                    if let fullApp = extractedFullAppPath {
                        discoveredBundleSet.insert(fullApp)
                    } else {
                        discoveredBundleSet.insert(containerRoot)
                    }
                }
            }
            bundleSearchRange = uuidStart..<data.count
        }

        return CSStoreSnapshot(
            storePath: storePath,
            layoutLabel: bestLayoutLabel,
            appContainers: finalApps,
            pluginContainers: finalPlugins,
            appGroups: Array(appGroupSet).sorted(),
            displayNames: bestDisplay ?? [:],
            bundleNames: bestBundle ?? [:],
            bundlePaths: bestBundlePaths ?? [:],
            discoveredAppBundles: Array(discoveredBundleSet).sorted(),
            loadedAt: Date()
        )
    }

    /// Reads string from memory buffer checking length, null-termination, and UTF-8 validity.
    private func readString(bytes: UnsafePointer<UInt8>, totalLength: Int, offset: Int) -> String? {
        guard offset + 8 <= totalLength else { return nil }
        let len = Int(readUInt32(from: bytes + offset + 4))
        guard len > 0, len < 0x800, offset + 8 + len <= totalLength else { return nil }
        if (len % 4) != 0 && (offset + 8 + len >= totalLength || bytes[offset + 8 + len] != 0) { return nil }
        // Verify no internal null byte
        for i in 0..<len {
            if bytes[offset + 8 + i] == 0 { return nil }
        }
        let data = Data(bytes: bytes + offset + 8, count: len)
        return String(data: data, encoding: .utf8)
    }

    /// Read little-endian 32-bit unsigned integer.
    @inline(__always)
    private func readUInt32(from ptr: UnsafePointer<UInt8>) -> UInt32 {
        var v: UInt32 = 0
        memcpy(&v, ptr, 4)
        return UInt32(littleEndian: v)
    }

    /// Validates if string follows standard reverse-DNS bundle identifier rules.
    public func looksLikeBundleID(_ s: String) -> Bool {
        guard s.count > 2, s.contains("."), !s.hasPrefix(".") else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")
        return s.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    /// Pure lexical path normalizer removing `/private/var` prefix and collapsing `.`/`..`/duplicate slashes without touching the filesystem.
    public func normalizeVarPath(_ raw: String) -> String? {
        guard raw.hasPrefix("/"), !raw.contains("\0") else { return nil }
        var stack: [Substring] = []
        for comp in raw.split(separator: "/", omittingEmptySubsequences: true) {
            if comp == "." {
                continue
            } else if comp == ".." {
                guard !stack.isEmpty else { return nil }
                stack.removeLast()
            } else {
                stack.append(comp)
            }
        }
        var p = "/" + stack.joined(separator: "/")
        if p.hasPrefix("/private/var/") {
            p = String(p.dropFirst(8))
        } else if p == "/private/var" {
            p = "/var"
        }
        return p
    }

    /// Validates if path matches the expected container prefix followed by a valid 36-character UUID.
    public func isValidUUIDContainer(_ path: String, prefix: String) -> Bool {
        guard path.hasPrefix(prefix), path.count == prefix.count + 36 else { return false }
        let uuidStr = String(path.dropFirst(prefix.count))
        return UUID(uuidString: uuidStr) != nil
    }

    /// Sanitizes display names to eliminate format scalars, BiDi overrides, C0/C1 controls, and Variation Selectors.
    public func sanitizeUnicodeName(_ raw: String) -> String? {
        guard !raw.isEmpty else { return nil }
        var result = ""
        result.reserveCapacity(raw.count)

        for scalar in raw.unicodeScalars {
            let val = scalar.value
            if val <= 0x1F || (val >= 0x7F && val <= 0x9F) {
                return nil // Rejects ASCII C0, DEL, and C1 control characters (0x80..0x9F)
            } else if isFormatScalar(val) || scalar.properties.generalCategory == .format || val == 0x2028 || val == 0x2029 {
                result.append("\u{FFFD}")
            } else if scalar.properties.generalCategory == .control {
                return nil
            } else {
                result.append(String(scalar))
            }
        }

        let normalized = result.precomposedStringWithCanonicalMapping
            .trimmingCharacters(in: .whitespacesAndNewlines)

        guard !normalized.isEmpty, !normalized.hasPrefix("/"), !normalized.contains(".app/") else {
            return nil
        }
        return normalized
    }

    private func hasUnsafePathScalar(_ s: String) -> Bool {
        for scalar in s.unicodeScalars {
            let val = scalar.value
            if val <= 0x1F || (val >= 0x7F && val <= 0x9F) || isFormatScalar(val)
                || scalar.properties.generalCategory == .format
                || scalar.properties.generalCategory == .control
                || val == 0x2028 || val == 0x2029 {
                return true
            }
        }
        return false
    }

    private func isValidDiscoveredBundlePath(_ normPath: String) -> Bool {
        guard normPath.utf8.count <= 1024, !hasUnsafePathScalar(normPath) else { return false }
        let appContainerPrefix = "/var/containers/Bundle/Application/"
        if normPath.hasPrefix(appContainerPrefix) {
            let rest = normPath.dropFirst(appContainerPrefix.count)
            let parts = rest.split(separator: "/", omittingEmptySubsequences: false)
            guard let uuidPart = parts.first, uuidPart.count == 36, UUID(uuidString: String(uuidPart)) != nil else {
                return false
            }
            if let last = parts.last, parts.count > 1 {
                guard !last.isEmpty, last != ".app", !last.contains("..") else { return false }
            }
            return true
        }
        if normPath.hasPrefix("/Applications/") {
            let last = (normPath as NSString).lastPathComponent
            return !last.isEmpty && last != ".app" && !last.contains("..")
        }
        return false
    }

    /// Identifies format, BiDi override, Variation Selector, Tag, and Interlinear Annotation scalars that could disguise malicious binaries.
    private func isFormatScalar(_ c: UInt32) -> Bool {
        return c == 0x00ad ||
               (c >= 0x0600 && c <= 0x0605) || c == 0x061c || c == 0x06dd ||
               c == 0x070f ||
               (c >= 0x0890 && c <= 0x0891) || c == 0x08e2 ||
               c == 0x180e ||
               (c >= 0x200b && c <= 0x200f) ||
               (c >= 0x202a && c <= 0x202e) ||
               (c >= 0x2060 && c <= 0x206f) ||
               (c >= 0xfe00 && c <= 0xfe0f) ||
               c == 0xfeff ||
               (c >= 0xfff9 && c <= 0xfffb) ||
               (c >= 0xe0000 && c <= 0xe007f) ||
               (c >= 0xe0100 && c <= 0xe01ef)
    }
}
