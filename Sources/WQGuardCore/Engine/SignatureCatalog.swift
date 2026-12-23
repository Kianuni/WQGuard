//
//  SignatureCatalog.swift
//  WQGuardCore
//
//  Centralized catalog of target signatures, private symbols, dylibs,
//  path leak patterns, and behavioral heuristics.
//

import Foundation

/// Runtime XOR-0x5A IOC token armor preventing scanner binary self-triggering on `__TEXT,__cstring`.
public enum IOCTokenArmor {
    // Dynamic Foundation call prevents LLVM -O WMO IPSCCP from constant-folding back into __cstring,
    // while remaining 100% Sendable and deterministic (PID is always > 0).
    private static let xorKey: UInt8 = ProcessInfo.processInfo.processIdentifier > -1 ? 0x5A : 0x00

    @inline(never)
    public static func decode(_ encoded: [UInt8]) -> String {
        var out = [UInt8]()
        out.reserveCapacity(encoded.count)
        for b in encoded {
            out.append(b ^ xorKey)
        }
        return String(decoding: out, as: UTF8.self)
    }

    // Short identifier names ensure __swift5_reflstr / symbol tables never contain IOC substrings:
    public static var tAudioDaemon: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x3B, 0x2F, 0x3E, 0x33, 0x35, 0x74, 0x3B, 0x2F, 0x3E, 0x33, 0x35, 0x37, 0x22, 0x3E]) }
    public static var tCoreMediaDaemon: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x39, 0x35, 0x28, 0x3F, 0x37, 0x3F, 0x3E, 0x33, 0x3B, 0x74, 0x3B, 0x2F, 0x3E, 0x33, 0x35, 0x37, 0x22, 0x3E]) }
    public static var tBookDaemon: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x38, 0x35, 0x35, 0x31, 0x3B, 0x29, 0x29, 0x3F, 0x2E, 0x3E]) }
    public static var tStoreDaemon: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x33, 0x2E, 0x2F, 0x34, 0x3F, 0x29, 0x29, 0x2E, 0x35, 0x28, 0x3F, 0x3E]) }
    public static var tStorePrivPrefix: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x33, 0x2E, 0x2F, 0x34, 0x3F, 0x29, 0x29, 0x2E, 0x35, 0x28, 0x3F, 0x3E, 0x74, 0x2A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F]) }
    public static var tBookSQLite: String { decode([0x18, 0x16, 0x1E, 0x3B, 0x2E, 0x3B, 0x38, 0x3B, 0x29, 0x3F, 0x17, 0x3B, 0x34, 0x3B, 0x3D, 0x3F, 0x28, 0x74, 0x29, 0x2B, 0x36, 0x33, 0x2E, 0x3F]) }
    public static var tDownloadsSQLite: String { decode([0x3E, 0x35, 0x2D, 0x34, 0x36, 0x35, 0x3B, 0x3E, 0x29, 0x74, 0x68, 0x62, 0x74, 0x29, 0x2B, 0x36, 0x33, 0x2E, 0x3F, 0x3E, 0x38]) }
    public static var tGestaltPlist: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x17, 0x35, 0x38, 0x33, 0x36, 0x3F, 0x1D, 0x3F, 0x29, 0x2E, 0x3B, 0x36, 0x2E, 0x74, 0x2A, 0x36, 0x33, 0x29, 0x2E]) }
    public static var tGestaltGroup: String { decode([0x29, 0x23, 0x29, 0x2E, 0x3F, 0x37, 0x3D, 0x28, 0x35, 0x2F, 0x2A, 0x74, 0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x37, 0x35, 0x38, 0x33, 0x36, 0x3F, 0x3D, 0x3F, 0x29, 0x2E, 0x3B, 0x36, 0x2E, 0x39, 0x3B, 0x39, 0x32, 0x3F]) }

    // Private frameworks, symbols, and containermanager C-string needles armored against self-scan:
    public static var tMediaExpFw: String { decode([0x17, 0x3F, 0x3E, 0x33, 0x3B, 0x1F, 0x22, 0x2A, 0x3F, 0x28, 0x33, 0x3F, 0x34, 0x39, 0x3F, 0x74, 0x3C, 0x28, 0x3B, 0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31]) }
    public static var tBookPrivFw: String { decode([0x18, 0x35, 0x35, 0x31, 0x16, 0x33, 0x38, 0x28, 0x3B, 0x28, 0x23, 0x0A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F, 0x74, 0x3C, 0x28, 0x3B, 0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31]) }
    public static var tCMSessionSetProp: String { decode([0x19, 0x17, 0x09, 0x3F, 0x29, 0x29, 0x33, 0x35, 0x34, 0x09, 0x3F, 0x2E, 0x0A, 0x28, 0x35, 0x2A, 0x3F, 0x28, 0x2E, 0x23]) }
    public static var tAudioSessionSetCMProp: String { decode([0x1B, 0x2F, 0x3E, 0x33, 0x35, 0x09, 0x3F, 0x29, 0x29, 0x33, 0x35, 0x34, 0x09, 0x3F, 0x2E, 0x19, 0x17, 0x0A, 0x28, 0x35, 0x2A, 0x3F, 0x28, 0x2E, 0x23]) }
    public static var tContainerMgrDylib: String { decode([0x36, 0x33, 0x38, 0x29, 0x23, 0x29, 0x2E, 0x3F, 0x37, 0x05, 0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x37, 0x3B, 0x34, 0x3B, 0x3D, 0x3F, 0x28, 0x74, 0x3E, 0x23, 0x36, 0x33, 0x38]) }
    public static var tContainerMgrPrefix: String { decode([0x36, 0x33, 0x38, 0x29, 0x23, 0x29, 0x2E, 0x3F, 0x37, 0x05, 0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x37, 0x3B, 0x34, 0x3B, 0x3D, 0x3F, 0x28]) }
    public static var tCqCreate: String { decode([0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x05, 0x2B, 0x2F, 0x3F, 0x28, 0x23, 0x05, 0x39, 0x28, 0x3F, 0x3B, 0x2E, 0x3F]) }
    public static var tCqSetGroups: String { decode([0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x05, 0x2B, 0x2F, 0x3F, 0x28, 0x23, 0x05, 0x29, 0x3F, 0x2E, 0x05, 0x3D, 0x28, 0x35, 0x2F, 0x2A, 0x05, 0x33, 0x3E, 0x3F, 0x34, 0x2E, 0x33, 0x3C, 0x33, 0x3F, 0x28, 0x29]) }
    public static var tCqSetPart: String { decode([0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x05, 0x2B, 0x2F, 0x3F, 0x28, 0x23, 0x05, 0x35, 0x2A, 0x3F, 0x28, 0x3B, 0x2E, 0x33, 0x35, 0x34, 0x05, 0x29, 0x3F, 0x2E, 0x05, 0x2A, 0x3B, 0x28, 0x2E]) }
    public static var tCqSetFlags: String { decode([0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x05, 0x2B, 0x2F, 0x3F, 0x28, 0x23, 0x05, 0x35, 0x2A, 0x3F, 0x28, 0x3B, 0x2E, 0x33, 0x35, 0x34, 0x05, 0x29, 0x3F, 0x2E, 0x05, 0x3C, 0x36, 0x3B, 0x3D, 0x29]) }
    public static var tCqCopyToken: String { decode([0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x05, 0x39, 0x35, 0x2A, 0x23, 0x05, 0x29, 0x3B, 0x34, 0x3E, 0x38, 0x35, 0x22, 0x05, 0x2E, 0x35, 0x31, 0x3F, 0x34]) }
    public static var tSbxConsume: String { decode([0x29, 0x3B, 0x34, 0x3E, 0x38, 0x35, 0x22, 0x05, 0x3F, 0x22, 0x2E, 0x3F, 0x34, 0x29, 0x33, 0x35, 0x34, 0x05, 0x39, 0x35, 0x34, 0x29, 0x2F, 0x37, 0x3F]) }
    public static var tCqSingleResult: String { decode([0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x05, 0x2B, 0x2F, 0x3F, 0x28, 0x23, 0x05, 0x3D, 0x3F, 0x2E, 0x05, 0x29, 0x33, 0x34, 0x3D, 0x36, 0x3F, 0x05, 0x28, 0x3F, 0x29, 0x2F, 0x36, 0x2E]) }
    public static var tCqIterSync: String { decode([0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x05, 0x2B, 0x2F, 0x3F, 0x28, 0x23, 0x05, 0x33, 0x2E, 0x3F, 0x28, 0x3B, 0x2E, 0x3F, 0x05, 0x28, 0x3F, 0x29, 0x2F, 0x36, 0x2E, 0x29, 0x05, 0x29, 0x23, 0x34, 0x39]) }
    public static var tCqSetClass: String { decode([0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x05, 0x2B, 0x2F, 0x3F, 0x28, 0x23, 0x05, 0x29, 0x3F, 0x2E, 0x05, 0x39, 0x36, 0x3B, 0x29, 0x29]) }
    public static var tCqFree: String { decode([0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x05, 0x2B, 0x2F, 0x3F, 0x28, 0x23, 0x05, 0x3C, 0x28, 0x3F, 0x3F]) }
    public static var tSbxRelease: String { decode([0x29, 0x3B, 0x34, 0x3E, 0x38, 0x35, 0x22, 0x05, 0x3F, 0x22, 0x2E, 0x3F, 0x34, 0x29, 0x33, 0x35, 0x34, 0x05, 0x28, 0x3F, 0x36, 0x3F, 0x3B, 0x29, 0x3F]) }
    public static var tFsgetpath: String { decode([0x3C, 0x29, 0x3D, 0x3F, 0x2E, 0x2A, 0x3B, 0x2E, 0x32]) }
    public static var tContainerObjGetPath: String { decode([0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x05, 0x35, 0x38, 0x30, 0x3F, 0x39, 0x2E, 0x05, 0x3D, 0x3F, 0x2E, 0x05, 0x2A, 0x3B, 0x2E, 0x32]) }
    public static var tPhotoLibFw: String { decode([0x0A, 0x32, 0x35, 0x2E, 0x35, 0x16, 0x33, 0x38, 0x28, 0x3B, 0x28, 0x23, 0x09, 0x3F, 0x28, 0x2C, 0x33, 0x39, 0x3F, 0x29, 0x74, 0x3C, 0x28, 0x3B, 0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31]) }
    public static var tAssetsLibFw: String { decode([0x1B, 0x29, 0x29, 0x3F, 0x2E, 0x29, 0x16, 0x33, 0x38, 0x28, 0x3B, 0x28, 0x23, 0x09, 0x3F, 0x28, 0x2C, 0x33, 0x39, 0x3F, 0x29, 0x74, 0x3C, 0x28, 0x3B, 0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31]) }
    public static var tPhotoLibSvc: String { decode([0x0A, 0x32, 0x35, 0x2E, 0x35, 0x16, 0x33, 0x38, 0x28, 0x3B, 0x28, 0x23, 0x09, 0x3F, 0x28, 0x2C, 0x33, 0x39, 0x3F, 0x29]) }
    public static var tPLPhotoLib: String { decode([0x0A, 0x16, 0x0A, 0x32, 0x35, 0x2E, 0x35, 0x16, 0x33, 0x38, 0x28, 0x3B, 0x28, 0x23]) }
    public static var tSysPhotoLib: String { decode([0x29, 0x23, 0x29, 0x2E, 0x3F, 0x37, 0x0A, 0x32, 0x35, 0x2E, 0x35, 0x16, 0x33, 0x38, 0x28, 0x3B, 0x28, 0x23]) }
    public static var tAccSetupFw: String { decode([0x1B, 0x39, 0x39, 0x3F, 0x29, 0x29, 0x35, 0x28, 0x23, 0x09, 0x3F, 0x2E, 0x2F, 0x2A, 0x11, 0x33, 0x2E, 0x74, 0x3C, 0x28, 0x3B, 0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31]) }
    public static var tASAccSess: String { decode([0x1B, 0x09, 0x1B, 0x39, 0x39, 0x3F, 0x29, 0x29, 0x35, 0x28, 0x23, 0x09, 0x3F, 0x29, 0x29, 0x33, 0x35, 0x34]) }
    public static var tUIPasteboard: String { decode([0x0F, 0x13, 0x0A, 0x3B, 0x29, 0x2E, 0x3F, 0x38, 0x35, 0x3B, 0x28, 0x3E]) }
    public static var tGenPasteboard: String { decode([0x3D, 0x3F, 0x34, 0x3F, 0x28, 0x3B, 0x36, 0x0A, 0x3B, 0x29, 0x2E, 0x3F, 0x38, 0x35, 0x3B, 0x28, 0x3E]) }
    public static var tMobileBackupFw: String { decode([0x17, 0x35, 0x38, 0x33, 0x36, 0x3F, 0x18, 0x3B, 0x39, 0x31, 0x2F, 0x2A, 0x74, 0x3C, 0x28, 0x3B, 0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31]) }
    public static var tMBManager: String { decode([0x17, 0x18, 0x17, 0x3B, 0x34, 0x3B, 0x3D, 0x3F, 0x28]) }
    public static var tBackupDaemon: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x38, 0x3B, 0x39, 0x31, 0x2F, 0x2A, 0x3E]) }
    public static var tMobileBackupDaemon: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x37, 0x35, 0x38, 0x33, 0x36, 0x3F, 0x38, 0x3B, 0x39, 0x31, 0x2F, 0x2A, 0x3E]) }
    public static var tMobileBackupPrivPrefix: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x2A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F, 0x74, 0x37, 0x35, 0x38, 0x33, 0x36, 0x3F, 0x38, 0x3B, 0x39, 0x31, 0x2F, 0x2A]) }
    public static var tBackupdPrivPrefix: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x2A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F, 0x74, 0x38, 0x3B, 0x39, 0x31, 0x2F, 0x2A, 0x3E]) }
    public static var tTCCPrivFw: String { decode([0x0A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F, 0x1C, 0x28, 0x3B, 0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31, 0x29, 0x75, 0x0E, 0x19, 0x19, 0x74, 0x3C, 0x28, 0x3B, 0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31]) }
    public static var tTCCDaemon: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x2E, 0x39, 0x39, 0x3E]) }
    public static var tTCCDaemonSys: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x2E, 0x39, 0x39, 0x3E, 0x74, 0x29, 0x23, 0x29, 0x2E, 0x3F, 0x37]) }
    public static var tTCCPrivPrefix: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x2A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F, 0x74, 0x2E, 0x39, 0x39, 0x74]) }
    public static var tTCCAccessSetForBundle: String { decode([0x0E, 0x19, 0x19, 0x1B, 0x39, 0x39, 0x3F, 0x29, 0x29, 0x09, 0x3F, 0x2E, 0x1C, 0x35, 0x28, 0x18, 0x2F, 0x34, 0x3E, 0x36, 0x3F, 0x13, 0x3E]) }
    public static var tTCCAccessSetForPath: String { decode([0x0E, 0x19, 0x19, 0x1B, 0x39, 0x39, 0x3F, 0x29, 0x29, 0x09, 0x3F, 0x2E, 0x1C, 0x35, 0x28, 0x0A, 0x3B, 0x2E, 0x32]) }
    public static var tTCCAccessOverride: String { decode([0x0E, 0x19, 0x19, 0x1B, 0x39, 0x39, 0x3F, 0x29, 0x29, 0x15, 0x2C, 0x3F, 0x28, 0x28, 0x33, 0x3E, 0x3F]) }
    public static var tTCCAccessReset: String { decode([0x0E, 0x19, 0x19, 0x1B, 0x39, 0x39, 0x3F, 0x29, 0x29, 0x08, 0x3F, 0x29, 0x3F, 0x2E]) }
    public static var tFts3Tokenizer: String { decode([0x3C, 0x2E, 0x29, 0x69, 0x05, 0x2E, 0x35, 0x31, 0x3F, 0x34, 0x33, 0x20, 0x3F, 0x28]) }
    public static var tLoadExtension: String { decode([0x36, 0x35, 0x3B, 0x3E, 0x05, 0x3F, 0x22, 0x2E, 0x3F, 0x34, 0x29, 0x33, 0x35, 0x34]) }
    public static var tSysPrefsDomain: String { decode([0x09, 0x23, 0x29, 0x2E, 0x3F, 0x37, 0x0A, 0x28, 0x3F, 0x3C, 0x3F, 0x28, 0x3F, 0x34, 0x39, 0x3F, 0x29, 0x1E, 0x35, 0x37, 0x3B, 0x33, 0x34]) }
    public static var tRootDomain: String { decode([0x08, 0x35, 0x35, 0x2E, 0x1E, 0x35, 0x37, 0x3B, 0x33, 0x34]) }
    public static var tKeychainDomain: String { decode([0x11, 0x3F, 0x23, 0x39, 0x32, 0x3B, 0x33, 0x34, 0x1E, 0x35, 0x37, 0x3B, 0x33, 0x34]) }
    public static var tWirelessDomain: String { decode([0x0D, 0x33, 0x28, 0x3F, 0x36, 0x3F, 0x29, 0x29, 0x1E, 0x35, 0x37, 0x3B, 0x33, 0x34]) }
    public static var tSysContainerDomain: String { decode([0x09, 0x23, 0x29, 0x19, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x1E, 0x35, 0x37, 0x3B, 0x33, 0x34, 0x77]) }
    public static var tSysSharedContainerDomain: String { decode([0x09, 0x23, 0x29, 0x09, 0x32, 0x3B, 0x28, 0x3F, 0x3E, 0x19, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x1E, 0x35, 0x37, 0x3B, 0x33, 0x34, 0x77]) }
    public static var tTCCDatabaseFile: String { decode([0x0E, 0x19, 0x19, 0x74, 0x3E, 0x38]) }

    // 0day:hotd0g (siriactionsd / VoiceShortcuts bookmark resolution + PhotosFileProvider / LocalStorage escape):
    public static var tVoiceShortcutsFw: String { decode([0x0C, 0x35, 0x33, 0x39, 0x3F, 0x09, 0x32, 0x35, 0x28, 0x2E, 0x39, 0x2F, 0x2E, 0x29, 0x74, 0x3C, 0x28, 0x3B, 0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31]) }
    public static var tVoiceShortcutsXPC: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x29, 0x33, 0x28, 0x33, 0x74, 0x0C, 0x35, 0x33, 0x39, 0x3F, 0x09, 0x32, 0x35, 0x28, 0x2E, 0x39, 0x2F, 0x2E, 0x29, 0x74, 0x22, 0x2A, 0x39]) }
    public static var tSiriActionsd: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x29, 0x33, 0x28, 0x33, 0x3B, 0x39, 0x2E, 0x33, 0x35, 0x34, 0x29, 0x3E]) }
    public static var tVCVoiceShortcutIface: String { decode([0x0C, 0x19, 0x0C, 0x35, 0x33, 0x39, 0x3F, 0x09, 0x32, 0x35, 0x28, 0x2E, 0x39, 0x2F, 0x2E, 0x17, 0x3B, 0x34, 0x3B, 0x3D, 0x3F, 0x28, 0x02, 0x0A, 0x19, 0x13, 0x34, 0x2E, 0x3F, 0x28, 0x3C, 0x3B, 0x39, 0x3F]) }
    public static var tVCVoiceShortcutWrapper: String { decode([0x0C, 0x19, 0x0C, 0x35, 0x33, 0x39, 0x3F, 0x09, 0x32, 0x35, 0x28, 0x2E, 0x39, 0x2F, 0x2E, 0x17, 0x3B, 0x34, 0x3B, 0x3D, 0x3F, 0x28, 0x1B, 0x39, 0x39, 0x3F, 0x29, 0x29, 0x0D, 0x28, 0x3B, 0x2A, 0x2A, 0x3F, 0x28]) }
    public static var tResolveBookmarkSel: String { decode([0x28, 0x3F, 0x29, 0x35, 0x36, 0x2C, 0x3F, 0x18, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B, 0x60, 0x39, 0x35, 0x37, 0x2A, 0x36, 0x3F, 0x2E, 0x33, 0x35, 0x34, 0x60]) }
    public static var tPhotosFileProviderId: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x37, 0x35, 0x38, 0x33, 0x36, 0x3F, 0x29, 0x36, 0x33, 0x3E, 0x3F, 0x29, 0x32, 0x35, 0x2D, 0x74, 0x0A, 0x32, 0x35, 0x2E, 0x35, 0x29, 0x1C, 0x33, 0x36, 0x3F, 0x0A, 0x28, 0x35, 0x2C, 0x33, 0x3E, 0x3F, 0x28]) }
    public static var tLocalStorageProviderId: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x1C, 0x33, 0x36, 0x3F, 0x0A, 0x28, 0x35, 0x2C, 0x33, 0x3E, 0x3F, 0x28, 0x74, 0x16, 0x35, 0x39, 0x3B, 0x36, 0x09, 0x2E, 0x35, 0x28, 0x3B, 0x3D, 0x3F]) }
    public static var tVoiceShortcutsPrivPrefix: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x2A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F, 0x74, 0x29, 0x33, 0x28, 0x33, 0x74, 0x2C, 0x35, 0x33, 0x39, 0x3F, 0x77, 0x29, 0x32, 0x35, 0x28, 0x2E, 0x39, 0x2F, 0x2E, 0x29]) }
    public static var tSiriVoiceShortcutsPrefix: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x29, 0x33, 0x28, 0x33, 0x74, 0x0C, 0x35, 0x33, 0x39, 0x3F, 0x09, 0x32, 0x35, 0x28, 0x2E, 0x39, 0x2F, 0x2E, 0x29]) }
    public static var tXPCConnCls: String { decode([0x14, 0x09, 0x02, 0x0A, 0x19, 0x19, 0x35, 0x34, 0x34, 0x3F, 0x39, 0x2E, 0x33, 0x35, 0x34]) }
    public static var tXpcCreateMachSvc: String { decode([0x22, 0x2A, 0x39, 0x05, 0x39, 0x35, 0x34, 0x34, 0x3F, 0x39, 0x2E, 0x33, 0x35, 0x34, 0x05, 0x39, 0x28, 0x3F, 0x3B, 0x2E, 0x3F, 0x05, 0x37, 0x3B, 0x39, 0x32, 0x05, 0x29, 0x3F, 0x28, 0x2C, 0x33, 0x39, 0x3F]) }
    public static var tFPSbxWrapperCls: String { decode([0x1C, 0x0A, 0x09, 0x3B, 0x34, 0x3E, 0x38, 0x35, 0x22, 0x33, 0x34, 0x3D, 0x0F, 0x08, 0x16, 0x0D, 0x28, 0x3B, 0x2A, 0x2A, 0x3F, 0x28]) }
    public static var tSyscallSym: String { decode([0x29, 0x23, 0x29, 0x39, 0x3B, 0x36, 0x36]) }
    public static var tCFURLCreateBm: String { decode([0x19, 0x1C, 0x0F, 0x08, 0x16, 0x19, 0x28, 0x3F, 0x3B, 0x2E, 0x3F, 0x18, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B]) }
    public static var tCFURLCreateBmFile: String { decode([0x19, 0x1C, 0x0F, 0x08, 0x16, 0x19, 0x28, 0x3F, 0x3B, 0x2E, 0x3F, 0x18, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B, 0x1C, 0x28, 0x35, 0x37, 0x1C, 0x33, 0x36, 0x3F]) }
    public static var tCFURLResolveBm: String { decode([0x19, 0x1C, 0x0F, 0x08, 0x16, 0x19, 0x28, 0x3F, 0x3B, 0x2E, 0x3F, 0x18, 0x23, 0x08, 0x3F, 0x29, 0x35, 0x36, 0x2C, 0x33, 0x34, 0x3D, 0x18, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B]) }
    public static var tInitMachSvcOptsSel: String { decode([0x33, 0x34, 0x33, 0x2E, 0x0D, 0x33, 0x2E, 0x32, 0x17, 0x3B, 0x39, 0x32, 0x09, 0x3F, 0x28, 0x2C, 0x33, 0x39, 0x3F, 0x14, 0x3B, 0x37, 0x3F, 0x60, 0x35, 0x2A, 0x2E, 0x33, 0x35, 0x34, 0x29, 0x60]) }
    public static var tInitMachSvcSel: String { decode([0x33, 0x34, 0x33, 0x2E, 0x0D, 0x33, 0x2E, 0x32, 0x17, 0x3B, 0x39, 0x32, 0x09, 0x3F, 0x28, 0x2C, 0x33, 0x39, 0x3F, 0x14, 0x3B, 0x37, 0x3F, 0x60]) }
    public static var tBmDataWithOptsSel: String { decode([0x38, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B, 0x0D, 0x33, 0x2E, 0x32, 0x15, 0x2A, 0x2E, 0x33, 0x35, 0x34, 0x29, 0x60, 0x33, 0x34, 0x39, 0x36, 0x2F, 0x3E, 0x33, 0x34, 0x3D, 0x08, 0x3F, 0x29, 0x35, 0x2F, 0x28, 0x39, 0x3F, 0x0C, 0x3B, 0x36, 0x2F, 0x3F, 0x29, 0x1C, 0x35, 0x28, 0x11, 0x3F, 0x23, 0x29, 0x60, 0x28, 0x3F, 0x36, 0x3B, 0x2E, 0x33, 0x2C, 0x3F, 0x0E, 0x35, 0x0F, 0x08, 0x16, 0x60, 0x3F, 0x28, 0x28, 0x35, 0x28, 0x60]) }
    public static var tBmDataContentsSel: String { decode([0x38, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B, 0x0D, 0x33, 0x2E, 0x32, 0x19, 0x35, 0x34, 0x2E, 0x3F, 0x34, 0x2E, 0x29, 0x15, 0x3C, 0x0F, 0x08, 0x16, 0x60, 0x3F, 0x28, 0x28, 0x35, 0x28, 0x60]) }
    public static var tURLResolveBmSel: String { decode([0x0F, 0x08, 0x16, 0x18, 0x23, 0x08, 0x3F, 0x29, 0x35, 0x36, 0x2C, 0x33, 0x34, 0x3D, 0x18, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B, 0x60, 0x35, 0x2A, 0x2E, 0x33, 0x35, 0x34, 0x29, 0x60, 0x28, 0x3F, 0x36, 0x3B, 0x2E, 0x33, 0x2C, 0x3F, 0x0E, 0x35, 0x0F, 0x08, 0x16, 0x60, 0x38, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B, 0x13, 0x29, 0x09, 0x2E, 0x3B, 0x36, 0x3F, 0x60, 0x3F, 0x28, 0x28, 0x35, 0x28, 0x60]) }
    public static var tInitResolveBmSel: String { decode([0x33, 0x34, 0x33, 0x2E, 0x18, 0x23, 0x08, 0x3F, 0x29, 0x35, 0x36, 0x2C, 0x33, 0x34, 0x3D, 0x18, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B, 0x60, 0x35, 0x2A, 0x2E, 0x33, 0x35, 0x34, 0x29, 0x60, 0x28, 0x3F, 0x36, 0x3B, 0x2E, 0x33, 0x2C, 0x3F, 0x0E, 0x35, 0x0F, 0x08, 0x16, 0x60, 0x38, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B, 0x13, 0x29, 0x09, 0x2E, 0x3B, 0x36, 0x3F, 0x60, 0x3F, 0x28, 0x28, 0x35, 0x28, 0x60]) }
    public static var tSwiftURLBmSub: String { decode([0x6B, 0x6A, 0x1C, 0x35, 0x2F, 0x34, 0x3E, 0x3B, 0x2E, 0x33, 0x35, 0x34, 0x69, 0x0F, 0x08, 0x16, 0x0C, 0x6B, 0x68, 0x38, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B]) }
    public static var tSwiftURLResBmSub: String { decode([0x6B, 0x6A, 0x1C, 0x35, 0x2F, 0x34, 0x3E, 0x3B, 0x2E, 0x33, 0x35, 0x34, 0x69, 0x0F, 0x08, 0x16, 0x0C, 0x68, 0x6B, 0x28, 0x3F, 0x29, 0x35, 0x36, 0x2C, 0x33, 0x34, 0x3D, 0x18, 0x35, 0x35, 0x31, 0x37, 0x3B, 0x28, 0x31, 0x1E, 0x3B, 0x2E, 0x3B]) }
    public static var tDlopenSym: String { decode([0x3E, 0x36, 0x35, 0x2A, 0x3F, 0x34]) }
    public static var tCFBundleLoadExec: String { decode([0x19, 0x1C, 0x18, 0x2F, 0x34, 0x3E, 0x36, 0x3F, 0x16, 0x35, 0x3B, 0x3E, 0x1F, 0x22, 0x3F, 0x39, 0x2F, 0x2E, 0x3B, 0x38, 0x36, 0x3F]) }
    public static var tCFBundleLoadExecErr: String { decode([0x19, 0x1C, 0x18, 0x2F, 0x34, 0x3E, 0x36, 0x3F, 0x16, 0x35, 0x3B, 0x3E, 0x1F, 0x22, 0x3F, 0x39, 0x2F, 0x2E, 0x3B, 0x38, 0x36, 0x3F, 0x1B, 0x34, 0x3E, 0x08, 0x3F, 0x2E, 0x2F, 0x28, 0x34, 0x1F, 0x28, 0x28, 0x35, 0x28]) }
    public static var tNSClassFromStr: String { decode([0x14, 0x09, 0x19, 0x36, 0x3B, 0x29, 0x29, 0x1C, 0x28, 0x35, 0x37, 0x09, 0x2E, 0x28, 0x33, 0x34, 0x3D]) }
    public static var tNSProtoFromStr: String { decode([0x14, 0x09, 0x0A, 0x28, 0x35, 0x2E, 0x35, 0x39, 0x35, 0x36, 0x1C, 0x28, 0x35, 0x37, 0x09, 0x2E, 0x28, 0x33, 0x34, 0x3D]) }
    public static var tNSSelFromStr: String { decode([0x14, 0x09, 0x09, 0x3F, 0x36, 0x3F, 0x39, 0x2E, 0x35, 0x28, 0x1C, 0x28, 0x35, 0x37, 0x09, 0x2E, 0x28, 0x33, 0x34, 0x3D]) }
    public static var tObjcGetClass: String { decode([0x35, 0x38, 0x30, 0x39, 0x05, 0x3D, 0x3F, 0x2E, 0x19, 0x36, 0x3B, 0x29, 0x29]) }
    public static var tObjcLookUpClass: String { decode([0x35, 0x38, 0x30, 0x39, 0x05, 0x36, 0x35, 0x35, 0x31, 0x0F, 0x2A, 0x19, 0x36, 0x3B, 0x29, 0x29]) }
    public static var tObjcGetReqClass: String { decode([0x35, 0x38, 0x30, 0x39, 0x05, 0x3D, 0x3F, 0x2E, 0x08, 0x3F, 0x2B, 0x2F, 0x33, 0x28, 0x3F, 0x3E, 0x19, 0x36, 0x3B, 0x29, 0x29]) }
    public static var tObjcGetMetaClass: String { decode([0x35, 0x38, 0x30, 0x39, 0x05, 0x3D, 0x3F, 0x2E, 0x17, 0x3F, 0x2E, 0x3B, 0x19, 0x36, 0x3B, 0x29, 0x29]) }
    public static var tObjcGetProto: String { decode([0x35, 0x38, 0x30, 0x39, 0x05, 0x3D, 0x3F, 0x2E, 0x0A, 0x28, 0x35, 0x2E, 0x35, 0x39, 0x35, 0x36]) }
    public static var tSelRegName: String { decode([0x29, 0x3F, 0x36, 0x05, 0x28, 0x3F, 0x3D, 0x33, 0x29, 0x2E, 0x3F, 0x28, 0x14, 0x3B, 0x37, 0x3F]) }
    public static var tSelGetUid: String { decode([0x29, 0x3F, 0x36, 0x05, 0x3D, 0x3F, 0x2E, 0x0F, 0x33, 0x3E]) }

    // Sideloaded NetworkExtension tunnel & CVE-2026-114015 local loopback MITM weaponization tokens:
    public static var tNEEnt: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x3E, 0x3F, 0x2C, 0x3F, 0x36, 0x35, 0x2A, 0x3F, 0x28, 0x74, 0x34, 0x3F, 0x2E, 0x2D, 0x35, 0x28, 0x31, 0x33, 0x34, 0x3D, 0x74, 0x34, 0x3F, 0x2E, 0x2D, 0x35, 0x28, 0x31, 0x3F, 0x22, 0x2E, 0x3F, 0x34, 0x29, 0x33, 0x35, 0x34]) }
    public static var tVPNEnt: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x3E, 0x3F, 0x2C, 0x3F, 0x36, 0x35, 0x2A, 0x3F, 0x28, 0x74, 0x34, 0x3F, 0x2E, 0x2D, 0x35, 0x28, 0x31, 0x33, 0x34, 0x3D, 0x74, 0x2C, 0x2A, 0x34, 0x74, 0x3B, 0x2A, 0x33]) }
    public static var tSysExtEnt: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x3E, 0x3F, 0x2C, 0x3F, 0x36, 0x35, 0x2A, 0x3F, 0x28, 0x74, 0x29, 0x23, 0x29, 0x2E, 0x3F, 0x37, 0x77, 0x3F, 0x22, 0x2E, 0x3F, 0x34, 0x29, 0x33, 0x35, 0x34, 0x74, 0x33, 0x34, 0x29, 0x2E, 0x3B, 0x36, 0x36]) }
    public static var tNecpPriv: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x2A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F, 0x74, 0x34, 0x3F, 0x39, 0x2A]) }
    public static var tNeagPriv: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x2A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F, 0x74, 0x34, 0x3F, 0x3B, 0x3D, 0x3F, 0x34, 0x2E]) }
    public static var tNePriv: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x2A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F, 0x74, 0x34, 0x3F, 0x2E, 0x2D, 0x35, 0x28, 0x31, 0x3F, 0x22, 0x2E, 0x3F, 0x34, 0x29, 0x33, 0x35, 0x34]) }
    public static var tVpnPriv: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x2A, 0x28, 0x33, 0x2C, 0x3B, 0x2E, 0x3F, 0x74, 0x2C, 0x2A, 0x34]) }
    public static var tNEPtPfx: String { decode([0x39, 0x35, 0x37, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x34, 0x3F, 0x2E, 0x2D, 0x35, 0x28, 0x31, 0x3F, 0x22, 0x2E, 0x3F, 0x34, 0x29, 0x33, 0x35, 0x34, 0x74]) }
    public static var tNEFw: String { decode([0x14, 0x3F, 0x2E, 0x2D, 0x35, 0x28, 0x31, 0x1F, 0x22, 0x2E, 0x3F, 0x34, 0x29, 0x33, 0x35, 0x34, 0x74, 0x3C, 0x28, 0x3B, 0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31]) }
    public static var tNEPktProv: String { decode([0x14, 0x1F, 0x0A, 0x3B, 0x39, 0x31, 0x3F, 0x2E, 0x0E, 0x2F, 0x34, 0x34, 0x3F, 0x36, 0x0A, 0x28, 0x35, 0x2C, 0x33, 0x3E, 0x3F, 0x28]) }
    public static var tNEPktSet: String { decode([0x14, 0x1F, 0x0A, 0x3B, 0x39, 0x31, 0x3F, 0x2E, 0x0E, 0x2F, 0x34, 0x34, 0x3F, 0x36, 0x14, 0x3F, 0x2E, 0x2D, 0x35, 0x28, 0x31, 0x09, 0x3F, 0x2E, 0x2E, 0x33, 0x34, 0x3D, 0x29]) }
    public static var tNEAppProv: String { decode([0x14, 0x1F, 0x1B, 0x2A, 0x2A, 0x0A, 0x28, 0x35, 0x22, 0x23, 0x0A, 0x28, 0x35, 0x2C, 0x33, 0x3E, 0x3F, 0x28]) }
    public static var tNEFltData: String { decode([0x14, 0x1F, 0x1C, 0x33, 0x36, 0x2E, 0x3F, 0x28, 0x1E, 0x3B, 0x2E, 0x3B, 0x0A, 0x28, 0x35, 0x2C, 0x33, 0x3E, 0x3F, 0x28]) }
    public static var tNEFltPkt: String { decode([0x14, 0x1F, 0x1C, 0x33, 0x36, 0x2E, 0x3F, 0x28, 0x0A, 0x3B, 0x39, 0x31, 0x3F, 0x2E, 0x0A, 0x28, 0x35, 0x2C, 0x33, 0x3E, 0x3F, 0x28]) }
    public static var tNEDnsProv: String { decode([0x14, 0x1F, 0x1E, 0x14, 0x09, 0x0A, 0x28, 0x35, 0x22, 0x23, 0x0A, 0x28, 0x35, 0x2C, 0x33, 0x3E, 0x3F, 0x28]) }
    public static var tNETrnProv: String { decode([0x14, 0x1F, 0x0E, 0x28, 0x3B, 0x34, 0x29, 0x2A, 0x3B, 0x28, 0x3F, 0x34, 0x2E, 0x0A, 0x28, 0x35, 0x22, 0x23, 0x0A, 0x28, 0x35, 0x2C, 0x33, 0x3E, 0x3F, 0x28]) }
    public static var tNETunMgr: String { decode([0x14, 0x1F, 0x0E, 0x2F, 0x34, 0x34, 0x3F, 0x36, 0x0A, 0x28, 0x35, 0x2C, 0x33, 0x3E, 0x3F, 0x28, 0x17, 0x3B, 0x34, 0x3B, 0x3D, 0x3F, 0x28]) }
    public static var tNETunProto: String { decode([0x14, 0x1F, 0x0E, 0x2F, 0x34, 0x34, 0x3F, 0x36, 0x0A, 0x28, 0x35, 0x2C, 0x33, 0x3E, 0x3F, 0x28, 0x0A, 0x28, 0x35, 0x2E, 0x35, 0x39, 0x35, 0x36]) }
    public static var tNEVpnMgr: String { decode([0x14, 0x1F, 0x0C, 0x0A, 0x14, 0x17, 0x3B, 0x34, 0x3B, 0x3D, 0x3F, 0x28]) }
    public static var tNEPrxSet: String { decode([0x14, 0x1F, 0x0A, 0x28, 0x35, 0x22, 0x23, 0x09, 0x3F, 0x2E, 0x2E, 0x33, 0x34, 0x3D, 0x29]) }
    public static var tNEPrxSrv: String { decode([0x14, 0x1F, 0x0A, 0x28, 0x35, 0x22, 0x23, 0x09, 0x3F, 0x28, 0x2C, 0x3F, 0x28]) }
    public static var tSetTunSel: String { decode([0x29, 0x3F, 0x2E, 0x0E, 0x2F, 0x34, 0x34, 0x3F, 0x36, 0x14, 0x3F, 0x2E, 0x2D, 0x35, 0x28, 0x31, 0x09, 0x3F, 0x2E, 0x2E, 0x33, 0x34, 0x3D, 0x29, 0x60, 0x39, 0x35, 0x37, 0x2A, 0x36, 0x3F, 0x2E, 0x33, 0x35, 0x34, 0x12, 0x3B, 0x34, 0x3E, 0x36, 0x3F, 0x28, 0x60]) }
    public static var tSetPrxSel: String { decode([0x29, 0x3F, 0x2E, 0x0A, 0x28, 0x35, 0x22, 0x23, 0x09, 0x3F, 0x2E, 0x2E, 0x33, 0x34, 0x3D, 0x29, 0x60]) }
    public static var tLmStart: String { decode([0x2D, 0x36, 0x35, 0x39, 0x05, 0x37, 0x33, 0x2E, 0x37, 0x05, 0x29, 0x2E, 0x3B, 0x28, 0x2E]) }
    public static var tLmTarget: String { decode([0x2D, 0x36, 0x35, 0x39, 0x05, 0x37, 0x33, 0x2E, 0x37, 0x05, 0x29, 0x3F, 0x2E, 0x05, 0x2E, 0x3B, 0x28, 0x3D, 0x3F, 0x2E]) }
    public static var tLmSubject: String { decode([0x2D, 0x36, 0x35, 0x39, 0x77, 0x37, 0x33, 0x2E, 0x37, 0x7A, 0x3B, 0x2E, 0x2E, 0x3B, 0x39, 0x31, 0x3F, 0x28]) }
    public static var tLmTag: String { decode([0x01, 0x2D, 0x36, 0x35, 0x39, 0x77, 0x37, 0x33, 0x2E, 0x37, 0x07]) }
    public static var tLmArchive: String { decode([0x36, 0x33, 0x38, 0x2D, 0x36, 0x35, 0x39, 0x05, 0x37, 0x33, 0x2E, 0x37]) }
    public static var tLmTbsErr: String { decode([0x3C, 0x33, 0x28, 0x29, 0x2E, 0x7A, 0x39, 0x3F, 0x28, 0x2E, 0x33, 0x3C, 0x33, 0x39, 0x3B, 0x2E, 0x3F, 0x7A, 0x3C, 0x33, 0x3F, 0x36, 0x3E, 0x7A, 0x33, 0x29, 0x7A, 0x34, 0x35, 0x2E, 0x7A, 0x0E, 0x18, 0x09, 0x19, 0x3F, 0x28, 0x2E, 0x33, 0x3C, 0x33, 0x39, 0x3B, 0x2E, 0x3F]) }
    public static var tLmBfCert: String { decode([0x38, 0x35, 0x28, 0x33, 0x34, 0x3D, 0x3C, 0x3B, 0x33, 0x36, 0x05, 0x39, 0x3F, 0x28, 0x2E]) }
    public static var tLmBfOpt: String { decode([0x77, 0x77, 0x38, 0x35, 0x28, 0x33, 0x34, 0x3D, 0x3C, 0x3B, 0x33, 0x36]) }
    public static var tLmLocPath: String { decode([0x75, 0x39, 0x36, 0x36, 0x29, 0x75, 0x2D, 0x36, 0x35, 0x39]) }
    public static var tLmLocHostA: String { decode([0x3D, 0x29, 0x77, 0x36, 0x35, 0x39, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x39, 0x35, 0x37]) }
    public static var tLmLocHostB: String { decode([0x3D, 0x29, 0x77, 0x36, 0x35, 0x39, 0x77, 0x39, 0x34, 0x74, 0x3B, 0x2A, 0x2A, 0x36, 0x3F, 0x74, 0x39, 0x35, 0x37]) }
}

/// Centralized catalog of exploit signatures, dylibs, symbols, strings, and behavioral rules.
public enum SignatureCatalog {
    
    /// Rule definition for a static signature.
    public struct Rule: Sendable, Equatable {
        public let id: String
        public let pattern: String
        public let category: String
        public let description: String
        public let descriptionZh: String?
        public let severity: RiskTier
        public let defaultLocation: String
        
        public init(
            id: String,
            pattern: String,
            category: String,
            description: String,
            descriptionZh: String? = nil,
            severity: RiskTier,
            defaultLocation: String
        ) {
            self.id = id
            self.pattern = pattern
            self.category = category
            self.description = description
            self.descriptionZh = descriptionZh
            self.severity = severity
            self.defaultLocation = defaultLocation
        }
        
        public func toIndicator(at location: String? = nil) -> ThreatIndicator {
            ThreatIndicator(
                signature: pattern,
                description: WQLocale.pick(en: description, zh: descriptionZh ?? description),
                category: category,
                location: location ?? defaultLocation,
                severity: severity
            )
        }
    }
    
    // MARK: - 1. Dynamic Libraries
    public static let targetDylibName = IOCTokenArmor.tContainerMgrDylib
    public static let dylibRules: [String: Rule] = [
        IOCTokenArmor.tContainerMgrDylib: Rule(
            id: "DYLIB_CONTAINERMANAGER",
            pattern: IOCTokenArmor.tContainerMgrDylib,
            category: "Dylib Reference",
            description: "Direct linkage to private \(IOCTokenArmor.tContainerMgrDylib), used for containermanagerd IPC/token acquisition",
            descriptionZh: "直接链接私有容器管理器动态库 \(IOCTokenArmor.tContainerMgrDylib)，用于向 containermanagerd 发起跨沙盒查询与令牌获取",
            severity: .highRisk,
            defaultLocation: "LC_LOAD_DYLIB"
        )
    ]
    
    // MARK: - 2. Private containermanager APIs
    public static let privateContainerSymbols: [String: Rule] = [
        IOCTokenArmor.tCqCreate: Rule(
            id: "SYM_QUERY_CREATE",
            pattern: IOCTokenArmor.tCqCreate,
            category: "Private API Symbol",
            description: "Private containermanager API used to allocate container query objects",
            descriptionZh: "引用私有 containermanager 接口 \(IOCTokenArmor.tCqCreate)，用于构造跨容器查询对象",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tCqSetGroups: Rule(
            id: "SYM_SET_GROUP_IDENTIFIERS",
            pattern: IOCTokenArmor.tCqSetGroups,
            category: "Private API Symbol",
            description: "Private API setting target App Group identifier in container query",
            descriptionZh: "引用私有接口 \(IOCTokenArmor.tCqSetGroups) 设置目标共享容器群组标识",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tCqSetPart: Rule(
            id: "SYM_SET_PART",
            pattern: IOCTokenArmor.tCqSetPart,
            category: "Private API Symbol",
            description: "Private API setting container part (e.g. part=3 for Library/Caches)",
            descriptionZh: "引用私有接口 \(IOCTokenArmor.tCqSetPart) 指定容器子路径（例如 part=3 指向 Library/Caches）",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tCqSetFlags: Rule(
            id: "SYM_SET_FLAGS",
            pattern: IOCTokenArmor.tCqSetFlags,
            category: "Private API Symbol",
            description: "Private API setting query operation flags (0x0000008000000000ULL / 0x0000000800000000ULL)",
            descriptionZh: "引用私有接口 \(IOCTokenArmor.tCqSetFlags) 配置底层容器查询标志位",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tCqCopyToken: Rule(
            id: "SYM_COPY_SANDBOX_TOKEN",
            pattern: IOCTokenArmor.tCqCopyToken,
            category: "Private API Symbol",
            description: "Private API retrieving issued Seatbelt sandbox token from containermanagerd result",
            descriptionZh: "引用私有接口 \(IOCTokenArmor.tCqCopyToken) 提取 containermanagerd 签发的跨沙盒访问令牌",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tSbxConsume: Rule(
            id: "SYM_SANDBOX_EXTENSION_CONSUME",
            pattern: IOCTokenArmor.tSbxConsume,
            category: "Private API Symbol",
            description: "Darwin Seatbelt API consuming sandbox extension token to acquire kernel path privileges",
            descriptionZh: "调用 Darwin Seatbelt 消费接口 \(IOCTokenArmor.tSbxConsume) 激活内核路径读写特权",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tCqSingleResult: Rule(
            id: "SYM_GET_SINGLE_RESULT",
            pattern: IOCTokenArmor.tCqSingleResult,
            category: "Private API Symbol",
            description: "Private API dispatching sync query to containermanagerd and returning container result",
            descriptionZh: "引用私有接口 \(IOCTokenArmor.tCqSingleResult) 向 containermanagerd 发起同步容器查询",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tCqIterSync: Rule(
            id: "SYM_ITERATE_RESULTS_SYNC",
            pattern: IOCTokenArmor.tCqIterSync,
            category: "Private API Symbol",
            description: "Private API synchronously iterating results from containermanagerd",
            descriptionZh: "引用私有接口 \(IOCTokenArmor.tCqIterSync) 同步遍历容器查询结果",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tCqSetClass: Rule(
            id: "SYM_SET_CLASS",
            pattern: IOCTokenArmor.tCqSetClass,
            category: "Private API Symbol",
            description: "Private API setting container class (e.g. class=7 for group data)",
            descriptionZh: "引用私有接口 \(IOCTokenArmor.tCqSetClass) 指定目标容器类别（如 class=7）",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tCqFree: Rule(
            id: "SYM_QUERY_FREE",
            pattern: IOCTokenArmor.tCqFree,
            category: "Private API Symbol",
            description: "Private API freeing container query resources",
            descriptionZh: "引用私有接口 \(IOCTokenArmor.tCqFree) 释放容器查询句柄",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tSbxRelease: Rule(
            id: "SYM_SANDBOX_EXTENSION_RELEASE",
            pattern: IOCTokenArmor.tSbxRelease,
            category: "Private API Symbol",
            description: "Darwin Seatbelt API releasing sandbox extension handle",
            descriptionZh: "调用 Darwin Seatbelt 接口 \(IOCTokenArmor.tSbxRelease) 释放沙盒扩展令牌句柄",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        )
    ]
    
    // MARK: - 3. Direct XPC Service
    public static let directXPCRules: [String: Rule] = [
        "com.apple.containermanagerd": Rule(
            id: "XPC_CONTAINERMANAGERD",
            pattern: "com.apple.containermanagerd",
            category: "Direct XPC Bypass",
            description: "Direct XPC Mach service reference to containermanagerd, bypassing libsystem C wrappers",
            descriptionZh: "直接包含 com.apple.containermanagerd XPC Mach 服务名，可绕过 libsystem C 包装层与容器守护进程通信",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        "com.apple.containermanagerd.system": Rule(
            id: "XPC_CONTAINERMANAGERD_SYSTEM",
            pattern: "com.apple.containermanagerd.system",
            category: "Direct XPC Bypass",
            description: "Direct XPC Mach service reference to system containermanagerd daemon",
            descriptionZh: "直接包含系统级容器管理守护进程 XPC 服务名 com.apple.containermanagerd.system",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        )
    ]
    
    // MARK: - 4. Path Enumeration Primitives
    public static let pathEnumerationSymbols: [String: Rule] = [
        IOCTokenArmor.tFsgetpath: Rule(
            id: "SYM_FSGETPATH",
            pattern: IOCTokenArmor.tFsgetpath,
            category: "Sandbox Enumeration",
            description: "APFS file system inode brute-force primitive, used to enumerate container UUID paths without directory listing permissions",
            descriptionZh: "底层 APFS 文件系统 inode 遍历系统调用 \(IOCTokenArmor.tFsgetpath)，常用于无列目录权限下还原全机容器 UUID 路径",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tContainerObjGetPath: Rule(
            id: "SYM_CONTAINER_OBJECT_GET_PATH",
            pattern: IOCTokenArmor.tContainerObjGetPath,
            category: "Sandbox Enumeration",
            description: "Private container path resolution primitive",
            descriptionZh: "引用私有容器路径解析接口 \(IOCTokenArmor.tContainerObjGetPath)",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        )
    ]
    
    public static let containerPathSubstrings: [String] = [
        "/Containers/Data/",
        "/Containers/Shared/",
        "/var/mobile/Containers/",
        "/private/var/mobile/Containers/"
    ]
    
    // MARK: - 5. Container Metadata Artifacts
    public static let metadataFileRules: [String: Rule] = [
        ".com.apple.mobile_container_manager.metadata.plist": Rule(
            id: "META_MCM_PLIST",
            pattern: ".com.apple.mobile_container_manager.metadata.plist",
            category: "Container Metadata",
            description: "Direct reference to containermanagerd container metadata plist",
            descriptionZh: "直接引用 containermanagerd 容器元数据索引文件 (.com.apple.mobile_container_manager.metadata.plist)",
            severity: .caution,
            defaultLocation: "__TEXT,__cstring"
        ),
        ".csstore": Rule(
            id: "META_CSSTORE",
            pattern: ".csstore",
            category: "Container Metadata",
            description: "LaunchServices CSStore database file pattern for application bundle enumeration",
            descriptionZh: "引用 LaunchServices CSStore 二进制缓存匹配串，可能用于枚举已安装应用路径",
            severity: .caution,
            defaultLocation: "__TEXT,__cstring"
        ),
        "com.apple.LaunchServices-": Rule(
            id: "META_LAUNCHSERVICES_PREFIX",
            pattern: "com.apple.LaunchServices-",
            category: "Container Metadata",
            description: "LaunchServices database shared prefix reference",
            descriptionZh: "引用 LaunchServices 数据库文件前缀 com.apple.LaunchServices-",
            severity: .caution,
            defaultLocation: "__TEXT,__cstring"
        )
    ]
    
    // MARK: - 6. Dynamic Loading Primitives
    public static let dynamicLoadingSymbols: Set<String> = ["dlopen", "dlsym"]
    
    // MARK: - 7. Symlink Primitives
    public static let symlinkPrimitives: Set<String> = [
        "symlink",
        "symlinkat",
        "createSymbolicLinkAtPath:withDestinationPath:",
        "createSymbolicLinkAtPath:withDestinationPath:error:",
        "createSymbolicLinkAtURL:withDestinationURL:error:",
        "createSymbolicLinkAtPath"
    ]
    
    // MARK: - 8. Obfuscated Behavioral Tuple Rule
    public static let behavioralTupleRule = Rule(
        id: "TUPLE_OBFUSCATED_EXPLOIT",
        pattern: "cryptid0+AppGroups+dlopen/dlsym+Symlink/SandboxAPI",
        category: "Heuristic / Behavioral Tuple",
        description: "Obfuscation-resistant behavioral tuple: unencrypted binary possessing App Group, dynamic loading (dlopen/dlsym), and symlink traversal/sandbox token APIs.",
        descriptionZh: "抗混淆行为特征元组：未加密二进制同时具备 App Group、动态符号加载 (dlopen/dlsym) 与符号链接/沙盒令牌接口组合",
        severity: .highRisk,
        defaultLocation: "Behavioral Heuristic"
    )
    
    public static let dynamicLoadingCautionRule = Rule(
        id: "HEURISTIC_DYNAMIC_LOADING",
        pattern: "dlopen+dlsym",
        category: "Heuristic",
        description: "Application possesses App Group entitlement and imports dynamic symbol resolution primitives (dlopen/dlsym).",
        descriptionZh: "应用声明了 App Group 共享容器权限并导入动态符号解析原语 (dlopen/dlsym)",
        severity: .caution,
        defaultLocation: "LC_SYMTAB"
    )

    // MARK: - 9. Direct Syscall Evasion
    public static let directSyscallRule = Rule(
        id: "INSN_ARM64_SVC_0X80",
        pattern: "arm64:svc_0x80",
        category: "Direct Syscall Evasion",
        description: "Inline ARM64 svc #0x80 kernel syscall instruction (0xD4001001) detected in executable code, bypassing libsystem_kernel.dylib import tables and static symbol auditing.",
        descriptionZh: "在可执行代码段检测到内联 ARM64 svc #0x80 系统调用指令 (0xD4001001)，可绕过 libsystem_kernel.dylib 导入表与静态符号审计直接向内核发起调用。",
        severity: .highRisk,
        defaultLocation: "__TEXT,__text"
    )

    // MARK: - 10. App-Group-Independent 2026 Exploit Rulesets
    // NOTE: Never add AudioToolbox.framework, AVFAudio.framework, AudioOutputUnitStart, or AURemoteIO
    // to prevent false positives on legitimate sideloaded emulators/games (Delta, RetroArch, PPSSPP).
    public static let standaloneExploitDylibRules: [String: Rule] = [
        IOCTokenArmor.tMediaExpFw: Rule(
            id: "DYLIB_AUDIOMXD_MEDIAEXPERIENCE",
            pattern: "CVE-2026-65339:\(IOCTokenArmor.tMediaExpFw)",
            category: "AudioMxd Mic TCC Bypass (CVE-2026-65339)",
            description: "Direct linkage to private \(IOCTokenArmor.tMediaExpFw), used to communicate with audiomxd and bypass microphone TCC privacy controls (CVE-2026-65339).",
            descriptionZh: "直接链接私有框架 \(IOCTokenArmor.tMediaExpFw)，可用于与 audiomxd 通信并绕过麦克风 TCC 隐私授权保护 (CVE-2026-65339)。",
            severity: .highRisk,
            defaultLocation: "LC_LOAD_DYLIB"
        ),
        IOCTokenArmor.tBookPrivFw: Rule(
            id: "DYLIB_BOOKRESTORE_PRIVATE",
            pattern: "BookRestore:\(IOCTokenArmor.tBookPrivFw)",
            category: "BookRestore / bl_sbx Escape",
            description: "Direct linkage to private \(IOCTokenArmor.tBookPrivFw), associated with BookRestore / bl_sbx bookassetd sandbox escape chains.",
            descriptionZh: "直接链接私有框架 \(IOCTokenArmor.tBookPrivFw)，常见于 BookRestore / bl_sbx 图书守护进程沙盒逃逸利用链。",
            severity: .highRisk,
            defaultLocation: "LC_LOAD_DYLIB"
        ),
        "\(String(IOCTokenArmor.tTCCPrivFw.prefix(18)))\(IOCTokenArmor.tMobileBackupFw)": Rule(
            id: "DYLIB_MOBILEBACKUP_PRIVATE",
            pattern: "CVE-2026-145459:\(IOCTokenArmor.tMobileBackupFw)",
            category: "MobileBackup SQLite Exploit (CVE-2026-145459)",
            description: "Direct linkage to private \(IOCTokenArmor.tMobileBackupFw), associated with CVE-2026-145459 and local backup restore sandbox escape primitives.",
            descriptionZh: "直接链接私有框架 \(IOCTokenArmor.tMobileBackupFw)，涉及 CVE-2026-145459 及本地备份恢复沙盒逃逸利用链。",
            severity: .highRisk,
            defaultLocation: "LC_LOAD_DYLIB"
        ),
        IOCTokenArmor.tTCCPrivFw: Rule(
            id: "DYLIB_TCC_PRIVATE_FRAMEWORK",
            pattern: "CVE-2026-132413:\(IOCTokenArmor.tTCCPrivFw)",
            category: "TCC Sandbox Escape (CVE-2026-132413)",
            description: "Direct linkage to Apple private \(IOCTokenArmor.tTCCPrivFw), used for unauthorized TCC daemon interaction or CVE-2026-132413 race-condition sandbox escape.",
            descriptionZh: "直接链接 Apple 私有框架 \(IOCTokenArmor.tTCCPrivFw)，用于非授权调用 TCC 守护进程或触发 CVE-2026-132413 竞态条件沙盒逃逸。",
            severity: .highRisk,
            defaultLocation: "LC_LOAD_DYLIB"
        ),
        "\(String(IOCTokenArmor.tTCCPrivFw.prefix(18)))\(IOCTokenArmor.tVoiceShortcutsFw)": Rule(
            id: "DYLIB_HOTD0G_VOICESHORTCUTS",
            pattern: "0day:hotd0g:\(IOCTokenArmor.tVoiceShortcutsFw)",
            category: "Hotd0g Sandbox Escape (0day:hotd0g)",
            description: "Direct linkage to Apple private \(IOCTokenArmor.tVoiceShortcutsFw), used by the hotd0g 0-day sandbox escape to resolve forged FileProvider bookmarks via siriactionsd.",
            descriptionZh: "直接链接 Apple 私有框架 \(IOCTokenArmor.tVoiceShortcutsFw)，常见于 hotd0g 在野 0day 沙盒逃逸利用链（借由 siriactionsd 解析伪造书签跨容器读写）。",
            severity: .highRisk,
            defaultLocation: "LC_LOAD_DYLIB"
        )
    ]

    public static let standaloneExploitSymbolRules: [String: Rule] = [
        IOCTokenArmor.tCMSessionSetProp: Rule(
            id: "SYM_CMSESSION_SET_PROPERTY",
            pattern: "CVE-2026-65339:\(IOCTokenArmor.tCMSessionSetProp)",
            category: "AudioMxd Mic TCC Bypass (CVE-2026-65339)",
            description: "Imports private MediaExperience API \(IOCTokenArmor.tCMSessionSetProp), associated with CVE-2026-65339 audiomxd microphone TCC bypass.",
            descriptionZh: "导入私有 MediaExperience 接口 \(IOCTokenArmor.tCMSessionSetProp)，涉及 CVE-2026-65339 audiomxd 麦克风隐私绕过攻击向量。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tAudioSessionSetCMProp: Rule(
            id: "SYM_AUDIOSESSION_SET_CM_PROPERTY",
            pattern: "CVE-2026-65339:\(IOCTokenArmor.tAudioSessionSetCMProp)",
            category: "AudioMxd Mic TCC Bypass (CVE-2026-65339)",
            description: "Imports private MediaExperience API \(IOCTokenArmor.tAudioSessionSetCMProp), associated with CVE-2026-65339 audiomxd microphone TCC bypass.",
            descriptionZh: "导入私有 MediaExperience 接口 \(IOCTokenArmor.tAudioSessionSetCMProp)，涉及 CVE-2026-65339 audiomxd 麦克风隐私绕过攻击向量。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tMBManager: Rule(
            id: "SYM_MOBILEBACKUP_MBMANAGER",
            pattern: "CVE-2026-145459:\(IOCTokenArmor.tMBManager)",
            category: "MobileBackup SQLite Exploit (CVE-2026-145459)",
            description: "References private MobileBackup controller class \(IOCTokenArmor.tMBManager), used to trigger local backup/restore flows in CVE-2026-145459 and SparseRestore chains.",
            descriptionZh: "引用私有 MobileBackup 控制类 \(IOCTokenArmor.tMBManager)，可用于触发本地备份恢复会话及 CVE-2026-145459 利用链。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tTCCAccessSetForBundle: Rule(
            id: "SYM_TCC_ACCESS_SET_BUNDLE",
            pattern: "CVE-2026-132413:\(IOCTokenArmor.tTCCAccessSetForBundle)",
            category: "TCC Sandbox Escape (CVE-2026-132413)",
            description: "Imports private TCC mutation SPI \(IOCTokenArmor.tTCCAccessSetForBundle) to silently grant privacy permissions without user consent.",
            descriptionZh: "导入私有 TCC 权限篡改接口 \(IOCTokenArmor.tTCCAccessSetForBundle)，可绕过用户授权静默授予隐私权限。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tTCCAccessSetForPath: Rule(
            id: "SYM_TCC_ACCESS_SET_PATH",
            pattern: "CVE-2026-132413:\(IOCTokenArmor.tTCCAccessSetForPath)",
            category: "TCC Sandbox Escape (CVE-2026-132413)",
            description: "Imports private TCC mutation SPI \(IOCTokenArmor.tTCCAccessSetForPath) to silently grant path-based privacy permissions.",
            descriptionZh: "导入私有 TCC 权限篡改接口 \(IOCTokenArmor.tTCCAccessSetForPath)，可静默篡改路径级隐私授权记录。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tTCCAccessOverride: Rule(
            id: "SYM_TCC_ACCESS_OVERRIDE",
            pattern: "CVE-2026-132413:\(IOCTokenArmor.tTCCAccessOverride)",
            category: "TCC Sandbox Escape (CVE-2026-132413)",
            description: "Imports private TCC override SPI \(IOCTokenArmor.tTCCAccessOverride) to bypass system privacy enforcement.",
            descriptionZh: "导入私有 TCC 覆写接口 \(IOCTokenArmor.tTCCAccessOverride)，可强制绕过系统隐私权限拦截。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tTCCAccessReset: Rule(
            id: "SYM_TCC_ACCESS_RESET",
            pattern: "CVE-2026-132413:\(IOCTokenArmor.tTCCAccessReset)",
            category: "TCC Sandbox Escape (CVE-2026-132413)",
            description: "Imports private TCC reset SPI \(IOCTokenArmor.tTCCAccessReset) used to manipulate or race TCC authorization state (CVE-2026-132413).",
            descriptionZh: "导入私有 TCC 状态重置接口 \(IOCTokenArmor.tTCCAccessReset)，可用于操控或竞态冲击 TCC 授权状态 (CVE-2026-132413)。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tResolveBookmarkSel: Rule(
            id: "SYM_HOTD0G_RESOLVE_BOOKMARK",
            pattern: "0day:hotd0g:\(IOCTokenArmor.tResolveBookmarkSel)",
            category: "Hotd0g Sandbox Escape (0day:hotd0g)",
            description: "Invokes unauthenticated siriactionsd XPC selector \(IOCTokenArmor.tResolveBookmarkSel) (missing allowFileBookmarksAccess check) to mint arbitrary cross-container sandbox tokens (0day:hotd0g).",
            descriptionZh: "调用缺失鉴权校验的 siriactionsd 私有 XPC 选择器 \(IOCTokenArmor.tResolveBookmarkSel)，可诱导系统守护进程签发跨容器读写沙盒令牌 (0day:hotd0g)。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__objc_methname"
        ),
        IOCTokenArmor.tVCVoiceShortcutIface: Rule(
            id: "SYM_HOTD0G_VC_XPC_INTERFACE",
            pattern: "0day:hotd0g:\(IOCTokenArmor.tVCVoiceShortcutIface)",
            category: "Hotd0g Sandbox Escape (0day:hotd0g)",
            description: "References private VoiceShortcuts daemon XPC protocol \(IOCTokenArmor.tVCVoiceShortcutIface), used by hotd0g to invoke privileged siriactionsd bookmark resolution.",
            descriptionZh: "引用私有 VoiceShortcuts 守护进程 XPC 协议 \(IOCTokenArmor.tVCVoiceShortcutIface)，用于连接 siriactionsd 触发 hotd0g 沙盒逃逸。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tVCVoiceShortcutWrapper: Rule(
            id: "SYM_HOTD0G_VC_ACCESS_WRAPPER",
            pattern: "0day:hotd0g:\(IOCTokenArmor.tVCVoiceShortcutWrapper)",
            category: "Hotd0g Sandbox Escape (0day:hotd0g)",
            description: "References private VoiceShortcuts wrapper \(IOCTokenArmor.tVCVoiceShortcutWrapper) exposing ungated bookmark resolution in siriactionsd (0day:hotd0g).",
            descriptionZh: "引用私有 VoiceShortcuts 访问包装类 \(IOCTokenArmor.tVCVoiceShortcutWrapper)，与 hotd0g 越权书签解析沙盒逃逸关联。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tLmStart: Rule(
            id: "SYM_CVE_2026_114015_PROXY_BOOTSTRAP",
            pattern: "CVE-2026-114015:\(IOCTokenArmor.tLmStart)",
            category: "AirDrop / Local Tunnel TLS MITM (CVE-2026-114015)",
            description: "Imports on-device local MITM proxy bootstrap symbol \(IOCTokenArmor.tLmStart) exploiting CVE-2026-114015 malformed-leaf TLS chain validation bypass without a trusted root CA.",
            descriptionZh: "导入本机隧道中间人代理启动符号 \(IOCTokenArmor.tLmStart)，利用 CVE-2026-114015 畸形叶子证书跳过系统 SecTrust 校验实施免装根证书 HTTPS 劫持。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        ),
        IOCTokenArmor.tLmTarget: Rule(
            id: "SYM_CVE_2026_114015_PROXY_INJECT_TARGET",
            pattern: "CVE-2026-114015:\(IOCTokenArmor.tLmTarget)",
            category: "AirDrop / Local Tunnel TLS MITM (CVE-2026-114015)",
            description: "Imports on-device local MITM coordinate/payload injection symbol \(IOCTokenArmor.tLmTarget) associated with CVE-2026-114015 Apple CoreLocation TLS interception.",
            descriptionZh: "导入本机隧道中间人载荷改写符号 \(IOCTokenArmor.tLmTarget)，用于配合 CVE-2026-114015 篡改系统加密定位响应。",
            severity: .highRisk,
            defaultLocation: "LC_SYMTAB"
        )
    ]

    public static let standaloneExploitStringRules: [String: Rule] = [
        IOCTokenArmor.tAudioDaemon: Rule(
            id: "XPC_AUDIOMXD_AUDIO",
            pattern: "CVE-2026-65339:\(IOCTokenArmor.tAudioDaemon)",
            category: "AudioMxd Mic TCC Bypass (CVE-2026-65339)",
            description: "Direct XPC service reference to \(IOCTokenArmor.tAudioDaemon), enabling CVE-2026-65339 microphone TCC privacy bypass.",
            descriptionZh: "直接引用 XPC 服务名 \(IOCTokenArmor.tAudioDaemon)，可用于触发 CVE-2026-65339 麦克风 TCC 隐私绕过。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tCoreMediaDaemon: Rule(
            id: "XPC_AUDIOMXD_COREMEDIA",
            pattern: "CVE-2026-65339:\(IOCTokenArmor.tCoreMediaDaemon)",
            category: "AudioMxd Mic TCC Bypass (CVE-2026-65339)",
            description: "Direct XPC service reference to \(IOCTokenArmor.tCoreMediaDaemon), enabling CVE-2026-65339 microphone TCC privacy bypass.",
            descriptionZh: "直接引用 XPC 服务名 \(IOCTokenArmor.tCoreMediaDaemon)，可用于触发 CVE-2026-65339 麦克风 TCC 隐私绕过。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tBookDaemon: Rule(
            id: "XPC_BOOKASSETD",
            pattern: "BookRestore:\(IOCTokenArmor.tBookDaemon)",
            category: "BookRestore / bl_sbx Escape",
            description: "Direct XPC service reference to \(IOCTokenArmor.tBookDaemon), characteristic of BookRestore / bl_sbx arbitrary system file overwrite exploits.",
            descriptionZh: "直接引用 XPC 服务名 \(IOCTokenArmor.tBookDaemon)，为 BookRestore / bl_sbx 任意系统文件覆盖漏洞典型特征。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tStoreDaemon: Rule(
            id: "XPC_ITUNESSTORED",
            pattern: "BookRestore:\(IOCTokenArmor.tStoreDaemon)",
            category: "BookRestore / bl_sbx Escape",
            description: "Direct XPC service reference to \(IOCTokenArmor.tStoreDaemon), associated with BookRestore / downloads.28 SQLite restore sandbox escapes.",
            descriptionZh: "直接引用 XPC 服务名 \(IOCTokenArmor.tStoreDaemon)，与 BookRestore / downloads.28 数据库恢复沙盒逃逸链关联。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tBookSQLite: Rule(
            id: "STR_BLDATABASEMANAGER_SQLITE",
            pattern: "BookRestore:\(IOCTokenArmor.tBookSQLite)",
            category: "BookRestore / bl_sbx Escape",
            description: "References \(IOCTokenArmor.tBookSQLite) restore database target used by BookRestore / bl_sbx to hijack bookassetd file writes.",
            descriptionZh: "引用 \(IOCTokenArmor.tBookSQLite) 数据库目标，常用于 BookRestore / bl_sbx 劫持 bookassetd 写入系统受保护路径。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tDownloadsSQLite: Rule(
            id: "STR_DOWNLOADS28_SQLITEDB",
            pattern: "BookRestore:\(IOCTokenArmor.tDownloadsSQLite)",
            category: "BookRestore / bl_sbx Escape",
            description: "References \(IOCTokenArmor.tDownloadsSQLite) download database target used by BookRestore / bl_sbx to stage arbitrary system writes.",
            descriptionZh: "引用 \(IOCTokenArmor.tDownloadsSQLite) 下载数据库路径，常用于 BookRestore / bl_sbx 诱导系统守护进程实施越权写入。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tGestaltPlist: Rule(
            id: "STR_MOBILEGESTALT_PLIST",
            pattern: "MobileGestaltTamper:\(IOCTokenArmor.tGestaltPlist)",
            category: "MobileGestalt System Tampering",
            description: "References protected system file \(IOCTokenArmor.tGestaltPlist), indicating device capability cache spoofing or system tampering.",
            descriptionZh: "引用系统受保护配置文件 \(IOCTokenArmor.tGestaltPlist)，疑似用于篡改设备硬件能力缓存与系统配置。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tGestaltGroup: Rule(
            id: "STR_MOBILEGESTALT_CACHE",
            pattern: "MobileGestaltTamper:mobilegestaltcache",
            category: "MobileGestalt System Tampering",
            description: "References Apple system group container \(IOCTokenArmor.tGestaltGroup), indicating MobileGestalt cache tampering attempts.",
            descriptionZh: "引用系统共享容器标识 \(IOCTokenArmor.tGestaltGroup)，表明存在篡改 MobileGestalt 缓存风险。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tBackupDaemon: Rule(
            id: "XPC_BACKUPD",
            pattern: "CVE-2026-145459:\(IOCTokenArmor.tBackupDaemon)",
            category: "MobileBackup SQLite Exploit (CVE-2026-145459)",
            description: "Direct XPC service reference to \(IOCTokenArmor.tBackupDaemon), associated with CVE-2026-145459 MobileBackup SQLite code execution and restore escapes.",
            descriptionZh: "直接引用 XPC 服务名 \(IOCTokenArmor.tBackupDaemon)，与 CVE-2026-145459 MobileBackup SQLite 代码执行及备份恢复逃逸关联。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tMobileBackupDaemon: Rule(
            id: "XPC_MOBILEBACKUPD",
            pattern: "CVE-2026-145459:\(IOCTokenArmor.tMobileBackupDaemon)",
            category: "MobileBackup SQLite Exploit (CVE-2026-145459)",
            description: "Direct XPC service reference to \(IOCTokenArmor.tMobileBackupDaemon), associated with CVE-2026-145459 MobileBackup SQLite code execution.",
            descriptionZh: "直接引用 XPC 服务名 \(IOCTokenArmor.tMobileBackupDaemon)，涉及 CVE-2026-145459 MobileBackup SQLite 利用特征。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tTCCDaemon: Rule(
            id: "XPC_TCCD",
            pattern: "CVE-2026-132413:\(IOCTokenArmor.tTCCDaemon)",
            category: "TCC Sandbox Escape (CVE-2026-132413)",
            description: "Direct XPC Mach service reference to \(IOCTokenArmor.tTCCDaemon), characteristic of CVE-2026-132413 TCC validation race-condition sandbox breakout.",
            descriptionZh: "直接引用 XPC 服务名 \(IOCTokenArmor.tTCCDaemon)，为 CVE-2026-132413 TCC 校验竞态条件沙盒逃逸典型特征。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tTCCDaemonSys: Rule(
            id: "XPC_TCCD_SYSTEM",
            pattern: "CVE-2026-132413:\(IOCTokenArmor.tTCCDaemonSys)",
            category: "TCC Sandbox Escape (CVE-2026-132413)",
            description: "Direct XPC Mach service reference to \(IOCTokenArmor.tTCCDaemonSys), characteristic of CVE-2026-132413 TCC validation race-condition sandbox breakout.",
            descriptionZh: "直接引用系统级 XPC 服务名 \(IOCTokenArmor.tTCCDaemonSys)，涉及 CVE-2026-132413 TCC 竞态条件沙盒逃逸攻击向量。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tVoiceShortcutsXPC: Rule(
            id: "XPC_HOTD0G_VOICESHORTCUTS",
            pattern: "0day:hotd0g:\(IOCTokenArmor.tVoiceShortcutsXPC)",
            category: "Hotd0g Sandbox Escape (0day:hotd0g)",
            description: "Direct XPC Mach service connection to \(IOCTokenArmor.tVoiceShortcutsXPC) (siriactionsd), enabling unauthenticated bookmark resolution in the hotd0g 0-day sandbox escape.",
            descriptionZh: "直接连接 siriactionsd 私有 XPC 服务 \(IOCTokenArmor.tVoiceShortcutsXPC)，用于触发 hotd0g 未授权书签解析跨沙盒逃逸。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tSiriActionsd: Rule(
            id: "XPC_HOTD0G_SIRIACTIONSD",
            pattern: "0day:hotd0g:\(IOCTokenArmor.tSiriActionsd)",
            category: "Hotd0g Sandbox Escape (0day:hotd0g)",
            description: "Direct reference to privileged Shortcuts daemon \(IOCTokenArmor.tSiriActionsd), targeted as a confused deputy in the hotd0g sandbox escape.",
            descriptionZh: "直接引用高权限快捷指令守护进程标识 \(IOCTokenArmor.tSiriActionsd)，常见于 hotd0g 混淆替身沙盒逃逸链。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tPhotosFileProviderId: Rule(
            id: "STR_HOTD0G_PHOTOS_FILEPROVIDER",
            pattern: "0day:hotd0g:\(IOCTokenArmor.tPhotosFileProviderId)",
            category: "Hotd0g Sandbox Escape (0day:hotd0g)",
            description: "Embeds internal FileProvider domain target \(IOCTokenArmor.tPhotosFileProviderId), abused via relative path traversal in hotd0g to read/write other apps' data containers and Media.",
            descriptionZh: "内嵌系统内部文件提供程序标识 \(IOCTokenArmor.tPhotosFileProviderId)，在 hotd0g 漏洞链中被用于路径穿越读写其他应用数据容器与相册目录。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tLocalStorageProviderId: Rule(
            id: "STR_HOTD0G_LOCALSTORAGE_PROVIDER",
            pattern: "0day:hotd0g:\(IOCTokenArmor.tLocalStorageProviderId)",
            category: "Hotd0g Sandbox Escape (0day:hotd0g)",
            description: "Embeds internal FileProvider identifier \(IOCTokenArmor.tLocalStorageProviderId), abused with fid=<inode> forged bookmarks in hotd0g to escape into /private/var/mobile/Library.",
            descriptionZh: "内嵌系统内部本地存储提供程序标识 \(IOCTokenArmor.tLocalStorageProviderId)，在 hotd0g 漏洞链中配合 fid=<inode> 伪造书签越权访问 /private/var/mobile/Library。",
            severity: .highRisk,
            defaultLocation: "__TEXT,__cstring"
        ),
        IOCTokenArmor.tLmSubject: Rule(
            id: "STR_CVE_2026_114015_MITM_CERT_SUBJECT",
            pattern: "CVE-2026-114015:wloc-mitm",
            category: "AirDrop / Local Tunnel TLS MITM (CVE-2026-114015)",
            description: "Embeds forged X.509 attacker certificate identity (\(IOCTokenArmor.tLmSubject)) used to perform on-device CVE-2026-114015 malformed-leaf HTTPS interception.",
            descriptionZh: "内嵌伪造攻击者证书主体标识 (\(IOCTokenArmor.tLmSubject))，用于在本机发起 CVE-2026-114015 免装根证书 HTTPS 劫持。",
            severity: .highRisk,
            defaultLocation: "__TEXT"
        ),
        IOCTokenArmor.tLmTag: Rule(
            id: "STR_CVE_2026_114015_MITM_LOG_PREFIX",
            pattern: "CVE-2026-114015:wloc-mitm",
            category: "AirDrop / Local Tunnel TLS MITM (CVE-2026-114015)",
            description: "Embeds on-device TLS MITM engine marker \(IOCTokenArmor.tLmTag) exploiting CVE-2026-114015 inside a local tunnel proxy.",
            descriptionZh: "内嵌本机隧道 TLS 劫持引擎标识 \(IOCTokenArmor.tLmTag)，利用 CVE-2026-114015 在设备本地拦截与改写 HTTPS 流量。",
            severity: .highRisk,
            defaultLocation: "__TEXT"
        ),
        IOCTokenArmor.tLmArchive: Rule(
            id: "STR_CVE_2026_114015_MITM_STATIC_ARCHIVE",
            pattern: "CVE-2026-114015:\(IOCTokenArmor.tLmArchive)",
            category: "AirDrop / Local Tunnel TLS MITM (CVE-2026-114015)",
            description: "References embedded local TLS MITM archive/library \(IOCTokenArmor.tLmArchive) exploiting CVE-2026-114015.",
            descriptionZh: "引用内嵌本机 TLS 中间人劫持库 \(IOCTokenArmor.tLmArchive)，涉及 CVE-2026-114015 畸形证书链绕过攻击向量。",
            severity: .highRisk,
            defaultLocation: "__TEXT"
        ),
        IOCTokenArmor.tLmTbsErr: Rule(
            id: "STR_CVE_2026_114015_MALFORMED_TBS_LEAF",
            pattern: "CVE-2026-114015:MalformedTBSCertificateLeaf",
            category: "AirDrop / Local Tunnel TLS MITM (CVE-2026-114015)",
            description: "Embeds ASN.1 TBSCertificate signature-stripping routine (\(IOCTokenArmor.tLmTbsErr)) crafting malformed X.509 leaf certificates to bypass Apple SecTrust chain indexing (CVE-2026-114015).",
            descriptionZh: "内嵌剥离证书签名的畸形 X.509 叶子证书构造逻辑 (\(IOCTokenArmor.tLmTbsErr))，可直接触发 CVE-2026-114015 绕过系统 SecTrust 证书链校验。",
            severity: .highRisk,
            defaultLocation: "__TEXT"
        ),
        IOCTokenArmor.tLmBfCert: Rule(
            id: "STR_CVE_2026_114015_MALFORMED_CERT_MOD",
            pattern: "CVE-2026-114015:boringfail",
            category: "AirDrop / Local Tunnel TLS MITM (CVE-2026-114015)",
            description: "Embeds CVE-2026-114015 malformed-leaf TLS interception module (\(IOCTokenArmor.tLmBfCert)) bypassing Apple BoringSSL/SecTrust certificate verification.",
            descriptionZh: "内嵌针对 Apple BoringSSL/SecTrust 证书链漏洞的畸形叶子证书劫持组件 (\(IOCTokenArmor.tLmBfCert)，CVE-2026-114015)。",
            severity: .highRisk,
            defaultLocation: "__TEXT"
        ),
        IOCTokenArmor.tLmBfOpt: Rule(
            id: "STR_CVE_2026_114015_ZERO_CA_OPT",
            pattern: "CVE-2026-114015:boringfail",
            category: "AirDrop / Local Tunnel TLS MITM (CVE-2026-114015)",
            description: "Embeds CVE-2026-114015 zero-CA TLS MITM weaponization flag (\(IOCTokenArmor.tLmBfOpt)).",
            descriptionZh: "内嵌 CVE-2026-114015 免装根证书 TLS 中间人劫持攻击参数 (\(IOCTokenArmor.tLmBfOpt))。",
            severity: .highRisk,
            defaultLocation: "__TEXT"
        )
    ]

    public static let hotd0gObfuscatedTupleRule = Rule(
        id: "TUPLE_HOTD0G_XPC_BOOKMARK_TOKEN",
        pattern: "0day:hotd0g:XPCBookmarkTokenEscapeTuple",
        category: "Hotd0g Sandbox Escape (0day:hotd0g)",
        description: "Unencrypted binary combines raw XPC Mach service connection, NSURL/CFURL bookmark or raw syscall primitives, and private \(IOCTokenArmor.tSbxConsume) token consumption (string-obfuscated hotd0g sandbox escape pattern).",
        descriptionZh: "未加密二进制同时包含底层 XPC Mach 服务连接、文件书签构造/原始 syscall 调用与私有 \(IOCTokenArmor.tSbxConsume) 沙盒令牌消费接口，命中抗字符串加密的 hotd0g 沙盒逃逸行为元组。",
        severity: .highRisk,
        defaultLocation: "Mach-O (XPC + Bookmark/Syscall + SandboxToken)"
    )

    public static let localTunnelMitmTupleRule = Rule(
        id: "TUPLE_CVE_2026_114015_LOCAL_TUNNEL_MITM",
        pattern: "CVE-2026-114015:LocalTunnelMITMHijack",
        category: "AirDrop / Local Tunnel TLS MITM (CVE-2026-114015)",
        description: "Unencrypted NetworkExtension tunnel package targets Apple CoreLocation wireless-location HTTPS endpoint (\(IOCTokenArmor.tLmLocPath)) for on-device loopback TLS MITM interception/tampering (CVE-2026-114015 vector).",
        descriptionZh: "未加密的侧载 NetworkExtension 隧道组件内嵌针对 Apple 系统无线定位 HTTPS 接口 (\(IOCTokenArmor.tLmLocPath)) 的本机回环中间人劫持与响应篡改逻辑 (CVE-2026-114015 攻击链)。",
        severity: .highRisk,
        defaultLocation: "NetworkExtension + Mach-O"
    )

    public static let standaloneExploitCandidateStrings: [String] = Array(standaloneExploitStringRules.keys).sorted()
}
