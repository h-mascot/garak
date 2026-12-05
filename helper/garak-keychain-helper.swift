// Garak dedicated macOS Keychain helper (native Mach-O binary).
//
// Reads ONLY the named generic password item from the macOS login Keychain with
// user interaction disabled (fail closed; never prompts interactively) and writes
// raw UTF-8 bytes to stdout or --fd with NO trailing newline and NO logging.
//
// Also supports `--selftest [--sleep N]` which NEVER touches the Keychain:
// it resolves and prints this process's real executable path (proc_pidpath /
// _NSGetExecutablePath + realpath) so operators can verify the exact Mach-O path
// before granting a Keychain ACL entry.
//
// Exit codes:
//   0 - success
//   2 - usage / invalid arguments
//   3 - Keychain item not found (errSecItemNotFound)
//   4 - Keychain auth denied / interaction not allowed / locked
//   5 - other Keychain or I/O error

import Darwin
import Foundation
import Security

// No deployment-specific defaults: the caller names the Keychain item explicitly.
private let defaultService = "garak"
private let defaultAccount = ""

private func writeAll(fd: Int32, data: UnsafeRawPointer, count: Int) -> Bool {
    var written = 0
    while written < count {
        let n = Darwin.write(fd, data.advanced(by: written), count - written)
        if n <= 0 {
            if n < 0 && errno == EINTR {
                continue
            }
            return false
        }
        written += n
    }
    return true
}

private func resolveSelfExecutablePath() -> String? {
    // Primary: proc_pidpath (kernel's authoritative executing vnode path).
    var pidBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    let ret = proc_pidpath(getpid(), &pidBuf, UInt32(pidBuf.count))
    if ret > 0 {
        let raw = String(cString: pidBuf)
        var resolvedBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
        if realpath(raw, &resolvedBuf) != nil {
            return String(cString: resolvedBuf)
        }
        return raw
    }

    // Fallback: _NSGetExecutablePath + realpath.
    var size: UInt32 = 0
    _ = _NSGetExecutablePath(nil, &size)
    var execBuf = [CChar](repeating: 0, count: Int(size) + 1)
    if _NSGetExecutablePath(&execBuf, &size) == 0 {
        let raw = String(cString: execBuf)
        var resolvedBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
        if realpath(raw, &resolvedBuf) != nil {
            return String(cString: resolvedBuf)
        }
        return raw
    }
    return nil
}

private func mainRun() -> Int32 {
    var service = defaultService
    var account = defaultAccount
    var outFd: Int32 = STDOUT_FILENO
    var selftest = false
    var sleepSeconds: Double = 0.0

    let args = Array(CommandLine.arguments.dropFirst())
    var i = 0
    while i < args.count {
        let arg = args[i]
        switch arg {
        case "--selftest":
            selftest = true
            i += 1
        case "--sleep":
            guard i + 1 < args.count, let val = Double(args[i + 1]), val >= 0.0, val <= 300.0 else {
                return 2
            }
            sleepSeconds = val
            i += 2
        case "--service":
            guard i + 1 < args.count, !args[i + 1].isEmpty else {
                return 2
            }
            service = args[i + 1]
            i += 2
        case "--account":
            guard i + 1 < args.count, !args[i + 1].isEmpty else {
                return 2
            }
            account = args[i + 1]
            i += 2
        case "--fd":
            guard i + 1 < args.count, let fdVal = Int32(args[i + 1]), fdVal >= 0 else {
                return 2
            }
            outFd = fdVal
            i += 2
        default:
            return 2
        }
    }

    if sleepSeconds > 0.0 && !selftest {
        return 2
    }

    if selftest {
        // Selftest NEVER touches the macOS Keychain.
        if sleepSeconds > 0.0 {
            let whole = UInt32(sleepSeconds)
            let fracUsecs = UInt32((sleepSeconds - Double(whole)) * 1_000_000.0)
            if whole > 0 {
                sleep(whole)
            }
            if fracUsecs > 0 {
                usleep(fracUsecs)
            }
        }
        guard let selfPath = resolveSelfExecutablePath() else {
            return 5
        }
        let line = selfPath + "\n"
        let ok = line.withCString { cstr in
            writeAll(fd: outFd, data: cstr, count: strlen(cstr))
        }
        return ok ? 0 : 5
    }

    // A Keychain lookup needs an explicit account; without one this is a usage error.
    guard !account.isEmpty else {
        return 2
    }

    // Fail closed: never display an interactive Keychain GUI prompt.
    SecKeychainSetUserInteractionAllowed(false)

    let query: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: service,
        kSecAttrAccount: account,
        kSecReturnData: true,
        kSecMatchLimit: kSecMatchLimitOne,
    ]

    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status != errSecSuccess {
        switch status {
        case errSecItemNotFound:
            return 3
        case errSecInteractionNotAllowed, errSecAuthFailed, errSecUserCanceled:
            return 4
        default:
            return 5
        }
    }

    guard let cfData = item as? Data, !cfData.isEmpty else {
        return 5
    }

    // Copy into a mutable buffer so we can explicitly wipe it after writing.
    var buf = [UInt8](cfData)
    defer {
        buf.withUnsafeMutableBytes { ptr in
            if let base = ptr.baseAddress {
                _ = memset_s(base, ptr.count, 0, ptr.count)
            }
        }
    }

    let ok = buf.withUnsafeBytes { ptr -> Bool in
        guard let base = ptr.baseAddress else { return false }
        return writeAll(fd: outFd, data: base, count: ptr.count)
    }
    return ok ? 0 : 5
}

exit(mainRun())
