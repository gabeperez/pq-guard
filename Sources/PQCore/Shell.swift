import Foundation

public struct ShellResult: Sendable {
    public let status: Int32
    public let stdout: String
    public let stderr: String
    public let timedOut: Bool
    public var ok: Bool { status == 0 && !timedOut }
    public var combined: String { stdout + stderr }
}

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    func set() { lock.lock(); value = true; lock.unlock() }
    var isSet: Bool { lock.lock(); defer { lock.unlock() }; return value }
}

/// Output collected in chunks under a lock, so a reader thread still blocked on a pipe that a
/// background grandchild holds open never races with the caller, and what arrived is kept.
private final class DataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var buffer = Data()
    func append(_ chunk: Data) { lock.lock(); buffer.append(chunk); lock.unlock() }
    var data: Data { lock.lock(); defer { lock.unlock() }; return buffer }

    /// read(2) returns as soon as any bytes arrive (FileHandle.read(upToCount:) waits for the full count).
    func drain(_ handle: FileHandle) {
        let fd = handle.fileDescriptor
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = read(fd, &buf, buf.count)
            if n > 0 { append(Data(buf[0..<n])); continue }
            if n < 0 && errno == EINTR { continue }
            return
        }
    }
}

public enum Shell {
    /// A GUI app starts with almost no PATH, so give child processes a predictable one.
    public static let basePath = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

    public static func baseEnvironment(keepAgent: Bool = false) -> [String: String] {
        let inherited = ProcessInfo.processInfo.environment
        var env: [String: String] = ["PATH": basePath, "LANG": "en_US.UTF-8", "TERM": "dumb"]
        var keys = ["HOME", "USER", "LOGNAME", "TMPDIR"]
        if keepAgent { keys.append("SSH_AUTH_SOCK") }
        for key in keys { if let v = inherited[key] { env[key] = v } }
        // Always the account's home: the rules read, back up and undo files there, so a different
        // $HOME must never make a child process (git, zsh) edit another file.
        env["HOME"] = FileManager.default.homeDirectoryForCurrentUser.path
        if env["USER"] == nil { env["USER"] = NSUserName() }
        return env
    }

    @discardableResult
    public static func run(
        _ executable: String,
        _ arguments: [String],
        environment: [String: String]? = nil,
        timeout: TimeInterval = 30
    ) -> ShellResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = environment ?? baseEnvironment()
        // A fixed folder, so git's includeIf "gitdir:" rules don't change results with where qguard runs.
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        process.standardInput = FileHandle.nullDevice
        let out = Pipe(), err = Pipe()
        process.standardOutput = out
        process.standardError = err

        // terminationHandler + semaphore instead of waitUntilExit(): waitUntilExit spins a run loop,
        // which misbehaves on Swift concurrency threads (onboarding runs checks in detached tasks).
        let started = Date()
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        do { try process.run() } catch {
            return ShellResult(status: -1, stdout: "", stderr: "Could not run \(executable): \(error.localizedDescription)", timedOut: false)
        }

        let outBox = DataBox(), errBox = DataBox()
        let group = DispatchGroup()
        group.enter()
        // Dedicated threads, not DispatchQueue.global(): when many checks run at once on a Mac with
        // few cores, GCD's pool can be starved and the reads never start, which returned empty output.
        Thread.detachNewThread { outBox.drain(out.fileHandleForReading); group.leave() }
        group.enter()
        Thread.detachNewThread { errBox.drain(err.fileHandleForReading); group.leave() }

        let timedOut = Flag()
        let killer = DispatchWorkItem {
            guard process.isRunning else { return }
            timedOut.set()
            process.terminate()
            let pid = process.processIdentifier
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) {
                if process.isRunning { kill(pid, SIGKILL) }
            }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)
        exited.wait()
        killer.cancel()
        // A grandchild can keep the pipes open after the child exits; don't wait on it forever.
        _ = group.wait(timeout: .now() + 3)

        if ProcessInfo.processInfo.environment["QGUARD_TRACE"] != nil || ProcessInfo.processInfo.environment["PQGUARD_TRACE"] != nil {
            let line = String(format: "SHELL %.2fs status=%d timedOut=%@ %@ %@\n", Date().timeIntervalSince(started),
                              process.terminationStatus, timedOut.isSet ? "yes" : "no", executable, arguments.joined(separator: " "))
            FileHandle.standardError.write(Data(Redact.home(line).utf8))
        }
        return ShellResult(
            status: process.terminationStatus,
            stdout: String(decoding: outBox.data, as: UTF8.self),
            stderr: String(decoding: errBox.data, as: UTF8.self),
            timedOut: timedOut.isSet
        )
    }
}

extension String {
    /// Splits on LF, CRLF or CR. ssh's debug output uses CRLF, and Swift treats "\r\n" as a
    /// single Character, so `split(separator: "\n")` would leave it as one line.
    public var lineList: [Substring] {
        replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
            .split(separator: "\n")
    }
}
