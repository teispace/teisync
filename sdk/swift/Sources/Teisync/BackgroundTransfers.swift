// Uploads and downloads that keep going while the app is suspended or killed (design §9, "Handed to the OS").
//
// The engine decides what is due, seals, retries and commits; a background `URLSession` only moves the bytes. The
// engine plans the requests (`TeisyncClient.planUploads`, `planDownload`), this helper runs them in the session and
// reports each one back as it finishes (`reportTransfer`), after which the engine commits the upload or puts the
// download in place.
import Foundation

/// Runs the engine's file transfers in a background `URLSession`, so they continue while the app is suspended, and
/// after the system ends it (iOS relaunches the app in the background to finish).
///
/// Make one per process, early, with the same identifier every launch:
///
/// ```swift
/// // At launch, after opening the client:
/// transfers = BackgroundTransfers(client: client)
/// try await transfers.handOffUploads()
///
/// // When the app moves to the background, or after attaching a large file:
/// try await transfers.handOffUploads()
///
/// // In the AppDelegate, so the system can wake the app to finish:
/// func application(_ application: UIApplication, handleEventsForBackgroundURLSession identifier: String,
///                  completionHandler: @escaping () -> Void) {
///     // Open the client and make `transfers` first if this launch hasn't yet.
///     _ = transfers.handleEvents(forBackgroundURLSession: identifier, completionHandler: completionHandler)
/// }
/// ```
///
/// Which task is which file is kept in each task's `taskDescription`, which the system persists with the session,
/// and in the engine's own task table, so reports after a relaunch reach the right file. Files handed off are the
/// session's for a day: the client's own worker leaves them unless a task fails, when the file goes back to the
/// engine's queue (the next hand-off sends only what the server doesn't have). A user who force-quits the app
/// cancels its background transfers (a system rule): they are reported as failed at the next launch and handed off
/// again.
public final class BackgroundTransfers: NSObject, @unchecked Sendable {
    /// The session identifier `init(client:identifier:onReport:)` uses by default.
    public static let defaultIdentifier = "com.teispace.teisync.transfers"

    /// The session's identifier.
    public let identifier: String
    private let client: TeisyncClient
    private let onReport: (@Sendable (UInt64, TransferReport) -> Void)?
    private let lock = NSLock()
    private var session: URLSession?
    /// Reports still talking to the engine.
    private var reporting = 0
    /// The system's handler for a launch to finish events, called once the events and their reports are done.
    private var finishEvents: Handler?
    private var eventsDelivered = false
    /// Downloads whose file couldn't be put at the task's path, by task identifier.
    private var moveFailures: [Int: String] = [:]
    /// Finished tasks the engine couldn't be told about yet (the client was closing, say), sent again with the next
    /// hand-off, download or launch event.
    private var unreported: [UInt64: String?] = [:]

    /// A helper on a background session named `identifier` (the same every launch). `onReport` hears each report's
    /// outcome (on any thread), so the app can refresh what it shows.
    public convenience init(
        client: TeisyncClient, identifier: String = BackgroundTransfers.defaultIdentifier,
        onReport: (@Sendable (UInt64, TransferReport) -> Void)? = nil
    ) {
        let config = URLSessionConfiguration.background(withIdentifier: identifier)
        config.sessionSendsLaunchEvents = true
        // The user is waiting for these: as soon as the network allows, not when the system finds it convenient.
        config.isDiscretionary = false
        self.init(client: client, configuration: config, onReport: onReport)
    }

    /// A helper on a session of `configuration` (tests, or a host with its own background configuration).
    public init(
        client: TeisyncClient, configuration: URLSessionConfiguration,
        onReport: (@Sendable (UInt64, TransferReport) -> Void)? = nil
    ) {
        self.client = client
        self.identifier = configuration.identifier ?? ""
        self.onReport = onReport
        super.init()
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        session = URLSession(configuration: configuration, delegate: self, delegateQueue: queue)
    }

    /// Hands up to `maxFiles` due uploads to the session; returns how many requests it started. Call it at launch,
    /// when the app moves to the background, and after attaching a large file. Needs the network to ask for URLs; a
    /// file whose URLs can't be had stays in the engine's queue.
    @discardableResult
    public func handOffUploads(maxFiles: Int = 8) async throws -> Int {
        // Nothing to run them in: leave the files in the engine's queue rather than leased to no one.
        guard locked({ session }) != nil else { return 0 }
        retryUnreported()
        let plan = try await client.planUploads(maxFiles: maxFiles)
        return start(plan)
    }

    /// Downloads a file (a `blob` field's value) to `path` in the session; it appears there once the engine has
    /// checked it (watch `onReport`, or the path). Returns true when the file was already on this device and is at
    /// `path` now.
    @discardableResult
    public func download(_ value: Value, to path: String) async throws -> Bool {
        retryUnreported()
        let plan = try await client.planDownload(value, to: path)
        start(plan)
        return plan.tasks.isEmpty
    }

    /// Call from `application(_:handleEventsForBackgroundURLSession:completionHandler:)`: true when `identifier` is
    /// this helper's session, and `completionHandler` is then called once the session's events are reported (an
    /// upload's commit included).
    public func handleEvents(
        forBackgroundURLSession identifier: String, completionHandler: @escaping () -> Void
    ) -> Bool {
        guard identifier == self.identifier else { return false }
        // The session may have delivered everything before the app delegate got here (the helper made at launch).
        let done = locked { () -> Handler? in
            finishEvents = Handler(call: completionHandler)
            return takeFinishEvents()
        }
        if let done { DispatchQueue.main.async { done.call() } }
        retryUnreported()
        return true
    }

    /// Stops using the session; its tasks go on in the system unless `cancel`.
    public func invalidate(cancel: Bool = false) {
        let s = locked { () -> URLSession? in
            defer { session = nil }
            return session
        }
        if cancel { s?.invalidateAndCancel() } else { s?.finishTasksAndInvalidate() }
    }

    private func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    /// Starts the plan's requests; returns how many. Without a session (invalidated) each is reported failed, so its
    /// file goes back to the engine's queue.
    @discardableResult
    private func start(_ plan: TransferPlan) -> Int {
        guard let session = locked({ () -> URLSession? in
            // A new round of events: an earlier "all delivered" doesn't cover it.
            if !plan.tasks.isEmpty { eventsDelivered = false }
            return session
        }) else {
            for t in plan.tasks { report(t.id, error: "the session was invalidated") }
            return 0
        }
        for t in plan.tasks {
            guard let url = URL(string: t.url) else {
                report(t.id, error: "not a URL: \(t.url)")
                continue
            }
            var req = URLRequest(url: url)
            req.httpMethod = t.method
            for h in t.headers { req.setValue(h.value, forHTTPHeaderField: h.name) }
            // The app's transfer policy: no metered network means no cellular and no Low Data Mode.
            req.allowsExpensiveNetworkAccess = plan.onMetered
            req.allowsConstrainedNetworkAccess = plan.onMetered
            let task: URLSessionTask
            if t.upload {
                task = session.uploadTask(with: req, fromFile: URL(fileURLWithPath: t.path))
                task.countOfBytesClientExpectsToSend = Int64(clamping: t.size)
            } else {
                task = session.downloadTask(with: req)
                if t.size > 0 { task.countOfBytesClientExpectsToReceive = Int64(clamping: t.size) }
            }
            task.taskDescription = Self.describe(t)
            task.resume()
        }
        return plan.tasks.count
    }

    /// What a task carries across launches: `<id> <u|d> <path>`.
    static func describe(_ t: TransferTask) -> String {
        "\(t.id) \(t.upload ? "u" : "d") \(t.path)"
    }

    /// A task's id, whether it uploads, and its path, from its description.
    static func parse(_ description: String?) -> (id: UInt64, upload: Bool, path: String)? {
        guard let description else { return nil }
        let parts = description.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3, let id = UInt64(parts[0]), parts[1] == "u" || parts[1] == "d" else { return nil }
        return (id, parts[1] == "u", String(parts[2]))
    }

    /// Why a finished task failed: its error, a status outside 2xx, or a download that couldn't be put in place;
    /// nil when it succeeded.
    static func failure(status: Int?, error: Error?, moveFailure: String?) -> String? {
        if let error {
            let e = error as NSError
            return "\(e.localizedDescription) (\(e.domain) \(e.code))"
        }
        if let moveFailure { return moveFailure }
        guard let status else { return "no HTTP answer" }
        return (200..<300).contains(status) ? nil : "HTTP \(status)"
    }

    private func report(_ id: UInt64, error failure: String?) {
        locked { reporting += 1 }
        Task {
            do {
                let r = try await client.reportTransfer(task: id, error: failure)
                onReport?(id, r)
            } catch {
                // Kept for the next try; past that, the engine's day-long lease gives the file back.
                locked { unreported[id] = .some(failure) }
            }
            let done = locked { () -> Handler? in
                reporting -= 1
                return takeFinishEvents()
            }
            if let done { DispatchQueue.main.async { done.call() } }
        }
    }

    /// Sends the reports that couldn't reach the engine before.
    private func retryUnreported() {
        let pending = locked { () -> [UInt64: String?] in
            defer { unreported = [:] }
            return unreported
        }
        for (id, error) in pending { report(id, error: error) }
    }

    /// The system's handler, once its events are delivered and reported (call it holding the lock).
    private func takeFinishEvents() -> Handler? {
        guard eventsDelivered, reporting == 0, let f = finishEvents else { return nil }
        finishEvents = nil
        eventsDelivered = false
        return f
    }
}

/// The system's completion handler, called once on the main queue.
private struct Handler: @unchecked Sendable {
    let call: () -> Void
}

extension BackgroundTransfers: URLSessionDownloadDelegate {
    public func urlSession(
        _ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL
    ) {
        // The system deletes `location` when this returns: move it now. A refusal's body is not the file.
        guard let task = Self.parse(downloadTask.taskDescription), !task.upload else { return }
        if let http = downloadTask.response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) { return }
        let dest = URL(fileURLWithPath: task.path)
        do {
            let fm = FileManager.default
            try fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
            if fm.fileExists(atPath: task.path) { try fm.removeItem(at: dest) }
            try fm.moveItem(at: location, to: dest)
        } catch {
            locked { moveFailures[downloadTask.taskIdentifier] = "couldn't keep the download: \(error)" }
        }
    }

    public func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        guard let planned = Self.parse(task.taskDescription) else { return }
        let moved = locked { () -> String? in
            // More events: "all delivered" waits for the session to say so again.
            eventsDelivered = false
            return moveFailures.removeValue(forKey: task.taskIdentifier)
        }
        let status = (task.response as? HTTPURLResponse)?.statusCode
        report(planned.id, error: Self.failure(status: status, error: error, moveFailure: moved))
    }

    public func urlSessionDidFinishEvents(forBackgroundURLSession session: URLSession) {
        let done = locked { () -> Handler? in
            eventsDelivered = true
            return takeFinishEvents()
        }
        if let done { DispatchQueue.main.async { done.call() } }
    }
}
