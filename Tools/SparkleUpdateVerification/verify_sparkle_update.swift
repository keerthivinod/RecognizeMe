// SPDX-License-Identifier: GPL-3.0-only
//
//  verify_sparkle_update.swift
//  RecognizeMe — Sparkle 2 Integration & Security Policy Verification Harness
//
//  Verifies:
//    T1. Built `RecognizeMe.app` Info.plist Sparkle keys, embedded `Sparkle.framework` binaries,
//        and bundled `Sparkle-LICENSE.txt`.
//    T2. `SparkleUpdatePolicy` error classification, signed-feed/HTTPS fail-closed validation,
//        lock-screen check deferral, and package relaunch delegation.
//    T3. `SparkleUpdateAuditLog` structured JSONL persistence & schema round-trip (zero secrets).
//    T4. `RecognizeMeIPC.Command.checkForUpdates` envelope serialization + Settings UI wiring.
//    T5. `SparkleUpdateController` live delegate callbacks: lock-screen deferral, signature/validation
//        failure auditing & agent-event mirroring, benign `SUNoUpdateError` handling.
//

import CryptoKit
import Foundation
import Sparkle
import Synchronization

private nonisolated enum VerificationFailure: Error, CustomStringConvertible {
    case assertion(String)

    var description: String {
        switch self {
        case .assertion(let msg): return msg
        }
    }
}

private nonisolated func check(_ condition: @autoclosure () -> Bool, _ message: String) throws {
    if !condition() {
        throw VerificationFailure.assertion(message)
    }
}

// MARK: - T1: Bundle Info.plist & Embedded Sparkle Framework

private nonisolated func testT1BundleConfiguration(appURL: URL, repoRoot: URL) throws {
    let infoPlistURL = appURL.appendingPathComponent("Contents/Info.plist")
    let data = try Data(contentsOf: infoPlistURL)
    let rawPlist = try PropertyListSerialization.propertyList(from: data, format: nil)
    guard let plist = rawPlist as? [String: Any] else {
        throw VerificationFailure.assertion("Could not parse RecognizeMe.app/Contents/Info.plist")
    }

    let feedURL = plist["SUFeedURL"] as? String ?? ""
    try check(
        feedURL == "https://github.com/RyouDYFZ/RecognizeMe/releases/latest/download/appcast.xml",
        "Unexpected SUFeedURL: \(feedURL)"
    )

    let pubKeyBase64 = plist["SUPublicEDKey"] as? String ?? ""
    guard let pubKeyData = Data(base64Encoded: pubKeyBase64), pubKeyData.count == 32 else {
        throw VerificationFailure.assertion("SUPublicEDKey must be a valid 32-byte Base64 Ed25519 public key (got '\(pubKeyBase64)')")
    }
    _ = try Curve25519.Signing.PublicKey(rawRepresentation: pubKeyData)

    try check((plist["SUEnableAutomaticChecks"] as? Bool) == true, "SUEnableAutomaticChecks must be true")
    try check((plist["SUScheduledCheckInterval"] as? Int) == 86400, "SUScheduledCheckInterval must be 86400")
    try check((plist["SUAutomaticallyUpdate"] as? Bool) == false, "SUAutomaticallyUpdate must be false (updates require user consent)")
    try check((plist["SUAllowsAutomaticUpdates"] as? Bool) == false, "SUAllowsAutomaticUpdates must be false (updates require user consent)")
    try check((plist["SUEnableSystemProfiling"] as? Bool) == false, "SUEnableSystemProfiling must be false")
    try check((plist["SUEnableJavaScript"] as? Bool) == false, "SUEnableJavaScript must be false")
    try check((plist["SUVerifyUpdateBeforeExtraction"] as? Bool) == true, "SUVerifyUpdateBeforeExtraction must be true")
    try check((plist["SURequireSignedFeed"] as? Bool) == true, "SURequireSignedFeed must be true")

    let fm = FileManager.default
    let sparkleVer = appURL.appendingPathComponent("Contents/Frameworks/Sparkle.framework/Versions/B")
    try check(fm.isExecutableFile(atPath: sparkleVer.appendingPathComponent("Sparkle").path), "Sparkle binary missing")
    try check(fm.isExecutableFile(atPath: sparkleVer.appendingPathComponent("Autoupdate").path), "Sparkle Autoupdate missing")
    try check(fm.fileExists(atPath: sparkleVer.appendingPathComponent("Updater.app").path), "Sparkle Updater.app missing")
    try check(
        fm.fileExists(atPath: appURL.appendingPathComponent("Contents/Resources/Licenses/Sparkle-LICENSE.txt").path),
        "Bundled Sparkle-LICENSE.txt missing"
    )

    // Confirm repo Settings view uses `pane.footer.checkForUpdatesButton` and NOT `pane.footer.openSetupButton`.
    let prefViewText = try String(
        contentsOf: repoRoot.appendingPathComponent("RecognizeMeSettings/RecognizeMePrefPaneView.swift"),
        encoding: .utf8
    )
    try check(prefViewText.contains("pane.footer.checkForUpdatesButton"), "Settings footer missing checkForUpdatesButton")
    try check(!prefViewText.contains("pane.footer.openSetupButton"), "Settings footer still references openSetupButton")

    print("[PASS] T1: Info.plist Sparkle keys, 32-byte Ed25519 SUPublicEDKey, embedded Sparkle.framework, license, and Settings button wiring verified.")
}

// MARK: - T2: SparkleUpdatePolicy Fail-Closed Rules

private nonisolated func testT2PolicyRules() throws {
    let sigErr = NSError(domain: SUSparkleErrorDomain, code: Int(SUError.signatureError.rawValue))
    let valErr = NSError(domain: SUSparkleErrorDomain, code: Int(SUError.validationError.rawValue))
    let insErr = NSError(domain: SUSparkleErrorDomain, code: Int(SUError.insufficientSigningError.rawValue))
    let downErr = NSError(domain: SUSparkleErrorDomain, code: Int(SUError.downgradeError.rawValue))
    let wrappedErr = NSError(
        domain: SUSparkleErrorDomain,
        code: Int(SUError.installationError.rawValue),
        userInfo: [NSUnderlyingErrorKey: sigErr]
    )
    let multiWrappedErr = NSError(
        domain: SUSparkleErrorDomain,
        code: Int(SUError.installationError.rawValue),
        userInfo: [NSMultipleUnderlyingErrorsKey: [NSError(domain: NSURLErrorDomain, code: -1001), insErr]]
    )
    let noUpdateErr = NSError(domain: SUSparkleErrorDomain, code: Int(SUError.noUpdateError.rawValue))
    let canceledErr = NSError(domain: SUSparkleErrorDomain, code: Int(SUError.installationCanceledError.rawValue))
    let authLaterErr = NSError(domain: SUSparkleErrorDomain, code: Int(SUError.installationAuthorizeLaterError.rawValue))
    let lockDeferredErr = NSError(
        domain: SparkleUpdatePolicy.policyErrorDomain,
        code: SparkleUpdatePolicy.deferredWhileLockedErrorCode
    )

    try check(SparkleUpdatePolicy.isVerificationOrSignatureError(sigErr), "signatureError must be classified as verification error")
    try check(SparkleUpdatePolicy.isVerificationOrSignatureError(valErr), "validationError must be classified as verification error")
    try check(SparkleUpdatePolicy.isVerificationOrSignatureError(insErr), "insufficientSigningError must be classified as verification error")
    try check(SparkleUpdatePolicy.isVerificationOrSignatureError(downErr), "downgradeError must be classified as verification error")
    try check(SparkleUpdatePolicy.isVerificationOrSignatureError(wrappedErr), "wrapped signatureError must be classified as verification error")
    try check(SparkleUpdatePolicy.isVerificationOrSignatureError(multiWrappedErr), "multi-underlying signing error must be classified as verification error")
    try check(!SparkleUpdatePolicy.isVerificationOrSignatureError(noUpdateErr), "noUpdateError must not be a verification error")
    try check(!SparkleUpdatePolicy.isVerificationOrSignatureError(canceledErr), "installationCanceledError must not be a verification error")

    try check(SparkleUpdatePolicy.auditOutcome(forAbortError: noUpdateErr) == "info", "noUpdateError outcome must be info")
    try check(SparkleUpdatePolicy.auditOutcome(forAbortError: canceledErr) == "canceled", "canceledError outcome must be canceled")
    try check(SparkleUpdatePolicy.auditOutcome(forAbortError: authLaterErr) == "deferred", "authorizeLater outcome must be deferred")
    try check(SparkleUpdatePolicy.auditOutcome(forAbortError: lockDeferredErr) == "deferred", "lockDeferred outcome must be deferred")
    try check(SparkleUpdatePolicy.auditOutcome(forAbortError: sigErr) == "failed", "signatureError outcome must be failed")

    let httpsURL = URL(string: "https://github.com/RyouDYFZ/RecognizeMe/releases/download/v1.0.2/RecognizeMe-1.0.2.pkg")!
    let httpRemoteURL = URL(string: "http://example.com/RecognizeMe-1.0.2.pkg")!
    let httpLoopbackURL = URL(string: "http://127.0.0.1:18080/RecognizeMe-1.0.2.pkg")!

    if case .failure(let e) = SparkleUpdatePolicy.validateCandidateUpdate(fileURL: httpsURL, signingStatus: .succeeded) {
        throw VerificationFailure.assertion("Valid HTTPS + signed feed unexpectedly rejected: \(e)")
    }
    if case .success = SparkleUpdatePolicy.validateCandidateUpdate(fileURL: httpsURL, signingStatus: .failed) {
        throw VerificationFailure.assertion("Failed feed signing must be rejected")
    }
    if case .success = SparkleUpdatePolicy.validateCandidateUpdate(fileURL: httpsURL, signingStatus: .skipped, allowLocalHTTPForDebug: false) {
        throw VerificationFailure.assertion("Skipped feed signing must be rejected in release mode")
    }
    if case .success = SparkleUpdatePolicy.validateCandidateUpdate(fileURL: httpRemoteURL, signingStatus: .succeeded, allowLocalHTTPForDebug: false) {
        throw VerificationFailure.assertion("HTTP URL must be rejected in release mode")
    }
    if case .success = SparkleUpdatePolicy.validateCandidateUpdate(fileURL: httpLoopbackURL, signingStatus: .succeeded, allowLocalHTTPForDebug: false) {
        throw VerificationFailure.assertion("Loopback HTTP URL must be rejected when allowLocalHTTPForDebug is false")
    }
    if case .failure = SparkleUpdatePolicy.validateCandidateUpdate(fileURL: httpLoopbackURL, signingStatus: .succeeded, allowLocalHTTPForDebug: true) {
        throw VerificationFailure.assertion("Loopback HTTP URL must be allowed when allowLocalHTTPForDebug is true")
    }
    if case .success = SparkleUpdatePolicy.validateCandidateUpdate(fileURL: httpRemoteURL, signingStatus: .succeeded, allowLocalHTTPForDebug: true) {
        throw VerificationFailure.assertion("Non-loopback HTTP URL must still be rejected in debug mode")
    }

    try check(SparkleUpdatePolicy.shouldDeferUpdateCheck(.updatesInBackground, isScreenLocked: true), "Background check must defer while locked")
    try check(!SparkleUpdatePolicy.shouldDeferUpdateCheck(.updatesInBackground, isScreenLocked: false), "Background check must run while unlocked")
    try check(!SparkleUpdatePolicy.shouldSparkleRelaunch(installationType: "package"), "Guided PKG update must delegate relaunch to postinstall")
    try check(SparkleUpdatePolicy.shouldSparkleRelaunch(installationType: "application"), "App bundle update must allow Sparkle relaunch")

    print("[PASS] T2: SparkleUpdatePolicy fail-closed verification, HTTPS enforcement, lock-screen deferral, and PKG relaunch rules verified.")
}

// MARK: - T3: Audit Log Persistence & Schema Integrity

private nonisolated func testT3AuditLogRoundTrip(tempDir: URL) throws {
    let auditURL = tempDir.appendingPathComponent("update-audit-t3.jsonl")
    let log = SparkleUpdateAuditLog(fileURL: auditURL, synchronous: true)

    let r1 = SparkleUpdateAuditRecord(
        currentVersion: "1.0.1 (202612022100)",
        event: "update_aborted",
        outcome: "failed",
        targetVersion: "202612022200",
        targetShortVersion: "1.0.2",
        installationType: "package",
        errorDomain: SUSparkleErrorDomain,
        errorCode: Int(SUError.signatureError.rawValue),
        isSignatureOrValidationError: true,
        detail: "preservedVersion=1.0.1 (202612022100) sigOrValidation=true"
    )
    log.append(r1)

    let rawText = try String(contentsOf: auditURL, encoding: .utf8)
    let lines = rawText.split(separator: "\n").map(String.init)
    try check(lines.count == 1, "Expected 1 JSONL audit line, got \(lines.count)")
    let decoded = try JSONDecoder().decode(SparkleUpdateAuditRecord.self, from: Data(lines[0].utf8))
    try check(decoded.event == "update_aborted", "Event mismatch")
    try check(decoded.outcome == "failed", "Outcome mismatch")
    try check(decoded.isSignatureOrValidationError == true, "isSignatureOrValidationError must round-trip true")
    try check(decoded.currentVersion == "1.0.1 (202612022100)", "currentVersion must be preserved")

    print("[PASS] T3: SparkleUpdateAuditLog JSONL write & Codable round-trip verified.")
}

// MARK: - T4: IPC Command Round-Trip

private nonisolated func testT4IPCCommand() throws {
    try check(RecognizeMeIPC.Command(rawValue: "checkForUpdates") == .checkForUpdates, "checkForUpdates IPC command rawValue mismatch")
    let env = RecognizeMeIPCEnvelope(command: RecognizeMeIPC.Command.checkForUpdates.rawValue, extra: [:])
    let encoded = try JSONEncoder().encode(env)
    let decoded = try JSONDecoder().decode(RecognizeMeIPCEnvelope.self, from: encoded)
    try check(decoded.command == "checkForUpdates", "IPC envelope round-trip mismatch")
    print("[PASS] T4: RecognizeMeIPC.Command.checkForUpdates envelope round-trip verified.")
}

// MARK: - T5: SparkleUpdateController Delegate Behavior & Audit Emission

@MainActor
private func testT5ControllerDelegateAuditing(tempDir: URL) throws {
    let auditURL = tempDir.appendingPathComponent("update-audit-t5.jsonl")
    let isLocked = Mutex(true)
    var mirroredEvents: [(String, String)] = []

    let controller = SparkleUpdateController(
        auditLogURL: auditURL,
        currentVersion: "1.0.1 (202612022100)",
        isScreenLockedProvider: { isLocked.withLock { $0 } },
        onAuditEvent: { ev, detail in
            mirroredEvents.append((ev, detail))
        }
    )

    // Create a non-started SPUUpdater solely as the delegate parameter handle.
    let dummyDriver = SPUStandardUserDriver(hostBundle: Bundle.main, delegate: nil)
    let dummyUpdater = SPUUpdater(
        hostBundle: Bundle.main,
        applicationBundle: Bundle.main,
        userDriver: dummyDriver,
        delegate: controller
    )

    // 1. Screen locked -> mayPerform must throw deferral error and record `check_deferred_screen_locked`.
    var threwDeferred = false
    do {
        try controller.updater(dummyUpdater, mayPerform: .updatesInBackground)
    } catch let err as NSError {
        threwDeferred = (err.domain == SparkleUpdatePolicy.policyErrorDomain
            && err.code == SparkleUpdatePolicy.deferredWhileLockedErrorCode)
    }
    try check(threwDeferred, "Controller must defer background update check while screen is locked")

    // 2. Screen unlocked -> mayPerform must succeed.
    isLocked.withLock { $0 = false }
    try controller.updater(dummyUpdater, mayPerform: .updatesInBackground)

    // 3. Signature failure -> didAbortWithError must write failed audit record AND mirror to agent events.
    let sigErr = NSError(
        domain: SUSparkleErrorDomain,
        code: Int(SUError.signatureError.rawValue),
        userInfo: [NSLocalizedDescriptionKey: "EdDSA signature mismatch (simulated)"]
    )
    controller.updater(dummyUpdater, didAbortWithError: sigErr)

    // 4. Benign SUNoUpdateError -> must write `info` audit record and NOT mirror as failure.
    let noUpdateErr = NSError(
        domain: SUSparkleErrorDomain,
        code: Int(SUError.noUpdateError.rawValue),
        userInfo: [NSLocalizedDescriptionKey: "You're up to date!"]
    )
    controller.updater(dummyUpdater, didAbortWithError: noUpdateErr)

    controller.stop()

    let lines = try String(contentsOf: auditURL, encoding: .utf8)
        .split(separator: "\n")
        .map { try JSONDecoder().decode(SparkleUpdateAuditRecord.self, from: Data($0.utf8)) }

    try check(lines.count == 3, "Expected 3 audit lines (deferred + sigAbort + noUpdate), got \(lines.count)")
    try check(lines[0].event == "check_deferred_screen_locked" && lines[0].outcome == "deferred", "Line 0 must be deferred")
    try check(
        lines[1].event == "update_aborted"
            && lines[1].outcome == "failed"
            && lines[1].isSignatureOrValidationError == true,
        "Line 1 must be failed signature error"
    )
    try check(lines[2].event == "update_aborted" && lines[2].outcome == "info", "Line 2 must be benign info")
    try check(mirroredEvents.count == 1 && mirroredEvents[0].0 == "sparkle_update_aborted", "Only real failure should mirror to agent-events.jsonl")

    print("[PASS] T5: SparkleUpdateController delegate lock-screen guard, signature-failure audit, and agent-event mirroring verified.")
}

// MARK: - Entry Point

@main
struct VerifySparkleUpdateMain {
    static func main() {
        let args = CommandLine.arguments
        guard args.count >= 3 else {
            fputs("Usage: verify_sparkle_update <RecognizeMe.app> <repo_root>\n", stderr)
            exit(2)
        }
        let appURL = URL(fileURLWithPath: args[1], isDirectory: true)
        let repoRoot = URL(fileURLWithPath: args[2], isDirectory: true)
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("recognizeme-sparkle-verify-\(UUID().uuidString)", isDirectory: true)

        do {
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }

            try testT1BundleConfiguration(appURL: appURL, repoRoot: repoRoot)
            try testT2PolicyRules()
            try testT3AuditLogRoundTrip(tempDir: tempDir)
            try testT4IPCCommand()
            try testT5ControllerDelegateAuditing(tempDir: tempDir)

            print("\nALL SPARKLE UPDATE VERIFICATION CHECKS PASSED (T1-T5).")
        } catch {
            fputs("FAIL: \(error)\n", stderr)
            exit(1)
        }
    }
}
