// SPDX-License-Identifier: GPL-3.0-only
//
//  SparkleUpdateController.swift
//  RecognizeMe
//
//  Manages automatic and user-initiated app updates via Sparkle 2 (`SPUStandardUpdaterController`):
//    - Background check on agent startup + scheduled every 24 hours (`SUScheduledCheckInterval = 86400`).
//    - Updates are never installed silently (`SUAutomaticallyUpdate = NO`, `SUAllowsAutomaticUpdates = NO`):
//      Sparkle shows its standard prompt and installs only after user consent, with strict EdDSA signature
//      verification (`SUPublicEDKey`, `SURequireSignedFeed = YES`, `SUVerifyUpdateBeforeExtraction = YES`)
//      and Apple code-signing identity consistency enforcement before install.
//    - Uses Sparkle's standard update UI (zero custom update UI) while coordinating `LSUIElement`
//      foreground activation and deferring checks/prompts whenever the Mac is on the lock screen.
//    - Records strictly non-secret structured audit events to `update-audit.jsonl` (and mirrors
//      verification/update failures into `agent-events.jsonl`), preserving the existing version on
//      any download, signature, or installation failure.
//

import AppKit
import Foundation
import os
import Sparkle

// MARK: - Non-Secret Update Audit Record & JSONL Log

nonisolated struct SparkleUpdateAuditRecord: Codable, Equatable, Sendable {
    let timestampISO8601: String
    let epochSeconds: TimeInterval
    let pid: Int32
    let currentVersion: String
    let event: String
    let outcome: String
    let targetVersion: String?
    let targetShortVersion: String?
    let installationType: String?
    let errorDomain: String?
    let errorCode: Int?
    let isSignatureOrValidationError: Bool?
    let detail: String

    init(
        currentVersion: String,
        event: String,
        outcome: String,
        targetVersion: String? = nil,
        targetShortVersion: String? = nil,
        installationType: String? = nil,
        errorDomain: String? = nil,
        errorCode: Int? = nil,
        isSignatureOrValidationError: Bool? = nil,
        detail: String
    ) {
        let now = Date()
        self.timestampISO8601 = RecognizeMeDateFormatting.iso8601String(from: now)
        self.epochSeconds = now.timeIntervalSince1970
        self.pid = getpid()
        self.currentVersion = currentVersion
        self.event = event
        self.outcome = outcome
        self.targetVersion = targetVersion
        self.targetShortVersion = targetShortVersion
        self.installationType = installationType
        self.errorDomain = errorDomain
        self.errorCode = errorCode
        self.isSignatureOrValidationError = isSignatureOrValidationError
        self.detail = detail
    }
}

nonisolated struct SparkleUpdateAuditLog: Sendable {
    let fileURL: URL
    /// Production defaults to asynchronous background writes (`false`) so `@MainActor` Sparkle
    /// callbacks never block on disk I/O; verification suites pass `true` for immediate read-back.
    let synchronous: Bool

    init(
        fileURL: URL = RecognizeMeSharedPaths.updateAuditLogFileURL,
        synchronous: Bool = false
    ) {
        self.fileURL = fileURL
        self.synchronous = synchronous
    }

    func append(_ record: SparkleUpdateAuditRecord) {
        if synchronous {
            RecognizeMeJSONLLogger.appendSync(record, to: fileURL, sortedKeys: true)
        } else {
            RecognizeMeJSONLLogger.appendAsync(record, to: fileURL, sortedKeys: true)
        }
    }

    func flush() {
        if !synchronous {
            RecognizeMeJSONLLogger.flush()
        }
    }
}

// MARK: - Pure Policy Helpers (Unit-Testable Without UI)

nonisolated enum SparkleUpdatePolicy {
    static let policyErrorDomain = "ryo.RecognizeMe.updater"
    static let deferredWhileLockedErrorCode = 100
    static let rejectedFeedSigningErrorCode = 101
    static let rejectedInsecureURLErrorCode = 102

    /// Returns `true` when `error` (or any nested underlying error) indicates an EdDSA,
    /// signed-feed, code-signing, downgrade, or archive validation failure.
    static func isVerificationOrSignatureError(_ error: NSError) -> Bool {
        if error.domain == policyErrorDomain,
           error.code == rejectedFeedSigningErrorCode || error.code == rejectedInsecureURLErrorCode {
            return true
        }
        if error.domain == SUSparkleErrorDomain {
            let code = OSStatus(error.code)
            let verificationCodes: Set<OSStatus> = [
                SUError.noPublicDSAFoundError.rawValue,
                SUError.insufficientSigningError.rawValue,
                SUError.insecureFeedURLError.rawValue,
                SUError.invalidFeedURLError.rawValue,
                SUError.signatureError.rawValue,
                SUError.validationError.rawValue,
                SUError.downgradeError.rawValue,
                SUError.notValidUpdateError.rawValue,
            ]
            if verificationCodes.contains(code) {
                return true
            }
        }
        if let underlying = error.userInfo[NSUnderlyingErrorKey] as? NSError,
           isVerificationOrSignatureError(underlying) {
            return true
        }
        if let multiple = error.userInfo[NSMultipleUnderlyingErrorsKey] as? [NSError],
           multiple.contains(where: { isVerificationOrSignatureError($0) }) {
            return true
        }
        return false
    }

    /// Classifies an abort error into an audit outcome (`"info"`, `"canceled"`, `"deferred"`, or `"failed"`).
    static func auditOutcome(forAbortError error: NSError) -> String {
        if error.domain == policyErrorDomain && error.code == deferredWhileLockedErrorCode {
            return "deferred"
        }
        if error.domain == SUSparkleErrorDomain {
            let code = OSStatus(error.code)
            if code == SUError.noUpdateError.rawValue {
                return "info"
            }
            if code == SUError.installationCanceledError.rawValue {
                return "canceled"
            }
            if code == SUError.installationAuthorizeLaterError.rawValue {
                return "deferred"
            }
        }
        return "failed"
    }

    /// Validates that a candidate update item passed feed signing and uses an allowed transport scheme.
    static func validateCandidateUpdate(
        fileURL: URL?,
        signingStatus: SPUAppcastSigningValidationStatus,
        allowLocalHTTPForDebug: Bool = false
    ) -> Result<Void, NSError> {
        let signingRejected = allowLocalHTTPForDebug
            ? (signingStatus == .failed)
            : (signingStatus != .succeeded)
        if signingRejected {
            return .failure(NSError(
                domain: policyErrorDomain,
                code: rejectedFeedSigningErrorCode,
                userInfo: [
                    NSLocalizedDescriptionKey: "Refusing update because appcast EdDSA signature validation did not succeed (status=\(signingStatus.rawValue)).",
                ]
            ))
        }

        if let fileURL {
            let scheme = fileURL.scheme?.lowercased() ?? ""
            let isHTTPS = (scheme == "https")
            let isAllowedLocalDebugHTTP = allowLocalHTTPForDebug
                && scheme == "http"
                && (fileURL.host == "127.0.0.1" || fileURL.host == "localhost")
            if !isHTTPS && !isAllowedLocalDebugHTTP {
                return .failure(NSError(
                    domain: policyErrorDomain,
                    code: rejectedInsecureURLErrorCode,
                    userInfo: [
                        NSLocalizedDescriptionKey: "Refusing update enclosure over non-HTTPS URL scheme '\(scheme)'.",
                    ]
                ))
            }
        }

        return .success(())
    }

    /// Defers update checks while the macOS lock screen is active so Sparkle never interrupts
    /// lock-screen unlock flow or flashes dialogs behind `loginwindow`.
    static func shouldDeferUpdateCheck(_ updateCheck: SPUUpdateCheck, isScreenLocked: Bool) -> Bool {
        _ = updateCheck
        return isScreenLocked
    }

    /// Guided `.pkg` updates invoke `Packaging/scripts/postinstall`, which already relaunches
    /// `/Applications/RecognizeMe.app --background` in the active console session (and restores
    /// System Settings only when it was already open). Returning `false` for package updates
    /// prevents Sparkle from double-launching without `--background` and popping unwanted UI.
    static func shouldSparkleRelaunch(installationType: String?) -> Bool {
        installationType != "package"
    }

    static func updateCheckLabel(_ updateCheck: SPUUpdateCheck) -> String {
        switch updateCheck {
        case .updates:
            return "user_initiated"
        case .updatesInBackground:
            return "background"
        case .updateInformation:
            return "information_probe"
        @unknown default:
            return "unknown_\(updateCheck.rawValue)"
        }
    }

    static func userChoiceLabel(_ choice: SPUUserUpdateChoice) -> String {
        switch choice {
        case .install:
            return "install"
        case .dismiss:
            return "dismiss"
        case .skip:
            return "skip"
        @unknown default:
            return "unknown_\(choice.rawValue)"
        }
    }

    static func userStageLabel(_ stage: SPUUserUpdateStage) -> String {
        switch stage {
        case .notDownloaded:
            return "not_downloaded"
        case .downloaded:
            return "downloaded"
        case .installing:
            return "installing"
        @unknown default:
            return "unknown_\(stage.rawValue)"
        }
    }

    static func signingStatusLabel(_ status: SPUAppcastSigningValidationStatus) -> String {
        switch status {
        case .skipped:
            return "skipped"
        case .succeeded:
            return "succeeded"
        case .failed:
            return "failed"
        @unknown default:
            return "unknown_\(status.rawValue)"
        }
    }
}

// MARK: - Sparkle 2 Updater Controller (MainActor, Standard Sparkle UI)

@MainActor
final class SparkleUpdateController: NSObject, SPUUpdaterDelegate, @preconcurrency SPUStandardUserDriverDelegate {
    private static let logger = Logger(subsystem: "ryo.RecognizeMe", category: "SparkleUpdates")

    private var updaterController: SPUStandardUpdaterController?
    private let auditLog: SparkleUpdateAuditLog
    private let currentVersion: String
    private let isScreenLockedProvider: @MainActor () -> Bool
    private let onAuditEvent: (@MainActor (String, String) -> Void)?

    private var isStarted: Bool = false
    private var activeUpdateInstallationType: String?
    private var pendingDeferredCheckOnUnlock: Bool = false
    private var pendingDeferredReminderOnUnlock: Bool = false

    init(
        auditLogURL: URL = RecognizeMeSharedPaths.updateAuditLogFileURL,
        currentVersion: String = RecognizeMeSettingsStore.currentBundleVersionString(),
        isScreenLockedProvider: @escaping @MainActor () -> Bool = { LockScreenSessionMonitor.queryCGSessionIsLocked() },
        onAuditEvent: (@MainActor (String, String) -> Void)? = nil
    ) {
        self.auditLog = SparkleUpdateAuditLog(fileURL: auditLogURL)
        self.currentVersion = currentVersion
        self.isScreenLockedProvider = isScreenLockedProvider
        self.onAuditEvent = onAuditEvent
        super.init()

        self.updaterController = SPUStandardUpdaterController(
            startingUpdater: false,
            updaterDelegate: self,
            userDriverDelegate: self
        )
    }

    // MARK: - Lifecycle & Public Actions

    func start(performInitialBackgroundCheck: Bool = true) {
        guard !isStarted, let controller = updaterController else { return }
        isStarted = true

        controller.startUpdater()

        let updater = controller.updater
        let feedDisplay = updater.feedURL?.absoluteString ?? "unconfigured"
        let detail = "feed=\(feedDisplay) autoCheck=\(updater.automaticallyChecksForUpdates) autoDownload=\(updater.automaticallyDownloadsUpdates) intervalSec=\(Int(updater.updateCheckInterval))"
        recordAudit(event: "updater_started", outcome: "ok", detail: detail)

        if performInitialBackgroundCheck && updater.automaticallyChecksForUpdates {
            if isScreenLockedProvider() {
                pendingDeferredCheckOnUnlock = true
                recordAudit(
                    event: "check_deferred_screen_locked",
                    outcome: "deferred",
                    detail: "launch_background_check_deferred_until_unlock"
                )
            } else {
                // Sparkle recommends invoking `checkForUpdatesInBackground()` right after `startUpdater()`
                // when performing a launch-time check alongside the 24-hour periodic schedule.
                updater.checkForUpdatesInBackground()
            }
        }
    }

    func checkForUpdatesFromUser() {
        if !isStarted {
            start(performInitialBackgroundCheck: false)
        }
        guard let controller = updaterController else { return }
        pendingDeferredCheckOnUnlock = false
        pendingDeferredReminderOnUnlock = false

        recordAudit(event: "manual_check_requested", outcome: "info", detail: "user_initiated_from_settings")

        // Resident `LSUIElement` agent must activate so Sparkle's standard update window appears in front.
        NSApp.activate(ignoringOtherApps: true)
        controller.checkForUpdates(nil)
    }

    func stop() {
        pendingDeferredCheckOnUnlock = false
        pendingDeferredReminderOnUnlock = false
        auditLog.flush()
    }

    // MARK: - Screen Unlock Deferral Callback (Routed From LockScreenSessionMonitor)

    func handleScreenUnlocked() {
        guard isStarted, let controller = updaterController, !isScreenLockedProvider() else { return }
        if pendingDeferredReminderOnUnlock {
            pendingDeferredReminderOnUnlock = false
            pendingDeferredCheckOnUnlock = false
            NSApp.activate(ignoringOtherApps: true)
            controller.checkForUpdates(nil)
        } else if pendingDeferredCheckOnUnlock {
            pendingDeferredCheckOnUnlock = false
            if controller.updater.automaticallyChecksForUpdates && !controller.updater.sessionInProgress {
                controller.updater.checkForUpdatesInBackground()
            }
        }
    }

    // MARK: - SPUStandardUserDriverDelegate (Standard Sparkle UI + LSUIElement Focus Discipline)

    var supportsGentleScheduledUpdateReminders: Bool {
        true
    }

    func standardUserDriverShouldHandleShowingScheduledUpdate(
        _ update: SUAppcastItem,
        andInImmediateFocus immediateFocus: Bool
    ) -> Bool {
        _ = update
        _ = immediateFocus
        if isScreenLockedProvider() {
            return false
        }
        return true
    }

    func standardUserDriverWillHandleShowingUpdate(
        _ handleShowingUpdate: Bool,
        forUpdate update: SUAppcastItem,
        state: SPUUserUpdateState
    ) {
        let stage = SparkleUpdatePolicy.userStageLabel(state.stage)
        recordAudit(
            event: "update_ui_will_show",
            outcome: handleShowingUpdate ? "info" : "deferred",
            item: update,
            detail: "handleShowing=\(handleShowingUpdate) userInitiated=\(state.userInitiated) stage=\(stage)"
        )

        if !handleShowingUpdate {
            pendingDeferredReminderOnUnlock = true
        } else if state.userInitiated || !isScreenLockedProvider() {
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    func standardUserDriverWillShowModalAlert() {
        if !isScreenLockedProvider() {
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    func standardUserDriverWillFinishUpdateSession() {
        pendingDeferredReminderOnUnlock = false
    }

    // MARK: - SPUUpdaterDelegate (Security Policy, Lock-Screen Guard & Audit Trail)

    func feedURLString(for updater: SPUUpdater) -> String? {
        _ = updater
        #if DEBUG
        if let override = ProcessInfo.processInfo.environment["RECOGNIZEME_SPARKLE_FEED_URL"],
           !override.isEmpty {
            return override
        }
        #endif
        return nil
    }

    func updater(_ updater: SPUUpdater, mayPerform updateCheck: SPUUpdateCheck) throws {
        _ = updater
        if SparkleUpdatePolicy.shouldDeferUpdateCheck(updateCheck, isScreenLocked: isScreenLockedProvider()) {
            pendingDeferredCheckOnUnlock = true
            let checkLabel = SparkleUpdatePolicy.updateCheckLabel(updateCheck)
            recordAudit(
                event: "check_deferred_screen_locked",
                outcome: "deferred",
                detail: "check=\(checkLabel)"
            )
            throw NSError(
                domain: SparkleUpdatePolicy.policyErrorDomain,
                code: SparkleUpdatePolicy.deferredWhileLockedErrorCode,
                userInfo: [
                    NSLocalizedDescriptionKey: "Deferred update check while screen is locked.",
                ]
            )
        }
    }

    func updater(_ updater: SPUUpdater, didFinishLoading appcast: SUAppcast) {
        _ = updater
        recordAudit(
            event: "appcast_loaded",
            outcome: "ok",
            detail: "items=\(appcast.items.count)"
        )
    }

    func updater(_ updater: SPUUpdater, didFindValidUpdate item: SUAppcastItem) {
        _ = updater
        activeUpdateInstallationType = item.installationType
        let signing = SparkleUpdatePolicy.signingStatusLabel(item.signingValidationStatus)
        recordAudit(
            event: "update_found",
            outcome: "ok",
            item: item,
            detail: "feedSigning=\(signing)"
        )
    }

    func updater(
        _ updater: SPUUpdater,
        shouldProceedWithUpdate updateItem: SUAppcastItem,
        updateCheck: SPUUpdateCheck
    ) throws {
        _ = updater
        activeUpdateInstallationType = updateItem.installationType

        #if DEBUG
        let allowLocalHTTP = (ProcessInfo.processInfo.environment["RECOGNIZEME_SPARKLE_FEED_URL"] != nil)
        #else
        let allowLocalHTTP = false
        #endif

        switch SparkleUpdatePolicy.validateCandidateUpdate(
            fileURL: updateItem.fileURL,
            signingStatus: updateItem.signingValidationStatus,
            allowLocalHTTPForDebug: allowLocalHTTP
        ) {
        case .success:
            return
        case .failure(let error):
            let checkLabel = SparkleUpdatePolicy.updateCheckLabel(updateCheck)
            recordAudit(
                event: "update_rejected",
                outcome: "rejected",
                item: updateItem,
                error: error,
                detail: "check=\(checkLabel) preservedVersion=\(currentVersion) reason=\(error.localizedDescription)",
                mirrorToAgentEvents: true
            )
            throw error
        }
    }

    func updaterDidNotFindUpdate(_ updater: SPUUpdater, error: any Error) {
        _ = updater
        let nsError = error as NSError
        let reasonRaw = (nsError.userInfo[SPUNoUpdateFoundReasonKey] as? NSNumber)?.intValue ?? -1
        let userInitiated = (nsError.userInfo[SPUNoUpdateFoundUserInitiatedKey] as? NSNumber)?.boolValue ?? false
        recordAudit(
            event: "update_not_found",
            outcome: "info",
            detail: "reasonCode=\(reasonRaw) userInitiated=\(userInitiated)"
        )
    }

    func updater(
        _ updater: SPUUpdater,
        userDidMake choice: SPUUserUpdateChoice,
        forUpdate updateItem: SUAppcastItem,
        state: SPUUserUpdateState
    ) {
        _ = updater
        let choiceLabel = SparkleUpdatePolicy.userChoiceLabel(choice)
        let stageLabel = SparkleUpdatePolicy.userStageLabel(state.stage)
        recordAudit(
            event: "user_choice",
            outcome: "info",
            item: updateItem,
            detail: "choice=\(choiceLabel) stage=\(stageLabel) userInitiated=\(state.userInitiated)"
        )
    }

    func updater(
        _ updater: SPUUpdater,
        willDownloadUpdate item: SUAppcastItem,
        with request: NSMutableURLRequest
    ) {
        _ = updater
        activeUpdateInstallationType = item.installationType
        let host = request.url?.host ?? "unknown"
        recordAudit(
            event: "download_started",
            outcome: "info",
            item: item,
            detail: "host=\(host)"
        )
    }

    func updater(_ updater: SPUUpdater, didDownloadUpdate item: SUAppcastItem) {
        _ = updater
        recordAudit(
            event: "download_completed",
            outcome: "ok",
            item: item,
            detail: "bytes=\(item.contentLength)"
        )
    }

    func updater(_ updater: SPUUpdater, failedToDownloadUpdate item: SUAppcastItem, error: any Error) {
        _ = updater
        let nsError = error as NSError
        recordAudit(
            event: "download_failed",
            outcome: "failed",
            item: item,
            error: nsError,
            detail: "preservedVersion=\(currentVersion) error=\(nsError.localizedDescription)",
            mirrorToAgentEvents: true
        )
    }

    func updater(_ updater: SPUUpdater, willExtractUpdate item: SUAppcastItem) {
        _ = updater
        recordAudit(event: "extraction_started", outcome: "info", item: item, detail: "verifying_and_extracting")
    }

    func updater(_ updater: SPUUpdater, didExtractUpdate item: SUAppcastItem) {
        _ = updater
        recordAudit(event: "extraction_completed", outcome: "ok", item: item, detail: "signature_verified_and_extracted")
    }

    func updater(_ updater: SPUUpdater, willInstallUpdate item: SUAppcastItem) {
        _ = updater
        activeUpdateInstallationType = item.installationType
        recordAudit(
            event: "install_started",
            outcome: "ok",
            item: item,
            detail: "installing_verified_update",
            mirrorToAgentEvents: true
        )
    }

    func updater(
        _ updater: SPUUpdater,
        willInstallUpdateOnQuit item: SUAppcastItem,
        immediateInstallationBlock immediateInstallHandler: @escaping () -> Void
    ) -> Bool {
        _ = updater
        _ = immediateInstallHandler
        activeUpdateInstallationType = item.installationType
        recordAudit(
            event: "install_on_quit_scheduled",
            outcome: "ok",
            item: item,
            detail: "ready_for_install_on_quit"
        )
        return false
    }

    func updaterShouldRelaunchApplication(_ updater: SPUUpdater) -> Bool {
        _ = updater
        let shouldRelaunch = SparkleUpdatePolicy.shouldSparkleRelaunch(installationType: activeUpdateInstallationType)
        if !shouldRelaunch {
            recordAudit(
                event: "relaunch_delegated_to_postinstall",
                outcome: "info",
                detail: "installationType=\(activeUpdateInstallationType ?? "unknown")"
            )
        }
        return shouldRelaunch
    }

    func updater(_ updater: SPUUpdater, didAbortWithError error: any Error) {
        _ = updater
        let nsError = error as NSError
        let outcome = SparkleUpdatePolicy.auditOutcome(forAbortError: nsError)
        let isSigErr = SparkleUpdatePolicy.isVerificationOrSignatureError(nsError)
        recordAudit(
            event: "update_aborted",
            outcome: outcome,
            error: nsError,
            detail: "preservedVersion=\(currentVersion) sigOrValidation=\(isSigErr) error=\(nsError.localizedDescription)",
            mirrorToAgentEvents: (outcome == "failed")
        )
    }

    func updater(
        _ updater: SPUUpdater,
        didFinishUpdateCycleFor updateCheck: SPUUpdateCheck,
        error: (any Error)?
    ) {
        _ = updater
        let checkLabel = SparkleUpdatePolicy.updateCheckLabel(updateCheck)
        if let nsError = error as NSError? {
            let outcome = SparkleUpdatePolicy.auditOutcome(forAbortError: nsError)
            recordAudit(
                event: "update_cycle_finished",
                outcome: outcome,
                error: nsError,
                detail: "check=\(checkLabel) preservedVersion=\(currentVersion)"
            )
        } else {
            recordAudit(
                event: "update_cycle_finished",
                outcome: "ok",
                detail: "check=\(checkLabel)"
            )
        }
    }

    // MARK: - Audit Emission Helper

    private func recordAudit(
        event: String,
        outcome: String,
        item: SUAppcastItem? = nil,
        error: NSError? = nil,
        detail: String,
        mirrorToAgentEvents: Bool = false
    ) {
        let isSigErr = error.map { SparkleUpdatePolicy.isVerificationOrSignatureError($0) }
        let record = SparkleUpdateAuditRecord(
            currentVersion: currentVersion,
            event: event,
            outcome: outcome,
            targetVersion: item?.versionString,
            targetShortVersion: item?.displayVersionString,
            installationType: item?.installationType,
            errorDomain: error?.domain,
            errorCode: error?.code,
            isSignatureOrValidationError: isSigErr,
            detail: detail
        )
        auditLog.append(record)

        if outcome == "failed" || outcome == "rejected" {
            Self.logger.error("[Sparkle:\(event, privacy: .public)] outcome=\(outcome, privacy: .public) \(detail, privacy: .public)")
        } else {
            Self.logger.info("[Sparkle:\(event, privacy: .public)] outcome=\(outcome, privacy: .public) \(detail, privacy: .public)")
        }

        if mirrorToAgentEvents {
            onAuditEvent?("sparkle_\(event)", detail)
        }
    }
}
