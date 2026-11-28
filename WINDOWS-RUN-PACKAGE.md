# Al-Kobri: Windows verification package (v0.3.0, not yet run on Windows)

## What changed vs the Antigravity archive
1. ci/WinUiTestHelper.cs: click-modal now clicks only real Button controls (the pairing dialog's
   body label also contains "موافقة" and was being "clicked" instead of the button), waits for the
   modal to close, and reports `ok` only if it closed. Lists controls seen when no button matches.
2. ci/run-interactive-e2e.mjs: modal clicks/errors are logged, not swallowed; wait extended to ~30s.
3. proto/agent-client.mjs: every wait is bounded (20s; 70s for pair/session because the host's local
   consent dialog can stay open 45s) and every input command has a 10s ack timeout.
4. host-win: viewer-heartbeat cutoff 5s -> 15s (internet jitter); expired challenges are pruned.
   Consent dialog, 45s auto-reject, default-Reject focus and SAS are unchanged.
5. controller/alkobri-controller.mjs: headless assistant-side controller (no browser). Persistent
   identity + pinned host, 1s heartbeat, tiles -> PNG, local API on 127.0.0.1.
6. ci/run-controller-e2e.mjs + workflow: uses the controller instead of Edge/CDP.

7. Host: unreadable/corrupt DPAPI state no longer prevents startup (moved aside, starts fresh); state is saved
   atomically (temp file + replace); reported DPI now comes from the screen, not the capture bitmap (was always 100).
8. Controller API hardening: bearer token on every route, any request with an Origin header refused, Host must be
   127.0.0.1:port or localhost:port (anti DNS-rebinding), JSON content type and 64KB body cap. Checked in selftest.

9. NativeInputExecutor: the pending-release ledger was disabled in production (the host passed no shared-memory
   name, so partial-SendInput rollback, stop-time release and lease sweep did nothing). It now always uses an
   in-process ledger. Input is blocked until a locally approved session starts and is serialized + blocked
   at stop (no motion/typing after stop).
10. host-win/tests/InputRegressionTests.cs: coordinate mapping on negative/nonzero virtual origins, no input
   before session / after stop, OOB rejection, held Ctrl released on stop. Runs on Mono/.NET here (all pass) and in the workflow.

## Launching the EXE (user side)
Double-click alkobri.exe (portable, no installer, no service, no autostart; starts STOPPED). Needs .NET Framework 4.8
(the workflow runner build is the evidence; availability on Mina's PC is not yet verified). The exe is unsigned;
whether SmartScreen warns is unverified and should be recorded when first run. Steps: set relay URL, "فتح الاستقبال", "توليد رمز", give the room ID and
pairing code to the assistant, compare SAS, approve the dialogs.

## Verified in the Linux build environment
- Host (10 C# files) and helper compile with 0 errors (net48 reference assemblies, C# 5, x64).
- 10 Node protocol/crypto/worker tests pass; controller/selftest.mjs passes (real local relay over
  WebSockets + JS host model: pair, session, tiles->PNG, click, type, OOB reject, heartbeat, end,
  re-session from persisted state).
## NOT verified (needs Windows)
- Anything running alkobri.exe: --self-test (CNG), the real consent dialogs, screen capture, SendInput,
  Arabic typing in Notepad, clean exit. The C# host <-> JS controller wire compatibility.
- Internet relay (only 127.0.0.1 relay is used here).

## How to run (one run, on an isolated Windows machine/VM or a GitHub windows-2022 runner)
Workflow: .github/workflows/isolated-win-e2e.yml (workflow_dispatch, 25 min cap). It builds with the
built-in csc.exe, runs --self-test, unit tests, controller self-test, then ci/run-controller-e2e.mjs.
Output in ci-artifacts/: e2e-report.json (stage log, lastSucceededStage, click/type acks,
Notepad text, key audits), screenshots 01..10 and 99 on failure.
PASS requires report.overall == "PASS" with: pairingApprovedLocally, sessionApprovedLocally,
screenStateInBrowser.tilesReceived >= 1, clickAck.status == 0, typeAck.status == 0,
notepadActualText equal to the typed phrase, hostProcessExitedCleanly, no stuck keys.
prebuilt/ contains .NET-SDK-built alkobri.exe and WinUiTestHelper.exe for convenience; they are
UNTESTED. The workflow rebuilds from source and does not use them.
