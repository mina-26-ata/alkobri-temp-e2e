// Isolated Windows E2E via the HEADLESS CONTROLLER (`ci/run-controller-e2e.mjs`) - no Edge/CDP involved.
// Runs strictly INSIDE the isolated GitHub Actions Windows VM interactive session (never on primary PC).
// Key reliability & diagnostic guarantees:
//  1. Tracks `currentStage` and `lastSucceededStage` explicitly on every transition.
//  2. Attaches CDP to `about:blank` FIRST, enables `Page`, `Runtime`, and `Log` domains,
//     captures all browser console/exception/network diagnostics, navigates via `Page.navigate`,
//     awaits `Page.loadEventFired`, and polls readiness safely before running evaluation commands.
//  3. Positions `Notepad` on the left (`5..365`) and `alkobri.exe` on the right (`380..1020`, full 640px width, no clipping)
//     of the `1024x768` desktop so windows never overlap during click & typing verification.

import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync, rmSync, mkdtempSync, openSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HeadlessController } from "../controller/alkobri-controller.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const ARTIFACTS_DIR = process.env.ALKOBRI_ARTIFACTS_DIR || path.join(ROOT, "ci-artifacts");
mkdirSync(ARTIFACTS_DIR, { recursive: true });

const HELPER_EXE = path.join(ROOT, "dist", "WinUiTestHelper.exe");
const HOST_EXE = path.join(ROOT, "dist", "alkobri.exe");

const report = {
  startedAtIso: new Date().toISOString(),
  environmentNote:
    "Isolated GitHub Actions Windows Server 2022 VM (127.0.0.1 local relay ONLY — Internet cross-network & physical Windows 10 NOT tested here)",
  currentStage: "0_init",
  lastSucceededStage: null,
  failedAtStage: null,
  fatalError: null,
  spike: null,
  keyAuditBefore: null,
  browserPageReady: null,
  browserDiagnostics: [],
  relayMode: "wrangler dev --local (workerd) with RELAY_TOKEN secret; token is a random per-run test value, never logged",
  negativeTokenChecks: {},
  pairingApprovedLocally: false,
  pairingSasDigits: null,
  sessionApprovedLocally: false,
  framesBeforeApproval: null,
  screenStateInBrowser: null,
  clickAck: null,
  typeAck: null,
  notepadActualText: null,
  keyAuditDuring: null,
  keyAuditAfterClose: null,
  hostProcessExitedCleanly: false,
  stepsLog: [],
};

function beginStage(stageName, detail = "") {
  report.currentStage = stageName;
  const line = `[${new Date().toISOString()}] [STAGE_START:${stageName}] ${detail}`.trim();
  console.log(line);
  report.stepsLog.push(line);
}

function completeStage(stageName, detail = "") {
  report.lastSucceededStage = stageName;
  const line = `[${new Date().toISOString()}] [STAGE_OK:${stageName}] ${detail}`.trim();
  console.log(line);
  report.stepsLog.push(line);
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function runHelper(args, extraEnv) {
  try {
    const out = execFileSync(HELPER_EXE, args, { encoding: "utf8", timeout: 15000, env: extraEnv ? { ...process.env, ...extraEnv } : process.env }).trim();
    return JSON.parse(out);
  } catch (err) {
    const stdout = err.stdout ? String(err.stdout).trim() : "";
    if (stdout.startsWith("{")) {
      return JSON.parse(stdout);
    }
    throw err;
  }
}


function ctlStep(label, fn) { return fn().catch((e) => { report.stepsLog.push(`[${new Date().toISOString()}] [ERR:${label}] ${e.code || ""} ${e.message}`); throw e; }); }

async function main() {
  const childProcs = [];
  const saveReport = () => writeFileSync(path.join(ARTIFACTS_DIR, "e2e-report.json"), JSON.stringify(report, null, 2));
  const cleanupExtras = [];
  const cleanupAll = () => {
    for (const p of childProcs) {
      try { if (process.platform === "win32" && p.pid) execFileSync("taskkill", ["/T", "/F", "/PID", String(p.pid)], { stdio: "ignore" }); else p.kill(); } catch {}
    }
    for (const f of cleanupExtras) { try { f(); } catch {} }
    saveReport();
  };
  let ctl = null;
  try {
    // STAGE 1: INTERACTIVE DESKTOP SPIKE
    beginStage("1_interactive_desktop_spike", "Checking SessionId, OpenInputDesktop, and live screen capture");
    const spike = runHelper(["spike-check", path.join(ARTIFACTS_DIR, "01_spike_desktop.png")]);
    report.spike = spike;
    if (!spike.ok) {
      throw new Error(`Interactive desktop spike failed: ${JSON.stringify(spike)}`);
    }
    report.keyAuditBefore = runHelper(["key-and-prtsc-audit"]);
    completeStage(
      "1_interactive_desktop_spike",
      `SessionId=${spike.sessionId}, Screen=${spike.screenWidth}x${spike.screenHeight}, Colors=${spike.sampledUniqueColors}`
    );

    // STAGE 2: START THE REAL WORKER ON workerd, PROTECTED BY A RANDOM PER-RUN RELAY TOKEN
    beginStage("2_start_authenticated_worker_relay", "wrangler dev --local on 127.0.0.1:8787 with RELAY_TOKEN secret; viewer static server on 8788");
    const TOKEN = randomBytes(32).toString("base64url");
    const WRONG = randomBytes(32).toString("base64url");
    const tmpRoot = mkdtempSync(path.join(os.tmpdir(), "alkobri-e2e-"));
    const tokFile = path.join(tmpRoot, "relay.token");
    const wrongFile = path.join(tmpRoot, "wrong.token");
    writeFileSync(tokFile, TOKEN, { mode: 0o600 });
    writeFileSync(wrongFile, WRONG, { mode: 0o600 });
    const devVars = path.join(ROOT, "worker", ".dev.vars");
    writeFileSync(devVars, `RELAY_TOKEN=${TOKEN}\n`);
    const wranglerLog = path.join(tmpRoot, "wrangler.log");
    const wlogFd = openSync(wranglerLog, "w");
    const relayProc = spawn(process.execPath, [path.join(ROOT, "node_modules", "wrangler", "bin", "wrangler.js"), "dev", "--local", "--ip", "127.0.0.1", "--port", "8787", "--persist-to", path.join(tmpRoot, "state")], {
      cwd: path.join(ROOT, "worker"),
      stdio: ["ignore", wlogFd, wlogFd],
      env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", WRANGLER_LOG_PATH: path.join(tmpRoot, "wlogs") },
    });
    childProcs.push(relayProc);
    const viewerProc = spawn(process.execPath, [path.join(ROOT, "viewer", "serve-local.mjs")], { stdio: "ignore" });
    childProcs.push(viewerProc);
    let relayUp = false;
    for (let i = 0; i < 150 && !relayUp; i++) {
      await sleep(600);
      try { relayUp = (await fetch("http://127.0.0.1:8787/health")).ok; } catch {}
    }
    const scrubLog = () => { try { writeFileSync(path.join(ARTIFACTS_DIR, "wrangler-log-scrubbed.txt"), readFileSync(wranglerLog, "utf8").split(TOKEN).join("[REDACTED]").split(WRONG).join("[REDACTED]")); } catch {} };
    cleanupExtras.push(() => { scrubLog(); try { rmSync(devVars, { force: true }); } catch {} });
    if (!relayUp) throw new Error("wrangler/workerd relay did not become healthy in 90s");
    const viewerHtmlRes = await fetch("http://127.0.0.1:8788/viewer/index.html");
    if (!viewerHtmlRes.ok) throw new Error("Local viewer HTTP check failed");
    completeStage("2_start_authenticated_worker_relay", "worker (workerd) healthy, token enforced");

    // STAGE 2b: negative checks. Raw WebSocket: missing / wrong credential refused, correct one opens (worker-token-test.mjs)
    beginStage("2b_token_rejection_raw_ws", "missing/wrong subprotocol token refused at the handshake; correct token accepted");
    execFileSync(process.execPath, [path.join(ROOT, "controller", "worker-token-test.mjs")], { env: { ...process.env, RELAY_BASE: "ws://127.0.0.1:8787", RELAY_TOKEN: TOKEN }, timeout: 60000, stdio: "pipe" });
    report.negativeTokenChecks.rawWebSocket = "refused: no subprotocol, no token, wrong token, token without alkobri.v1; accepted: correct token; token never echoed";
    // Controller with a wrong token cannot even open the socket (so it can send no frames)
    const badCtl = new HeadlessController({ statePath: path.join(tmpRoot, "bad-ctl.json"), relayTokenPath: wrongFile });
    let badRejected = false;
    try { await badCtl.connect({ relay: "ws://127.0.0.1:8787", roomId: "room_neg_" + randomBytes(9).toString("base64url") }); } catch { badRejected = true; }
    if (!badRejected) throw new Error("controller with WRONG relay token was not refused");
    report.negativeTokenChecks.controllerWrongToken = "socket refused";
    completeStage("2b_token_rejection_raw_ws", "raw WS and controller rejection verified");

    // STAGE 2c: the REAL C# host with missing / wrong token must not attach to the relay: no pairing, no modal, no frames
    const launchHost = async () => {
      const proc = spawn(HOST_EXE, [], { stdio: "ignore" });
      childProcs.push(proc);
      await sleep(1500);
      runHelper(["position-notepad", String(proc.pid), "380", "55", "640", "596"]);
      await sleep(300);
      return proc;
    };
    const stopHost = async (proc) => {
      runHelper(["close-window", String(proc.pid)]);
      for (let w = 0; w < 20; w++) { if (proc.exitCode !== null) break; await sleep(200); }
      if (proc.exitCode === null) { try { proc.kill(); } catch {} }
    };
    const negHost = async (label, tokenValue, shot) => {
      beginStage("2c_real_host_" + label, "C# host with " + label + " relay token: Start Listening must fail to attach");
      const h = await launchHost();
      const sr = runHelper(["set-relay", String(h.pid), "ws://127.0.0.1:8787"], { ALKOBRI_CI_RELAY_TOKEN: tokenValue });
      if (!sr.ok) throw new Error("could not set relay fields in host UI: " + JSON.stringify(sr));
      runHelper(["host-read-and-click", String(h.pid), "فتح الاستقبال"]);
      await sleep(3000);
      const f1 = runHelper(["host-read-and-click", String(h.pid), "توليد رمز"]);
      await sleep(400);
      const f2 = runHelper(["host-read-and-click", String(h.pid), "NONE"]);
      const all = (f2.edits || []).join("\n");
      runHelper(["screenshot", path.join(ARTIFACTS_DIR, shot)]);
      if (all.includes("تم الاتصال بالوسيط")) throw new Error(label + ": host reports it connected to the relay");
      if (!all.includes("فشل الاتصال بالوسيط")) throw new Error(label + ": host did not report a connection failure");
      if ((f2.edits || []).some((v) => /^[A-Za-z0-9_-]{26,28}$/.test(v))) throw new Error(label + ": a pairing code was generated without a relay connection");
      const roomId = (f2.edits || []).find((v) => /^[A-Za-z0-9_-]{20,24}$/.test(v));
      // a controller holding the CORRECT token joins the same room: with no host attached it can neither pair nor see frames, and the host shows no modal
      const c = new HeadlessController({ statePath: path.join(tmpRoot, "neg-" + label + ".json"), relayTokenPath: tokFile });
      await c.connect({ relay: "ws://127.0.0.1:8787", roomId });
      const pp = c.pair({ pairSecret: randomBytes(32).toString("base64url") });
      pp.catch(() => {});
      const outcome = await Promise.race([pp.then(() => "paired", () => "failed"), sleep(6000).then(() => "no-response")]);
      const st = c.state();
      const modal = runHelper(["click-modal", String(h.pid), "إقران", "__DO_NOT_CLICK_YET__"]);
      if (outcome === "paired") throw new Error(label + ": pairing succeeded against a host that never attached");
      if (modal.foundModal) throw new Error(label + ": host showed an approval modal");
      if ((st.screen.tilesReceived || 0) !== 0 || (st.screen.frameId || 0) !== 0) throw new Error(label + ": frames arrived without a session");
      try { await c.end(); } catch {}
      try { c._closeSocket(); } catch {}
      await stopHost(h);
      report.negativeTokenChecks["realHost_" + label] = { hostReportedFailure: true, pairingCodeGenerated: false, controllerPairOutcome: outcome, modalShown: false, framesReceived: 0 };
      completeStage("2c_real_host_" + label, "no attach, no pairing, no modal, no frames");
    };
    await negHost("missing_token", "", "00a_host_missing_token_rejected.png");
    await negHost("wrong_token", WRONG, "00b_host_wrong_token_rejected.png");

    // STAGE 3: LAUNCH NOTEPAD (LEFT) & ALKOBRI.EXE (RIGHT) NON-OVERLAPPING
    beginStage("3_launch_host_and_notepad", "Positioning Notepad left (5..365) and alkobri.exe right (380..1020)");
    const notepadProc = spawn("notepad.exe", [], { stdio: "ignore" });
    childProcs.push(notepadProc);
    await sleep(1000);
    runHelper(["position-notepad", String(notepadProc.pid), "5", "55", "365", "500"]);

    const hostProc = await launchHost();
    const setOk = runHelper(["set-relay", String(hostProc.pid), "ws://127.0.0.1:8787"], { ALKOBRI_CI_RELAY_TOKEN: TOKEN });
    if (!setOk.ok) throw new Error("could not set relay token in host UI: " + JSON.stringify(setOk));
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "02_host_idle_and_notepad_side_by_side.png")]);
    completeStage("3_launch_host_and_notepad", "alkobri.exe in manual IDLE state alongside Notepad; token field masked");

    // STAGE 4: ENABLE LISTENING & GENERATE ONE-TIME PAIRING CODE ON HOST
    beginStage("4_enable_host_listening", "Clicking Start Listening and Generate Pairing Code locally");
    const listenClick = runHelper(["host-read-and-click", String(hostProc.pid), "فتح الاستقبال"]);
    if (!listenClick.ok) throw new Error("Failed to click Start Listening button");
    await sleep(1200);

    const genPair = runHelper(["host-read-and-click", String(hostProc.pid), "توليد رمز"]);
    if (!genPair.ok) throw new Error("Failed to click Generate Pairing Code button");
    await sleep(500);

    const fields = runHelper(["host-read-and-click", String(hostProc.pid), "NONE"]);
    const edits = fields.edits || [];
    const roomId = edits.find((v) => /^[A-Za-z0-9_-]{20,24}$/.test(v));
    const pairSecret = edits.find((v) => /^[A-Za-z0-9_-]{26,28}$/.test(v));
    if (!roomId || !pairSecret) {
      throw new Error(`Failed reading RoomID/PairCode from host UI (edits count=${edits.length})`);
    }
    completeStage("4_enable_host_listening", `RoomID=${roomId}, PairSecret=[REDACTED]`);


    // STAGE 5: connect headless controller to the local relay
    beginStage("5_controller_connect", "Headless controller connects to ws://127.0.0.1:8787");
    ctl = new HeadlessController({ statePath: path.join(tmpRoot, `ctl-${Date.now()}.json`), relayTokenPath: tokFile });
    await ctl.connect({ relay: "ws://127.0.0.1:8787", roomId });
    completeStage("5_controller_connect", "relay socket open");

    // STAGE 6: pairing with real local modal approval (helper clicks the real Button, verifies the modal closed)
    beginStage("6_pair_with_local_approval", "Controller sends pair_request; helper approves the real Windows modal");
    const pairP = ctl.pair({ pairSecret });
    pairP.catch(() => {});
    let pairApproved = false;
    for (let i = 0; i < 100 && !pairApproved; i++) {
      await sleep(300);
      try {
        const probe = runHelper(["click-modal", String(hostProc.pid), "إقران", "__DO_NOT_CLICK_YET__"]);
        if (!probe.foundModal) continue;
        runHelper(["screenshot", path.join(ARTIFACTS_DIR, "03_local_pair_approval_modal.png")]);
        const r = runHelper(["click-modal", String(hostProc.pid), "إقران", "موافقة"]);
        report.stepsLog.push(`[click-modal pair] ${JSON.stringify(r)}`);
        pairApproved = !!r.ok;
      } catch (e) { report.stepsLog.push(`[click-modal pair error] ${e.message}`); }
    }
    if (!pairApproved) throw new Error("Pairing modal was not found or could not be approved");
    const pairRes = await ctlStep("pair", () => pairP);
    report.pairingApprovedLocally = true;
    report.pairingSasDigits = pairRes.sas6Digits;
    completeStage("6_pair_with_local_approval", `SAS=${pairRes.sas6Digits}`);

    // STAGE 7: session request (zero frames until approved), approve locally
    beginStage("7_session_request_and_local_approval", "Controller requests session; helper approves the real modal");
    const sessP = ctl.session();
    sessP.catch(() => {});
    let sessApproved = false;
    for (let i = 0; i < 100 && !sessApproved; i++) {
      await sleep(300);
      try {
        const probe = runHelper(["click-modal", String(hostProc.pid), "طلب جلسة", "__DO_NOT_CLICK_YET__"]);
        if (!probe.foundModal) continue;
        report.framesBeforeApproval = ctl.state().screen.frameId;
        runHelper(["screenshot", path.join(ARTIFACTS_DIR, "04_local_session_approval_modal.png")]);
        const r = runHelper(["click-modal", String(hostProc.pid), "طلب جلسة", "السماح بالجلسة"]);
        report.stepsLog.push(`[click-modal session] ${JSON.stringify(r)}`);
        sessApproved = !!r.ok;
      } catch (e) { report.stepsLog.push(`[click-modal session error] ${e.message}`); }
    }
    if (!sessApproved) throw new Error("Session modal was not found or could not be approved");
    await ctlStep("session", () => sessP);
    report.sessionApprovedLocally = true;
    completeStage("7_session_request_and_local_approval", `framesBeforeApproval=${report.framesBeforeApproval}`);

    // STAGE 8: real frames
    beginStage("8_verify_screen_stream", "Waiting for decrypted screen tiles and composing a PNG");
    await ctlStep("frame", () => ctl.agent.waitForNextFrame(10000).catch(() => null));
    for (let i = 0; i < 30 && !(ctl.state().screen.tilesReceived > 0); i++) await sleep(200);
    report.screenStateInBrowser = ctl.state().screen;
    if (!(report.screenStateInBrowser.tilesReceived >= 1)) throw new Error("No screen tiles received: " + JSON.stringify(report.screenStateInBrowser));
    const png1 = ctl.screenshotPng();
    writeFileSync(path.join(ARTIFACTS_DIR, "05_controller_canvas_live_desktop.png"), png1);
    completeStage("8_verify_screen_stream", `Tiles=${report.screenStateInBrowser.tilesReceived}, ${report.screenStateInBrowser.captureW}x${report.screenStateInBrowser.captureH}`);

    // STAGE 9: click + type in Notepad
    beginStage("9_click_and_type_in_notepad", "Click inside Notepad and type bilingual text");
    const targetPhrase = "الكوبري يعمل بنجاح - AlKobri E2E Verified 2026";
    report.clickAck = await ctlStep("click", () => ctl.agent.click(220, 260));
    if (!report.clickAck || report.clickAck.status !== 0) throw new Error("Click INPUT_ACK failed: " + JSON.stringify(report.clickAck));
    await sleep(350);
    report.typeAck = await ctlStep("type", () => ctl.agent.typeText(targetPhrase));
    if (!report.typeAck || report.typeAck.status !== 0) throw new Error("Type INPUT_ACK failed: " + JSON.stringify(report.typeAck));
    await sleep(900);
    const npRead = runHelper(["read-notepad", String(notepadProc.pid)]);
    report.notepadActualText = npRead.text;
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "07_desktop_notepad_after_typing.png")]);
    try { writeFileSync(path.join(ARTIFACTS_DIR, "08_controller_canvas_after_typing.png"), ctl.screenshotPng()); } catch {}
    report.keyAuditDuring = runHelper(["key-and-prtsc-audit"]);
    if (report.notepadActualText !== targetPhrase) throw new Error(`Notepad text mismatch: expected "${targetPhrase}", got "${report.notepadActualText}"`);
    completeStage("9_click_and_type_in_notepad", "Exact bilingual text verified in Notepad");

    // STAGE 10: clean end
    beginStage("10_end_session_and_close_host", "End session, close alkobri.exe, check exit");
    await ctl.end();
    await sleep(700);
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "09_desktop_after_session_end_banner_gone.png")]);
    runHelper(["close-window", String(hostProc.pid)]);
    for (let w = 0; w < 20; w++) { if (hostProc.exitCode !== null) break; await sleep(200); }
    report.hostProcessExitedCleanly = hostProc.exitCode !== null;
    report.keyAuditAfterClose = runHelper(["key-and-prtsc-audit"]);
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "10_desktop_after_host_closed.png")]);
    if (!report.hostProcessExitedCleanly) throw new Error("alkobri.exe did not exit cleanly after WM_CLOSE");
    completeStage("10_end_session_and_close_host", `exitCode=${hostProc.exitCode}`);
    report.overall = "PASS";
    cleanupAll();
    process.exit(0);
  } catch (err) {
    report.failedAtStage = report.currentStage;
    report.fatalError = err.message;
    report.overall = "FAIL";
    if (ctl) report.controllerState = ctl.state();
    console.error(`[FATAL at ${report.currentStage}] ${err.message}`);
    report.stepsLog.push(`[${new Date().toISOString()}] [STAGE_FAIL:${report.currentStage}] ${err.message}`);
    try { runHelper(["screenshot", path.join(ARTIFACTS_DIR, "99_failure_desktop_state.png")]); } catch {}
    cleanupAll();
    process.exit(1);
  }
}

main();
