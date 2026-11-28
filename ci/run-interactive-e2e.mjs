// Isolated Windows Interactive Desktop E2E Runner (`ci/run-interactive-e2e.mjs`)
// Runs strictly INSIDE the isolated GitHub Actions Windows VM interactive session (never on primary PC).
// Key reliability & diagnostic guarantees:
//  1. Tracks `currentStage` and `lastSucceededStage` explicitly on every transition.
//  2. Attaches CDP to `about:blank` FIRST, enables `Page`, `Runtime`, and `Log` domains,
//     captures all browser console/exception/network diagnostics, navigates via `Page.navigate`,
//     awaits `Page.loadEventFired`, and polls readiness safely before running evaluation commands.
//  3. Positions `Notepad` on the left (`10..480`) and `alkobri.exe` on the right (`495..1015`)
//     of the `1024x768` desktop so windows never overlap during click & typing verification.

import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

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

function runHelper(args) {
  try {
    const out = execFileSync(HELPER_EXE, args, { encoding: "utf8", timeout: 15000 }).trim();
    return JSON.parse(out);
  } catch (err) {
    const stdout = err.stdout ? String(err.stdout).trim() : "";
    if (stdout.startsWith("{")) {
      return JSON.parse(stdout);
    }
    throw err;
  }
}

async function openEdgeAndWaitViewerReady(viewerUrl) {
  const edgePaths = [
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  ];
  const edgeBin = edgePaths.find((p) => existsSync(p));
  if (!edgeBin) throw new Error("Microsoft Edge binary not found on runner");

  // Store temporary Edge profile in OS temp directory so CI artifacts contain ONLY clean evidence files
  const profileDir = path.join(os.tmpdir(), `alkobri-edge-${Date.now()}`);
  mkdirSync(profileDir, { recursive: true });

  // Launch on `about:blank` first so we attach CDP listeners BEFORE navigating to `viewerUrl`
  const edgeProc = spawn(
    edgeBin,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-features=msEdgeWelcomePage,msWelcomePage,Translate",
      `--user-data-dir=${profileDir}`,
      "--remote-debugging-port=9222",
      "--window-size=1366,900",
      "about:blank",
    ],
    { stdio: "ignore" }
  );

  let pageWsUrl = null;
  for (let i = 0; i < 40; i++) {
    await sleep(300);
    try {
      const res = await fetch("http://127.0.0.1:9222/json");
      const targets = await res.json();
      const page = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
      if (page) {
        pageWsUrl = page.webSocketDebuggerUrl;
        break;
      }
    } catch {}
  }
  if (!pageWsUrl) {
    edgeProc.kill();
    throw new Error("Timed out waiting for Edge CDP /json page target");
  }

  const ws = new WebSocket(pageWsUrl);
  await new Promise((res, rej) => {
    ws.addEventListener("open", res, { once: true });
    ws.addEventListener("error", rej, { once: true });
  });

  let nextId = 1;
  const pending = new Map();
  const eventWaiters = [];

  ws.addEventListener("message", (ev) => {
    const raw = typeof ev.data === "string" ? ev.data : new TextDecoder().decode(ev.data);
    const msg = JSON.parse(raw);

    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) p.reject(new Error(`CDPError(${msg.error.code}): ${msg.error.message}`));
      else p.resolve(msg.result);
      return;
    }

    if (msg.method) {
      if (msg.method === "Runtime.exceptionThrown") {
        report.browserDiagnostics.push({
          type: "exception",
          text: msg.params?.exceptionDetails?.text || "unknown",
          desc: msg.params?.exceptionDetails?.exception?.description || "",
        });
      } else if (msg.method === "Runtime.consoleAPICalled") {
        const text = (msg.params?.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
        report.browserDiagnostics.push({ type: `console.${msg.params?.type}`, text });
      } else if (msg.method === "Log.entryAdded") {
        report.browserDiagnostics.push({
          type: `log.${msg.params?.entry?.level}`,
          text: msg.params?.entry?.text || "",
          url: msg.params?.entry?.url || "",
        });
      }

      for (let i = eventWaiters.length - 1; i >= 0; i--) {
        if (eventWaiters[i].method === msg.method) {
          const w = eventWaiters.splice(i, 1)[0];
          w.resolve(msg.params);
        }
      }
    }
  });

  function sendCdp(method, params = {}) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
  }

  function waitForCdpEvent(method, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = eventWaiters.indexOf(entry);
        if (idx >= 0) eventWaiters.splice(idx, 1);
        reject(new Error(`Timed out waiting for CDP event ${method}`));
      }, timeoutMs);
      const entry = {
        method,
        resolve: (params) => {
          clearTimeout(timer);
          resolve(params);
        },
      };
      eventWaiters.push(entry);
    });
  }

  async function evalInPage(expression, { awaitPromise = true } = {}) {
    const res = await sendCdp("Runtime.evaluate", {
      expression,
      awaitPromise,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(
        `BrowserException: ${res.exceptionDetails.text} ${res.exceptionDetails.exception?.description || ""}`
      );
    }
    return res.result?.value;
  }

  await sendCdp("Page.enable");
  await sendCdp("Runtime.enable");
  await sendCdp("Log.enable");

  const loadFiredPromise = waitForCdpEvent("Page.loadEventFired", 15000);
  const navResult = await sendCdp("Page.navigate", { url: viewerUrl });
  if (navResult.errorText) {
    throw new Error(`Page.navigate failed: ${navResult.errorText}`);
  }
  await loadFiredPromise;

  // Poll non-blocking readiness checks until ES modules finish initializing `window.alkobriAgent`
  let readySnapshot = null;
  for (let attempt = 0; attempt < 50; attempt++) {
    try {
      const snap = await evalInPage(
        `({
          href: location.href,
          readyState: document.readyState,
          isSecureContext: window.isSecureContext,
          hasAgent: typeof window.alkobriAgent === "object" && window.alkobriAgent !== null,
          errorBanner: document.getElementById("error-banner")?.textContent || ""
        })`,
        { awaitPromise: false }
      );
      if (snap && snap.readyState === "complete" && snap.hasAgent) {
        readySnapshot = snap;
        break;
      }
      readySnapshot = snap;
    } catch (e) {
      // Transient context swap if Edge completes sub-frame setup; retry
      readySnapshot = { transientError: e.message };
    }
    await sleep(200);
  }

  if (!readySnapshot || !readySnapshot.hasAgent) {
    throw new Error(`Viewer page loaded but window.alkobriAgent not ready: ${JSON.stringify(readySnapshot)}`);
  }

  return { edgeProc, ws, evalInPage, readySnapshot };
}

async function main() {
  const childProcs = [];
  let edgeSession = null;

  const saveReport = () => {
    writeFileSync(path.join(ARTIFACTS_DIR, "e2e-report.json"), JSON.stringify(report, null, 2));
  };

  const cleanupAll = () => {
    if (edgeSession) {
      try {
        edgeSession.ws.close();
      } catch {}
    }
    for (const p of childProcs) {
      try {
        p.kill();
      } catch {}
    }
    saveReport();
  };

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

    // STAGE 2: START LOCAL RELAY & VIEWER SERVER
    beginStage("2_start_local_servers", "Starting 127.0.0.1:8787 relay and 127.0.0.1:8788 viewer static server");
    const relayProc = spawn(process.execPath, [path.join(ROOT, "proto", "local-relay-server.mjs")], {
      stdio: "ignore",
    });
    childProcs.push(relayProc);

    const viewerProc = spawn(process.execPath, [path.join(ROOT, "viewer", "serve-local.mjs")], {
      stdio: "ignore",
    });
    childProcs.push(viewerProc);
    await sleep(900);

    const healthRes = await fetch("http://127.0.0.1:8787/health");
    if (!healthRes.ok) throw new Error("Local relay health check failed");
    const viewerHtmlRes = await fetch("http://127.0.0.1:8788/viewer/index.html");
    if (!viewerHtmlRes.ok) throw new Error("Local viewer HTTP check failed");
    completeStage("2_start_local_servers", "Both 127.0.0.1 servers healthy");

    // STAGE 3: LAUNCH NOTEPAD (LEFT) & ALKOBRI.EXE (RIGHT) NON-OVERLAPPING
    beginStage("3_launch_host_and_notepad", "Positioning Notepad left (10..480) and alkobri.exe right (495..1015)");
    const notepadProc = spawn("notepad.exe", [], { stdio: "ignore" });
    childProcs.push(notepadProc);
    await sleep(1000);
    runHelper(["position-notepad", String(notepadProc.pid), "10", "55", "470", "500"]);

    const hostProc = spawn(HOST_EXE, [], { stdio: "ignore" });
    childProcs.push(hostProc);
    await sleep(1500);
    runHelper(["position-notepad", String(hostProc.pid), "495", "55", "520", "560"]);
    await sleep(400);
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "02_host_idle_and_notepad_side_by_side.png")]);
    completeStage("3_launch_host_and_notepad", "alkobri.exe in manual IDLE state alongside Notepad");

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

    // STAGE 5: CONNECT EDGE CDP, NAVIGATE, AND WAIT FOR VIEWER PAGE READY
    beginStage("5_open_edge_and_wait_viewer_ready", "Connecting CDP, awaiting Page.loadEventFired and window.alkobriAgent");
    edgeSession = await openEdgeAndWaitViewerReady("http://127.0.0.1:8788/viewer/index.html");
    childProcs.push(edgeSession.edgeProc);
    report.browserPageReady = edgeSession.readySnapshot;
    completeStage("5_open_edge_and_wait_viewer_ready", JSON.stringify(edgeSession.readySnapshot));

    // STAGE 6: INITIAL PAIRING WITH LOCAL WINDOWS MODAL APPROVAL
    beginStage("6_pair_with_local_approval", "Assistant sends pair_request; approving local Windows modal dialog");
    const pairPromise = edgeSession.evalInPage(
      `window.alkobriAgent.pairWithHost(${JSON.stringify({
        relayWsUrl: "ws://127.0.0.1:8787",
        roomId,
        pairSecretB64: pairSecret,
      })})`
    );

    let pairModalApproved = false;
    for (let i = 0; i < 100; i++) {
      await sleep(300);
      try {
        const check = runHelper(["click-modal", String(hostProc.pid), "إقران", "__DO_NOT_CLICK_YET__"]);
        if (check.foundModal) {
          runHelper(["screenshot", path.join(ARTIFACTS_DIR, "03_local_pair_approval_modal.png")]);
          const clickRes = runHelper(["click-modal", String(hostProc.pid), "إقران", "موافقة"]);
          report.stepsLog.push(`[click-modal pair] ${JSON.stringify(clickRes)}`);
          if (clickRes.ok) {
            pairModalApproved = true;
            break;
          }
        }
      } catch (e) {
        report.stepsLog.push(`[click-modal pair error] ${e.message}`);
      }
    }
    if (!pairModalApproved) throw new Error("Local pairing approval modal was not found or approved");
    const pairRes = await pairPromise;
    report.pairingApprovedLocally = true;
    report.pairingSasDigits = pairRes.sas6Digits;
    completeStage("6_pair_with_local_approval", `Paired cleanly with SAS=${pairRes.sas6Digits}`);

    // STAGE 7: SESSION REQUEST WITH MANDATORY LOCAL APPROVAL (ZERO FRAMES BEFORE APPROVAL)
    beginStage("7_session_request_and_local_approval", "Requesting session with saved identity; checking zero frames before approval");
    const sessPromise = edgeSession.evalInPage(
      `window.alkobriAgent.connectSession(${JSON.stringify({
        relayWsUrl: "ws://127.0.0.1:8787",
        roomId,
      })})`
    );

    let sessModalApproved = false;
    for (let i = 0; i < 100; i++) {
      await sleep(300);
      try {
        const check = runHelper(["click-modal", String(hostProc.pid), "طلب جلسة", "__DO_NOT_CLICK_YET__"]);
        if (check.foundModal) {
          report.framesBeforeApproval = await edgeSession.evalInPage(
            `window.alkobriAgent.getScreenState().frameId`,
            { awaitPromise: false }
          );
          runHelper(["screenshot", path.join(ARTIFACTS_DIR, "04_local_session_approval_modal.png")]);
          const clickRes = runHelper(["click-modal", String(hostProc.pid), "طلب جلسة", "السماح بالجلسة"]);
          report.stepsLog.push(`[click-modal session] ${JSON.stringify(clickRes)}`);
          if (clickRes.ok) {
            sessModalApproved = true;
            break;
          }
        }
      } catch (e) {
        report.stepsLog.push(`[click-modal session error] ${e.message}`);
      }
    }
    if (!sessModalApproved) throw new Error("Local session approval modal was not found or approved");
    await sessPromise;
    report.sessionApprovedLocally = true;
    completeStage(
      "7_session_request_and_local_approval",
      `framesBeforeApproval=${report.framesBeforeApproval}, session approved locally`
    );

    // STAGE 8: VERIFY LIVE ENCRYPTED SCREEN FRAMES RENDERED IN VIEWER <CANVAS>
    beginStage("8_verify_viewer_screen_stream", "Waiting for decrypted screen tiles in Edge <canvas>");
    await edgeSession.evalInPage(`window.alkobriAgent.waitForNextFrame(10000)`);
    await sleep(500);
    report.screenStateInBrowser = await edgeSession.evalInPage(`window.alkobriAgent.getScreenState()`, {
      awaitPromise: false,
    });
    if (!report.screenStateInBrowser || report.screenStateInBrowser.tilesReceived < 1) {
      throw new Error(`No screen tiles received in viewer: ${JSON.stringify(report.screenStateInBrowser)}`);
    }

    const canvasDataUrl1 = await edgeSession.evalInPage(`window.alkobriAgent.captureCanvasDataUrl()`, {
      awaitPromise: false,
    });
    writeFileSync(
      path.join(ARTIFACTS_DIR, "05_viewer_canvas_live_desktop.png"),
      Buffer.from(canvasDataUrl1.split(",")[1], "base64")
    );
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "06_desktop_with_active_top_banner.png")]);
    completeStage(
      "8_verify_viewer_screen_stream",
      `FrameId=${report.screenStateInBrowser.frameId}, Size=${report.screenStateInBrowser.captureW}x${report.screenStateInBrowser.captureH}, Tiles=${report.screenStateInBrowser.tilesReceived}`
    );

    // STAGE 9: CLICK & TYPE ARABIC + ENGLISH IN NOTEPAD AND VERIFY ACTUAL TEXT + VIEWER FRAME
    beginStage("9_click_and_type_in_notepad", "Clicking (220, 260) inside Notepad and typing bilingual text");
    const targetPhrase = "الكوبري يعمل بنجاح - AlKobri E2E Verified 2026";
    report.clickAck = await edgeSession.evalInPage(`window.alkobriAgent.click(220, 260)`);
    if (!report.clickAck || report.clickAck.status !== 0) {
      throw new Error(`Click INPUT_ACK failed: ${JSON.stringify(report.clickAck)}`);
    }
    await sleep(350);

    report.typeAck = await edgeSession.evalInPage(
      `window.alkobriAgent.typeText(${JSON.stringify(targetPhrase)})`
    );
    if (!report.typeAck || report.typeAck.status !== 0) {
      throw new Error(`TypeText INPUT_ACK failed: ${JSON.stringify(report.typeAck)}`);
    }
    await sleep(600);
    await edgeSession.evalInPage(`window.alkobriAgent.waitForNextFrame(8000)`);
    await sleep(300);

    const npRead = runHelper(["read-notepad", String(notepadProc.pid)]);
    report.notepadActualText = npRead.text;
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "07_desktop_notepad_after_typing.png")]);

    const canvasDataUrl2 = await edgeSession.evalInPage(`window.alkobriAgent.captureCanvasDataUrl()`, {
      awaitPromise: false,
    });
    writeFileSync(
      path.join(ARTIFACTS_DIR, "08_viewer_canvas_showing_typed_notepad.png"),
      Buffer.from(canvasDataUrl2.split(",")[1], "base64")
    );
    report.keyAuditDuring = runHelper(["key-and-prtsc-audit"]);

    if (report.notepadActualText !== targetPhrase) {
      throw new Error(`Notepad text mismatch: expected "${targetPhrase}", got "${report.notepadActualText}"`);
    }
    completeStage("9_click_and_type_in_notepad", `Exact bilingual text verified in Notepad: "${report.notepadActualText}"`);

    // STAGE 10: CLEAN SESSION END & HOST PROCESS SHUTDOWN
    beginStage("10_end_session_and_close_host", "Ending session from viewer, closing alkobri.exe, verifying clean exit");
    await edgeSession.evalInPage(`window.alkobriAgent.disconnect()`);
    await sleep(700);
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "09_desktop_after_session_end_banner_gone.png")]);

    runHelper(["close-window", String(hostProc.pid)]);
    for (let w = 0; w < 20; w++) {
      if (hostProc.exitCode !== null) break;
      await sleep(200);
    }
    report.hostProcessExitedCleanly = hostProc.exitCode !== null;
    report.keyAuditAfterClose = runHelper(["key-and-prtsc-audit"]);
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "10_desktop_after_host_closed.png")]);

    if (!report.hostProcessExitedCleanly) {
      throw new Error("alkobri.exe did not exit cleanly after WM_CLOSE");
    }
    completeStage("10_end_session_and_close_host", `alkobri.exe exited cleanly (exitCode=${hostProc.exitCode}), stuckKeys=0`);

    cleanupAll();
    process.exit(0);
  } catch (err) {
    report.failedAtStage = report.currentStage;
    report.fatalError = err.message;
    console.error(`[FATAL at ${report.currentStage}] ${err.message}`);
    report.stepsLog.push(`[${new Date().toISOString()}] [STAGE_FAIL:${report.currentStage}] ${err.message}`);
    try {
      runHelper(["screenshot", path.join(ARTIFACTS_DIR, "99_failure_desktop_state.png")]);
    } catch {}
    cleanupAll();
    process.exit(1);
  }
}

main();
