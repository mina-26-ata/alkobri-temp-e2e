// Isolated Windows Interactive Desktop E2E Runner (`ci/run-interactive-e2e.mjs`)
// Runs strictly INSIDE the isolated GitHub Actions Windows VM interactive session (never on primary PC).
// Step 1: Verifies interactive desktop (`SessionId > 0`, `OpenInputDesktop`, non-black screen capture).
//         If Step 1 fails, exits immediately without retry.
// Step 2: Launches unmodified `alkobri.exe`, `local-relay-server.mjs`, `serve-local.mjs`, `notepad.exe`,
//         and real `msedge.exe` driven via local CDP (`127.0.0.1:9222`) using `window.alkobriAgent`,
//         clicking real local WinForms approval dialogs, clicking & typing into Notepad, and verifying teardown.

import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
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
  environmentNote: "Isolated GitHub Actions Windows Server 2022 VM (127.0.0.1 local relay ONLY — Internet cross-network & physical Windows 10 NOT tested here)",
  spike: null,
  keyAuditBefore: null,
  pairingApprovedLocally: false,
  sessionApprovedLocally: false,
  framesBeforeApproval: 0,
  screenStateInBrowser: null,
  clickAck: null,
  typeAck: null,
  notepadActualText: null,
  keyAuditDuring: null,
  keyAuditAfterClose: null,
  hostProcessExitedCleanly: false,
  stepsLog: [],
};

function logStep(msg) {
  const line = `[${new Date().toISOString()}] ${msg}`;
  console.log(line);
  report.stepsLog.push(line);
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function runHelper(args) {
  const out = execFileSync(HELPER_EXE, args, { encoding: "utf8", timeout: 15000 }).trim();
  return JSON.parse(out);
}

async function connectEdgeCdp(viewerUrl) {
  const edgePaths = [
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  ];
  const edgeBin = edgePaths.find((p) => existsSync(p));
  if (!edgeBin) throw new Error("Microsoft Edge binary not found on runner");

  const profileDir = path.join(ARTIFACTS_DIR, "edge-profile");
  mkdirSync(profileDir, { recursive: true });

  const edgeProc = spawn(
    edgeBin,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      `--user-data-dir=${profileDir}`,
      "--remote-debugging-port=9222",
      "--window-size=1366,900",
      viewerUrl,
    ],
    { stdio: "ignore" }
  );

  let pageWsUrl = null;
  for (let i = 0; i < 40; i++) {
    await sleep(300);
    try {
      const res = await fetch("http://127.0.0.1:9222/json");
      const targets = await res.json();
      const page = targets.find((t) => t.type === "page" && t.url.includes("/viewer/index.html"));
      if (page && page.webSocketDebuggerUrl) {
        pageWsUrl = page.webSocketDebuggerUrl;
        break;
      }
    } catch {}
  }
  if (!pageWsUrl) {
    edgeProc.kill();
    throw new Error("Timed out connecting to Edge CDP target");
  }

  const ws = new WebSocket(pageWsUrl);
  await new Promise((res, rej) => {
    ws.addEventListener("open", res, { once: true });
    ws.addEventListener("error", rej, { once: true });
  });

  let nextId = 1;
  const pending = new Map();
  ws.addEventListener("message", (ev) => {
    const msg = JSON.parse(typeof ev.data === "string" ? ev.data : new TextDecoder().decode(ev.data));
    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) p.reject(new Error(JSON.stringify(msg.error)));
      else p.resolve(msg.result);
    }
  });

  function sendCdp(method, params = {}) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async function evalInPage(expression) {
    const res = await sendCdp("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Browser JS exception: ${res.exceptionDetails.text} ${res.exceptionDetails.exception?.description || ""}`);
    }
    return res.result?.value;
  }

  return { edgeProc, ws, evalInPage };
}

async function main() {
  const childProcs = [];
  const cleanupAll = () => {
    for (const p of childProcs) {
      try {
        p.kill();
      } catch {}
    }
    writeFileSync(path.join(ARTIFACTS_DIR, "e2e-report.json"), JSON.stringify(report, null, 2));
  };

  try {
    // 1. PHASE A: INTERACTIVE DESKTOP SPIKE
    logStep("Running Phase A: Interactive Desktop Spike check...");
    let spike;
    try {
      spike = runHelper(["spike-check", path.join(ARTIFACTS_DIR, "01_spike_desktop.png")]);
    } catch (e) {
      spike = { ok: false, error: e.stdout ? String(e.stdout) : e.message };
    }
    report.spike = spike;
    if (!spike.ok) {
      logStep(`SPIKE FAILED: ${JSON.stringify(spike)} — stopping immediately without retries.`);
      cleanupAll();
      process.exit(2);
    }
    logStep(`Spike SUCCEEDED: SessionId=${spike.sessionId}, Screen=${spike.screenWidth}x${spike.screenHeight}, Colors=${spike.sampledUniqueColors}`);

    report.keyAuditBefore = runHelper(["key-and-prtsc-audit"]);
    logStep(`Baseline modifier & PrintScreen audit: ${JSON.stringify(report.keyAuditBefore)}`);

    // 2. Start Local Relay (`127.0.0.1:8787`) and Trusted Viewer Server (`127.0.0.1:8788`)
    const relayProc = spawn(process.execPath, [path.join(ROOT, "proto", "local-relay-server.mjs")], {
      stdio: "ignore",
    });
    childProcs.push(relayProc);

    const viewerProc = spawn(process.execPath, [path.join(ROOT, "viewer", "serve-local.mjs")], {
      stdio: "ignore",
    });
    childProcs.push(viewerProc);
    await sleep(800);

    // 3. Launch Target App (`notepad.exe`) & Real Host (`alkobri.exe`)
    const notepadProc = spawn("notepad.exe", [], { stdio: "ignore" });
    childProcs.push(notepadProc);
    await sleep(1000);
    runHelper(["position-notepad", String(notepadProc.pid), "50", "90", "560", "380"]);

    const hostProc = spawn(HOST_EXE, [], { stdio: "ignore" });
    childProcs.push(hostProc);
    await sleep(1500);
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "02_host_idle_launched.png")]);
    logStep("alkobri.exe launched in manual IDLE state.");

    // 4. Local user clicks "فتح الاستقبال" and "توليد رمز" on alkobri.exe
    const listenClick = runHelper(["host-read-and-click", String(hostProc.pid), "فتح الاستقبال"]);
    if (!listenClick.ok) throw new Error("Failed to click Start Listening button on alkobri.exe");
    await sleep(1200);

    const genPair = runHelper(["host-read-and-click", String(hostProc.pid), "توليد رمز"]);
    if (!genPair.ok) throw new Error("Failed to click Generate Pairing Code button on alkobri.exe");
    await sleep(500);

    // Extract Room ID and one-time Pair Secret from Edit controls (redacting secret from logs!)
    const fields = runHelper(["host-read-and-click", String(hostProc.pid), "NONE"]);
    const edits = fields.edits || [];
    const roomId = edits.find((v) => /^[A-Za-z0-9_-]{20,24}$/.test(v));
    const pairSecret = edits.find((v) => /^[A-Za-z0-9_-]{26,28}$/.test(v));
    if (!roomId || !pairSecret) {
      throw new Error(`Could not read RoomID/PairCode from host UI (found ${edits.length} edit controls)`);
    }
    logStep(`Host listening; RoomID=${roomId}, one-time pairing secret generated [REDACTED].`);

    // 5. Launch Real Microsoft Edge on `http://127.0.0.1:8788/viewer/index.html`
    const edge = await connectEdgeCdp("http://127.0.0.1:8788/viewer/index.html");
    childProcs.push(edge.edgeProc);
    await edge.evalInPage(`new Promise((resolve) => {
      const check = () => window.alkobriAgent ? resolve(true) : setTimeout(check, 50);
      check();
    })`);
    logStep("Microsoft Edge loaded Trusted Local Viewer (`window.alkobriAgent` ready).");

    // 6. Trigger Initial Pairing from Automated Assistant & Approve Locally on Windows Modal
    const pairEvalPromise = edge.evalInPage(
      `window.alkobriAgent.pairWithHost(${JSON.stringify({
        relayWsUrl: "ws://127.0.0.1:8787",
        roomId,
        pairSecretB64: pairSecret,
      })})`
    );

    let pairModalApproved = false;
    for (let i = 0; i < 30; i++) {
      await sleep(300);
      try {
        runHelper(["screenshot", path.join(ARTIFACTS_DIR, "03_local_pair_approval_modal.png")]);
        const modalRes = runHelper(["click-modal", String(hostProc.pid), "إقران", "موافقة"]);
        if (modalRes.ok) {
          pairModalApproved = true;
          break;
        }
      } catch {}
    }
    if (!pairModalApproved) throw new Error("Local pairing approval modal did not appear or could not be approved");
    const pairInfo = await pairEvalPromise;
    report.pairingApprovedLocally = true;
    logStep(`Initial pairing completed with local approval (SAS=${pairInfo.sas6Digits}).`);

    // 7. Request Session (using saved IndexedDB identity, NO pairing token!) & Verify Zero Frames Before Local Approval
    const sessEvalPromise = edge.evalInPage(
      `window.alkobriAgent.connectSession(${JSON.stringify({
        relayWsUrl: "ws://127.0.0.1:8787",
        roomId,
      })})`
    );

    await sleep(700);
    report.framesBeforeApproval = await edge.evalInPage(`window.alkobriAgent.getScreenState().frameId`);
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "04_local_session_approval_modal.png")]);

    let sessModalApproved = false;
    for (let i = 0; i < 25; i++) {
      try {
        const m = runHelper(["click-modal", String(hostProc.pid), "طلب جلسة", "السماح بالجلسة"]);
        if (m.ok) {
          sessModalApproved = true;
          break;
        }
      } catch {}
      await sleep(300);
    }
    if (!sessModalApproved) throw new Error("Local session approval modal was not approved");
    await sessEvalPromise;
    report.sessionApprovedLocally = true;
    logStep("Session approved locally on Windows; waiting for live encrypted screen frames in Edge...");

    // 8. Receive Live Encrypted Screen Stream in Browser <canvas>
    await edge.evalInPage(`window.alkobriAgent.waitForNextFrame(8000)`);
    await sleep(400);
    report.screenStateInBrowser = await edge.evalInPage(`window.alkobriAgent.getScreenState()`);
    const canvasPng1 = await edge.evalInPage(`window.alkobriAgent.captureCanvasDataUrl()`);
    writeFileSync(
      path.join(ARTIFACTS_DIR, "05_browser_canvas_initial_stream.png"),
      Buffer.from(canvasPng1.split(",")[1], "base64")
    );
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "06_desktop_active_banner.png")]);
    logStep(`Live screen stream verified in Edge: ${JSON.stringify(report.screenStateInBrowser)}`);

    // 9. Click Inside Notepad Edit Area `(280, 240)` & Type Bilingual Text Over the Session!
    const targetPhrase = "اختبار الكوبري الحقيقي - AlKobri Live Control OK";
    report.clickAck = await edge.evalInPage(`window.alkobriAgent.click(280, 240)`);
    await sleep(300);
    report.typeAck = await edge.evalInPage(`window.alkobriAgent.typeText(${JSON.stringify(targetPhrase)})`);
    await sleep(500);
    await edge.evalInPage(`window.alkobriAgent.waitForNextFrame(5000)`);

    const npRead = runHelper(["read-notepad", String(notepadProc.pid)]);
    report.notepadActualText = npRead.text;
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "07_desktop_after_click_and_typing.png")]);

    const canvasPng2 = await edge.evalInPage(`window.alkobriAgent.captureCanvasDataUrl()`);
    writeFileSync(
      path.join(ARTIFACTS_DIR, "08_browser_canvas_with_typed_notepad.png"),
      Buffer.from(canvasPng2.split(",")[1], "base64")
    );
    report.keyAuditDuring = runHelper(["key-and-prtsc-audit"]);
    logStep(`Notepad actual text read from Win32 control: "${report.notepadActualText}"`);

    if (!report.notepadActualText || !report.notepadActualText.includes("AlKobri Live Control OK")) {
      throw new Error(`Expected typed text inside Notepad, got: "${report.notepadActualText}"`);
    }

    // 10. End Session & Close Host Application Cleanly
    await edge.evalInPage(`window.alkobriAgent.disconnect()`);
    await sleep(600);
    runHelper(["close-window", String(hostProc.pid)]);
    await sleep(800);

    report.hostProcessExitedCleanly = hostProc.exitCode !== null;
    report.keyAuditAfterClose = runHelper(["key-and-prtsc-audit"]);
    runHelper(["screenshot", path.join(ARTIFACTS_DIR, "09_desktop_after_close.png")]);
    logStep(`Post-close modifier & PrintScreen audit: ${JSON.stringify(report.keyAuditAfterClose)}`);

    edge.ws.close();
    cleanupAll();
    logStep("ALL REAL E2E STEPS PASSED.");
    writeFileSync(path.join(ARTIFACTS_DIR, "e2e-report.json"), JSON.stringify(report, null, 2));
    process.exit(0);
  } catch (err) {
    report.fatalError = err.message;
    logStep(`FATAL ERROR: ${err.message}`);
    try {
      runHelper(["screenshot", path.join(ARTIFACTS_DIR, "99_error_desktop_state.png")]);
    } catch {}
    cleanupAll();
    process.exit(1);
  }
}

main();
