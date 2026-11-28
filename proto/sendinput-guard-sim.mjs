// ALKOBRI-PROTO v1 — SendInput Return-Value Inspection, Partial-Execution Rollback,
// and Shared-Memory Lease Watchdog Algorithmic Reference Model.
// Pure in-memory model (zero Win32 syscalls) used for deterministic protocol & edge-case testing.

import { INPUT_ACK_STATUS } from "./wire-frames.mjs";

export const INPUT_KIND = {
  MOUSE: 0,
  KEYBOARD: 1,
};

export const KEYEVENTF = {
  EXTENDEDKEY: 0x0001,
  KEYUP: 0x0002,
  UNICODE: 0x0004,
};

export const MOUSEEVENTF = {
  MOVE: 0x0001,
  LEFTDOWN: 0x0002,
  LEFTUP: 0x0004,
  RIGHTDOWN: 0x0008,
  RIGHTUP: 0x0010,
  MIDDLEDOWN: 0x0020,
  MIDDLEUP: 0x0040,
  WHEEL: 0x0800,
  HWHEEL: 0x1000,
  VIRTUALDESK: 0x4000,
  ABSOLUTE: 0x8000,
};

// Exact Win32 Virtual-Key, ScanCode, and Extended-Key flag table.
// Mismatched EXTENDEDKEY between KEYDOWN and KEYUP leaves VK_LWIN / VK_RWIN / VK_SNAPSHOT stuck in win32k!
export const KEY_MAP = {
  MetaLeft: { vk: 0x5b, scan: 0x5b, extended: true },
  MetaRight: { vk: 0x5c, scan: 0x5c, extended: true },
  PrintScreen: { vk: 0x2c, scan: 0x37, extended: true },
  Enter: { vk: 0x0d, scan: 0x1c, extended: false },
  Escape: { vk: 0x1b, scan: 0x01, extended: false },
  Tab: { vk: 0x09, scan: 0x0f, extended: false },
  Backspace: { vk: 0x08, scan: 0x0e, extended: false },
  Space: { vk: 0x20, scan: 0x39, extended: false },
  Insert: { vk: 0x2d, scan: 0x52, extended: true },
  Delete: { vk: 0x2e, scan: 0x53, extended: true },
  Home: { vk: 0x24, scan: 0x47, extended: true },
  End: { vk: 0x23, scan: 0x4f, extended: true },
  PageUp: { vk: 0x21, scan: 0x49, extended: true },
  PageDown: { vk: 0x22, scan: 0x51, extended: true },
  ArrowUp: { vk: 0x26, scan: 0x48, extended: true },
  ArrowDown: { vk: 0x28, scan: 0x50, extended: true },
  ArrowLeft: { vk: 0x25, scan: 0x4b, extended: true },
  ArrowRight: { vk: 0x27, scan: 0x4d, extended: true },
};

for (let i = 0; i < 26; i++) {
  KEY_MAP[`Key${String.fromCharCode(65 + i)}`] = { vk: 0x41 + i, scan: 0, extended: false };
}
for (let i = 0; i < 10; i++) {
  KEY_MAP[`Digit${i}`] = { vk: 0x30 + i, scan: 0, extended: false };
}
for (let i = 1; i <= 12; i++) {
  KEY_MAP[`F${i}`] = { vk: 0x6f + i, scan: 0, extended: false };
}

export const MOD_KEY_MAP = {
  ctrl: { vk: 0xa2, scan: 0x1d, extended: false }, // VK_LCONTROL
  alt: { vk: 0xa4, scan: 0x38, extended: false }, // VK_LMENU
  shift: { vk: 0xa0, scan: 0x2a, extended: false }, // VK_LSHIFT
  win: { vk: 0x5b, scan: 0x5b, extended: true }, // VK_LWIN (MUST carry EXTENDEDKEY)
};

export function makeKeyEvent(spec, isUp) {
  let flags = spec.extended ? KEYEVENTF.EXTENDEDKEY : 0;
  if (isUp) flags |= KEYEVENTF.KEYUP;
  return {
    kind: INPUT_KIND.KEYBOARD,
    wVk: spec.vk,
    wScan: spec.scan,
    dwFlags: flags,
  };
}

export function buildKeyChordEvents({ mods = [], key }) {
  const keySpec = KEY_MAP[key];
  if (!keySpec) throw new Error(`Unmapped key: ${key}`);
  const modSpecs = mods.map((m) => {
    if (!MOD_KEY_MAP[m]) throw new Error(`Unmapped modifier: ${m}`);
    return MOD_KEY_MAP[m];
  });

  const downs = [...modSpecs.map((s) => makeKeyEvent(s, false)), makeKeyEvent(keySpec, false)];
  const ups = [makeKeyEvent(keySpec, true), ...[...modSpecs].reverse().map((s) => makeKeyEvent(s, true))];
  return [...downs, ...ups];
}

export function buildUnicodeTextEvents(text) {
  const events = [];
  for (let i = 0; i < text.length; i++) {
    const codeUnit = text.charCodeAt(i);
    if (codeUnit === 0x0a) {
      events.push(makeKeyEvent(KEY_MAP.Enter, false), makeKeyEvent(KEY_MAP.Enter, true));
    } else if (codeUnit === 0x09) {
      events.push(makeKeyEvent(KEY_MAP.Tab, false), makeKeyEvent(KEY_MAP.Tab, true));
    } else {
      events.push(
        { kind: INPUT_KIND.KEYBOARD, wVk: 0, wScan: codeUnit, dwFlags: KEYEVENTF.UNICODE },
        { kind: INPUT_KIND.KEYBOARD, wVk: 0, wScan: codeUnit, dwFlags: KEYEVENTF.UNICODE | KEYEVENTF.KEYUP }
      );
    }
  }
  return events;
}

function eventStateId(ev) {
  if (ev.kind === INPUT_KIND.KEYBOARD) {
    const ext = (ev.dwFlags & KEYEVENTF.EXTENDEDKEY) !== 0 ? 1 : 0;
    const uni = (ev.dwFlags & KEYEVENTF.UNICODE) !== 0 ? 1 : 0;
    return `K:${ev.wVk}:${ev.wScan}:${ext}:${uni}`;
  }
  if (ev.dwFlags & (MOUSEEVENTF.LEFTDOWN | MOUSEEVENTF.LEFTUP)) return "M:LEFT";
  if (ev.dwFlags & (MOUSEEVENTF.RIGHTDOWN | MOUSEEVENTF.RIGHTUP)) return "M:RIGHT";
  if (ev.dwFlags & (MOUSEEVENTF.MIDDLEDOWN | MOUSEEVENTF.MIDDLEUP)) return "M:MIDDLE";
  return null;
}

function isDownEvent(ev) {
  if (ev.kind === INPUT_KIND.KEYBOARD) {
    return (ev.dwFlags & KEYEVENTF.KEYUP) === 0;
  }
  return (ev.dwFlags & (MOUSEEVENTF.LEFTDOWN | MOUSEEVENTF.RIGHTDOWN | MOUSEEVENTF.MIDDLEDOWN)) !== 0;
}

function isUpEvent(ev) {
  if (ev.kind === INPUT_KIND.KEYBOARD) {
    return (ev.dwFlags & KEYEVENTF.KEYUP) !== 0;
  }
  return (ev.dwFlags & (MOUSEEVENTF.LEFTUP | MOUSEEVENTF.RIGHTUP | MOUSEEVENTF.MIDDLEUP)) !== 0;
}

export function makeMatchingReleaseEvent(downEv) {
  if (downEv.kind === INPUT_KIND.KEYBOARD) {
    return {
      kind: INPUT_KIND.KEYBOARD,
      wVk: downEv.wVk,
      wScan: downEv.wScan,
      dwFlags: downEv.dwFlags | KEYEVENTF.KEYUP,
    };
  }
  let upFlag = 0;
  if (downEv.dwFlags & MOUSEEVENTF.LEFTDOWN) upFlag = MOUSEEVENTF.LEFTUP;
  else if (downEv.dwFlags & MOUSEEVENTF.RIGHTDOWN) upFlag = MOUSEEVENTF.RIGHTUP;
  else if (downEv.dwFlags & MOUSEEVENTF.MIDDLEDOWN) upFlag = MOUSEEVENTF.MIDDLEUP;
  return {
    kind: INPUT_KIND.MOUSE,
    dx: downEv.dx ?? 0,
    dy: downEv.dy ?? 0,
    dwFlags: upFlag,
  };
}

/**
 * Computes unbalanced DOWN events within `events[0 .. insertedCount - 1]`
 * and returns compensating release events in strict LIFO (reverse) order.
 */
export function computeCompensatingReleases(events, insertedCount) {
  const activeMap = new Map();
  const limit = Math.min(events.length, Math.max(0, insertedCount));
  for (let i = 0; i < limit; i++) {
    const ev = events[i];
    const id = eventStateId(ev);
    if (!id) continue;
    if (isDownEvent(ev)) {
      activeMap.set(id, ev);
    } else if (isUpEvent(ev)) {
      activeMap.delete(id);
    }
  }
  return Array.from(activeMap.values())
    .reverse()
    .map((downEv) => ({ id: eventStateId(downEv), releaseEvent: makeMatchingReleaseEvent(downEv) }));
}

/**
 * Models the Shared-Memory Active Input Ledger (`Local\AlKobriActiveInput_<PID>`)
 * shared between `alkobri.exe` and `alkobri.exe --input-guard`.
 */
export class SharedInputLedger {
  constructor() {
    this.entries = new Map(); // id -> { releaseEvent, expiresAtMs }
  }

  recordPendingRelease(id, releaseEvent, expiresAtMs) {
    this.entries.set(id, { releaseEvent, expiresAtMs });
  }

  clearRelease(id) {
    this.entries.delete(id);
  }

  size() {
    return this.entries.size;
  }

  getExpiredEntries(nowMs) {
    const out = [];
    for (const [id, val] of this.entries.entries()) {
      if (nowMs >= val.expiresAtMs) {
        out.push({ id, ...val });
      }
    }
    return out;
  }

  getAllEntries() {
    return Array.from(this.entries.entries(), ([id, val]) => ({ id, ...val }));
  }
}

/**
 * Executes a batch of Win32 INPUT events, strictly checks the `SendInput` return count,
 * and handles partial execution (`0 < inserted < events.length`) via immediate LIFO rollback
 * plus shared-memory ledger persistence if rollback itself is blocked.
 */
export function executeSendInputChecked({
  events,
  sendInputFn,
  checkBlockReasonFn = () => "UIPI",
  ledger,
  nowMs = Date.now(),
  leaseDurationMs = 300,
}) {
  if (events.length === 0) {
    return { status: INPUT_ACK_STATUS.OK, insertedCount: 0, expectedCount: 0 };
  }

  // Pre-register all DOWN events in shared ledger BEFORE calling SendInput
  // so if taskkill /F hits mid-syscall or mid-drag, `--input-guard` knows what might be down.
  const preRegisteredIds = [];
  for (const ev of events) {
    if (isDownEvent(ev)) {
      const id = eventStateId(ev);
      if (id) {
        ledger.recordPendingRelease(id, makeMatchingReleaseEvent(ev), nowMs + leaseDurationMs);
        preRegisteredIds.push(id);
      }
    }
  }

  const inserted = sendInputFn(events);

  if (inserted === events.length) {
    for (const id of preRegisteredIds) ledger.clearRelease(id);
    return {
      status: INPUT_ACK_STATUS.OK,
      insertedCount: inserted,
      expectedCount: events.length,
    };
  }

  if (inserted === 0) {
    for (const id of preRegisteredIds) ledger.clearRelease(id);
    const reason = checkBlockReasonFn();
    return {
      status:
        reason === "DESKTOP_UNAVAILABLE"
          ? INPUT_ACK_STATUS.DESKTOP_UNAVAILABLE
          : INPUT_ACK_STATUS.BLOCKED_BY_UIPI,
      insertedCount: 0,
      expectedCount: events.length,
    };
  }

  // Partial execution: 0 < inserted < events.length
  // Clear everything first, then re-populate ONLY genuinely unbalanced events in events[0..inserted-1]
  for (const id of preRegisteredIds) ledger.clearRelease(id);
  const unbalanced = computeCompensatingReleases(events, inserted);

  if (unbalanced.length === 0) {
    return {
      status: INPUT_ACK_STATUS.PARTIAL_ROLLED_BACK,
      insertedCount: inserted,
      expectedCount: events.length,
    };
  }

  // Attempt immediate compensating release in LIFO order
  const rollbackBatch = unbalanced.map((u) => u.releaseEvent);
  const rollbackInserted = sendInputFn(rollbackBatch);

  if (rollbackInserted === rollbackBatch.length) {
    return {
      status: INPUT_ACK_STATUS.PARTIAL_ROLLED_BACK,
      insertedCount: inserted,
      expectedCount: events.length,
    };
  }

  // Rollback itself failed or was partial (e.g., UAC Secure Desktop appeared right after DOWN)!
  // Keep the remaining unreleased items in the shared ledger for retry / guard sweep.
  for (let i = rollbackInserted; i < unbalanced.length; i++) {
    ledger.recordPendingRelease(
      unbalanced[i].id,
      unbalanced[i].releaseEvent,
      nowMs // Immediately eligible for retry when desktop becomes available
    );
  }
  return {
    status: INPUT_ACK_STATUS.PARTIAL_RELEASE_PENDING,
    insertedCount: inserted,
    expectedCount: events.length,
  };
}

/**
 * Models the companion `alkobri.exe --input-guard` process behavior:
 * - Best-effort OS scheduling (NO hard real-time timing claims).
 * - Wakes on parent process termination (`onParentTerminated`) OR periodic lease check (`onPollTick`).
 * - Cannot recover if killed simultaneously with parent (`guardAlive === false`) or if SendInput is blocked by Secure Desktop.
 */
export class InputGuardCompanion {
  constructor({ ledger, sendInputFn }) {
    this.ledger = ledger;
    this.sendInputFn = sendInputFn;
    this.guardAlive = true;
    this.exited = false;
  }

  killGuard() {
    this.guardAlive = false;
    this.exited = true;
  }

  onPollTick(nowMs) {
    if (!this.guardAlive || this.exited) return { released: 0, remaining: this.ledger.size() };
    const expired = this.ledger.getExpiredEntries(nowMs);
    return this._flushEntries(expired);
  }

  onParentTerminated() {
    if (!this.guardAlive || this.exited) return { released: 0, remaining: this.ledger.size() };
    const all = this.ledger.getAllEntries();
    const res = this._flushEntries(all);
    this.exited = true;
    return res;
  }

  _flushEntries(items) {
    if (items.length === 0) return { released: 0, remaining: this.ledger.size() };
    const batch = items.map((x) => x.releaseEvent);
    const inserted = this.sendInputFn(batch);
    for (let i = 0; i < inserted; i++) {
      this.ledger.clearRelease(items[i].id);
    }
    return { released: inserted, remaining: this.ledger.size() };
  }
}
