using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace AlKobri.Host
{
    public sealed class InputExecutionResult
    {
        public byte AckStatus;
        public ushort InsertedCount;
        public ushort ExpectedCount;
        public WinInputStruct[] GeneratedBatch;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MouseInputData
    {
        public int Dx;
        public int Dy;
        public uint MouseData;
        public uint DwFlags;
        public uint Time;
        public IntPtr DwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KeybdInputData
    {
        public ushort WVk;
        public ushort WScan;
        public uint DwFlags;
        public uint Time;
        public IntPtr DwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct HardwareInputData
    {
        public uint UMsg;
        public ushort WParamL;
        public ushort WParamH;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct WinInputUnion
    {
        [FieldOffset(0)]
        public MouseInputData Mi;
        [FieldOffset(0)]
        public KeybdInputData Ki;
        [FieldOffset(0)]
        public HardwareInputData Hi;
    }

    // 40 bytes on x64 Windows (4-byte Type + 4-byte alignment pad + 32-byte union).
    [StructLayout(LayoutKind.Sequential)]
    public struct WinInputStruct
    {
        public uint Type;
        public WinInputUnion U;
    }

    /// <summary>Pending-release ledger: a shared memory view (companion process) or a plain in-process buffer.</summary>
    public sealed class SlotStore : IDisposable
    {
        private readonly MemoryMappedViewAccessor _view;
        private readonly byte[] _buf;
        public SlotStore(MemoryMappedViewAccessor view, byte[] buf) { _view = view; _buf = buf; }
        public int ReadInt32(int o) { return _view != null ? _view.ReadInt32(o) : BitConverter.ToInt32(_buf, o); }
        public long ReadInt64(int o) { return _view != null ? _view.ReadInt64(o) : BitConverter.ToInt64(_buf, o); }
        public uint ReadUInt32(int o) { return _view != null ? _view.ReadUInt32(o) : BitConverter.ToUInt32(_buf, o); }
        public ushort ReadUInt16(int o) { return _view != null ? _view.ReadUInt16(o) : BitConverter.ToUInt16(_buf, o); }
        private void Put(int o, byte[] b) { Buffer.BlockCopy(b, 0, _buf, o, b.Length); }
        public void Write(int o, int v) { if (_view != null) _view.Write(o, v); else Put(o, BitConverter.GetBytes(v)); }
        public void Write(int o, uint v) { if (_view != null) _view.Write(o, v); else Put(o, BitConverter.GetBytes(v)); }
        public void Write(int o, long v) { if (_view != null) _view.Write(o, v); else Put(o, BitConverter.GetBytes(v)); }
        public void Write(int o, ushort v) { if (_view != null) _view.Write(o, v); else Put(o, BitConverter.GetBytes(v)); }
        public void Dispose() { if (_view != null) _view.Dispose(); }
    }

    /// <summary>
    /// DPI-aware Windows input dispatcher for user-approved remote assistance sessions.
    /// Converts capture pixels to [0..65535] VIRTUALDESK space, inspects SendInput return counts,
    /// performs LIFO compensating rollback on partial insertion, and coordinates active leases
    /// in shared memory with the companion `--input-guard` process.
    /// </summary>
    public sealed class NativeInputExecutor : IDisposable
    {
        public const uint InputMouse = 0;
        public const uint InputKeyboard = 1;

        public const uint KeyExtended = 0x0001;
        public const uint KeyUp = 0x0002;
        public const uint KeyUnicode = 0x0004;

        public const uint MouseMove = 0x0001;
        public const uint MouseLeftDown = 0x0002;
        public const uint MouseLeftUp = 0x0004;
        public const uint MouseRightDown = 0x0008;
        public const uint MouseRightUp = 0x0010;
        public const uint MouseMiddleDown = 0x0020;
        public const uint MouseMiddleUp = 0x0040;
        public const uint MouseWheel = 0x0800;
        public const uint MouseHWheel = 0x1000;
        public const uint MouseVirtualDesk = 0x4000;
        public const uint MouseAbsolute = 0x8000;
        public const uint MouseAbsVirtualMove = MouseMove | MouseAbsolute | MouseVirtualDesk; // 0xC001

        public const byte AckOk = 0;
        public const byte AckOutOfBounds = 1;
        public const byte AckRateLimited = 2;
        public const byte AckBlockedByUipi = 3;
        public const byte AckDesktopUnavailable = 4;
        public const byte AckPartialRolledBack = 5;
        public const byte AckPartialReleasePending = 6;
        public const byte AckHoldStateError = 7;
        public const byte AckHoldExpired = 8;
        public static long HoldLeaseMs = 5000; // static (not const) so tests can shorten it
        public static long HoldMaxMs = 30000;

        private const int MaxSlots = 16;
        private const int SlotSizeBytes = 24;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint SendInput(uint nInputs, [In] WinInputStruct[] pInputs, int cbSize);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll")]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, uint TokenInformationLength, out uint ReturnLength);

        [DllImport("advapi32.dll")]
        private static extern IntPtr GetSidSubAuthorityCount(IntPtr pSid);

        [DllImport("advapi32.dll")]
        private static extern IntPtr GetSidSubAuthority(IntPtr pSid, int nSubAuthority);

        private const uint ProcessQueryLimitedInformation = 0x1000;
        private const uint TokenQueryAccess = 0x0008;
        private const int TokenIntegrityLevelInfo = 25;

        // Integrity level of a process token (0x2000 medium, 0x3000 high, 0x4000 system), or -1 when unknown.
        // Another process whose token we cannot open from our own level is treated as elevated above us:
        // that is exactly the UIPI case this check exists to catch.
        private static int QueryProcessIntegrityLevel(IntPtr hProcess, bool own)
        {
            IntPtr token = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(hProcess, TokenQueryAccess, out token))
                    return own ? -1 : 0x3000;
                uint needed = 0;
                GetTokenInformation(token, TokenIntegrityLevelInfo, IntPtr.Zero, 0, out needed);
                if (needed < 8 || needed > 1024) return -1;
                IntPtr buf = System.Runtime.InteropServices.Marshal.AllocHGlobal((int)needed);
                try
                {
                    uint outLen;
                    if (!GetTokenInformation(token, TokenIntegrityLevelInfo, buf, needed, out outLen)) return -1;
                    IntPtr sid = System.Runtime.InteropServices.Marshal.ReadIntPtr(buf); // TOKEN_MANDATORY_LABEL.Label
                    if (sid == IntPtr.Zero) return -1;
                    int count = System.Runtime.InteropServices.Marshal.ReadByte(GetSidSubAuthorityCount(sid));
                    if (count < 1) return -1;
                    return System.Runtime.InteropServices.Marshal.ReadInt32(GetSidSubAuthority(sid, count - 1));
                }
                finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(buf); }
            }
            catch { return -1; }
            finally { if (token != IntPtr.Zero) CloseHandle(token); }
        }

        // True when the foreground window belongs to a process above our integrity level. UIPI silently
        // drops SendInput from a lower-integrity process then, so we must report the block instead of
        // acking a successful insert. When we cannot tell, we proceed: wrongly blocking all input is worse.
        private static bool ForegroundOutranksUs()
        {
            IntPtr hProc = IntPtr.Zero;
            try
            {
                IntPtr hwnd = GetForegroundWindow();
                if (hwnd == IntPtr.Zero) return false;
                uint pid;
                GetWindowThreadProcessId(hwnd, out pid);
                if (pid == 0) return false;
                hProc = OpenProcess(ProcessQueryLimitedInformation, false, pid);
                if (hProc == IntPtr.Zero) return false;
                int own = QueryProcessIntegrityLevel(GetCurrentProcess(), true);
                if (own < 0) return false;
                int fg = QueryProcessIntegrityLevel(hProc, false);
                if (fg < 0) return false;
                return fg > own;
            }
            catch { return false; }
            finally { if (hProc != IntPtr.Zero) CloseHandle(hProc); }
        }

        private readonly Func<WinInputStruct[], uint> _sendFn;
        private readonly Func<bool> _desktopCheckFn;
        private MemoryMappedFile _mmf;
        private SlotStore _accessor;
        private readonly string _mapName;

        public NativeInputExecutor(string sharedMapName, Func<WinInputStruct[], uint> customSender, Func<bool> customDesktopCheck)
        {
            _mapName = sharedMapName;
            // Always keep the pending-release ledger. Without a shared map name it is an anonymous
            // in-process mapping, so stuck-key release (partial SendInput, stop, lease expiry) still works.
            if (!string.IsNullOrEmpty(sharedMapName))
            {
                _mmf = MemoryMappedFile.CreateOrOpen(sharedMapName, MaxSlots * SlotSizeBytes);
                _accessor = new SlotStore(_mmf.CreateViewAccessor(0, MaxSlots * SlotSizeBytes), null);
            }
            else
            {
                _accessor = new SlotStore(null, new byte[MaxSlots * SlotSizeBytes]);
            }
            _sendFn = customSender ?? SendViaWin32;
            _desktopCheckFn = customDesktopCheck ?? IsInputDesktopAvailable;
        }

        public string SharedMapName
        {
            get { return _mapName; }
        }

        public static void EnablePerMonitorDpiAwareness()
        {
            try
            {
                // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
                if (SetProcessDpiAwarenessContext(new IntPtr(-4)))
                    return;
            }
            catch { }
            try { SetProcessDPIAware(); } catch { }
        }

        public static void MapPixelToVirtualDeskNormalized(
            int px,
            int py,
            Rectangle captureBounds,
            Rectangle virtualScreenBounds,
            out int normDx,
            out int normDy)
        {
            if (virtualScreenBounds.Width <= 0 || virtualScreenBounds.Height <= 0)
                throw new ArgumentException("Invalid virtual screen bounds");

            long globalX = (long)captureBounds.Left + px;
            long globalY = (long)captureBounds.Top + py;
            long relX = globalX - virtualScreenBounds.Left;
            long relY = globalY - virtualScreenBounds.Top;

            long halfStepX = (65536L + (2L * virtualScreenBounds.Width) - 1L) / (2L * virtualScreenBounds.Width);
            long halfStepY = (65536L + (2L * virtualScreenBounds.Height) - 1L) / (2L * virtualScreenBounds.Height);

            long dx = ((relX * 65536L) / virtualScreenBounds.Width) + halfStepX;
            long dy = ((relY * 65536L) / virtualScreenBounds.Height) + halfStepY;

            if (dx < 0) dx = 0; else if (dx > 65535) dx = 65535;
            if (dy < 0) dy = 0; else if (dy > 65535) dy = 65535;

            normDx = (int)dx;
            normDy = (int)dy;
        }

        private readonly object _gate = new object();
        private volatile bool _inputStopped = true; // no input until a locally approved session starts it

        /// <summary>Allows input (called only after the local consent dialog approved a session).</summary>
        public void ResumeInput() { lock (_gate) { _inputStopped = false; } }

        /// <summary>Blocks all further input and releases anything still held. Serialised with ExecuteCommand.</summary>
        public void StopInput()
        {
            lock (_gate)
            {
                _inputStopped = true;
                FlushPendingReleases();
            }
        }

        public bool InputStopped { get { return _inputStopped; } }

        public InputExecutionResult ExecuteCommand(
            Dictionary<string, object> cmd,
            Rectangle captureBounds,
            Rectangle virtualBounds)
        {
            lock (_gate)
            {
                if (_inputStopped)
                    return new InputExecutionResult { AckStatus = AckDesktopUnavailable, InsertedCount = 0, ExpectedCount = 0, GeneratedBatch = new WinInputStruct[0] };
                if (ForegroundOutranksUs())
                    return new InputExecutionResult { AckStatus = AckBlockedByUipi, InsertedCount = 0, ExpectedCount = 0, GeneratedBatch = new WinInputStruct[0] };
                return ExecuteCommandCore(cmd, captureBounds, virtualBounds);
            }
        }

        // ---- bounded held mouse button (UNCOMPILED, UNTESTED on Windows) --------------------
        private bool _holdActive;
        private string _holdButton = "left";
        private long _holdBeginMs;
        private long _holdRenewMs;
        private int _holdSlot = -1;

        private static long NowMs() { return DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(); }

        private static InputExecutionResult HoldResult(byte status, ushort inserted, ushort expected)
        {
            return new InputExecutionResult { AckStatus = status, InsertedCount = inserted, ExpectedCount = expected, GeneratedBatch = new WinInputStruct[0] };
        }

        private WinInputStruct HoldReleaseEvent()
        {
            // Button-up at the current cursor position (no absolute move), same as the ledger release.
            return MakeMouseEvent(0, 0, 0, _holdButton == "right" ? MouseRightUp : MouseLeftUp);
        }

        /// <summary>Releases a held button. Returns true when nothing is left down. Caller holds _gate.</summary>
        private bool ReleaseHoldLocked()
        {
            if (!_holdActive) return true;
            uint ins = _sendFn(new WinInputStruct[] { HoldReleaseEvent() });
            if (ins != 1) return false; // keep state and ledger slot so the next sweep/flush retries
            ClearSlots(_holdSlot >= 0 ? new List<int> { _holdSlot } : new List<int>());
            _holdSlot = -1;
            _holdActive = false;
            return true;
        }

        /// <summary>Lease (5 s since last renew) and total cap (30 s). Returns true if it released. Caller holds _gate.</summary>
        private bool TickHoldLocked()
        {
            if (!_holdActive) return false;
            long now = NowMs();
            if (now - _holdRenewMs >= HoldLeaseMs || now - _holdBeginMs >= HoldMaxMs)
            {
                ReleaseHoldLocked();
                return true;
            }
            return false;
        }

        private void TouchHoldSlot(long expiresAtMs)
        {
            if (_accessor != null && _holdSlot >= 0) _accessor.Write(_holdSlot * SlotSizeBytes + 16, expiresAtMs);
        }

        private InputExecutionResult ExecuteHoldLocked(string op, Dictionary<string, object> cmd, Rectangle captureBounds, Rectangle virtualBounds, bool expired)
        {
            long now = NowMs();
            if (op == "mouse_hold_begin")
            {
                if (_holdActive) return HoldResult(AckHoldStateError, 0, 0);
                string button = GetStr(cmd, "button");
                if (button != "left" && button != "right") return OutOfBoundsResult();
                int x = GetInt(cmd, "x", -1), y = GetInt(cmd, "y", -1);
                if (!InBounds(x, y, captureBounds)) return OutOfBoundsResult();
                int dx, dy;
                MapPixelToVirtualDeskNormalized(x, y, captureBounds, virtualBounds, out dx, out dy);
                _holdButton = button;
                WinInputStruct[] batch = new WinInputStruct[]
                {
                    MakeMouseEvent(dx, dy, 0, MouseAbsVirtualMove),
                    MakeMouseEvent(dx, dy, 0, button == "right" ? MouseRightDown : MouseLeftDown)
                };
                // Pre-register the release in the ledger BEFORE the press so a crash cannot leave it stuck.
                _holdSlot = WriteSlot(HoldReleaseEvent(), now + HoldLeaseMs);
                uint ins = _sendFn(batch);
                if (ins == (uint)batch.Length)
                {
                    _holdActive = true; _holdBeginMs = now; _holdRenewMs = now;
                    return HoldResult(AckOk, (ushort)ins, (ushort)batch.Length);
                }
                // The press is the second event: ins < 2 means the button never went down.
                ClearSlots(_holdSlot >= 0 ? new List<int> { _holdSlot } : new List<int>());
                _holdSlot = -1;
                return HoldResult(ins == 0 ? (_desktopCheckFn() ? AckBlockedByUipi : AckDesktopUnavailable) : AckPartialRolledBack, (ushort)ins, (ushort)batch.Length);
            }
            if (!_holdActive) return HoldResult(expired ? AckHoldExpired : AckHoldStateError, 0, 0);
            if (op == "mouse_hold_renew")
            {
                _holdRenewMs = now; TouchHoldSlot(now + HoldLeaseMs);
                return HoldResult(AckOk, 0, 0);
            }
            if (op == "mouse_hold_move")
            {
                int x = GetInt(cmd, "x", -1), y = GetInt(cmd, "y", -1);
                if (!InBounds(x, y, captureBounds)) return OutOfBoundsResult();
                int dx, dy;
                MapPixelToVirtualDeskNormalized(x, y, captureBounds, virtualBounds, out dx, out dy);
                uint ins = _sendFn(new WinInputStruct[] { MakeMouseEvent(dx, dy, 0, MouseAbsVirtualMove) });
                if (ins != 1) return HoldResult(AckDesktopUnavailable, (ushort)ins, 1);
                _holdRenewMs = now; TouchHoldSlot(now + HoldLeaseMs);
                return HoldResult(AckOk, 1, 1);
            }
            // mouse_hold_end: optional final move, then release
            if (cmd.ContainsKey("x"))
            {
                int x = GetInt(cmd, "x", -1), y = GetInt(cmd, "y", -1);
                if (!InBounds(x, y, captureBounds)) return OutOfBoundsResult();
                int dx, dy;
                MapPixelToVirtualDeskNormalized(x, y, captureBounds, virtualBounds, out dx, out dy);
                _sendFn(new WinInputStruct[] { MakeMouseEvent(dx, dy, 0, MouseAbsVirtualMove) });
            }
            return HoldResult(ReleaseHoldLocked() ? AckOk : AckPartialReleasePending, 0, 0);
        }

        private InputExecutionResult ExecuteCommandCore(
            Dictionary<string, object> cmd,
            Rectangle captureBounds,
            Rectangle virtualBounds)
        {
            string op = GetStr(cmd, "op");
            bool holdExpired = TickHoldLocked();
            if (op != null && op.StartsWith("mouse_hold_"))
                return ExecuteHoldLocked(op, cmd, captureBounds, virtualBounds, holdExpired);
            // No other input while a button is held (no chords, clicks, text, wheel, drag).
            if (_holdActive && op != "request_keyframe")
                return HoldResult(AckHoldStateError, 0, 0);
            if (op == "input_batch")
                return ExecuteInputBatchLocked(cmd, captureBounds, virtualBounds);
            List<WinInputStruct> events = new List<WinInputStruct>();
            long leaseMs = 300;

            if (op == "mouse_move")
            {
                int x = GetInt(cmd, "x", -1);
                int y = GetInt(cmd, "y", -1);
                if (!InBounds(x, y, captureBounds))
                    return OutOfBoundsResult();
                int dx, dy;
                MapPixelToVirtualDeskNormalized(x, y, captureBounds, virtualBounds, out dx, out dy);
                events.Add(MakeMouseEvent(dx, dy, 0, MouseAbsVirtualMove));
            }
            else if (op == "mouse_click")
            {
                int x = GetInt(cmd, "x", -1);
                int y = GetInt(cmd, "y", -1);
                if (!InBounds(x, y, captureBounds))
                    return OutOfBoundsResult();
                int dx, dy;
                MapPixelToVirtualDeskNormalized(x, y, captureBounds, virtualBounds, out dx, out dy);

                string button = GetStr(cmd, "button");
                int count = GetInt(cmd, "count", 1) == 2 ? 2 : 1;
                uint downFlag = button == "right" ? MouseRightDown : (button == "middle" ? MouseMiddleDown : MouseLeftDown);
                uint upFlag = button == "right" ? MouseRightUp : (button == "middle" ? MouseMiddleUp : MouseLeftUp);

                List<KeySpec> mods = ParseMods(cmd);
                for (int i = 0; i < mods.Count; i++) events.Add(MakeKeyEvent(mods[i], false));
                events.Add(MakeMouseEvent(dx, dy, 0, MouseAbsVirtualMove));
                for (int c = 0; c < count; c++)
                {
                    events.Add(MakeMouseEvent(dx, dy, 0, downFlag));
                    events.Add(MakeMouseEvent(dx, dy, 0, upFlag));
                }
                for (int i = mods.Count - 1; i >= 0; i--) events.Add(MakeKeyEvent(mods[i], true));
            }
            else if (op == "mouse_drag")
            {
                leaseMs = 2000;
                int fx = GetInt(cmd, "from_x", -1);
                int fy = GetInt(cmd, "from_y", -1);
                int tx = GetInt(cmd, "to_x", -1);
                int ty = GetInt(cmd, "to_y", -1);
                int dur = GetInt(cmd, "duration_ms", 250);
                if (!InBounds(fx, fy, captureBounds) || !InBounds(tx, ty, captureBounds))
                    return OutOfBoundsResult();
                if (dur < 50) dur = 50; else if (dur > 1500) dur = 1500;

                string button = GetStr(cmd, "button");
                uint downFlag = button == "right" ? MouseRightDown : MouseLeftDown;
                uint upFlag = button == "right" ? MouseRightUp : MouseLeftUp;

                int sdx, sdy, edx, edy;
                MapPixelToVirtualDeskNormalized(fx, fy, captureBounds, virtualBounds, out sdx, out sdy);
                MapPixelToVirtualDeskNormalized(tx, ty, captureBounds, virtualBounds, out edx, out edy);

                int steps = Math.Max(2, Math.Min(16, dur / 40));
                events.Add(MakeMouseEvent(sdx, sdy, 0, MouseAbsVirtualMove));
                events.Add(MakeMouseEvent(sdx, sdy, 0, downFlag));
                for (int s = 1; s <= steps; s++)
                {
                    int ix = fx + ((tx - fx) * s) / steps;
                    int iy = fy + ((ty - fy) * s) / steps;
                    int idx, idy;
                    MapPixelToVirtualDeskNormalized(ix, iy, captureBounds, virtualBounds, out idx, out idy);
                    events.Add(MakeMouseEvent(idx, idy, 0, MouseAbsVirtualMove));
                }
                events.Add(MakeMouseEvent(edx, edy, 0, upFlag));
            }
            else if (op == "mouse_wheel")
            {
                int x = GetInt(cmd, "x", -1);
                int y = GetInt(cmd, "y", -1);
                if (!InBounds(x, y, captureBounds))
                    return OutOfBoundsResult();
                int dx, dy;
                MapPixelToVirtualDeskNormalized(x, y, captureBounds, virtualBounds, out dx, out dy);
                int wheelDy = GetInt(cmd, "dy", 0);
                int wheelDx = GetInt(cmd, "dx", 0);
                events.Add(MakeMouseEvent(dx, dy, 0, MouseAbsVirtualMove));
                if (wheelDy != 0) events.Add(MakeMouseEvent(dx, dy, unchecked((uint)wheelDy), MouseWheel));
                if (wheelDx != 0) events.Add(MakeMouseEvent(dx, dy, unchecked((uint)wheelDx), MouseHWheel));
            }
            else if (op == "key_chord")
            {
                string keyCode = GetStr(cmd, "key");
                KeySpec target;
                if (!TryMapKeyCode(keyCode, out target))
                    return OutOfBoundsResult();
                List<KeySpec> mods = ParseMods(cmd);
                for (int i = 0; i < mods.Count; i++) events.Add(MakeKeyEvent(mods[i], false));
                events.Add(MakeKeyEvent(target, false));
                events.Add(MakeKeyEvent(target, true));
                for (int i = mods.Count - 1; i >= 0; i--) events.Add(MakeKeyEvent(mods[i], true));
            }
            else if (op == "text_type")
            {
                string text = GetStr(cmd, "text");
                if (string.IsNullOrEmpty(text) || text.Length > 512)
                    return OutOfBoundsResult();
                for (int i = 0; i < text.Length; i++)
                {
                    char ch = text[i];
                    if (ch == '\r') continue;
                    if (ch == '\n')
                    {
                        KeySpec enter = new KeySpec(0x0D, 0x1C, false);
                        events.Add(MakeKeyEvent(enter, false));
                        events.Add(MakeKeyEvent(enter, true));
                    }
                    else if (ch == '\t')
                    {
                        KeySpec tab = new KeySpec(0x09, 0x0F, false);
                        events.Add(MakeKeyEvent(tab, false));
                        events.Add(MakeKeyEvent(tab, true));
                    }
                    else
                    {
                        events.Add(MakeUnicodeEvent(ch, false));
                        events.Add(MakeUnicodeEvent(ch, true));
                    }
                }
            }

            WinInputStruct[] batch = events.ToArray();
            return DispatchCheckedBatch(batch, leaseMs);
        }

        // ---- input_batch: timed step sequences (real waits on the host) -----------------
        private const int MaxBatchSteps = 96;
        private const int MaxBatchStepWaitMs = 2000;
        private const int MaxBatchTotalWaitMs = 6000;
        private const long BatchButtonLeaseMs = 3000;

        private static bool GetBool(Dictionary<string, object> d, string k)
        {
            object v;
            if (!d.TryGetValue(k, out v) || v == null) return false;
            if (v is bool) return (bool)v;
            return Convert.ToString(v) == "true";
        }

        // Bounded timed sequence: atomic ops plus "wait" and "mouse_button" steps,
        // executed with REAL delays between SendInput calls (timed gestures such as
        // press-hold-drag on web knobs, which an atomic SendInput burst cannot do).
        // Total wait is capped well under the 20s transport keepalive. Aborts on the first
        // non-OK step and force-releases any button still held. One ACK for the batch.
        private InputExecutionResult ExecuteInputBatchLocked(
            Dictionary<string, object> cmd,
            Rectangle captureBounds,
            Rectangle virtualBounds)
        {
            object stepsObj;
            if (!cmd.TryGetValue("steps", out stepsObj) || stepsObj == null) return OutOfBoundsResult();
            System.Collections.IList steps = stepsObj as System.Collections.IList;
            if (steps == null || steps.Count == 0 || steps.Count > MaxBatchSteps) return OutOfBoundsResult();

            // Pre-validate the whole batch before injecting anything.
            int totalWait = 0;
            Dictionary<string, bool> pressedCheck = new Dictionary<string, bool>();
            foreach (object so in steps)
            {
                Dictionary<string, object> step = so as Dictionary<string, object>;
                if (step == null) return OutOfBoundsResult();
                string sop = GetStr(step, "op");
                if (sop == "wait")
                {
                    int w = GetInt(step, "ms", 0);
                    if (w < 0 || w > MaxBatchStepWaitMs) return OutOfBoundsResult();
                    totalWait += w;
                }
                else if (sop == "mouse_button")
                {
                    string b = GetStr(step, "button");
                    if (b != "left" && b != "right") return OutOfBoundsResult();
                    if (GetBool(step, "down"))
                    {
                        if (pressedCheck.ContainsKey(b)) return OutOfBoundsResult();
                        pressedCheck[b] = true;
                    }
                    else
                    {
                        if (!pressedCheck.ContainsKey(b)) return OutOfBoundsResult();
                        pressedCheck.Remove(b);
                    }
                }
                else if (sop == "input_batch" || sop == null || sop.StartsWith("mouse_hold_"))
                {
                    return OutOfBoundsResult();
                }
            }
            if (totalWait > MaxBatchTotalWaitMs || pressedCheck.Count != 0) return OutOfBoundsResult();

            int inserted = 0, expected = 0;
            HashSet<string> pressedNow = new HashSet<string>();
            foreach (object so in steps)
            {
                Dictionary<string, object> step = (Dictionary<string, object>)so;
                string sop = GetStr(step, "op");
                if (sop == "wait")
                {
                    System.Threading.Thread.Sleep(GetInt(step, "ms", 0));
                    continue;
                }
                InputExecutionResult r;
                if (sop == "mouse_button")
                {
                    r = ExecuteMouseButtonLocked(step, captureBounds, virtualBounds, pressedNow);
                }
                else
                {
                    r = ExecuteCommandCore(step, captureBounds, virtualBounds);
                }
                inserted += r.InsertedCount;
                expected += r.ExpectedCount;
                if (r.AckStatus != AckOk)
                {
                    ForceReleaseButtonsLocked(pressedNow);
                    return new InputExecutionResult { AckStatus = r.AckStatus, InsertedCount = (ushort)inserted, ExpectedCount = (ushort)expected, GeneratedBatch = new WinInputStruct[0] };
                }
            }
            ForceReleaseButtonsLocked(pressedNow);
            return new InputExecutionResult { AckStatus = AckOk, InsertedCount = (ushort)inserted, ExpectedCount = (ushort)expected, GeneratedBatch = new WinInputStruct[0] };
        }

        private InputExecutionResult ExecuteMouseButtonLocked(
            Dictionary<string, object> step,
            Rectangle captureBounds,
            Rectangle virtualBounds,
            HashSet<string> pressedNow)
        {
            string button = GetStr(step, "button");
            bool down = GetBool(step, "down");
            List<WinInputStruct> events = new List<WinInputStruct>();
            object xo;
            if (step.TryGetValue("x", out xo) && xo != null)
            {
                int x = GetInt(step, "x", -1), y = GetInt(step, "y", -1);
                if (!InBounds(x, y, captureBounds)) return OutOfBoundsResult();
                int dx, dy;
                MapPixelToVirtualDeskNormalized(x, y, captureBounds, virtualBounds, out dx, out dy);
                events.Add(MakeMouseEvent(dx, dy, 0, MouseAbsVirtualMove));
            }
            uint flag = button == "right"
                ? (down ? MouseRightDown : MouseRightUp)
                : (down ? MouseLeftDown : MouseLeftUp);
            events.Add(MakeMouseEvent(0, 0, 0, flag));
            InputExecutionResult res = DispatchCheckedBatch(events.ToArray(), BatchButtonLeaseMs);
            if (res.AckStatus == AckOk)
            {
                if (down) pressedNow.Add(button); else pressedNow.Remove(button);
            }
            return res;
        }

        private void ForceReleaseButtonsLocked(HashSet<string> pressedNow)
        {
            if (pressedNow.Count == 0) return;
            List<WinInputStruct> events = new List<WinInputStruct>();
            foreach (string b in pressedNow)
                events.Add(MakeMouseEvent(0, 0, 0, b == "right" ? MouseRightUp : MouseLeftUp));
            _sendFn(events.ToArray());
            pressedNow.Clear();
        }

        public InputExecutionResult DispatchCheckedBatch(WinInputStruct[] batch, long leaseMs)
        {
            if (batch == null || batch.Length == 0)
            {
                return new InputExecutionResult { AckStatus = AckOk, InsertedCount = 0, ExpectedCount = 0, GeneratedBatch = new WinInputStruct[0] };
            }

            long expiresAtMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + leaseMs;
            List<int> preSlots = PreRegisterDownEvents(batch, expiresAtMs);

            uint inserted = _sendFn(batch);
            ushort expected = (ushort)batch.Length;

            if (inserted == batch.Length)
            {
                ClearSlots(preSlots);
                return new InputExecutionResult { AckStatus = AckOk, InsertedCount = (ushort)inserted, ExpectedCount = expected, GeneratedBatch = batch };
            }

            if (inserted == 0)
            {
                ClearSlots(preSlots);
                byte status = _desktopCheckFn() ? AckBlockedByUipi : AckDesktopUnavailable;
                return new InputExecutionResult { AckStatus = status, InsertedCount = 0, ExpectedCount = expected, GeneratedBatch = batch };
            }

            // Partial insertion (0 < inserted < batch.Length): LIFO compensating rollback
            ClearSlots(preSlots);
            WinInputStruct[] rollback = ComputeUnbalancedReleases(batch, (int)inserted);
            if (rollback.Length == 0)
            {
                return new InputExecutionResult { AckStatus = AckPartialRolledBack, InsertedCount = (ushort)inserted, ExpectedCount = expected, GeneratedBatch = batch };
            }

            uint rbInserted = _sendFn(rollback);
            if (rbInserted == rollback.Length)
            {
                return new InputExecutionResult { AckStatus = AckPartialRolledBack, InsertedCount = (ushort)inserted, ExpectedCount = expected, GeneratedBatch = batch };
            }

            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            for (int i = (int)rbInserted; i < rollback.Length; i++)
            {
                WriteSlot(rollback[i], nowMs);
            }
            return new InputExecutionResult { AckStatus = AckPartialReleasePending, InsertedCount = (ushort)inserted, ExpectedCount = expected, GeneratedBatch = batch };
        }

        public void FlushPendingReleases()
        {
            lock (_gate)
            {
                ReleaseHoldLocked();
                if (_accessor == null) return;
                FlushSharedMemory(_accessor, _sendFn, false);
                if (_holdActive && _holdSlot >= 0 && _accessor != null && _accessor.ReadInt32(_holdSlot * SlotSizeBytes) == 0) { _holdActive = false; _holdSlot = -1; } // ledger/guard already released it
            }
        }

        public void SweepExpiredLeases()
        {
            lock (_gate)
            {
                TickHoldLocked();
                if (_accessor == null) return;
                FlushSharedMemory(_accessor, _sendFn, true);
                if (_holdActive && _holdSlot >= 0 && _accessor != null && _accessor.ReadInt32(_holdSlot * SlotSizeBytes) == 0) { _holdActive = false; _holdSlot = -1; } // ledger/guard already released it
            }
        }

        private static void FlushSharedMemory(SlotStore acc, Func<WinInputStruct[], uint> sender, bool expiredOnly)
        {
            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            for (int s = 0; s < MaxSlots; s++)
            {
                int baseOff = s * SlotSizeBytes;
                int active = acc.ReadInt32(baseOff);
                if (active == 0) continue;
                long expMs = acc.ReadInt64(baseOff + 16);
                if (expiredOnly && nowMs < expMs) continue;

                uint type = acc.ReadUInt32(baseOff + 4);
                ushort vk = acc.ReadUInt16(baseOff + 8);
                ushort scan = acc.ReadUInt16(baseOff + 10);
                uint flags = acc.ReadUInt32(baseOff + 12);

                WinInputStruct rel = new WinInputStruct { Type = type };
                if (type == InputKeyboard)
                {
                    rel.U.Ki.WVk = vk;
                    rel.U.Ki.WScan = scan;
                    rel.U.Ki.DwFlags = flags;
                }
                else
                {
                    rel.U.Mi.DwFlags = flags;
                }

                if (sender(new WinInputStruct[] { rel }) == 1)
                {
                    acc.Write(baseOff, 0);
                }
            }
        }

        private List<int> PreRegisterDownEvents(WinInputStruct[] batch, long expiresAtMs)
        {
            List<int> slots = new List<int>();
            if (_accessor == null) return slots;
            for (int i = 0; i < batch.Length; i++)
            {
                if (IsDownEvent(batch[i]))
                {
                    int idx = WriteSlot(MakeReleaseEvent(batch[i]), expiresAtMs);
                    if (idx >= 0) slots.Add(idx);
                }
            }
            return slots;
        }

        private int WriteSlot(WinInputStruct rel, long expiresAtMs)
        {
            if (_accessor == null) return -1;
            for (int s = 0; s < MaxSlots; s++)
            {
                int baseOff = s * SlotSizeBytes;
                if (_accessor.ReadInt32(baseOff) == 0)
                {
                    _accessor.Write(baseOff + 4, rel.Type);
                    _accessor.Write(baseOff + 8, rel.Type == InputKeyboard ? rel.U.Ki.WVk : (ushort)0);
                    _accessor.Write(baseOff + 10, rel.Type == InputKeyboard ? rel.U.Ki.WScan : (ushort)0);
                    _accessor.Write(baseOff + 12, rel.Type == InputKeyboard ? rel.U.Ki.DwFlags : rel.U.Mi.DwFlags);
                    _accessor.Write(baseOff + 16, expiresAtMs);
                    _accessor.Write(baseOff, 1);
                    return s;
                }
            }
            return -1;
        }

        private void ClearSlots(List<int> indices)
        {
            if (_accessor == null) return;
            for (int i = 0; i < indices.Count; i++)
            {
                _accessor.Write(indices[i] * SlotSizeBytes, 0);
            }
        }

        public static WinInputStruct[] ComputeUnbalancedReleases(WinInputStruct[] batch, int insertedCount)
        {
            List<string> order = new List<string>();
            Dictionary<string, WinInputStruct> active = new Dictionary<string, WinInputStruct>();
            int limit = Math.Min(batch.Length, Math.Max(0, insertedCount));

            for (int i = 0; i < limit; i++)
            {
                WinInputStruct ev = batch[i];
                string id = EventKeyId(ev);
                if (id == null) continue;
                if (IsDownEvent(ev))
                {
                    if (!active.ContainsKey(id)) order.Add(id);
                    active[id] = ev;
                }
                else if (IsUpEvent(ev))
                {
                    active.Remove(id);
                }
            }

            List<WinInputStruct> releases = new List<WinInputStruct>();
            for (int i = order.Count - 1; i >= 0; i--)
            {
                WinInputStruct downEv;
                if (active.TryGetValue(order[i], out downEv))
                {
                    releases.Add(MakeReleaseEvent(downEv));
                }
            }
            return releases.ToArray();
        }

        private static string EventKeyId(WinInputStruct ev)
        {
            if (ev.Type == InputKeyboard)
            {
                int ext = (ev.U.Ki.DwFlags & KeyExtended) != 0 ? 1 : 0;
                int uni = (ev.U.Ki.DwFlags & KeyUnicode) != 0 ? 1 : 0;
                return string.Format("K:{0}:{1}:{2}:{3}", ev.U.Ki.WVk, ev.U.Ki.WScan, ext, uni);
            }
            uint mf = ev.U.Mi.DwFlags;
            if ((mf & (MouseLeftDown | MouseLeftUp)) != 0) return "M:L";
            if ((mf & (MouseRightDown | MouseRightUp)) != 0) return "M:R";
            if ((mf & (MouseMiddleDown | MouseMiddleUp)) != 0) return "M:M";
            return null;
        }

        private static bool IsDownEvent(WinInputStruct ev)
        {
            if (ev.Type == InputKeyboard) return (ev.U.Ki.DwFlags & KeyUp) == 0;
            return (ev.U.Mi.DwFlags & (MouseLeftDown | MouseRightDown | MouseMiddleDown)) != 0;
        }

        private static bool IsUpEvent(WinInputStruct ev)
        {
            if (ev.Type == InputKeyboard) return (ev.U.Ki.DwFlags & KeyUp) != 0;
            return (ev.U.Mi.DwFlags & (MouseLeftUp | MouseRightUp | MouseMiddleUp)) != 0;
        }

        private static WinInputStruct MakeReleaseEvent(WinInputStruct down)
        {
            WinInputStruct rel = down;
            if (down.Type == InputKeyboard)
            {
                rel.U.Ki.DwFlags = down.U.Ki.DwFlags | KeyUp;
                return rel;
            }
            uint df = down.U.Mi.DwFlags;
            rel.U.Mi.DwFlags = (df & MouseLeftDown) != 0 ? MouseLeftUp : ((df & MouseRightDown) != 0 ? MouseRightUp : MouseMiddleUp);
            return rel;
        }

        private static uint SendViaWin32(WinInputStruct[] batch)
        {
            return SendInput((uint)batch.Length, batch, Marshal.SizeOf(typeof(WinInputStruct)));
        }

        private static bool IsInputDesktopAvailable()
        {
            IntPtr hDesk = OpenInputDesktop(0, false, 0x0100);
            if (hDesk == IntPtr.Zero) return false;
            CloseDesktop(hDesk);
            return true;
        }

        private static bool InBounds(int x, int y, Rectangle captureBounds)
        {
            return x >= 0 && y >= 0 && x < captureBounds.Width && y < captureBounds.Height;
        }

        private static InputExecutionResult OutOfBoundsResult()
        {
            return new InputExecutionResult { AckStatus = AckOutOfBounds, InsertedCount = 0, ExpectedCount = 0, GeneratedBatch = new WinInputStruct[0] };
        }

        private struct KeySpec
        {
            public ushort Vk;
            public ushort Scan;
            public bool Extended;
            public KeySpec(ushort vk, ushort scan, bool ext) { Vk = vk; Scan = scan; Extended = ext; }
        }

        private static WinInputStruct MakeMouseEvent(int dx, int dy, uint mouseData, uint flags)
        {
            WinInputStruct s = new WinInputStruct { Type = InputMouse };
            s.U.Mi.Dx = dx;
            s.U.Mi.Dy = dy;
            s.U.Mi.MouseData = mouseData;
            s.U.Mi.DwFlags = flags;
            return s;
        }

        private static WinInputStruct MakeKeyEvent(KeySpec k, bool isUp)
        {
            uint flags = k.Extended ? KeyExtended : 0U;
            if (isUp) flags |= KeyUp;
            WinInputStruct s = new WinInputStruct { Type = InputKeyboard };
            s.U.Ki.WVk = k.Vk;
            s.U.Ki.WScan = k.Scan;
            s.U.Ki.DwFlags = flags;
            return s;
        }

        private static WinInputStruct MakeUnicodeEvent(char ch, bool isUp)
        {
            uint flags = KeyUnicode | (isUp ? KeyUp : 0U);
            WinInputStruct s = new WinInputStruct { Type = InputKeyboard };
            s.U.Ki.WVk = 0;
            s.U.Ki.WScan = ch;
            s.U.Ki.DwFlags = flags;
            return s;
        }

        private static List<KeySpec> ParseMods(Dictionary<string, object> cmd)
        {
            List<KeySpec> list = new List<KeySpec>();
            object raw;
            if (!cmd.TryGetValue("mods", out raw) || raw == null) return list;
            System.Collections.IEnumerable arr = raw as System.Collections.IEnumerable;
            if (arr == null) return list;
            foreach (object item in arr)
            {
                string m = Convert.ToString(item);
                if (m == "ctrl") list.Add(new KeySpec(0xA2, 0x1D, false));
                else if (m == "alt") list.Add(new KeySpec(0xA4, 0x38, false));
                else if (m == "shift") list.Add(new KeySpec(0xA0, 0x2A, false));
                else if (m == "win") list.Add(new KeySpec(0x5B, 0x5B, true));
            }
            return list;
        }

        private static bool TryMapKeyCode(string code, out KeySpec spec)
        {
            spec = new KeySpec(0, 0, false);
            if (string.IsNullOrEmpty(code)) return false;
            if (code.StartsWith("Key") && code.Length == 4 && code[3] >= 'A' && code[3] <= 'Z')
            {
                spec = new KeySpec((ushort)code[3], 0, false);
                return true;
            }
            if (code.StartsWith("Digit") && code.Length == 6 && code[5] >= '0' && code[5] <= '9')
            {
                spec = new KeySpec((ushort)code[5], 0, false);
                return true;
            }
            if (code.StartsWith("F") && code.Length >= 2 && code.Length <= 3)
            {
                int fn;
                if (int.TryParse(code.Substring(1), out fn) && fn >= 1 && fn <= 12)
                {
                    spec = new KeySpec((ushort)(0x6F + fn), 0, false);
                    return true;
                }
            }
            switch (code)
            {
                case "MetaLeft": spec = new KeySpec(0x5B, 0x5B, true); return true;
                case "MetaRight": spec = new KeySpec(0x5C, 0x5C, true); return true;
                case "PrintScreen": spec = new KeySpec(0x2C, 0x37, true); return true;
                case "Enter": spec = new KeySpec(0x0D, 0x1C, false); return true;
                case "Escape": spec = new KeySpec(0x1B, 0x01, false); return true;
                case "Tab": spec = new KeySpec(0x09, 0x0F, false); return true;
                case "Backspace": spec = new KeySpec(0x08, 0x0E, false); return true;
                case "Space": spec = new KeySpec(0x20, 0x39, false); return true;
                case "Insert": spec = new KeySpec(0x2D, 0x52, true); return true;
                case "Delete": spec = new KeySpec(0x2E, 0x53, true); return true;
                case "Home": spec = new KeySpec(0x24, 0x47, true); return true;
                case "End": spec = new KeySpec(0x23, 0x4F, true); return true;
                case "PageUp": spec = new KeySpec(0x21, 0x49, true); return true;
                case "PageDown": spec = new KeySpec(0x22, 0x51, true); return true;
                case "ArrowUp": spec = new KeySpec(0x26, 0x48, true); return true;
                case "ArrowDown": spec = new KeySpec(0x28, 0x50, true); return true;
                case "ArrowLeft": spec = new KeySpec(0x25, 0x4B, true); return true;
                case "ArrowRight": spec = new KeySpec(0x27, 0x4D, true); return true;
                default: return false;
            }
        }

        private static string GetStr(Dictionary<string, object> d, string k)
        {
            object v;
            return d.TryGetValue(k, out v) && v != null ? Convert.ToString(v) : string.Empty;
        }

        private static int GetInt(Dictionary<string, object> d, string k, int defVal)
        {
            object v;
            if (!d.TryGetValue(k, out v) || v == null) return defVal;
            try { return Convert.ToInt32(v); } catch { return defVal; }
        }

        public void Dispose()
        {
            FlushPendingReleases();
            if (_accessor != null) { _accessor.Dispose(); _accessor = null; }
            if (_mmf != null) { _mmf.Dispose(); _mmf = null; }
        }
    }
}
