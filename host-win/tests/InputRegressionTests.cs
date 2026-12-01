// Mono/.NET-runnable regression tests for NativeInputExecutor (no Windows APIs are called: SendInput is injected).
using System;
using System.Collections.Generic;
using System.Drawing;
using AlKobri.Host;

public static class InputRegressionTests
{
    static int failures = 0;
    static void Check(bool ok, string name) { Console.WriteLine((ok ? "PASS " : "FAIL ") + name); if (!ok) failures++; }

    static Dictionary<string, object> Cmd(string op, params object[] kv)
    {
        Dictionary<string, object> d = new Dictionary<string, object>(); d["cmd_id"] = 1; d["op"] = op;
        for (int i = 0; i < kv.Length; i += 2) d[(string)kv[i]] = kv[i + 1];
        return d;
    }

    static void MappingCase(string name, Rectangle capture, Rectangle virt, int px, int py)
    {
        int dx, dy;
        NativeInputExecutor.MapPixelToVirtualDeskNormalized(px, py, capture, virt, out dx, out dy);
        // Win32 maps normalized -> pixel as (n * size) / 65536 relative to the virtual desktop origin
        long gx = virt.Left + ((long)dx * virt.Width) / 65536L;
        long gy = virt.Top + ((long)dy * virt.Height) / 65536L;
        Check(gx == capture.Left + px && gy == capture.Top + py, "mapping " + name + " (" + px + "," + py + ") -> " + gx + "," + gy);
    }

    public static int Main()
    {
        // Primary monitor is always at 0,0 in Windows; other monitors give the virtual desktop a negative or large origin.
        Rectangle primary = new Rectangle(0, 0, 1920, 1080);
        Rectangle[] virts = new Rectangle[] {
            new Rectangle(0, 0, 1920, 1080),
            new Rectangle(-1920, 0, 3840, 1080),        // monitor to the left
            new Rectangle(0, -1080, 1920, 2160),         // monitor above
            new Rectangle(-1280, -200, 3200, 1280),      // mixed sizes/offsets
            new Rectangle(0, 0, 3840, 1080)              // monitor to the right
        };
        foreach (Rectangle v in virts)
        {
            int[][] pts = new int[][] { new int[] { 0, 0 }, new int[] { 1919, 1079 }, new int[] { 960, 540 }, new int[] { 1, 1 }, new int[] { 1500, 77 } };
            foreach (int[] p in pts) MappingCase(v.ToString(), primary, v, p[0], p[1]);
        }
        // a capture origin that is not 0,0 (defensive: capture of a secondary monitor)
        MappingCase("capture-offset", new Rectangle(-1920, 0, 1920, 1080), new Rectangle(-1920, 0, 3840, 1080), 960, 540);

        // out of bounds is rejected before SendInput
        List<WinInputStruct[]> calls = new List<WinInputStruct[]>();
        NativeInputExecutor exec = new NativeInputExecutor(null, delegate(WinInputStruct[] b) { calls.Add(b); return (uint)b.Length; }, delegate { return true; });
        Rectangle virt = virts[1];

        // input is blocked until a session resumes it
        InputExecutionResult r0 = exec.ExecuteCommand(Cmd("mouse_click", "x", 10, "y", 10), primary, virt);
        Check(r0.AckStatus != NativeInputExecutor.AckOk && calls.Count == 0, "no input before session approved");

        exec.ResumeInput();
        InputExecutionResult r1 = exec.ExecuteCommand(Cmd("mouse_click", "x", 10, "y", 10), primary, virt);
        Check(r1.AckStatus == NativeInputExecutor.AckOk && calls.Count == 1, "click works while session active");
        InputExecutionResult oob = exec.ExecuteCommand(Cmd("mouse_click", "x", 1920, "y", 0), primary, virt);
        Check(oob.AckStatus == NativeInputExecutor.AckOutOfBounds && calls.Count == 1, "out-of-bounds rejected without SendInput");

        exec.StopInput();
        int before = calls.Count;
        InputExecutionResult r2 = exec.ExecuteCommand(Cmd("mouse_move", "x", 5, "y", 5), primary, virt);
        InputExecutionResult r3 = exec.ExecuteCommand(Cmd("text_type", "text", "abc"), primary, virt);
        Check(r2.AckStatus != NativeInputExecutor.AckOk && r3.AckStatus != NativeInputExecutor.AckOk && calls.Count == before, "no motion/typing after stop");
        exec.Dispose();

        // stuck modifier: SendInput inserts only the Ctrl-down, rollback also fails -> release must be sent on stop
        List<WinInputStruct[]> c2 = new List<WinInputStruct[]>();
        int sendNo = 0;
        NativeInputExecutor ex2 = new NativeInputExecutor(null, delegate(WinInputStruct[] b)
        {
            sendNo++;
            c2.Add(b);
            if (sendNo == 1) return 1;   // only Ctrl down gets in
            if (sendNo == 2) return 0;   // immediate rollback is blocked (e.g. secure desktop)
            return (uint)b.Length;       // later releases succeed
        }, delegate { return true; });
        ex2.ResumeInput();
        InputExecutionResult pr = ex2.ExecuteCommand(Cmd("mouse_click", "x", 100, "y", 100, "mods", new object[] { "ctrl" }), primary, virt);
        Check(pr.AckStatus == NativeInputExecutor.AckPartialReleasePending, "partial insert reports release pending (got " + pr.AckStatus + ")");
        int beforeStop = c2.Count;
        ex2.StopInput();
        bool releasedCtrl = false;
        for (int i = beforeStop; i < c2.Count; i++)
            foreach (WinInputStruct e in c2[i])
                if (e.Type == NativeInputExecutor.InputKeyboard && (e.U.Ki.DwFlags & NativeInputExecutor.KeyUp) != 0) releasedCtrl = true;
        Check(releasedCtrl, "held Ctrl is released when input stops (works without a shared-memory name)");
        ex2.Dispose();

        // ---- held-button ops ----
        long saveLease = NativeInputExecutor.HoldLeaseMs, saveMax = NativeInputExecutor.HoldMaxMs;
        NativeInputExecutor.HoldLeaseMs = 300; NativeInputExecutor.HoldMaxMs = 900;
        List<WinInputStruct[]> hc = new List<WinInputStruct[]>();
        NativeInputExecutor hx = new NativeInputExecutor(null, delegate(WinInputStruct[] b) { hc.Add(b); return (uint)b.Length; }, delegate { return true; });
        InputExecutionResult h0 = hx.ExecuteCommand(Cmd("mouse_hold_begin", "x", 10, "y", 10, "button", "left"), primary, virt);
        Check(h0.AckStatus != NativeInputExecutor.AckOk && hc.Count == 0, "hold refused before session approved");
        hx.ResumeInput();
        InputExecutionResult h1 = hx.ExecuteCommand(Cmd("mouse_hold_begin", "x", 10, "y", 10, "button", "left"), primary, virt);
        Check(h1.AckStatus == NativeInputExecutor.AckOk && hc.Count == 1 && hc[0].Length == 2, "hold begin sends move+down");
        InputExecutionResult h2 = hx.ExecuteCommand(Cmd("mouse_hold_begin", "x", 10, "y", 10, "button", "left"), primary, virt);
        Check(h2.AckStatus == NativeInputExecutor.AckHoldStateError && hc.Count == 1, "second begin rejected");
        InputExecutionResult h3 = hx.ExecuteCommand(Cmd("mouse_click", "x", 20, "y", 20), primary, virt);
        Check(h3.AckStatus == NativeInputExecutor.AckHoldStateError && hc.Count == 1, "no other input during a hold");
        InputExecutionResult h4 = hx.ExecuteCommand(Cmd("mouse_hold_move", "x", 50, "y", 50), primary, virt);
        Check(h4.AckStatus == NativeInputExecutor.AckOk && hc.Count == 2, "hold move works");
        InputExecutionResult h5 = hx.ExecuteCommand(Cmd("mouse_hold_move", "x", 5000, "y", 50), primary, virt);
        Check(h5.AckStatus == NativeInputExecutor.AckOutOfBounds && hc.Count == 2, "hold move out of bounds rejected");
        InputExecutionResult h6 = hx.ExecuteCommand(Cmd("mouse_hold_end", "x", 60, "y", 60), primary, virt);
        Check(h6.AckStatus == NativeInputExecutor.AckOk && hc.Count == 4 && hc[3].Length == 1 && (hc[3][0].U.Mi.DwFlags & NativeInputExecutor.MouseLeftUp) != 0, "hold end moves then releases left");
        InputExecutionResult h7 = hx.ExecuteCommand(Cmd("mouse_hold_end"), primary, virt);
        Check(h7.AckStatus == NativeInputExecutor.AckHoldStateError, "end without hold rejected");
        InputExecutionResult h8 = hx.ExecuteCommand(Cmd("mouse_click", "x", 20, "y", 20), primary, virt);
        Check(h8.AckStatus == NativeInputExecutor.AckOk, "normal input works after hold ends");

        // lease expiry releases the button
        int n0 = hc.Count;
        hx.ExecuteCommand(Cmd("mouse_hold_begin", "x", 10, "y", 10, "button", "right"), primary, virt);
        System.Threading.Thread.Sleep(450);
        InputExecutionResult e1 = hx.ExecuteCommand(Cmd("mouse_hold_renew"), primary, virt);
        bool relRight = false;
        for (int i = n0; i < hc.Count; i++) foreach (WinInputStruct e in hc[i]) if ((e.U.Mi.DwFlags & NativeInputExecutor.MouseRightUp) != 0) relRight = true;
        Check(e1.AckStatus == NativeInputExecutor.AckHoldExpired && relRight, "lease expiry releases right button");

        // renew keeps it alive, total cap still releases
        hx.ExecuteCommand(Cmd("mouse_hold_begin", "x", 10, "y", 10, "button", "left"), primary, virt);
        bool alive = true;
        for (int k = 0; k < 4; k++) { System.Threading.Thread.Sleep(200); if (hx.ExecuteCommand(Cmd("mouse_hold_renew"), primary, virt).AckStatus != NativeInputExecutor.AckOk) { alive = (k >= 3) ? alive : false; break; } }
        Check(alive, "renew keeps hold alive inside the cap");
        System.Threading.Thread.Sleep(250);
        Check(hx.ExecuteCommand(Cmd("mouse_hold_renew"), primary, virt).AckStatus == NativeInputExecutor.AckHoldExpired, "total cap releases even when renewed");

        // StopInput releases a live hold
        hx.ExecuteCommand(Cmd("mouse_hold_begin", "x", 10, "y", 10, "button", "left"), primary, virt);
        int n1 = hc.Count;
        hx.StopInput();
        bool relLeft = false;
        for (int i = n1; i < hc.Count; i++) foreach (WinInputStruct e in hc[i]) if ((e.U.Mi.DwFlags & NativeInputExecutor.MouseLeftUp) != 0) relLeft = true;
        Check(relLeft, "StopInput releases a held button");
        hx.Dispose();
        NativeInputExecutor.HoldLeaseMs = saveLease; NativeInputExecutor.HoldMaxMs = saveMax;

        // ---- input_batch ----
        List<WinInputStruct[]> bc = new List<WinInputStruct[]>();
        NativeInputExecutor bx = new NativeInputExecutor(null, delegate(WinInputStruct[] b) { bc.Add(b); return (uint)b.Length; }, delegate { return true; });

        // validation: rejected before any SendInput
        bx.ResumeInput();
        Check(bx.ExecuteCommand(Cmd("input_batch", "steps", new object[0]), primary, virt).AckStatus != NativeInputExecutor.AckOk && bc.Count == 0, "batch: empty steps rejected");
        object[] tooMany = new object[25];
        for (int i = 0; i < 25; i++) tooMany[i] = Cmd("mouse_move", "x", 1, "y", 1);
        Check(bx.ExecuteCommand(Cmd("input_batch", "steps", tooMany), primary, virt).AckStatus != NativeInputExecutor.AckOk && bc.Count == 0, "batch: >24 steps rejected");
        Check(bx.ExecuteCommand(Cmd("input_batch", "steps", new object[] { Cmd("input_batch", "steps", new object[] { Cmd("mouse_move", "x", 1, "y", 1) }) }), primary, virt).AckStatus != NativeInputExecutor.AckOk && bc.Count == 0, "batch: nesting rejected");
        Check(bx.ExecuteCommand(Cmd("input_batch", "steps", new object[] { Cmd("mouse_button", "button", "left", "down", false) }), primary, virt).AckStatus != NativeInputExecutor.AckOk && bc.Count == 0, "batch: mouse_button up without down rejected");
        Check(bx.ExecuteCommand(Cmd("input_batch", "steps", new object[] { Cmd("mouse_button", "button", "left", "down", true) }), primary, virt).AckStatus != NativeInputExecutor.AckOk && bc.Count == 0, "batch: unpaired mouse_button down rejected");
        Check(bx.ExecuteCommand(Cmd("input_batch", "steps", new object[] { Cmd("wait", "ms", 501) }), primary, virt).AckStatus != NativeInputExecutor.AckOk && bc.Count == 0, "batch: step wait over 500ms rejected");
        Check(bx.ExecuteCommand(Cmd("input_batch", "steps", new object[] { Cmd("wait", "ms", 500), Cmd("wait", "ms", 500), Cmd("wait", "ms", 500), Cmd("wait", "ms", 500), Cmd("wait", "ms", 1) }), primary, virt).AckStatus != NativeInputExecutor.AckOk && bc.Count == 0, "batch: total wait over 2000ms rejected");
        Check(bx.ExecuteCommand(Cmd("input_batch", "steps", new object[] { Cmd("mouse_hold_begin", "x", 1, "y", 1, "button", "left") }), primary, virt).AckStatus != NativeInputExecutor.AckOk && bc.Count == 0, "batch: hold ops rejected inside batch");
        Check(bx.ExecuteCommand(Cmd("input_batch", "steps", new object[] { Cmd("mouse_click", "x", 1920, "y", 0) }), primary, virt).AckStatus == NativeInputExecutor.AckOutOfBounds && bc.Count == 0, "batch: out-of-bounds step aborts before SendInput");

        // ordered execution: move, wait 0, click -> two SendInput calls in order
        InputExecutionResult br1 = bx.ExecuteCommand(Cmd("input_batch", "steps", new object[] {
            Cmd("mouse_move", "x", 30, "y", 30),
            Cmd("wait", "ms", 0),
            Cmd("mouse_click", "x", 40, "y", 40, "button", "left", "count", 1, "mods", new object[0])
        }), primary, virt);
        Check(br1.AckStatus == NativeInputExecutor.AckOk && bc.Count == 2, "batch: steps run in order (two SendInput calls)");
        Check(br1.InsertedCount == (ushort)(bc[0].Length + bc[1].Length) && br1.ExpectedCount == br1.InsertedCount, "batch: counts aggregated across steps");

        // timed press-hold-drag via mouse_button: down, moves, up
        int bn = bc.Count;
        InputExecutionResult br2 = bx.ExecuteCommand(Cmd("input_batch", "steps", new object[] {
            Cmd("mouse_button", "button", "left", "down", true, "x", 100, "y", 100),
            Cmd("wait", "ms", 100),
            Cmd("mouse_move", "x", 120, "y", 110),
            Cmd("wait", "ms", 100),
            Cmd("mouse_move", "x", 140, "y", 120),
            Cmd("wait", "ms", 100),
            Cmd("mouse_button", "button", "left", "down", false)
        }), primary, virt);
        Check(br2.AckStatus == NativeInputExecutor.AckOk && bc.Count == bn + 4, "batch: timed press-hold-drag runs to completion");
        bool sawDown = false, sawUp = false;
        foreach (WinInputStruct e in bc[bn]) if ((e.U.Mi.DwFlags & NativeInputExecutor.MouseLeftDown) != 0) sawDown = true;
        foreach (WinInputStruct e in bc[bn + 3]) if ((e.U.Mi.DwFlags & NativeInputExecutor.MouseLeftUp) != 0) sawUp = true;
        Check(sawDown && sawUp, "batch: press-hold-drag sends real down and up events");

        // abort on failing step + force-release of a held button
        List<WinInputStruct[]> fc = new List<WinInputStruct[]>();
        int fsend = 0;
        NativeInputExecutor fx = new NativeInputExecutor(null, delegate(WinInputStruct[] b)
        {
            fsend++;
            fc.Add(b);
            if (fsend == 2) return 0;   // the move right after the button-down fails
            return (uint)b.Length;
        }, delegate { return true; });
        fx.ResumeInput();
        InputExecutionResult br3 = fx.ExecuteCommand(Cmd("input_batch", "steps", new object[] {
            Cmd("mouse_button", "button", "left", "down", true, "x", 50, "y", 50),
            Cmd("mouse_move", "x", 60, "y", 60),
            Cmd("mouse_button", "button", "left", "down", false)
        }), primary, virt);
        bool forcedUp = false;
        for (int i = 2; i < fc.Count; i++) foreach (WinInputStruct e in fc[i]) if ((e.U.Mi.DwFlags & NativeInputExecutor.MouseLeftUp) != 0) forcedUp = true;
        Check(br3.AckStatus != NativeInputExecutor.AckOk, "batch: failing step aborts the batch");
        Check(forcedUp, "batch: button still held is force-released on abort");
        fx.Dispose();

        // blocked before session approval
        List<WinInputStruct[]> dc = new List<WinInputStruct[]>();
        NativeInputExecutor dx2 = new NativeInputExecutor(null, delegate(WinInputStruct[] b) { dc.Add(b); return (uint)b.Length; }, delegate { return true; });
        Check(dx2.ExecuteCommand(Cmd("input_batch", "steps", new object[] { Cmd("mouse_move", "x", 1, "y", 1) }), primary, virt).AckStatus != NativeInputExecutor.AckOk && dc.Count == 0, "batch: refused before session approved");
        dx2.Dispose();
        bx.Dispose();

        Console.WriteLine(failures == 0 ? "ALL INPUT REGRESSION TESTS PASSED" : failures + " FAILURE(S)");
        return failures == 0 ? 0 : 1;
    }
}
