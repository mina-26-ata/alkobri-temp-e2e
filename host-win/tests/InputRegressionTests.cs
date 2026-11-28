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

        Console.WriteLine(failures == 0 ? "ALL INPUT REGRESSION TESTS PASSED" : failures + " FAILURE(S)");
        return failures == 0 ? 0 : 1;
    }
}
