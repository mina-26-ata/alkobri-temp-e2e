// Windows-only boundary tests for background mode. These cover what Linux cannot show: junctions,
// File.Replace sharing behaviour, case folding, 8.3 short names, NTFS/fixed-drive gating.
// They are NOT run by default anywhere; see WINDOWS-TEST-PLAN.md. Compile with the in-box csc.exe (C# 5)
// against host-win/src/Bg*.cs and run on a Windows runner with a temp NTFS root. No admin needed except
// where a check self-skips.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using AlKobri.Host;

public static class BgFsWindowsTests
{
    static int failures = 0;
    static int skips = 0;
    static void Check(bool ok, string name) { Console.WriteLine((ok ? "PASS " : "FAIL ") + name); if (!ok) failures++; }
    static void Skip(string name, string why) { Console.WriteLine("SKIP " + name + " (" + why + ")"); skips++; }

    static uint rid = 1;
    static byte[] Str(string s) { return new UTF8Encoding(false).GetBytes(s); }
    static string ReadText(string abs) { return File.ReadAllText(abs, Encoding.UTF8); }

    static string TmpRoot()
    {
        string b = Path.Combine(Path.GetTempPath(), "kobri-wintest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(b);
        return b;
    }

    static BgFrame Call(BgFsEngine eng, byte op, BgObject meta, byte[] payload)
    {
        return BgFrames.Decode(eng.HandleFrame(BgFrames.EncodeRequest(rid++, op, meta, payload)));
    }

    static string Sha(string s)
    {
        using (System.Security.Cryptography.SHA256 h = System.Security.Cryptography.SHA256.Create())
        {
            byte[] d = h.ComputeHash(Str(s));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < d.Length; i++) sb.Append(d[i].ToString("x2"));
            return sb.ToString();
        }
    }

    static BgFrame PutFile(BgFsEngine eng, string rel, string content, string mode, string baseHash)
    {
        byte[] data = Str(content);
        BgObject m = new BgObject().Set("path", rel).Set("mode", mode).Set("uploadId", "win_" + Guid.NewGuid().ToString("N").Substring(0, 12))
            .Set("seq", 0L).Set("total", 1L).Set("size", (long)data.Length).Set("sha256", Sha(content));
        if (baseHash != null) m.Set("baseSha256", baseHash);
        return Call(eng, BgOp.Put, m, data);
    }

    static bool RunMklink(string args)
    {
        try
        {
            ProcessStartInfo psi = new ProcessStartInfo("cmd.exe", "/c mklink " + args);
            psi.CreateNoWindow = true;
            psi.UseShellExecute = false;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            Process p = Process.Start(psi);
            p.WaitForExit(15000);
            return p.ExitCode == 0;
        }
        catch (Exception) { return false; }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetShortPathName(string lpszLongPath, StringBuilder lpszShortPath, uint cchBuffer);

    // 1. A junction inside the root pointing outside must be refused everywhere.
    static void TestJunctionRefused()
    {
        string baseDir = TmpRoot();
        string outside = Path.Combine(baseDir, "outside"); Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "secret.txt"), "TOP");
        string root = Path.Combine(baseDir, "work"); Directory.CreateDirectory(root);
        if (!RunMklink("/J \"" + Path.Combine(root, "jnk") + "\" \"" + outside + "\""))
        {
            Skip("junction escapes refused", "could not create a junction");
            return;
        }
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        bool ok = true;
        if (Call(eng, BgOp.Read, new BgObject().Set("path", "jnk/secret.txt"), null).Code != BgStatus.BadPath) ok = false;
        if (Call(eng, BgOp.List, new BgObject().Set("path", "jnk"), null).Code != BgStatus.BadPath) ok = false;
        if (PutFile(eng, "jnk/new.txt", "x", "create", null).Code != BgStatus.BadPath) ok = false;
        if (File.Exists(Path.Combine(outside, "new.txt"))) ok = false;
        BgFrame l = Call(eng, BgOp.List, new BgObject().Set("path", ""), null);
        List<object> entries = (List<object>)l.Meta.Get("entries");
        if (entries.Count != 0) ok = false; // junction never listed
        Check(ok, "junction escapes refused (read, list, create, not listed)");
    }

    // 2. A directory symlink (needs privilege) if creatable must be refused the same way.
    static void TestDirSymlinkRefused()
    {
        string baseDir = TmpRoot();
        string outside = Path.Combine(baseDir, "outside"); Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "secret.txt"), "TOP");
        string root = Path.Combine(baseDir, "work"); Directory.CreateDirectory(root);
        if (!RunMklink("/D \"" + Path.Combine(root, "dlnk") + "\" \"" + outside + "\""))
        {
            Skip("directory symlink refused", "no privilege to create a directory symlink");
            return;
        }
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        bool ok = Call(eng, BgOp.Read, new BgObject().Set("path", "dlnk/secret.txt"), null).Code == BgStatus.BadPath
            && PutFile(eng, "dlnk/new.txt", "x", "create", null).Code == BgStatus.BadPath;
        Check(ok, "directory symlink escapes refused");
    }

    // 3. A file held open exclusively by another program blocks the edit; content unchanged.
    static void TestExclusiveHoldBlocksEdit()
    {
        string root = TmpRoot();
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        // Exercise the edit path itself: in-place edit is off by default (gate covered by the engine
        // suite), so without this the locked-file Conflict path is unreachable (found on CI run 4).
        eng.AllowInPlaceEdit = true;
        string target = Path.Combine(root, "held.txt");
        File.WriteAllText(target, "v1");
        bool ok = true;
        using (new FileStream(target, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            BgFrame r = PutFile(eng, "held.txt", "v2", "edit", Sha("v1"));
            if (r.Code != BgStatus.Conflict) { Console.WriteLine("  diag edit status=" + BgStatus.Name(r.Code) + " error=" + (r.Meta == null ? "-" : r.Meta.GetString("error"))); ok = false; }
            // NOTE: on Windows a FileShare.None hold also blocks this process's own new opens, so the
            // content check must wait until after the hold is released (found on windows-latest CI).
        }
        string after = ReadText(target);
        if (after != "v1") { Console.WriteLine("  diag content after=[" + after + "]"); ok = false; }
        Check(ok, "file held exclusively elsewhere: edit refused, content untouched");
    }

    // 4. Characterize File.Replace itself while the target is held: it must throw (IOException),
    //    never silently succeed or corrupt. Documents the exact error shape on this Windows build.
    static void TestFileReplaceErrorShape()
    {
        string root = TmpRoot();
        string target = Path.Combine(root, "t.txt");
        string staging = Path.Combine(root, "s.part");
        File.WriteAllText(target, "old");
        File.WriteAllText(staging, "new");
        bool ok = true;
        using (new FileStream(target, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            try { File.Replace(staging, target, null); ok = false; }
            catch (IOException) { }
            catch (Exception e) { Console.WriteLine("  unexpected File.Replace failure type: " + e.GetType().FullName); ok = false; }
            // Content check happens after release: FileShare.None blocks our own reads too.
        }
        if (ReadText(target) != "old") ok = false;
        File.Delete(staging);
        Check(ok, "File.Replace on a held file throws IOException and changes nothing");
    }

    // 5. Case folding: different-case addressing resolves to the same file; create with a
    //    different-case name still counts as "exists".
    static void TestCaseFolding()
    {
        string root = TmpRoot();
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        File.WriteAllText(Path.Combine(root, "MiXeD.txt"), "data");
        bool ok = Call(eng, BgOp.Stat, new BgObject().Set("path", "mixed.txt"), null).Code == BgStatus.Ok;
        if (Call(eng, BgOp.Read, new BgObject().Set("path", "MIXED.TXT"), null).Code != BgStatus.Ok) ok = false;
        if (PutFile(eng, "mixed.TXT", "other", "create", null).Code != BgStatus.Exists) ok = false;
        if (ReadText(Path.Combine(root, "MiXeD.txt")) != "data") ok = false;
        Check(ok, "case-insensitive addressing: stat/read resolve, create different-case refused");
    }

    // 6. 8.3 short names: if the volume generates them, addressing a file by its short name must be
    //    refused by the jail (the ~digit rule), so no aliasing around the control-folder rule.
    static void TestShortNames()
    {
        string root = TmpRoot();
        string longName = Path.Combine(root, "VeryLongFileNameForEightDotThree.txt");
        File.WriteAllText(longName, "x");
        StringBuilder sb = new StringBuilder(260);
        uint n = GetShortPathName(longName, sb, (uint)sb.Capacity);
        string shortName = n == 0 ? null : sb.ToString();
        if (shortName == null || string.Equals(shortName, longName, StringComparison.OrdinalIgnoreCase) || shortName.IndexOf('~') < 0)
        {
            Skip("8.3 short name refused", "volume does not generate 8.3 names (good) or lookup failed");
            return;
        }
        string rel = Path.GetFileName(shortName);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        bool ok = Call(eng, BgOp.Read, new BgObject().Set("path", rel), null).Code == BgStatus.BadPath;
        Check(ok, "8.3 short name addressing refused (" + rel + ")");
    }

    // 7. NTFS/fixed-drive gating: writes-enabled engine accepts an NTFS temp root; a ready non-NTFS
    //    or non-fixed drive, if the machine has one, must be rejected.
    static void TestVolumeGating()
    {
        string root = TmpRoot();
        bool ok = true;
        try { new BgFsEngine(root, true, null, null); }
        catch (BgJailException e) { ok = false; Console.WriteLine("  NTFS temp root refused: " + e.Message); }
        Check(ok, "writes-enabled engine accepts the NTFS temp root");
        bool sawForeign = false;
        foreach (DriveInfo d in DriveInfo.GetDrives())
        {
            try
            {
                if (!d.IsReady) continue;
                if (d.DriveType == DriveType.Fixed && string.Equals(d.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase)) continue;
                sawForeign = true;
                bool refused = false;
                try
                {
                    string r = Path.Combine(d.RootDirectory.FullName, "kobri-wintest-vol");
                    Directory.CreateDirectory(r);
                    new BgFsEngine(r, true, null, null);
                }
                catch (BgJailException) { refused = true; }
                catch (Exception) { refused = true; } // cannot create/stat there at all is also safe
                Check(refused, "non-NTFS/non-fixed drive " + d.Name + " (" + d.DriveType + ", " + d.DriveFormat + ") refused for writes");
            }
            catch (Exception) { }
        }
        if (!sawForeign) Skip("non-NTFS/non-fixed drive refused", "machine has only fixed NTFS drives");
    }

    // 8. Unicode normalization: NTFS treats composed and decomposed names as different. Addressing a
    //    composed-name file with its decomposed twin must NOT find it (no aliasing).
    static void TestNormalization()
    {
        string root = TmpRoot();
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        File.WriteAllText(Path.Combine(root, "caf\u00e9.txt"), "x");       // composed
        BgFrame r = Call(eng, BgOp.Read, new BgObject().Set("path", "cafe\u0301.txt"), null); // decomposed
        Check(r.Code == BgStatus.NotFound, "composed/decomposed names are not aliases (decomposed read is NOT_FOUND)");
    }

    public static int Main(string[] args)
    {
        TestJunctionRefused();
        TestDirSymlinkRefused();
        TestExclusiveHoldBlocksEdit();
        TestFileReplaceErrorShape();
        TestCaseFolding();
        TestShortNames();
        TestVolumeGating();
        TestNormalization();
        Console.WriteLine("----");
        Console.WriteLine(failures == 0
            ? "ALL PASS (" + skips + " skipped)"
            : failures + " FAILURES (" + skips + " skipped)");
        return failures == 0 ? 0 : 1;
    }
}
