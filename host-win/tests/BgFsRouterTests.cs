// Tests for BgFsRouter (multi-root / whole-device routing). C# 5, console Main.
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using AlKobri.Host;

public static class BgFsRouterTests
{
    static int failures = 0;
    static void Check(bool ok, string name) { Console.WriteLine((ok ? "PASS " : "FAIL ") + name); if (!ok) failures++; }
    static uint rid = 1;
    static byte[] Str(string s) { return new UTF8Encoding(false).GetBytes(s); }
    static string Sha(string s)
    {
        using (SHA256 h = SHA256.Create())
        {
            byte[] d = h.ComputeHash(Str(s));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < d.Length; i++) sb.Append(d[i].ToString("x2"));
            return sb.ToString();
        }
    }
    static BgFrame Call(BgFsRouter r, byte op, BgObject meta, byte[] payload)
    {
        return BgFrames.Decode(r.HandleFrame(BgFrames.EncodeRequest(rid++, op, meta, payload)));
    }
    static BgFrame Put(BgFsRouter r, string path, string content, string mode, string baseHash)
    {
        byte[] data = Str(content);
        BgObject m = new BgObject().Set("path", path).Set("mode", mode).Set("uploadId", "rt_" + Guid.NewGuid().ToString("N").Substring(0, 12))
            .Set("seq", 0L).Set("total", 1L).Set("size", (long)data.Length).Set("sha256", Sha(content));
        if (baseHash != null) m.Set("baseSha256", baseHash);
        return Call(r, BgOp.Put, m, data);
    }
    static string Tmp()
    {
        string b = Path.Combine(Path.GetTempPath(), "kobri-router-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(b);
        return b;
    }

    // Runs as a NON-admin Windows user in CI: whole-device mode must edit inside a folder that user owns with no
    // control folder at any drive root, keep the same-folder backup, and be denied in protected locations.
    static int StdUser(string dir)
    {
        string f = Path.Combine(dir, "std.txt");
        File.WriteAllText(f, "s1", new UTF8Encoding(false));
        BgFsRouter w = new BgFsRouter();
        string[] notes;
        string[] drives = w.AddAllFixedDrives(true, true, out notes);
        Check(drives.Length >= 1, "std user: whole-device read+write mounts drives (" + string.Join(",", drives) + ") notes=" + string.Join(";", notes));
        string wire = f.Substring(0, 1).ToUpperInvariant() + "/" + f.Substring(3).Replace('\\', '/');
        BgFrame r = Put(w, wire, "s2", "edit", Sha("s1"));
        Check(r.Code == BgStatus.Ok && File.ReadAllText(f) == "s2", "std user: edit succeeds with per-folder staging, status=" + BgStatus.Name(r.Code));
        Check(File.Exists(Path.Combine(dir, "std.bg-backup.txt")) && File.ReadAllText(Path.Combine(dir, "std.bg-backup.txt")) == "s1", "std user: same-folder backup kept");
        bool leftover = false;
        foreach (string p in Directory.GetFileSystemEntries(dir)) if (Path.GetFileName(p).StartsWith(".alkobri")) leftover = true;
        Check(!leftover, "std user: no temp/control files left in the folder");
        bool rootCtrl = false;
        foreach (DriveInfo d in DriveInfo.GetDrives()) if (d.DriveType == DriveType.Fixed && d.IsReady && Directory.Exists(Path.Combine(d.RootDirectory.FullName, ".alkobri"))) rootCtrl = true;
        Check(!rootCtrl, "std user: no .alkobri control folder at any drive root");
        string win = Path.Combine(Environment.GetEnvironmentVariable("WINDIR") ?? "C:\\Windows", "win.ini");
        if (File.Exists(win))
        {
            string wr = win.Substring(0, 1).ToUpperInvariant() + "/" + win.Substring(3).Replace('\\', '/');
            string cur = File.ReadAllText(win);
            r = Put(w, wr, cur + ";x", "edit", Sha(cur));
            Check(r.Code != BgStatus.Ok && File.ReadAllText(win) == cur, "std user: protected Windows file edit denied, file unchanged, status=" + BgStatus.Name(r.Code));
        }
        Console.WriteLine(failures == 0 ? "STDUSER TESTS PASS" : ("STDUSER TESTS FAIL " + failures));
        return failures == 0 ? 0 : 1;
    }

    public static int Main(string[] args)
    {
        if (args.Length >= 2 && args[0] == "--stduser") return StdUser(args[1]);
        string a = Path.Combine(Tmp(), "projA"), b = Path.Combine(Tmp(), "projB");
        Directory.CreateDirectory(a); Directory.CreateDirectory(b);
        File.WriteAllText(Path.Combine(a, "one.txt"), "alpha", new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(b, "two.txt"), "beta", new UTF8Encoding(false));
        string outside = Path.Combine(Tmp(), "secret.txt");
        File.WriteAllText(outside, "nope", new UTF8Encoding(false));

        BgFsRouter r = new BgFsRouter();
        string la = r.AddRoot(a, true, true), lb = r.AddRoot(b, true, true);
        Check(la == "projA" && lb == "projB", "two approved roots get labels from folder names");

        BgFrame f = Call(r, BgOp.List, new BgObject().Set("path", ""), null);
        Check(f.Code == BgStatus.Ok && f.Meta.Get("entries") != null, "top-level list shows only approved roots");
        f = Call(r, BgOp.Read, new BgObject().Set("path", "projA/one.txt"), null);
        Check(f.Code == BgStatus.Ok && Encoding.UTF8.GetString(f.Payload) == "alpha", "read through root A label");
        f = Call(r, BgOp.Read, new BgObject().Set("path", "projB/two.txt"), null);
        Check(f.Code == BgStatus.Ok && Encoding.UTF8.GetString(f.Payload) == "beta", "read through root B label");
        f = Call(r, BgOp.Read, new BgObject().Set("path", "projA/../projB/two.txt"), null);
        Check(f.Code == BgStatus.BadPath, "dot-dot hop between roots refused");
        f = Call(r, BgOp.Read, new BgObject().Set("path", "other/secret.txt"), null);
        Check(f.Code == BgStatus.BadPath, "unknown root label refused");
        f = Call(r, BgOp.Read, new BgObject().Set("path", "one.txt"), null);
        Check(f.Code != BgStatus.Ok, "path without a root label is not served");
        f = Call(r, BgOp.Read, new BgObject().Set("path", outside.Replace('\\', '/')), null);
        Check(f.Code != BgStatus.Ok, "absolute path outside every root refused");
        f = Call(r, BgOp.Put, new BgObject().Set("path", ""), null);
        Check(f.Code == BgStatus.BadPath, "write at top level refused");

        // Edit with same-folder backup inside root A, through the label.
        string h = Sha("alpha");
        f = Put(r, "projA/one.txt", "alpha2", "edit", h);
        Check(f.Code == BgStatus.Ok && File.ReadAllText(Path.Combine(a, "one.txt")) == "alpha2", "edit through label replaces the file");
        Check(File.Exists(Path.Combine(a, "one.bg-backup.txt")) && File.ReadAllText(Path.Combine(a, "one.bg-backup.txt")) == "alpha", "same-folder backup holds the verified pre-edit version");
        Check(!File.Exists(Path.Combine(b, "one.bg-backup.txt")), "no backup leaked into the other root");

        // Output mode reports a path that keeps the label namespace.
        f = Put(r, "projB/two.txt", "beta2", "output", null);
        Check(f.Code == BgStatus.Ok && f.Meta.GetString("path") != null && f.Meta.GetString("path").StartsWith("projB/"), "derived output path keeps the root label");
        Check(File.ReadAllText(Path.Combine(b, "two.txt")) == "beta", "output mode left the original untouched");

        // Root rules.
        bool refused = false;
        try { r.AddRoot(Path.Combine(a, "sub-not-yet"), true, true); } catch (Exception) { refused = true; }
        Check(refused, "nonexistent root refused");
        Directory.CreateDirectory(Path.Combine(a, "sub"));
        refused = false;
        try { r.AddRoot(Path.Combine(a, "sub"), true, true); } catch (BgJailException) { refused = true; }
        Check(refused, "root nested inside an approved root refused (no overlap)");
        refused = false;
        try { r.AddRoot(Path.GetPathRoot(a), false, false); } catch (BgJailException) { refused = true; }
        Check(refused, "AddRoot refuses a whole drive/filesystem root");

        Check(r.RemoveRoot("projA") && r.Count == 1, "remove root");
        f = Call(r, BgOp.Read, new BgObject().Set("path", "projA/one.txt"), null);
        Check(f.Code == BgStatus.BadPath, "removed root is no longer reachable");

        // Per-folder staging engine (the whole-device layout): no control folder in the root, no leftovers.
        string pr = Path.Combine(Tmp(), "projP"), pc = Path.Combine(Tmp(), "ctrl");
        Directory.CreateDirectory(pr);
        File.WriteAllText(Path.Combine(pr, "p.txt"), "p1", new UTF8Encoding(false));
        BgFsEngine pe = new BgFsEngine(pr, true, null, null, pc);
        pe.AllowInPlaceEdit = true;
        f = BgFrames.Decode(pe.HandleFrame(BgFrames.EncodeRequest(rid++, BgOp.Put, new BgObject().Set("path", "p.txt").Set("mode", "edit").Set("uploadId", "pf_0123456789").Set("seq", 0L).Set("total", 1L).Set("size", 2L).Set("sha256", Sha("p2")).Set("baseSha256", Sha("p1")), Str("p2"))));
        Check(f.Code == BgStatus.Ok && File.ReadAllText(Path.Combine(pr, "p.txt")) == "p2", "per-folder staging edit works");
        Check(File.ReadAllText(Path.Combine(pr, "p.bg-backup.txt")) == "p1", "per-folder staging keeps same-folder backup");
        Check(!Directory.Exists(Path.Combine(pr, ".alkobri")), "per-folder staging creates no control folder in the root");
        bool left = false;
        foreach (string p in Directory.GetFileSystemEntries(pr)) if (Path.GetFileName(p).StartsWith(".alkobri")) left = true;
        Check(!left, "per-folder staging leaves no temp file");
        f = BgFrames.Decode(pe.HandleFrame(BgFrames.EncodeRequest(rid++, BgOp.Read, new BgObject().Set("path", ".alkobri-x.part"), null)));
        Check(f.Code == BgStatus.BadPath, "temp-file prefix is not addressable");
        File.WriteAllText(Path.Combine(pr, ".alkobri-zzz.part"), "t", new UTF8Encoding(false));
        f = BgFrames.Decode(pe.HandleFrame(BgFrames.EncodeRequest(rid++, BgOp.List, new BgObject().Set("path", ""), null)));
        Check(!BgJson.Write(f.Meta).Contains(".alkobri-zzz"), "temp files are not listed");

        // Whole-device mode (Windows only: drive-letter labels).
        if (Path.DirectorySeparatorChar == '\\')
        {
            BgFsRouter w = new BgFsRouter();
            string[] notes;
            string[] drives = w.AddAllFixedDrives(false, false, out notes);
            Check(drives.Length >= 1, "whole-device mode mounts at least one fixed drive: " + string.Join(",", drives));
            string rel = Path.Combine(b, "two.txt");
            string wire = rel.Substring(0, 1).ToUpperInvariant() + "/" + rel.Substring(3).Replace('\\', '/');
            f = Call(w, BgOp.Read, new BgObject().Set("path", wire), null);
            Check(f.Code == BgStatus.Ok && Encoding.UTF8.GetString(f.Payload) == "beta", "whole-device read of a file by drive label");
            f = Put(w, wire, "x", "edit", Sha("beta"));
            Check(f.Code == BgStatus.Disabled, "whole-device read-only mode refuses writes");
            f = Call(w, BgOp.Read, new BgObject().Set("path", "C/Windows/../Windows/win.ini"), null);
            Check(f.Code == BgStatus.BadPath, "dot-dot refused in whole-device mode");
            f = Call(w, BgOp.List, new BgObject().Set("path", ""), null);
            Check(f.Code == BgStatus.Ok, "whole-device top-level list shows drives");

            BgFsRouter ww = new BgFsRouter();
            drives = ww.AddAllFixedDrives(true, true, out notes);
            Check(drives.Length >= 1, "whole-device read+write mounts drives");
            f = Put(ww, wire, "beta3", "edit", Sha("beta"));
            Check(f.Code == BgStatus.Ok && File.ReadAllText(Path.Combine(b, "two.txt")) == "beta3", "whole-device edit works by drive label");
            Check(File.Exists(Path.Combine(b, "two.bg-backup.txt")) && File.ReadAllText(Path.Combine(b, "two.bg-backup.txt")) == "beta", "whole-device edit keeps same-folder backup");
        }

        Console.WriteLine(failures == 0 ? "ROUTER TESTS PASS" : ("ROUTER TESTS FAIL " + failures));
        return failures == 0 ? 0 : 1;
    }
}
