// Regression tests for the background-mode file engine (BgFrames, BgJson, BgPathJail, BgFsEngine).
// Console-Main style, C# 5, mirrors host-win/tests/InputRegressionTests.cs and the JS reference tests
// in /downloads/bgproto/test/engine.test.mjs. Run: BgFsTests.exe [path-to-vectors.json]
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using AlKobri.Host;

public static class BgFsTests
{
    static int failures = 0;
    static int skips = 0;
    static void Check(bool ok, string name) { Console.WriteLine((ok ? "PASS " : "FAIL ") + name); if (!ok) failures++; }
    static void Skip(string name, string why) { Console.WriteLine("SKIP " + name + " (" + why + ")"); skips++; }

    static uint rid = 1;

    static string TmpBase()
    {
        string b = Path.Combine(Path.GetTempPath(), "kobri-bgtest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(b);
        return b;
    }

    static string Sha(byte[] data)
    {
        using (SHA256 h = SHA256.Create())
        {
            byte[] d = h.ComputeHash(data);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < d.Length; i++) sb.Append(d[i].ToString("x2"));
            return sb.ToString();
        }
    }
    static string Sha(string s) { return Sha(new UTF8Encoding(false).GetBytes(s)); }

    static BgFrame Call(BgFsEngine eng, byte op, BgObject meta, byte[] payload)
    {
        byte[] res = eng.HandleFrame(BgFrames.EncodeRequest(rid++, op, meta, payload));
        return BgFrames.Decode(res);
    }

    static byte[] Str(string s) { return new UTF8Encoding(false).GetBytes(s); }
    static string Of(byte[] b) { return new UTF8Encoding(false).GetString(b); }

    // Mirror of the JS put() helper: chunked upload, returns the last result frame.
    static BgFrame PutFile(BgFsEngine eng, string rel, byte[] data, string mode, string baseHash)
    {
        int chunk = BgFrames.ChunkPayloadMax;
        int total = Math.Max(1, (data.Length + chunk - 1) / chunk);
        string uploadId = "up_" + Guid.NewGuid().ToString("N").Substring(0, 12);
        BgFrame last = null;
        for (int i = 0; i < total; i++)
        {
            int n = Math.Min(chunk, data.Length - i * chunk);
            byte[] part = new byte[n];
            Buffer.BlockCopy(data, i * chunk, part, 0, n);
            BgObject m = new BgObject().Set("path", rel).Set("mode", mode).Set("uploadId", uploadId)
                .Set("seq", (long)i).Set("total", (long)total).Set("size", (long)data.Length).Set("sha256", Sha(data));
            if (baseHash != null) m.Set("baseSha256", baseHash);
            last = Call(eng, BgOp.Put, m, part);
            if (last.Code != BgStatus.Ok) return last;
        }
        return last;
    }

    static byte[] HexToBytes(string hex)
    {
        byte[] b = new byte[hex.Length / 2];
        for (int i = 0; i < b.Length; i++) b[i] = byte.Parse(hex.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        return b;
    }
    static string BytesToHex(byte[] b)
    {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < b.Length; i++) sb.Append(b[i].ToString("x2"));
        return sb.ToString();
    }

    static string ReadText(string abs) { return File.ReadAllText(abs, Encoding.UTF8); }
    static string BackupAbs(string root, string rel) { return Path.Combine(root, rel.Replace('/', Path.DirectorySeparatorChar)); }

    static bool ThrowsBg(string name, Action a)
    {
        try { a(); return false; }
        catch (BgJailException) { return true; }
        catch (Exception) { return false; }
    }

    // ---------- codec ----------

    static void TestCodecRoundTripAndMargins()
    {
        BgObject meta = new BgObject().Set("path", "a.txt");
        byte[] f = BgFrames.EncodeRequest(7, BgOp.Read, meta, new byte[] { 1, 2, 3 });
        BgFrame d = BgFrames.Decode(f);
        Check(d.ReqId == 7 && d.Code == BgOp.Read && d.Meta.GetString("path") == "a.txt"
            && d.Payload.Length == 3 && d.Payload[0] == 1 && d.Payload[2] == 3, "codec round trip");
        Check(BgFrames.InnerFrameMax + 14 + 16 <= BgFrames.WirePacketCap - 60000, "inner frame keeps >=60KB margin under wire cap");
        Check(BgFrames.ChunkPayloadMax + BgFrames.MaxMetaBytes + BgFrames.HeaderLen <= BgFrames.InnerFrameMax, "chunk + meta + header fit in one frame");
        bool threw = false;
        try { BgFrames.EncodeRequest(1, BgOp.Put, new BgObject(), new byte[BgFrames.InnerFrameMax]); }
        catch (BgFrameException e) { threw = e.Code == "E_FRAME_TOO_LARGE"; }
        Check(threw, "oversize frame refused at encode");
    }

    static void TestCodecRejectsMalformed()
    {
        bool ok = true;
        try { BgFrames.Decode(new byte[3]); ok = false; } catch (BgFrameException) { }
        byte[] good = BgFrames.EncodeRequest(1, BgOp.List, new BgObject(), null);
        byte[] badType = (byte[])good.Clone(); badType[0] = 0x77;
        try { BgFrames.Decode(badType); ok = false; } catch (BgFrameException) { }
        byte[] lie = (byte[])good.Clone(); lie[6] = 0; lie[7] = 1; lie[8] = 0x86; lie[9] = 0x9F; // metaLen 99999
        try { BgFrames.Decode(lie); ok = false; } catch (BgFrameException) { }
        byte[] notObj = new byte[] { 0x20, 0, 0, 0, 1, 1, 0, 0, 0, 2, 0x5b, 0x5d };
        try { BgFrames.Decode(notObj); ok = false; } catch (BgFrameException) { }
        Check(ok, "codec rejects short, unknown-type, lying-length and non-object-meta frames");
    }

    static void TestEngineNeverThrows()
    {
        string baseDir = TmpBase(); string root = Path.Combine(baseDir, "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        byte[][] garbage = new byte[][] {
            new byte[0],
            Fill(200, 0xff),
            new byte[] { 0x21, 0, 0, 0, 1, 0, 0, 0, 0, 2, 123, 125 }
        };
        bool ok = true;
        foreach (byte[] g in garbage)
        {
            try
            {
                BgFrame r = BgFrames.Decode(eng.HandleFrame(g));
                if (r.Type != BgFrames.MsgFsResult || r.Code != BgStatus.BadFrame) ok = false;
            }
            catch (Exception) { ok = false; }
        }
        Check(ok, "engine answers BAD_FRAME on garbage, never throws");
    }

    static byte[] Fill(int n, byte v) { byte[] b = new byte[n]; for (int i = 0; i < n; i++) b[i] = v; return b; }

    static void TestVectors(string vectorsPath)
    {
        if (vectorsPath == null || !File.Exists(vectorsPath)) { Skip("cross-check vectors", "vectors.json not provided"); return; }
        BgObject v = BgJson.ParseObject(ReadText(vectorsPath));
        bool ok = true;
        List<object> frames = v.Get("frames") as List<object>;
        foreach (object o in frames)
        {
            BgObject fv = (BgObject)o;
            string hex = fv.GetString("hex");
            BgFrame f = BgFrames.Decode(HexToBytes(hex));
            byte[] re = f.Type == BgFrames.MsgFsRequest
                ? BgFrames.EncodeRequest(f.ReqId, f.Code, f.Meta, f.Payload)
                : BgFrames.EncodeResult(f.ReqId, f.Code, f.Meta, f.Payload);
            if (BytesToHex(re) != hex) { ok = false; Console.WriteLine("  vector mismatch: " + fv.GetString("name")); }
        }
        Check(ok, "frame vectors decode and re-encode byte-identical (" + frames.Count + " frames)");
        ok = true;
        foreach (object o in (List<object>)v.Get("pathReject"))
        {
            string p = (string)o;
            string q = p;
            if (!ThrowsBg(q, delegate { BgPathJail.ParseRelPath(q); })) { ok = false; Console.WriteLine("  should reject: " + p); }
        }
        Check(ok, "vectors pathReject all refused");
        ok = true;
        foreach (object o in (List<object>)v.Get("pathAccept"))
        {
            string p = (string)o;
            try { BgPathJail.ParseRelPath(p); }
            catch (Exception) { ok = false; Console.WriteLine("  should accept: " + p); }
        }
        Check(ok, "vectors pathAccept all pass");
    }

    // ---------- path jail ----------

    static void TestJailRejects()
    {
        string[] bad = new string[] {
            "../x", "a/../../x", "/etc/passwd", "C:/Windows/x", "c:x", "//server/share/x",
            "a\\b", "a//b", "a/./b", "", "a/", "con", "NUL.txt", "a/COM1", "file.txt.", "file ",
            "a:b", "x.txt:stream", "a/.alkobri/log.jsonl", ".ALKOBRI/x", "PROGRA~1/x", "a?b", "a*b", "a\u0000b"
        };
        bool ok = true;
        foreach (string p in bad)
        {
            string q = p;
            if (!ThrowsBg(q, delegate { BgPathJail.ParseRelPath(q); })) { ok = false; Console.WriteLine("  should reject: [" + p + "]"); }
        }
        string longp = new string('a', 241);
        if (!ThrowsBg(longp, delegate { BgPathJail.ParseRelPath(longp); })) ok = false;
        Check(ok, "jail rejects traversal and Windows tricks");
        ok = true;
        foreach (string p in new string[] { "a.txt", "dir/sub/file.py", "مشروع/ملف.txt", "a-b_c.d" })
        {
            try { BgPathJail.ParseRelPath(p); }
            catch (Exception) { ok = false; Console.WriteLine("  should accept: " + p); }
        }
        Check(ok, "jail accepts ordinary and Arabic names");
    }

    // ---------- engine behaviour ----------

    static bool TrySymlink(bool dir, string target, string link)
    {
        Type t = dir ? typeof(Directory) : typeof(File);
        MethodInfo m = t.GetMethod("CreateSymbolicLink", new Type[] { typeof(string), typeof(string) });
        if (m == null) return false;
        m.Invoke(null, new object[] { link, target });
        return true;
    }

    static void TestSymlinkRefused()
    {
        string baseDir = TmpBase();
        string outside = Path.Combine(baseDir, "outside"); Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "secret.txt"), "TOP");
        string root = Path.Combine(baseDir, "work"); Directory.CreateDirectory(root);
        bool linked;
        try
        {
            linked = TrySymlink(true, outside, Path.Combine(root, "lnk"))
                && TrySymlink(false, Path.Combine(outside, "secret.txt"), Path.Combine(root, "file-link"));
        }
        catch (Exception) { linked = false; }
        if (!linked) { Skip("symlink escapes refused", "cannot create symlinks on this runtime/user"); return; }
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        bool ok = true;
        if (Call(eng, BgOp.Read, new BgObject().Set("path", "lnk/secret.txt"), null).Code != BgStatus.BadPath) ok = false;
        if (Call(eng, BgOp.Read, new BgObject().Set("path", "file-link"), null).Code != BgStatus.BadPath) ok = false;
        if (Call(eng, BgOp.List, new BgObject().Set("path", "lnk"), null).Code != BgStatus.BadPath) ok = false;
        if (PutFile(eng, "lnk/new.txt", Str("x"), "create", null).Code != BgStatus.BadPath) ok = false;
        if (File.Exists(Path.Combine(outside, "new.txt"))) ok = false;
        BgFrame l = Call(eng, BgOp.List, new BgObject().Set("path", ""), null);
        List<object> entries = l.Meta.Get("entries") as List<object>;
        if (entries == null || entries.Count != 0) ok = false; // links never listed, control folder hidden
        Check(ok, "symlink and link escapes are refused (read, list, create)");
    }

    static void TestControlFolderHidden()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        bool ok = true;
        foreach (string p in new string[] { ".alkobri/log.jsonl", ".alkobri/backups/x", ".alkobri" })
        {
            if (Call(eng, BgOp.Read, new BgObject().Set("path", p), null).Code != BgStatus.BadPath) ok = false;
            if (PutFile(eng, p, Str("x"), "create", null).Code != BgStatus.BadPath) ok = false;
        }
        BgFrame l = Call(eng, BgOp.List, new BgObject().Set("path", ""), null);
        foreach (object o in (List<object>)l.Meta.Get("entries"))
            if (((BgObject)o).GetString("name") == BgPathJail.CtrlDir) ok = false;
        Check(ok, "control folder is not addressable and hidden");
    }

    static void TestCreateNestedReadBack()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        string content = "print('hi')\n";
        BgFrame r = PutFile(eng, "proj/src/app.py", Str(content), "create", null);
        bool ok = r.Code == BgStatus.Ok;
        object created = r.Meta.Get("created");
        if (!(created is bool) || !(bool)created) ok = false;
        if (ReadText(Path.Combine(root, "proj", "src", "app.py")) != content) ok = false;
        BgFrame rd = Call(eng, BgOp.Read, new BgObject().Set("path", "proj/src/app.py"), null);
        if (Of(rd.Payload) != content || rd.Meta.GetString("sha256") != Sha(content)) ok = false;
        BgFrame st = Call(eng, BgOp.Stat, new BgObject().Set("path", "proj/src/app.py"), null);
        long size; if (!st.Meta.TryGetLong("size", out size) || size != 12) ok = false;
        if (Directory.GetFiles(Path.Combine(root, ".alkobri", "staging")).Length != 0) ok = false;
        Check(ok, "create new file, nested dirs, then read back with hash");
    }

    static void TestCreateNeverReplaces()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "mine.txt"), "MINE");
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        bool ok = PutFile(eng, "mine.txt", Str("THEIRS"), "create", null).Code == BgStatus.Exists;
        if (ReadText(Path.Combine(root, "mine.txt")) != "MINE") ok = false;
        Check(ok, "create never replaces an existing file");
    }

    static void TestCreateRace()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        int chunk = BgFrames.ChunkPayloadMax;
        byte[] data = Fill(chunk + 10, 7);
        string id = "race_upload_01";
        Func<long, BgObject> meta = delegate(long seq)
        {
            return new BgObject().Set("path", "r.bin").Set("mode", "create").Set("uploadId", id)
                .Set("seq", seq).Set("total", 2L).Set("size", (long)data.Length).Set("sha256", Sha(data));
        };
        byte[] c0 = new byte[chunk]; Buffer.BlockCopy(data, 0, c0, 0, chunk);
        byte[] c1 = new byte[10]; Buffer.BlockCopy(data, chunk, c1, 0, 10);
        bool ok = Call(eng, BgOp.Put, meta(0), c0).Code == BgStatus.Ok;
        File.WriteAllBytes(Path.Combine(root, "r.bin"), Str("USER FILE"));
        if (Call(eng, BgOp.Put, meta(1), c1).Code != BgStatus.Exists) ok = false;
        if (ReadText(Path.Combine(root, "r.bin")) != "USER FILE") ok = false;
        Check(ok, "create loses a race: file appears between begin and commit");
    }

    static void TestEditSwapBackup()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        eng.AllowInPlaceEdit = true;
        PutFile(eng, "n.txt", Str("v1"), "create", null);
        BgFrame r = PutFile(eng, "n.txt", Str("v2"), "edit", Sha("v1"));
        bool ok = r.Code == BgStatus.Ok;
        if (ReadText(Path.Combine(root, "n.txt")) != "v2") ok = false;
        if (r.Meta.GetString("backup") != "n.bg-backup.txt") ok = false;
        if (ReadText(Path.Combine(root, "n.bg-backup.txt")) != "v1") ok = false; // same folder, kept for the user
        Check(ok, "edit with correct base hash: swaps in place, backup kept in the SAME folder (user choice)");
    }

    static void TestEditStaleBase()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "n.txt"), "user changed it");
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        eng.AllowInPlaceEdit = true;
        bool ok = PutFile(eng, "n.txt", Str("v2"), "edit", Sha("v1")).Code == BgStatus.Conflict;
        if (ReadText(Path.Combine(root, "n.txt")) != "user changed it") ok = false;
        if (Directory.GetFiles(root, "*.bg-backup.*").Length != 0) ok = false; // a refused edit creates no backup
        Check(ok, "edit with stale base hash is refused and file untouched");
    }

    static void TestEditRaceMultiChunk()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        int chunk = BgFrames.ChunkPayloadMax;
        eng.AllowInPlaceEdit = true;
        byte[] baseData = Fill(10, 1);
        File.WriteAllBytes(Path.Combine(root, "big.bin"), baseData);
        byte[] data = Fill(chunk + 5, 2);
        string id = "edit_race_0001";
        Func<long, BgObject> meta = delegate(long seq)
        {
            return new BgObject().Set("path", "big.bin").Set("mode", "edit").Set("uploadId", id)
                .Set("seq", seq).Set("total", 2L).Set("size", (long)data.Length).Set("sha256", Sha(data))
                .Set("baseSha256", Sha(baseData));
        };
        byte[] c0 = new byte[chunk]; Buffer.BlockCopy(data, 0, c0, 0, chunk);
        byte[] c1 = new byte[5]; Buffer.BlockCopy(data, chunk, c1, 0, 5);
        bool ok = Call(eng, BgOp.Put, meta(0), c0).Code == BgStatus.Ok;
        File.WriteAllBytes(Path.Combine(root, "big.bin"), Str("USER WORK"));
        if (Call(eng, BgOp.Put, meta(1), c1).Code != BgStatus.Conflict) ok = false;
        if (ReadText(Path.Combine(root, "big.bin")) != "USER WORK") ok = false;
        if (Directory.GetFiles(Path.Combine(root, ".alkobri", "staging")).Length != 0) ok = false;
        Check(ok, "user edits the file during a multi-chunk edit: refused at commit, nothing written");
    }

    static void TestLastMomentAcceptedRisk()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsHooks hooks = new BgFsHooks();
        hooks.BeforeSwap = delegate(string abs) { File.WriteAllText(abs, "typed by user"); };
        BgFsEngine eng = new BgFsEngine(root, true, hooks, null);
        eng.AllowInPlaceEdit = true;
        File.WriteAllText(Path.Combine(root, "w.txt"), "v1");
        BgFrame r = PutFile(eng, "w.txt", Str("v2"), "edit", Sha("v1"));
        // ACCEPTED RISK, asserted not hidden: the backup is copied BEFORE the swap, so in the last-moment
        // window it holds the VERIFIED base version, not the user's last-moment edit; that edit is still
        // silently replaced and the result is OK.
        bool ok = r.Code == BgStatus.Ok;
        if (ReadText(Path.Combine(root, "w.txt")) != "v2") ok = false; // user's "typed by user" version is GONE
        if (ReadText(Path.Combine(root, "w.bg-backup.txt")) != "v1") ok = false; // verified version kept
        Check(ok, "ACCEPTED RISK: last-moment user edit is overwritten without detection; backup holds the VERIFIED version");
    }

    static void TestOpenElsewhereBlocks()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsHooks hooks = new BgFsHooks();
        hooks.IsOpenElsewhere = delegate(string abs) { return true; };
        BgFsEngine eng = new BgFsEngine(root, true, hooks, null);
        eng.AllowInPlaceEdit = true;
        File.WriteAllText(Path.Combine(root, "o.txt"), "v1");
        bool ok = PutFile(eng, "o.txt", Str("v2"), "edit", Sha("v1")).Code == BgStatus.Conflict;
        if (ReadText(Path.Combine(root, "o.txt")) != "v1") ok = false;
        Check(ok, "file open in another program blocks the edit (host-provided check)");
    }

    static void TestEditRequiresFileAndBase()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        eng.AllowInPlaceEdit = true;
        bool ok = PutFile(eng, "nope.txt", Str("x"), "edit", Sha("")).Code == BgStatus.NotFound;
        Directory.CreateDirectory(Path.Combine(root, "d"));
        if (PutFile(eng, "d", Str("x"), "edit", Sha("")).Code != BgStatus.BadPath) ok = false;
        File.WriteAllText(Path.Combine(root, "f"), "1");
        if (PutFile(eng, "f", Str("x"), "edit", null).Code != BgStatus.BadFrame) ok = false;
        Check(ok, "edit requires an existing regular file and a base hash");
    }

    static void TestMultiChunkRoundTrip()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        int chunk = BgFrames.ChunkPayloadMax;
        byte[] data = new byte[chunk * 2 + 123];
        for (int i = 0; i < data.Length; i++) data[i] = (byte)(i % 251);
        bool ok = PutFile(eng, "bin/big.dat", data, "create", null).Code == BgStatus.Ok;
        byte[] onDisk = File.ReadAllBytes(Path.Combine(root, "bin", "big.dat"));
        if (onDisk.Length != data.Length) ok = false;
        MemoryStream ms = new MemoryStream();
        long off = 0;
        for (; ; )
        {
            BgFrame r = Call(eng, BgOp.Read, new BgObject().Set("path", "bin/big.dat").Set("offset", off).Set("length", (long)chunk), null);
            ms.Write(r.Payload, 0, r.Payload.Length);
            off += r.Payload.Length;
            long size; r.Meta.TryGetLong("size", out size);
            if (r.Payload.Length == 0 || off >= size) break;
        }
        byte[] back = ms.ToArray();
        if (back.Length != data.Length) ok = false;
        else for (int i = 0; i < data.Length; i++) if (back[i] != data[i]) { ok = false; break; }
        Check(ok, "multi-chunk upload round trips and hash is verified");
    }

    static void TestBadUploadsRejected()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        int chunk = BgFrames.ChunkPayloadMax;
        byte[] hello = Str("hello");
        bool ok = true;
        BgObject m1 = new BgObject().Set("path", "a.txt").Set("mode", "create").Set("uploadId", "id_wronghash_1")
            .Set("seq", 0L).Set("total", 1L).Set("size", 5L).Set("sha256", Sha("other"));
        if (Call(eng, BgOp.Put, m1, hello).Code != BgStatus.HashMismatch) ok = false;
        BgObject m2 = new BgObject().Set("path", "a.txt").Set("mode", "create").Set("uploadId", "id_toomany_001")
            .Set("seq", 0L).Set("total", 1L).Set("size", 2L).Set("sha256", Sha("he"));
        if (Call(eng, BgOp.Put, m2, hello).Code != BgStatus.TooLarge) ok = false;
        BgObject m3 = new BgObject().Set("path", "a.txt").Set("mode", "create").Set("uploadId", "id_oversize_01")
            .Set("seq", 0L).Set("total", 99L).Set("size", (long)BgFsEngine.MaxFileBytes + 1).Set("sha256", Sha("x"));
        if (Call(eng, BgOp.Put, m3, hello).Code != BgStatus.TooLarge) ok = false;
        if (File.Exists(Path.Combine(root, "a.txt"))) ok = false;
        byte[] big = Fill(chunk * 2, 1);
        Func<long, string, BgObject> m = delegate(long seq, string id)
        {
            return new BgObject().Set("path", "o.bin").Set("mode", "create").Set("uploadId", id)
                .Set("seq", seq).Set("total", 2L).Set("size", (long)big.Length).Set("sha256", Sha(big));
        };
        byte[] c0 = new byte[chunk]; Buffer.BlockCopy(big, 0, c0, 0, chunk);
        byte[] c1 = new byte[chunk]; Buffer.BlockCopy(big, chunk, c1, 0, chunk);
        if (Call(eng, BgOp.Put, m(0, "id_order_00001"), c0).Code != BgStatus.Ok) ok = false;
        if (Call(eng, BgOp.Put, m(0, "id_order_00001"), c0).Code != BgStatus.Busy) ok = false; // seq 0 restarts -> busy
        if (Call(eng, BgOp.Put, m(1, "other_upload_01"), c1).Code != BgStatus.Conflict) ok = false; // foreign id
        if (Call(eng, BgOp.Put, m(1, "id_order_00001"), c1).Code != BgStatus.Ok) ok = false; // original upload survives
        if (Directory.GetFiles(Path.Combine(root, ".alkobri", "staging")).Length != 0) ok = false;
        Check(ok, "wrong hash, wrong size, out-of-order and oversize uploads are rejected and clean up");
    }

    static void TestStaleStagingCleanup()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng1 = new BgFsEngine(root, true, null, null);
        string staging = Path.Combine(root, ".alkobri", "staging");
        File.WriteAllText(Path.Combine(staging, "stale.part"), "junk");
        BgFsEngine eng2 = new BgFsEngine(root, true, null, null);
        Check(Directory.GetFiles(staging).Length == 0, "a restart cleans stale staging");
    }

    static void TestUnknownOpsRefused()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        File.WriteAllText(Path.Combine(root, "keep.txt"), "k");
        bool ok = BgOp.List == 1 && BgOp.Stat == 2 && BgOp.Read == 3 && BgOp.Put == 4 && !BgFsEngine.ExecutionEnabled;
        foreach (byte code in new byte[] { 0, 5, 6, 0x10, 0x30, 0xff })
        {
            BgObject meta = new BgObject().Set("path", "keep.txt").Set("cmd", "calc.exe").Set("exec", true);
            if (Call(eng, code, meta, null).Code != BgStatus.UnknownOp) ok = false;
        }
        if (ReadText(Path.Combine(root, "keep.txt")) != "k") ok = false;
        Check(ok, "no delete, move, rename or execution ops exist; unknown ops are refused");
    }

    static void TestBackupsKeptInSameFolder()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        eng.AllowInPlaceEdit = true;
        bool ok = PutFile(eng, "b.txt", Str("v0"), "create", null).Code == BgStatus.Ok;
        string[] names = new string[] { "b.bg-backup.txt", "b.bg-backup-2.txt", "b.bg-backup-3.txt", "b.bg-backup-4.txt", "b.bg-backup-5.txt" };
        string prev = "v0";
        for (int i2 = 1; i2 <= 5; i2++)
        {
            string cur = "v" + i2;
            BgFrame r = PutFile(eng, "b.txt", Str(cur), "edit", Sha(prev));
            if (r.Code != BgStatus.Ok || r.Meta.GetString("backup") != names[i2 - 1]) { ok = false; break; }
            prev = cur;
        }
        if (ReadText(Path.Combine(root, "b.txt")) != "v5") ok = false;
        for (int i2 = 0; i2 < 5; i2++)
            if (ReadText(Path.Combine(root, names[i2])) != "v" + i2) ok = false;
        Check(ok, "backups accumulate in the same folder until the user deletes them; never overwritten");
    }

    static void TestLogNoContent()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        PutFile(eng, "l.txt", Str("SECRET-CONTENT"), "create", null);
        Call(eng, BgOp.Read, new BgObject().Set("path", "../x"), null);
        string log = ReadText(Path.Combine(root, ".alkobri", "log.jsonl"));
        bool ok = log.IndexOf("\"op\":\"PUT\"", StringComparison.Ordinal) >= 0
            && log.IndexOf("BAD_PATH", StringComparison.Ordinal) >= 0
            && log.IndexOf("SECRET-CONTENT", StringComparison.Ordinal) < 0;
        Check(ok, "log records ops and paths but never content");
    }

    static void TestArabicNames()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        bool ok = PutFile(eng, "مشروع/ملاحظات.txt", Str("مرحبا"), "create", null).Code == BgStatus.Ok;
        if (ReadText(Path.Combine(root, "مشروع", "ملاحظات.txt")) != "مرحبا") ok = false;
        BgFrame l = Call(eng, BgOp.List, new BgObject().Set("path", "مشروع"), null);
        List<object> entries = (List<object>)l.Meta.Get("entries");
        if (entries.Count != 1 || ((BgObject)entries[0]).GetString("name") != "ملاحظات.txt") ok = false;
        Check(ok, "arabic names and content survive");
    }

    static void TestEditRefusedByDefault()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "a.txt"), "v1");
        BgFsEngine eng = new BgFsEngine(root, true, null, null); // writes on, in-place edit NOT enabled
        bool ok = PutFile(eng, "a.txt", Str("v2"), "edit", Sha("v1")).Code == BgStatus.Disabled;
        if (ReadText(Path.Combine(root, "a.txt")) != "v1") ok = false;
        Check(ok, "in-place edit is refused by default; output is the default write shape");
    }

    static void TestOutputSibling()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "orig.txt"), "v1");
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        BgFrame r = PutFile(eng, "orig.txt", Str("v2"), "output", Sha("v1"));
        bool ok = r.Code == BgStatus.Ok;
        if (r.Meta.GetString("path") != "orig.bg-new.txt") ok = false;
        object o = r.Meta.Get("output"); if (!(o is bool) || !(bool)o) ok = false;
        object bc = r.Meta.Get("baseChanged"); if (!(bc is bool) || (bool)bc) ok = false;
        if (ReadText(Path.Combine(root, "orig.txt")) != "v1") ok = false;
        if (ReadText(Path.Combine(root, "orig.bg-new.txt")) != "v2") ok = false;
        Check(ok, "output mode writes a .bg-new sibling and never touches the original");
    }

    static void TestOutputCounter()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "orig.txt"), "v1");
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        bool ok = PutFile(eng, "orig.txt", Str("v2"), "output", null).Meta.GetString("path") == "orig.bg-new.txt";
        if (PutFile(eng, "orig.txt", Str("v3"), "output", null).Meta.GetString("path") != "orig.bg-new-2.txt") ok = false;
        if (ReadText(Path.Combine(root, "orig.bg-new.txt")) != "v2") ok = false;
        if (ReadText(Path.Combine(root, "orig.bg-new-2.txt")) != "v3") ok = false;
        File.WriteAllText(Path.Combine(root, "orig.bg-new-3.txt"), "manual");
        File.WriteAllText(Path.Combine(root, "orig.bg-new-4.txt"), "manual");
        if (PutFile(eng, "orig.txt", Str("v4"), "output", null).Meta.GetString("path") != "orig.bg-new-5.txt") ok = false;
        Check(ok, "output mode bumps the counter and never overwrites an earlier output");
    }

    static void TestOutputStaleBase()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "orig.txt"), "user moved on");
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        BgFrame r = PutFile(eng, "orig.txt", Str("v2"), "output", Sha("v1"));
        bool ok = r.Code == BgStatus.Ok;
        object bc = r.Meta.Get("baseChanged"); if (!(bc is bool) || !(bool)bc) ok = false;
        if (ReadText(Path.Combine(root, "orig.txt")) != "user moved on") ok = false;
        Check(ok, "output with a stale base still writes but flags baseChanged");
    }

    static void TestOutputArabic()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        BgFsEngine eng = new BgFsEngine(root, true, null, null);
        BgFrame r = PutFile(eng, "مشروع/تقرير.txt", Str("مسودة"), "output", null);
        bool ok = r.Code == BgStatus.Ok;
        if (r.Meta.GetString("path") != "مشروع/تقرير.bg-new.txt") ok = false;
        if (ReadText(Path.Combine(root, "مشروع", "تقرير.bg-new.txt")) != "مسودة") ok = false;
        Check(ok, "output keeps the extension and works with Arabic names");
    }

    static void TestWritesDisabledByDefault()
    {
        string root = Path.Combine(TmpBase(), "work"); Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "ro.txt"), "data");
        BgFsEngine eng = new BgFsEngine(root, false, null, null);
        bool ok = !Directory.Exists(Path.Combine(root, ".alkobri")); // read-only mode touches nothing
        if (PutFile(eng, "new.txt", Str("x"), "create", null).Code != BgStatus.Disabled) ok = false;
        if (Call(eng, BgOp.Read, new BgObject().Set("path", "ro.txt"), null).Code != BgStatus.Ok) ok = false;
        BgFrame l = Call(eng, BgOp.List, new BgObject().Set("path", ""), null);
        if (((List<object>)l.Meta.Get("entries")).Count != 1) ok = false;
        if (File.Exists(Path.Combine(root, "new.txt"))) ok = false;
        if (Directory.Exists(Path.Combine(root, ".alkobri"))) ok = false; // not even a log
        Check(ok, "writes disabled by default: PUT refused, reads work, disk untouched");
    }

    public static int Main(string[] args)
    {
        string vectorsPath = args.Length > 0 ? args[0] : null;
        TestCodecRoundTripAndMargins();
        TestCodecRejectsMalformed();
        TestEngineNeverThrows();
        TestVectors(vectorsPath);
        TestJailRejects();
        TestSymlinkRefused();
        TestControlFolderHidden();
        TestCreateNestedReadBack();
        TestCreateNeverReplaces();
        TestCreateRace();
        TestEditSwapBackup();
        TestEditStaleBase();
        TestEditRaceMultiChunk();
        TestLastMomentAcceptedRisk();
        TestOpenElsewhereBlocks();
        TestEditRequiresFileAndBase();
        TestMultiChunkRoundTrip();
        TestBadUploadsRejected();
        TestStaleStagingCleanup();
        TestUnknownOpsRefused();
        TestBackupsKeptInSameFolder();
        TestLogNoContent();
        TestArabicNames();
        TestEditRefusedByDefault();
        TestOutputSibling();
        TestOutputCounter();
        TestOutputStaleBase();
        TestOutputArabic();
        TestWritesDisabledByDefault();
        Console.WriteLine("----");
        Console.WriteLine(failures == 0
            ? "ALL PASS (" + skips + " skipped)"
            : failures + " FAILURES (" + skips + " skipped)");
        return failures == 0 ? 0 : 1;
    }
}
