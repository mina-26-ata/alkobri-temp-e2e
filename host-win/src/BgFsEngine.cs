// File-job engine for background mode (C# 5, .NET Framework 4.8 API surface). Mirrors the JS reference model.
// Scope: list, stat, read; create-new and edit-with-backup ONLY when WritesEnabled (default false).
// No delete, move, rename or execution op exists.
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace AlKobri.Host
{
    public class BgFsHooks
    {
        public Func<string, bool> IsOpenElsewhere;   // host-provided extra check
        public Action<string> BeforeSwap;            // test hook: runs right before the swap
    }

    public class BgOpException : Exception
    {
        public readonly byte Status;
        public BgOpException(byte status, string m) : base(m) { Status = status; }
    }

    public class BgFsEngine
    {
        public const bool ExecutionEnabled = false;  // no op reads this; execution would be a separate protocol/permission
        public const int MaxFileBytes = 5 * 1024 * 1024;
        public const int MaxListEntries = 1000;

        public bool WritesEnabled;                   // default false: read-only until Windows write semantics are verified
        public bool AllowInPlaceEdit;                // default false: PUT "edit" (replace the original) is refused; "output" (copy-on-write) is the default write shape
        // Backups: before any in-place edit the current file is copied to a sibling
        // <stem>.bg-backup<ext> in the SAME folder, kept until the user deletes it.
        // The engine never overwrites and never deletes backups.
        readonly string _root;
        readonly string _ctrl;
        // Per-folder staging (whole-device mode): the upload temp file lives in the TARGET's own folder, so it is always
        // on the same volume (atomic Replace/Move), needs no write access beyond what the edit itself needs, and never
        // needs a control folder at a drive root. The log goes to a per-user folder. Normal folder roots keep the
        // original root-level control folder.
        readonly bool _perFolderStaging;
        readonly BgFsHooks _hooks;
        readonly Func<DateTime> _now;
        Upload _upload;

        class Upload
        {
            public string Id, Rel, Abs, Mode, FinalHash, BaseHash, Part;
            public int Total, Next;
            public long Size, Written;
            public bool BaseChanged;
        }

        public BgFsEngine(string rootDir, bool writesEnabled, BgFsHooks hooks, Func<DateTime> now)
            : this(rootDir, writesEnabled, hooks, now, null) { }

        // perUserCtrlDir != null selects per-folder staging; the log goes to that per-user directory.
        public BgFsEngine(string rootDir, bool writesEnabled, BgFsHooks hooks, Func<DateTime> now, string perUserCtrlDir)
        {
            _root = BgPathJail.FullRoot(rootDir);
            _perFolderStaging = perUserCtrlDir != null;
            _ctrl = _perFolderStaging ? perUserCtrlDir : Path.Combine(_root, BgPathJail.CtrlDir);
            _hooks = hooks == null ? new BgFsHooks() : hooks;
            _now = now == null ? (Func<DateTime>)delegate { return DateTime.UtcNow; } : now;
            WritesEnabled = writesEnabled;
            if (writesEnabled)
            {
                // Safe replace semantics need a local fixed NTFS volume. Enforced on Windows only; the Linux
                // reference/test runs stay ungated. (PORT-SPEC item 6.)
                if (Path.DirectorySeparatorChar == '\\')
                {
                    DriveInfo drv = new DriveInfo(Path.GetPathRoot(_root));
                    if (drv.DriveType != DriveType.Fixed) throw new BgJailException("root must be on a local fixed drive");
                    string fmt;
                    try { fmt = drv.IsReady ? drv.DriveFormat : ""; }
                    catch (IOException) { fmt = ""; }
                    if (!string.Equals(fmt, "NTFS", StringComparison.OrdinalIgnoreCase))
                        throw new BgJailException("root must be on NTFS for safe replace semantics");
                }
                if (_perFolderStaging)
                {
                    try { Directory.CreateDirectory(_ctrl); } catch (Exception) { } // log only; failure never blocks edits
                }
                else
                {
                    Directory.CreateDirectory(Path.Combine(_ctrl, "staging"));
                    CleanStaging();
                }
            }
        }

        void CleanStaging()
        {
            string dir = Path.Combine(_ctrl, "staging");
            if (!Directory.Exists(dir)) return;
            foreach (string f in Directory.GetFiles(dir)) { try { File.Delete(f); } catch (IOException) { } }
        }

        static string Sha256Hex(byte[] data)
        {
            using (SHA256 h = SHA256.Create())
            {
                byte[] d = h.ComputeHash(data);
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < d.Length; i++) sb.Append(d[i].ToString("x2"));
                return sb.ToString();
            }
        }

        static bool IsHex64(string s)
        {
            if (s == null || s.Length != 64) return false;
            for (int i = 0; i < 64; i++) { char c = s[i]; if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false; }
            return true;
        }

        static byte[] ReadAllShared(string abs)
        {
            using (FileStream fs = new FileStream(abs, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                MemoryStream ms = new MemoryStream();
                fs.CopyTo(ms);
                return ms.ToArray();
            }
        }

        void Log(string op, string path, string status, string msg)
        {
            try
            {
                if (!WritesEnabled) return; // read-only mode writes nothing to disk, not even a log
                BgObject e = new BgObject().Set("t", _now().ToString("o")).Set("op", op).Set("path", path == null ? "" : path).Set("status", status);
                if (msg != null) e.Set("msg", msg);
                File.AppendAllText(Path.Combine(_ctrl, "log.jsonl"), BgJson.Write(e) + "\n", new UTF8Encoding(false));
            }
            catch (Exception) { }
        }

        // Never throws. Returns a FS_RESULT frame.
        public byte[] HandleFrame(byte[] bytes)
        {
            BgFrame f;
            try { f = BgFrames.Decode(bytes); }
            catch (BgFrameException e) { return BgFrames.EncodeResult(0, BgStatus.BadFrame, new BgObject().Set("error", e.Message), null); }
            if (f.Type != BgFrames.MsgFsRequest) return BgFrames.EncodeResult(f.ReqId, BgStatus.BadFrame, new BgObject().Set("error", "not a request"), null);
            string opName = f.Code == BgOp.List ? "LIST" : f.Code == BgOp.Stat ? "STAT" : f.Code == BgOp.Read ? "READ" : f.Code == BgOp.Put ? "PUT" : null;
            string rel = f.Meta.GetString("path");
            try
            {
                if (opName == null) throw new BgOpException(BgStatus.UnknownOp, "unknown op");
                BgObject meta; byte[] payload = null;
                Dispatch(f.Code, f.Meta, f.Payload, out meta, out payload);
                Log(opName, rel, "OK", null);
                return BgFrames.EncodeResult(f.ReqId, BgStatus.Ok, meta, payload);
            }
            catch (Exception e)
            {
                byte status = BgStatus.IoError; string msg = "io error";
                BgOpException oe = e as BgOpException;
                if (oe != null) { status = oe.Status; msg = oe.Message; }
                else if (e is BgJailException) { status = BgStatus.BadPath; msg = e.Message; }
                else if (e is BgFrameException) { status = BgStatus.TooLarge; msg = e.Message; }
                Log(opName == null ? "#" + f.Code : opName, rel, BgStatus.Name(status), msg);
                return BgFrames.EncodeResult(f.ReqId, status, new BgObject().Set("error", msg), null);
            }
        }

        void Dispatch(byte op, BgObject meta, byte[] payload, out BgObject outMeta, out byte[] outPayload)
        {
            outPayload = null;
            switch (op)
            {
                case BgOp.List: outMeta = List(meta); return;
                case BgOp.Stat: outMeta = Stat(meta); return;
                case BgOp.Read: outMeta = Read(meta, out outPayload); return;
                case BgOp.Put: outMeta = Put(meta, payload); return;
            }
            throw new BgOpException(BgStatus.UnknownOp, "unknown op");
        }

        string Target(string rel) { return BgPathJail.ResolveInRoot(_root, rel); }

        static bool IsLink(string p)
        {
            return (File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0;
        }

        BgObject List(BgObject meta)
        {
            string rel = meta.GetString("path");
            if (rel == null) rel = "";
            string abs = rel.Length == 0 ? _root : Target(rel);
            if (!Directory.Exists(abs)) throw new BgOpException(File.Exists(abs) ? BgStatus.BadPath : BgStatus.NotFound, "not a directory");
            List<string> names = new List<string>();
            foreach (string p in Directory.GetFileSystemEntries(abs))
            {
                string n = Path.GetFileName(p);
                if (abs == _root && string.Equals(n, BgPathJail.CtrlDir, BgPathJail.PathCmp)) continue;
                if (n.StartsWith(BgPathJail.TempPrefix, BgPathJail.PathCmp)) continue; // in-flight upload temp files are never listed
                names.Add(n);
            }
            names.Sort(StringComparer.Ordinal);
            List<object> entries = new List<object>();
            int count = 0;
            foreach (string n in names)
            {
                if (count >= MaxListEntries) break;
                string full = Path.Combine(abs, n);
                if (IsLink(full)) continue; // links are never exposed
                bool isDir = Directory.Exists(full);
                long size = 0;
                if (!isDir) size = new FileInfo(full).Length;
                entries.Add(new BgObject().Set("name", n).Set("type", isDir ? "dir" : "file").Set("size", size));
                count++;
            }
            return new BgObject().Set("entries", entries).Set("truncated", names.Count > MaxListEntries);
        }

        string StatFile(string rel, out long size)
        {
            string abs = Target(rel);
            if (Directory.Exists(abs)) throw new BgOpException(BgStatus.BadPath, "not a regular file");
            if (!File.Exists(abs)) throw new BgOpException(BgStatus.NotFound, "not found");
            if (IsLink(abs)) throw new BgOpException(BgStatus.BadPath, "link not allowed");
            size = new FileInfo(abs).Length;
            if (size > MaxFileBytes) throw new BgOpException(BgStatus.TooLarge, "file larger than cap");
            return abs;
        }

        BgObject Stat(BgObject meta)
        {
            long size; string abs = StatFile(meta.GetString("path"), out size);
            byte[] data = ReadAllShared(abs);
            return new BgObject().Set("size", (long)data.Length).Set("sha256", Sha256Hex(data));
        }

        BgObject Read(BgObject meta, out byte[] payload)
        {
            long size; string abs = StatFile(meta.GetString("path"), out size);
            long offset = 0, length = BgFrames.ChunkPayloadMax;
            long v;
            if (meta.TryGetLong("offset", out v) && v >= 0) offset = v;
            if (meta.TryGetLong("length", out v)) length = v;
            if (length < 0 || length > BgFrames.ChunkPayloadMax) throw new BgOpException(BgStatus.TooLarge, "chunk too large");
            byte[] whole = ReadAllShared(abs);
            long start = Math.Min(offset, (long)whole.Length);
            long n = Math.Min(length, whole.Length - start);
            payload = new byte[n];
            Buffer.BlockCopy(whole, (int)start, payload, 0, (int)n);
            return new BgObject().Set("size", (long)whole.Length).Set("sha256", Sha256Hex(whole)).Set("offset", offset).Set("length", n);
        }

        void AbortUpload()
        {
            if (_upload != null)
            {
                try { if (File.Exists(_upload.Part)) File.Delete(_upload.Part); } catch (IOException) { }
                _upload = null;
            }
        }

        BgObject Put(BgObject meta, byte[] payload)
        {
            if (!WritesEnabled) throw new BgOpException(BgStatus.Disabled, "writes are disabled in this build/session");
            string rel = meta.GetString("path"), mode = meta.GetString("mode"), uploadId = meta.GetString("uploadId");
            long seq, total;
            if (mode != "create" && mode != "edit" && mode != "output") throw new BgOpException(BgStatus.BadFrame, "mode must be create, edit or output");
            if (mode == "edit" && !AllowInPlaceEdit) throw new BgOpException(BgStatus.Disabled, "in-place edit is disabled in this build; use output (copy-on-write)");
            if (uploadId == null || uploadId.Length < 8 || uploadId.Length > 64) throw new BgOpException(BgStatus.BadFrame, "bad uploadId");
            for (int i = 0; i < uploadId.Length; i++)
            {
                char c = uploadId[i];
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) throw new BgOpException(BgStatus.BadFrame, "bad uploadId");
            }
            if (!meta.TryGetLong("seq", out seq) || !meta.TryGetLong("total", out total) || total < 1 || seq < 0 || seq >= total) throw new BgOpException(BgStatus.BadFrame, "bad seq/total");
            if (payload.Length > BgFrames.ChunkPayloadMax) throw new BgOpException(BgStatus.TooLarge, "chunk too large");
            if (seq == 0) return PutBegin(meta, payload, rel, mode, uploadId, total);
            Upload u = _upload;
            if (u == null || u.Id != uploadId) throw new BgOpException(BgStatus.Conflict, "no matching upload in progress");
            if (u.Rel != rel || u.Mode != mode || u.Total != total) throw new BgOpException(BgStatus.BadFrame, "upload parameters changed");
            if (seq != u.Next) { AbortUpload(); throw new BgOpException(BgStatus.Conflict, "chunk out of order, upload aborted"); }
            return PutChunk(payload, seq == total - 1);
        }

        BgObject PutBegin(BgObject meta, byte[] payload, string rel, string mode, string uploadId, long total)
        {
            if (_upload != null) throw new BgOpException(BgStatus.Busy, "another upload is in progress");
            long size;
            if (!meta.TryGetLong("size", out size) || size < 0 || size > MaxFileBytes) throw new BgOpException(BgStatus.TooLarge, "size over cap");
            string finalHash = meta.GetString("sha256");
            if (!IsHex64(finalHash)) throw new BgOpException(BgStatus.BadFrame, "sha256 required");
            long expectTotal = Math.Max(1L, (size + BgFrames.ChunkPayloadMax - 1) / BgFrames.ChunkPayloadMax);
            if (total != expectTotal) throw new BgOpException(BgStatus.BadFrame, "total does not match size");
            string abs = Target(rel);
            string baseHash = meta.GetString("baseSha256");
            bool baseChanged = false;
            if (mode == "create")
            {
                if (File.Exists(abs) || Directory.Exists(abs)) throw new BgOpException(BgStatus.Exists, "file already exists, create never replaces");
            }
            else if (mode == "output")
            {
                // Copy-on-write: the original is NEVER touched. The derived name must itself be jailable.
                BgPathJail.DeriveOutputRel(rel, 0);
                if (baseHash != null)
                {
                    if (!IsHex64(baseHash)) throw new BgOpException(BgStatus.BadFrame, "baseSha256 must be a sha256 hex when given");
                    if (File.Exists(abs) && !Directory.Exists(abs))
                        baseChanged = Sha256Hex(ReadAllShared(abs)) != baseHash; // informational: the user's file moved on
                }
            }
            else
            {
                if (!IsHex64(baseHash)) throw new BgOpException(BgStatus.BadFrame, "baseSha256 required for edit");
                long csz; string cur = StatFile(rel, out csz);
                // A FileShare.None hold blocks even this shared read on Windows; a lock is a concurrency
                // condition, so it must surface as Conflict (retry-able), never as a generic IO error.
                try { if (Sha256Hex(ReadAllShared(cur)) != baseHash) throw new BgOpException(BgStatus.Conflict, "file changed since it was read"); }
                catch (IOException) { throw new BgOpException(BgStatus.Conflict, "file is locked by another program, nothing written"); }
            }
            string part;
            if (_perFolderStaging)
            {
                string dir = Path.GetDirectoryName(abs);
                Directory.CreateDirectory(dir);
                Target(rel); // re-verify containment after creating directories
                part = Path.Combine(dir, BgPathJail.TempPrefix + uploadId + ".part");
            }
            else part = Path.Combine(Path.Combine(_ctrl, "staging"), uploadId + ".part");
            using (FileStream fs = new FileStream(part, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { }
            if (_perFolderStaging) { try { File.SetAttributes(part, FileAttributes.Hidden); } catch (Exception) { } }
            Upload u = new Upload();
            u.Id = uploadId; u.Rel = rel; u.Abs = abs; u.Mode = mode; u.Total = (int)total; u.Size = size; u.FinalHash = finalHash; u.BaseHash = baseHash; u.Part = part;
            u.BaseChanged = baseChanged;
            _upload = u;
            return PutChunk(payload, total == 1);
        }

        BgObject PutChunk(byte[] payload, bool last)
        {
            Upload u = _upload;
            if (u.Written + payload.Length > u.Size) { AbortUpload(); throw new BgOpException(BgStatus.TooLarge, "more bytes than declared"); }
            using (FileStream fs = new FileStream(u.Part, FileMode.Append, FileAccess.Write, FileShare.None)) { fs.Write(payload, 0, payload.Length); }
            u.Written += payload.Length; u.Next += 1;
            if (!last) return new BgObject().Set("next", (long)u.Next).Set("done", false);
            try
            {
                byte[] data = File.ReadAllBytes(u.Part);
                if (data.Length != u.Size || Sha256Hex(data) != u.FinalHash) throw new BgOpException(BgStatus.HashMismatch, "uploaded content does not match declared size/hash");
                return Commit(u);
            }
            finally { AbortUpload(); }
        }

        BgObject Commit(Upload u)
        {
            if (_perFolderStaging) { try { File.SetAttributes(u.Part, FileAttributes.Normal); } catch (Exception) { } } // the final file must not be hidden
            if (u.Mode == "output")
            {
                // Copy-on-write: pick the first free derived sibling name, create-never-overwrite each attempt.
                // The original file is never opened for writing and no backup is needed: nothing is replaced.
                for (int n = 0; n < 99; n++)
                {
                    string derived = BgPathJail.DeriveOutputRel(u.Rel, n);
                    string absOut = Target(derived); // re-jails the derived path
                    Directory.CreateDirectory(Path.GetDirectoryName(absOut));
                    try { File.Move(u.Part, absOut); } // fails if the name exists: never overwrites
                    catch (IOException)
                    {
                        if (File.Exists(absOut)) continue;
                        throw;
                    }
                    BgObject m = new BgObject().Set("done", true).Set("sha256", u.FinalHash).Set("size", u.Size)
                        .Set("created", true).Set("output", true).Set("path", derived);
                    if (u.BaseHash != null) m.Set("baseChanged", u.BaseChanged);
                    return m;
                }
                throw new BgOpException(BgStatus.Conflict, "too many derived outputs; move or clean up .bg-new files");
            }
            if (u.Mode == "create")
            {
                Directory.CreateDirectory(Path.GetDirectoryName(u.Abs));
                Target(u.Rel); // re-verify containment after creating directories
                try { File.Move(u.Part, u.Abs); } // fails if the name exists: never overwrites
                catch (IOException)
                {
                    if (File.Exists(u.Abs)) throw new BgOpException(BgStatus.Exists, "file appeared meanwhile, create never replaces");
                    throw;
                }
                return new BgObject().Set("done", true).Set("sha256", u.FinalHash).Set("size", u.Size).Set("created", true);
            }
            // edit
            if (_hooks.IsOpenElsewhere != null && _hooks.IsOpenElsewhere(u.Abs)) throw new BgOpException(BgStatus.Conflict, "file is open in another program");
            long csz; string cur = StatFile(u.Rel, out csz);
            if (Sha256Hex(ReadAllShared(cur)) != u.BaseHash) throw new BgOpException(BgStatus.Conflict, "file changed during the job, nothing written");
            // Exclusive-open probe: fails if another program holds the file. Closed again because File.Replace needs the file.
            try { using (new FileStream(cur, FileMode.Open, FileAccess.Read, FileShare.None)) { } }
            catch (IOException) { throw new BgOpException(BgStatus.Conflict, "file is in use by another program, nothing written"); }
            // Backup in the SAME folder, kept until the user deletes it himself: never overwritten, never
            // pruned, first free <stem>.bg-backup<ext> name. Copied BEFORE the swap so it holds the version
            // we verified against the agreed base hash.
            string backupRel = null;
            for (int n = 0; n < 99 && backupRel == null; n++)
            {
                string candRel = BgPathJail.DeriveBackupRel(u.Rel, n);
                string candAbs = Target(candRel);
                try { File.Copy(cur, candAbs, false); backupRel = candRel; } // false: never overwrites
                catch (IOException) { if (!File.Exists(candAbs)) throw; }
            }
            if (backupRel == null) throw new BgOpException(BgStatus.Conflict, "too many backup files; delete some .bg-backup files");
            if (_hooks.BeforeSwap != null) _hooks.BeforeSwap(cur);
            File.Replace(u.Part, cur, null);
            return new BgObject().Set("done", true).Set("sha256", u.FinalHash).Set("size", u.Size).Set("backup", backupRel);
        }
    }
}
