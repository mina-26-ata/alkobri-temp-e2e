// Multi-root router for background file mode. The user explicitly approves each project root in the host UI.
// Every root keeps its own BgFsEngine (own jail, reparse/escape checks, NTFS/fixed-drive rule, same-folder backups).
// Wire paths are "<label>/<relative path>"; the router only strips the label and forwards. It never opens files itself.
using System;
using System.Collections.Generic;
using System.IO;

namespace AlKobri.Host
{
    public class BgFsRouter
    {
        readonly object _lock = new object();
        readonly List<string> _labels = new List<string>();
        readonly Dictionary<string, BgFsEngine> _engines = new Dictionary<string, BgFsEngine>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, string> _roots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public int Count { get { lock (_lock) return _labels.Count; } }

        public string[] Describe()
        {
            lock (_lock)
            {
                List<string> o = new List<string>();
                foreach (string l in _labels) o.Add(l + " = " + _roots[l]);
                return o.ToArray();
            }
        }

        // Throws BgJailException (or engine ctor errors) when the root is refused. Returns the label.
        public string AddRoot(string dir, bool writes, bool allowInPlaceEdit)
        {
            string full = BgPathJail.FullRoot(dir);
            string pr = Path.GetPathRoot(full);
            if (string.Equals(full.TrimEnd('\\', '/'), (pr ?? "").TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
                throw new BgJailException("a whole drive cannot be a project folder");
            lock (_lock)
            {
                foreach (string l in _labels)
                {
                    string r = _roots[l];
                    if (Inside(full, r) || Inside(r, full))
                        throw new BgJailException("folder overlaps an already approved folder: " + r);
                }
                BgFsEngine eng = new BgFsEngine(full, writes, null, null);
                eng.AllowInPlaceEdit = allowInPlaceEdit;
                string baseLabel = Path.GetFileName(full.TrimEnd('\\', '/'));
                if (string.IsNullOrEmpty(baseLabel) || baseLabel.IndexOfAny(new char[] { '/', '\\', ':' }) >= 0) baseLabel = "root";
                string label = baseLabel; int n = 2;
                while (_engines.ContainsKey(label)) { label = baseLabel + "-" + n; n++; }
                _labels.Add(label); _engines[label] = eng; _roots[label] = full;
                return label;
            }
        }

        // Whole-device mode: one jailed engine per local fixed drive, labelled by drive letter ("C", "D", ...).
        // Only the host UI calls this, after an explicit confirmation. Removable, network and optical drives are skipped.
        // Each drive keeps the full jail (no links/junctions/mount points, no .., no ADS/8.3/device names), same-folder
        // backups, and OS permissions (no elevation). If a drive's control folder cannot be created the drive is
        // mounted read-only instead of failing the whole mode.
        public string[] AddAllFixedDrives(bool writes, bool allowInPlaceEdit, out string[] notes)
        {
            List<string> added = new List<string>(); List<string> nts = new List<string>();
            lock (_lock)
            {
                _labels.Clear(); _engines.Clear(); _roots.Clear();
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    string label = d.Name.Substring(0, 1).ToUpperInvariant();
                    try
                    {
                        if (d.DriveType != DriveType.Fixed || !d.IsReady) continue;
                        BgFsEngine eng;
                        bool w = writes;
                        try { eng = new BgFsEngine(d.RootDirectory.FullName, w, null, null, PerUserCtrlDir()); }
                        catch (Exception ex)
                        {
                            if (!w) throw;
                            nts.Add(label + ": read-only (" + ex.Message + ")");
                            w = false;
                            eng = new BgFsEngine(d.RootDirectory.FullName, false, null, null, PerUserCtrlDir());
                        }
                        eng.AllowInPlaceEdit = allowInPlaceEdit && w;
                        _labels.Add(label); _engines[label] = eng; _roots[label] = d.RootDirectory.FullName;
                        added.Add(label);
                    }
                    catch (Exception ex) { nts.Add(label + ": skipped (" + ex.Message + ")"); }
                }
            }
            notes = nts.ToArray();
            return added.ToArray();
        }

        // Per-user control directory for whole-device mode (logs only). Staging uses the target's own folder.
        static string PerUserCtrlDir()
        {
            string b = Environment.GetEnvironmentVariable("LOCALAPPDATA");
            if (string.IsNullOrEmpty(b)) b = Path.GetTempPath();
            return Path.Combine(Path.Combine(b, "AlKobri"), "bg");
        }

        public bool RemoveRoot(string label)
        {
            lock (_lock)
            {
                if (!_engines.ContainsKey(label)) return false;
                _engines.Remove(label); _roots.Remove(label); _labels.Remove(label);
                return true;
            }
        }

        static bool Inside(string child, string parent)
        {
            char sep = Path.DirectorySeparatorChar;
            string p = parent.TrimEnd('\\', '/') + sep;
            string c = child.TrimEnd('\\', '/') + sep;
            return c.StartsWith(p, BgPathJail.PathCmp);
        }

        static byte[] Err(uint id, byte status, string msg)
        {
            return BgFrames.EncodeResult(id, status, new BgObject().Set("error", msg), null);
        }

        // Never throws. Returns a FS_RESULT frame.
        public byte[] HandleFrame(byte[] bytes)
        {
            BgFrame f;
            try { f = BgFrames.Decode(bytes); }
            catch (BgFrameException e) { return Err(0, BgStatus.BadFrame, e.Message); }
            if (f.Type != BgFrames.MsgFsRequest) return Err(f.ReqId, BgStatus.BadFrame, "not a request");
            try
            {
                string path = f.Meta.GetString("path");
                if (path == null) path = "";
                path = path.Replace('\\', '/');
                string label, rest;
                int slash = path.IndexOf('/');
                if (slash < 0) { label = path; rest = ""; } else { label = path.Substring(0, slash); rest = path.Substring(slash + 1); }

                BgFsEngine eng = null;
                lock (_lock)
                {
                    if (label.Length > 0) _engines.TryGetValue(label, out eng);
                    if (label.Length == 0 || (eng == null && rest.Length == 0 && f.Code == BgOp.List))
                    {
                        if (f.Code != BgOp.List) return Err(f.ReqId, BgStatus.BadPath, "path must start with an approved folder name");
                        List<object> entries = new List<object>();
                        foreach (string l in _labels) entries.Add(new BgObject().Set("name", l).Set("type", "dir").Set("size", 0L));
                        return BgFrames.EncodeResult(f.ReqId, BgStatus.Ok, new BgObject().Set("entries", entries).Set("truncated", false), null);
                    }
                }
                if (eng == null) return Err(f.ReqId, BgStatus.BadPath, "unknown folder name (not approved)");

                BgObject m = new BgObject();
                for (int i = 0; i < f.Meta.Items.Count; i++)
                    m.Set(f.Meta.Items[i].Key, f.Meta.Items[i].Key == "path" ? (object)rest : f.Meta.Items[i].Value);
                byte[] res = eng.HandleFrame(BgFrames.EncodeRequest(f.ReqId, f.Code, m, f.Payload));

                // Re-prefix any path the engine reports (derived output copies) so the caller keeps one namespace.
                BgFrame r;
                try { r = BgFrames.Decode(res); } catch (BgFrameException) { return res; }
                string rp = r.Meta.GetString("path");
                if (rp == null) return res;
                BgObject rm = new BgObject();
                for (int i = 0; i < r.Meta.Items.Count; i++)
                    rm.Set(r.Meta.Items[i].Key, r.Meta.Items[i].Key == "path" ? (object)(label + "/" + rp) : r.Meta.Items[i].Value);
                return BgFrames.EncodeResult(r.ReqId, r.Code, rm, r.Payload);
            }
            catch (Exception)
            {
                return Err(f.ReqId, BgStatus.IoError, "router error");
            }
        }
    }
}
