// Path jail for background mode (C# 5). Rejects path tricks, then walks every existing segment refusing reparse points
// (symlinks, junctions, mount points) and confirms the final path stays under the root.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;

namespace AlKobri.Host
{
    public class BgJailException : Exception { public BgJailException(string m) : base(m) { } }

    public static class BgPathJail
    {
        public const string CtrlDir = ".alkobri";
        public const string TempPrefix = ".alkobri-";   // per-folder in-flight upload temp files (whole-device mode)
        public const int MaxPathChars = 240;
        static readonly string[] Reserved = new string[] { "CON", "PRN", "AUX", "NUL", "CLOCK$",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9" };

        public static StringComparison PathCmp
        {
            get { return Path.DirectorySeparatorChar == '\\' ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal; }
        }

        public static string[] ParseRelPath(string rel)
        {
            if (rel == null) throw new BgJailException("path must be a string");
            if (rel.Length == 0 || rel.Length > MaxPathChars) throw new BgJailException("bad path length");
            if (rel.IndexOf('\0') >= 0) throw new BgJailException("NUL in path");
            if (rel.IndexOf('\\') >= 0) throw new BgJailException("backslash not allowed, use /");
            if (rel[0] == '/') throw new BgJailException("absolute path");
            if (rel.Length >= 2 && rel[1] == ':' && ((rel[0] >= 'A' && rel[0] <= 'Z') || (rel[0] >= 'a' && rel[0] <= 'z'))) throw new BgJailException("drive letter");
            string[] segs = rel.Split('/');
            for (int i = 0; i < segs.Length; i++)
            {
                string s = segs[i];
                if (s.Length == 0) throw new BgJailException("empty segment");
                if (s == "." || s == "..") throw new BgJailException("dot segment");
                for (int k = 0; k < s.Length; k++)
                {
                    char c = s[k];
                    if (c < 0x20 || c == '<' || c == '>' || c == ':' || c == '"' || c == '|' || c == '?' || c == '*')
                        throw new BgJailException("illegal character");
                }
                char last = s[s.Length - 1];
                if (last == '.' || last == ' ') throw new BgJailException("trailing dot or space");
                string baseName = s;
                int dot = s.IndexOf('.');
                if (dot >= 0) baseName = s.Substring(0, dot);
                baseName = baseName.ToUpperInvariant();
                for (int r = 0; r < Reserved.Length; r++) if (Reserved[r] == baseName) throw new BgJailException("reserved device name");
                if (string.Equals(s, CtrlDir, StringComparison.OrdinalIgnoreCase)) throw new BgJailException("control folder is not addressable");
                if (s.StartsWith(TempPrefix, StringComparison.OrdinalIgnoreCase)) throw new BgJailException("control file is not addressable");
                int tilde = s.IndexOf('~');
                if (tilde >= 0 && tilde + 1 < s.Length && s[tilde + 1] >= '0' && s[tilde + 1] <= '9') throw new BgJailException("8.3 short name pattern");
            }
            return segs;
        }

        public static string FullRoot(string rootDir)
        {
            string full = Path.GetFullPath(rootDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (full.Length == 0) full = Path.DirectorySeparatorChar.ToString();
            // "C:" alone means "current dir on C:"; a drive root must keep its trailing separator.
            if (full.Length == 2 && full[1] == ':') full = full + Path.DirectorySeparatorChar;
            DirectoryInfo di = new DirectoryInfo(full);
            if (!di.Exists) throw new BgJailException("root is not a directory");
            if ((di.Attributes & FileAttributes.ReparsePoint) != 0) throw new BgJailException("root is a link");
            return full;
        }

        // Copy-on-write output naming: <stem>.bg-new<ext>, then <stem>.bg-new-2<ext>, ... never an existing
        // name. The result goes through ParseRelPath again on use, so it cannot escape the jail either.
        public static string DeriveOutputRel(string rel, int n)
        {
            return DeriveSuffixed(rel, ".bg-new", n);
        }

        // Same-folder backup naming: <stem>.bg-backup<ext>, then <stem>.bg-backup-2<ext>, ... User keeps
        // these until he deletes them himself; the engine never overwrites or prunes them.
        public static string DeriveBackupRel(string rel, int n)
        {
            return DeriveSuffixed(rel, ".bg-backup", n);
        }

        static string DeriveSuffixed(string rel, string marker, int n)
        {
            string[] segs = ParseRelPath(rel);
            string name = segs[segs.Length - 1];
            int dot = name.LastIndexOf('.');
            string stem = dot > 0 ? name.Substring(0, dot) : name;
            string ext = dot > 0 ? name.Substring(dot) : "";
            string suffix = n == 0 ? marker : marker + "-" + (n + 1).ToString(CultureInfo.InvariantCulture);
            string derived = stem + suffix + ext;
            if (derived.Length > MaxPathChars) throw new BgJailException("derived name too long");
            segs[segs.Length - 1] = derived;
            return string.Join("/", segs);
        }

        public static bool Inside(string root, string p)
        {
            if (string.Equals(p, root, PathCmp)) return true;
            string pre = root.Length > 0 && root[root.Length - 1] == Path.DirectorySeparatorChar ? root : root + Path.DirectorySeparatorChar;
            return p.StartsWith(pre, PathCmp);
        }

        public static string ResolveInRoot(string rootFull, string rel)
        {
            string[] segs = ParseRelPath(rel);
            string cur = rootFull;
            for (int i = 0; i < segs.Length; i++)
            {
                cur = Path.Combine(cur, segs[i]);
                FileAttributes attr;
                bool exists = true;
                try { attr = File.GetAttributes(cur); }
                catch (FileNotFoundException) { attr = 0; exists = false; }
                catch (DirectoryNotFoundException) { attr = 0; exists = false; }
                catch (Exception) { throw new BgJailException("cannot stat path"); }
                if (!exists)
                {
                    for (int j = i + 1; j < segs.Length; j++) cur = Path.Combine(cur, segs[j]);
                    break;
                }
                if ((attr & FileAttributes.ReparsePoint) != 0) throw new BgJailException("link in path");
            }
            string full = Path.GetFullPath(cur);
            if (!Inside(rootFull, full)) throw new BgJailException("path leaves root");
            return full;
        }
    }
}
