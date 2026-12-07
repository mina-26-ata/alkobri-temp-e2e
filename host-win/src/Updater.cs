using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace AlKobri.Host
{
    // Self-update at startup. Free: the version source is a public GitHub release.
    // Safety rules:
    //  - runs only before the main window and before any session exists;
    //  - refuses if another copy of the same exe is running (it could hold a live session);
    //  - the manifest must carry a valid ECDSA P-256 signature from the key compiled into this exe;
    //  - the downloaded file must match the signed SHA-256 and size;
    //  - swap is rename-based; the new exe must report healthy within a timeout or the old one is restored;
    //  - any failure means "keep running the current version".
    public sealed class UpdaterOptions
    {
        public string CurrentVersion = Updater.Version;
        public string ExePath;
        public string ManifestSource = Updater.DefaultManifestUrl;
        public string SignatureSource = Updater.DefaultSignatureUrl;
        public string PublicKeySpkiBase64 = Updater.PublicKeySpkiBase64;
        public bool AutoYes;
        public bool AllowFileSources;
        public int HealthTimeoutMs = 20000;
    }

    public static class Updater
    {
        public const string Version = "4.0.6";
        public const string DefaultManifestUrl = "https://github.com/mina-26-ata/alkobri-temp-e2e/releases/latest/download/manifest.json";
        public const string DefaultSignatureUrl = "https://github.com/mina-26-ata/alkobri-temp-e2e/releases/latest/download/manifest.sig";
        // Replaced by CI before build (see MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhMmzk94wwOtEccmucoGlXCUQbIv8+Wzs98DNRg3FF2s2QPn6JR1gF6RNqsF+VMfws8C/ONMaHXgTJlxQoDo+Pw== handling in the workflow).
        public const string PublicKeySpkiBase64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhMmzk94wwOtEccmucoGlXCUQbIv8+Wzs98DNRg3FF2s2QPn6JR1gF6RNqsF+VMfws8C/ONMaHXgTJlxQoDo+Pw==";

        public const int ResultUpdatedAndRelaunched = 0;
        public const int ResultRolledBack = 20;
        public const int ResultRefusedAnotherRunning = 30;
        public const int ResultVerifyFailed = 40;
        public const int ResultNoUpdate = 50;
        public const int ResultError = 60;
        public const int ResultDeclined = 70;

        public static string LastMessage = "";

        public static string SelfPath()
        {
            return Process.GetCurrentProcess().MainModule.FileName;
        }

        public static void CleanupOldBestEffort()
        {
            try
            {
                string self = SelfPath();
                string old = Path.Combine(Path.GetDirectoryName(self), Path.GetFileNameWithoutExtension(self) + ".old.exe");
                if (!File.Exists(old)) return;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    for (int i = 0; i < 20; i++)
                    {
                        try { File.Delete(old); return; } catch { Thread.Sleep(1000); }
                    }
                });
            }
            catch { }
        }

        // Production entry: called from Main before the window. Returns true if this process must exit
        // because the new version is now running.
        public static bool TryUpdateAtStartup()
        {
            try
            {
                UpdaterOptions o = new UpdaterOptions();
                o.ExePath = SelfPath();
                int r = Run(o);
                return r == ResultUpdatedAndRelaunched;
            }
            catch { return false; }
        }

        public static int Run(UpdaterOptions o)
        {
            string exe = o.ExePath;
            string dir = Path.GetDirectoryName(exe);
            string name = Path.GetFileNameWithoutExtension(exe);
            string newPath = Path.Combine(dir, name + ".new.exe");
            string oldPath = Path.Combine(dir, name + ".old.exe");
            try
            {
                try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)768; } catch { }

                if (AnotherCopyRunning(exe))
                {
                    LastMessage = "another copy is running; update skipped";
                    return ResultRefusedAnotherRunning;
                }

                byte[] manifestBytes = Fetch(o.ManifestSource, o.AllowFileSources, 65536, 8000);
                byte[] sig = Fetch(o.SignatureSource, o.AllowFileSources, 256, 8000);
                byte[] spki = Convert.FromBase64String(o.PublicKeySpkiBase64);
                byte[] sig64 = DecodeSig(sig);
                if (!HostCryptoPrimitives.VerifyTranscript(spki, manifestBytes, sig64))
                {
                    LastMessage = "manifest signature invalid";
                    return ResultVerifyFailed;
                }

                JavaScriptSerializer js = new JavaScriptSerializer();
                Dictionary<string, object> m = js.Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(manifestBytes));
                string ver = Convert.ToString(m["version"]);
                string url = Convert.ToString(m["url"]);
                string sha = Convert.ToString(m["sha256"]).ToLowerInvariant();
                long size = Convert.ToInt64(m["size"]);
                if (size <= 0 || size > 60L * 1024 * 1024) { LastMessage = "bad size"; return ResultVerifyFailed; }

                Version cur = new Version(o.CurrentVersion);
                Version nxt = new Version(ver);
                if (nxt <= cur) { LastMessage = "up to date"; return ResultNoUpdate; }

                if (!o.AutoYes)
                {
                    DialogResult dr = MessageBox.Show(
                        "يوجد إصدار أحدث من الكوبري (" + ver + "). هل تريد التحديث الآن؟ (يستغرق ثوانٍ ويعيد تشغيل البرنامج)\r\nA newer version (" + ver + ") is available. Update now?",
                        "الكوبري - تحديث", MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                        MessageBoxDefaultButton.Button1, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
                    if (dr != DialogResult.Yes) { LastMessage = "declined"; return ResultDeclined; }
                }

                byte[] exeBytes = Fetch(url, o.AllowFileSources, (int)size + 1, 120000);
                if (exeBytes.Length != size) { LastMessage = "size mismatch"; return ResultVerifyFailed; }
                string got = Hex(SHA256.Create().ComputeHash(exeBytes));
                if (got != sha) { LastMessage = "hash mismatch"; return ResultVerifyFailed; }
                if (exeBytes.Length < 2 || exeBytes[0] != (byte)'M' || exeBytes[1] != (byte)'Z') { LastMessage = "not an exe"; return ResultVerifyFailed; }

                if (File.Exists(newPath)) File.Delete(newPath);
                File.WriteAllBytes(newPath, exeBytes);
                if (File.Exists(oldPath)) { try { File.Delete(oldPath); } catch { } }

                // Swap by rename (a running exe can be renamed on Windows).
                File.Move(exe, oldPath);
                try { File.Move(newPath, exe); }
                catch { File.Move(oldPath, exe); throw; }

                string health = Path.Combine(Path.GetTempPath(), "alkobri-health-" + Guid.NewGuid().ToString("N") + ".ok");
                ProcessStartInfo psi = new ProcessStartInfo(exe, "--post-update \"" + health + "\" --updated-from " + o.CurrentVersion);
                psi.WorkingDirectory = dir;
                psi.UseShellExecute = false;
                Process child = Process.Start(psi);

                int waited = 0;
                while (waited < o.HealthTimeoutMs && !File.Exists(health))
                {
                    Thread.Sleep(200);
                    waited += 200;
                    if (child.HasExited && !File.Exists(health)) break;
                }
                if (File.Exists(health))
                {
                    try { File.Delete(health); } catch { }
                    LastMessage = "updated to " + ver;
                    return ResultUpdatedAndRelaunched;
                }

                // Not healthy: roll back.
                try { if (!child.HasExited) child.Kill(); child.WaitForExit(5000); } catch { }
                try { File.Delete(exe); } catch { }
                File.Move(oldPath, exe);
                LastMessage = "new version not healthy; rolled back";
                return ResultRolledBack;
            }
            catch (Exception ex)
            {
                LastMessage = "error: " + ex.Message;
                try
                {
                    // Restore if we were mid-swap.
                    if (!File.Exists(exe) && File.Exists(oldPath)) File.Move(oldPath, exe);
                    if (File.Exists(newPath)) File.Delete(newPath);
                }
                catch { }
                return ResultError;
            }
        }

        private static bool AnotherCopyRunning(string exe)
        {
            string name = Path.GetFileNameWithoutExtension(exe);
            int me = Process.GetCurrentProcess().Id;
            foreach (Process p in Process.GetProcessesByName(name))
            {
                if (p.Id == me) continue;
                try
                {
                    if (string.Equals(p.MainModule.FileName, exe, StringComparison.OrdinalIgnoreCase)) return true;
                }
                catch { return true; } // cannot inspect: be safe
            }
            return false;
        }

        private static byte[] DecodeSig(byte[] raw)
        {
            string s = Encoding.ASCII.GetString(raw).Trim();
            return Convert.FromBase64String(s);
        }

        private static string Hex(byte[] b)
        {
            StringBuilder sb = new StringBuilder();
            foreach (byte x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }

        private static byte[] Fetch(string source, bool allowFile, int maxBytes, int timeoutMs)
        {
            if (allowFile && !source.StartsWith("http", StringComparison.OrdinalIgnoreCase))
            {
                byte[] f = File.ReadAllBytes(source);
                if (f.Length > maxBytes) throw new InvalidDataException("too large");
                return f;
            }
            if (!source.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("https required");
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(source);
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.UserAgent = "alkobri-updater";
            req.AllowAutoRedirect = true;
            using (WebResponse resp = req.GetResponse())
            using (Stream s = resp.GetResponseStream())
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] buf = new byte[81920];
                int n;
                while ((n = s.Read(buf, 0, buf.Length)) > 0)
                {
                    ms.Write(buf, 0, n);
                    if (ms.Length > maxBytes) throw new InvalidDataException("too large");
                }
                return ms.ToArray();
            }
        }

        // ---------- CI self test: exercises the real code path against local files ----------
        // usage: alkobri.exe --updater-selftest <workdir> <goodExe> <badExe>
        public static int SelfTest(string work, string goodExe, string badExe)
        {
            Directory.CreateDirectory(work);
            string self = SelfPath();
            byte[] priv = HostCryptoPrimitives.CreateNewEcdsaP256PrivateBlob();
            byte[] spki = HostCryptoPrimitives.ExportPublicSpkiFromCngBlob(priv);
            string pub = Convert.ToBase64String(spki);
            int fails = 0;
            Action<string, bool> check = delegate(string what, bool ok)
            {
                Console.WriteLine((ok ? "PASS " : "FAIL ") + what);
                if (!ok) fails++;
            };

            Func<string, string, string, string> makeApp = delegate(string tag, string newExe, string ver)
            {
                string d = Path.Combine(work, tag);
                if (Directory.Exists(d)) Directory.Delete(d, true);
                Directory.CreateDirectory(d);
                string app = Path.Combine(d, "app.exe");
                File.Copy(self, app);
                if (newExe != null)
                {
                    byte[] nb = File.ReadAllBytes(newExe);
                    string sha = Hex(SHA256.Create().ComputeHash(nb));
                    string man = "{\"version\":\"" + ver + "\",\"url\":\"" + newExe.Replace("\\", "\\\\") + "\",\"sha256\":\"" + sha + "\",\"size\":" + nb.Length + "}";
                    byte[] mb = Encoding.UTF8.GetBytes(man);
                    File.WriteAllBytes(Path.Combine(d, "manifest.json"), mb);
                    File.WriteAllText(Path.Combine(d, "manifest.sig"), Convert.ToBase64String(HostCryptoPrimitives.SignTranscript(priv, mb)));
                }
                return d;
            };
            Func<string, UpdaterOptions> opts = delegate(string d)
            {
                UpdaterOptions o = new UpdaterOptions();
                o.CurrentVersion = "4.0.0";
                o.ExePath = Path.Combine(d, "app.exe");
                o.ManifestSource = Path.Combine(d, "manifest.json");
                o.SignatureSource = Path.Combine(d, "manifest.sig");
                o.PublicKeySpkiBase64 = pub;
                o.AutoYes = true;
                o.AllowFileSources = true;
                o.HealthTimeoutMs = 8000;
                return o;
            };
            Func<string, string> sha256File = delegate(string p) { return Hex(SHA256.Create().ComputeHash(File.ReadAllBytes(p))); };

            // 1. happy path: newer version, valid signature -> swapped, relaunched healthy, old kept
            string d1 = makeApp("t1", goodExe, "4.0.1");
            string origSha = sha256File(Path.Combine(d1, "app.exe"));
            int r1 = Run(opts(d1));
            check("happy path returns UpdatedAndRelaunched (got " + r1 + " " + LastMessage + ")", r1 == ResultUpdatedAndRelaunched);
            check("app.exe now equals the new exe", sha256File(Path.Combine(d1, "app.exe")) == sha256File(goodExe));
            check("old exe kept as app.old.exe", File.Exists(Path.Combine(d1, "app.old.exe")) && sha256File(Path.Combine(d1, "app.old.exe")) == origSha);

            // 2. new exe never reports healthy -> rolled back to the original
            string d2 = makeApp("t2", badExe, "4.0.1");
            string orig2 = sha256File(Path.Combine(d2, "app.exe"));
            int r2 = Run(opts(d2));
            check("unhealthy update rolls back (got " + r2 + " " + LastMessage + ")", r2 == ResultRolledBack);
            check("app.exe restored byte for byte", sha256File(Path.Combine(d2, "app.exe")) == orig2);
            check("no leftover .new/.old", !File.Exists(Path.Combine(d2, "app.new.exe")) && !File.Exists(Path.Combine(d2, "app.old.exe")));

            // 3. another copy running (possible live session) -> refuse, nothing changes
            string d3 = makeApp("t3", goodExe, "4.0.1");
            string orig3 = sha256File(Path.Combine(d3, "app.exe"));
            ProcessStartInfo hp = new ProcessStartInfo(Path.Combine(d3, "app.exe"), "--updater-hold 30");
            hp.UseShellExecute = false;
            Process holder = Process.Start(hp);
            Thread.Sleep(1500);
            int r3 = Run(opts(d3));
            try { holder.Kill(); } catch { }
            check("refuses while another copy runs (got " + r3 + ")", r3 == ResultRefusedAnotherRunning);
            check("exe untouched after refusal", sha256File(Path.Combine(d3, "app.exe")) == orig3);

            // 4. tampered manifest (valid sig for different bytes) -> rejected
            string d4 = makeApp("t4", goodExe, "4.0.1");
            string man4 = File.ReadAllText(Path.Combine(d4, "manifest.json")).Replace("4.0.1", "9.9.9");
            File.WriteAllText(Path.Combine(d4, "manifest.json"), man4);
            string orig4 = sha256File(Path.Combine(d4, "app.exe"));
            int r4 = Run(opts(d4));
            check("tampered manifest rejected (got " + r4 + ")", r4 == ResultVerifyFailed);
            check("exe untouched after tamper", sha256File(Path.Combine(d4, "app.exe")) == orig4);

            // 5. wrong payload for a validly signed manifest (hash mismatch) -> rejected
            string d5 = makeApp("t5", goodExe, "4.0.1");
            string man5 = File.ReadAllText(Path.Combine(d5, "manifest.json"));
            byte[] mb5 = Encoding.UTF8.GetBytes(man5.Replace(sha256File(goodExe), new string('0', 64)));
            File.WriteAllBytes(Path.Combine(d5, "manifest.json"), mb5);
            File.WriteAllText(Path.Combine(d5, "manifest.sig"), Convert.ToBase64String(HostCryptoPrimitives.SignTranscript(priv, mb5)));
            string orig5 = sha256File(Path.Combine(d5, "app.exe"));
            int r5 = Run(opts(d5));
            check("hash mismatch rejected (got " + r5 + ")", r5 == ResultVerifyFailed);
            check("exe untouched after hash mismatch", sha256File(Path.Combine(d5, "app.exe")) == orig5);

            // 6. same version -> nothing to do
            string d6 = makeApp("t6", goodExe, "4.0.0");
            int r6 = Run(opts(d6));
            check("same version is a no-op (got " + r6 + ")", r6 == ResultNoUpdate);

            // 7. signed by a different key -> rejected
            string d7 = makeApp("t7", goodExe, "4.0.1");
            UpdaterOptions o7 = opts(d7);
            byte[] other = HostCryptoPrimitives.CreateNewEcdsaP256PrivateBlob();
            o7.PublicKeySpkiBase64 = Convert.ToBase64String(HostCryptoPrimitives.ExportPublicSpkiFromCngBlob(other));
            int r7 = Run(o7);
            check("wrong signing key rejected (got " + r7 + ")", r7 == ResultVerifyFailed);

            Console.WriteLine(fails == 0 ? "UPDATER SELFTEST OK" : ("UPDATER SELFTEST FAILED: " + fails));
            return fails == 0 ? 0 : 1;
        }
    }
}
