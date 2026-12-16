using System;
using System.Drawing;
using System.IO;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace AlKobri.Host
{
    // v4.2.0 (public): the user-facing options. Each one is reversible from the same window:
    //  - start with Windows : a single HKCU Run entry. No service, no scheduled task, nothing hidden.
    //  - hide on close      : closing the window hides it to the notification area instead of quitting.
    //  - restore defaults   : puts every setting back to first-run state and re-runs the setup wizard.
    public sealed class AppSettings
    {
        public bool HideOnClose { get; set; }

        private static string FilePath()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AlKobri", "app-settings.json");
        }

        public static AppSettings Load()
        {
            try
            {
                string p = FilePath();
                if (File.Exists(p))
                {
                    AppSettings s = new JavaScriptSerializer().Deserialize<AppSettings>(File.ReadAllText(p));
                    if (s != null) return s;
                }
            }
            catch { }
            return new AppSettings();
        }

        public void Save()
        {
            try
            {
                string p = FilePath();
                Directory.CreateDirectory(Path.GetDirectoryName(p));
                File.WriteAllText(p, new JavaScriptSerializer().Serialize(this));
            }
            catch { }
        }
    }

    // Start-with-Windows lives in HKCU\...\Run and nothing else: it starts the same exe the user starts by
    // double-clicking it, so Windows shows its normal UAC question at logon exactly as it does on a manual open.
    public static class HostStartup
    {
        private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string RunValueName = "AlKobri";

        public static bool IsEnabled()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKeyPath, false))
                {
                    if (k == null) return false;
                    object v = k.GetValue(RunValueName);
                    return v != null && Convert.ToString(v).IndexOf("alkobri.exe", StringComparison.OrdinalIgnoreCase) >= 0;
                }
            }
            catch { return false; }
        }

        public static bool Set(bool on)
        {
            try
            {
                if (on)
                {
                    using (RegistryKey k = Registry.CurrentUser.CreateSubKey(RunKeyPath))
                    {
                        if (k == null) return false;
                        k.SetValue(RunValueName, "\"" + Application.ExecutablePath + "\"");
                    }
                }
                else
                {
                    using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKeyPath, true))
                    {
                        if (k != null) k.DeleteValue(RunValueName, false);
                    }
                }
                return true;
            }
            catch { return false; }
        }
    }

    public sealed class SettingsForm : Form
    {
        private readonly AppSettings _settings;
        private readonly CheckBox _chkStart;
        private readonly CheckBox _chkHide;
        private readonly Label _lblStatus;
        public event EventHandler RestoreRequested;
        public event EventHandler HideOnCloseChanged;

        public SettingsForm(AppSettings settings, bool preview)
        {
            _settings = settings ?? new AppSettings();
            Text = "الكوبري بواسطة مينا عطا — الإعدادات";
            Size = new Size(640, 560);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = preview ? FormStartPosition.Manual : FormStartPosition.CenterParent;
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            BackColor = Color.FromArgb(15, 23, 42);
            ForeColor = Color.White;
            Font = new Font("Segoe UI", 10.5f);
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            Controls.Add(MakeHeader());

            _chkStart = new CheckBox
            {
                Bounds = new Rectangle(20, 112, 585, 32),
                Text = "تشغيل مع الويندوز",
                ForeColor = Color.White,
                BackColor = Color.Transparent,
                Font = new Font("Segoe UI", 11.5f, FontStyle.Bold),
                Checked = HostStartup.IsEnabled()
            };
            _chkStart.Click += delegate { ApplyStartWithWindows(); };
            Controls.Add(_chkStart);
            Controls.Add(Hint("البرنامج يفتح لوحده أول ما تدخل ويندوز. ويندوز هيظهرلك سؤال الصلاحيات (UAC) زي لما تفتحه بنفسك، تدوس «نعم» وخلاص. لو شلت العلامة، البرنامج مش هيفتح لوحده تاني.", 148, 52));

            _chkHide = new CheckBox
            {
                Bounds = new Rectangle(20, 208, 585, 32),
                Text = "إخفاء عند الغلق (يفضل شغال في الشريط تحت)",
                ForeColor = Color.White,
                BackColor = Color.Transparent,
                Font = new Font("Segoe UI", 11.5f, FontStyle.Bold),
                Checked = _settings.HideOnClose
            };
            _chkHide.Click += delegate { ApplyHideOnClose(); };
            Controls.Add(_chkHide);
            Controls.Add(Hint("لما تقفل النافذة، البرنامج يفضل شغال في الشريط تحت جنب الساعة بدل ما يقفل خالص. دبل كليك على الأيقونة يفتحه تاني، ومنها كمان تقدر تخرج منه بالكامل. لو شلت العلامة، القفل بيقفل البرنامج زي الأول.", 244, 52));

            Button btnRestore = new Button
            {
                Text = "استعادة الافتراضي",
                Bounds = new Rectangle(20, 316, 240, 44),
                BackColor = Color.FromArgb(185, 28, 28),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 11f, FontStyle.Bold)
            };
            btnRestore.FlatAppearance.BorderSize = 0;
            btnRestore.Click += delegate
            {
                EventHandler h = RestoreRequested;
                if (h != null) h(this, EventArgs.Empty);
            };
            Controls.Add(btnRestore);
            Controls.Add(Hint("يرجّع كل الإعدادات من الأول (الإيميل ورابط الوسيط والخيارات) ويفتح معالج الإعداد من جديد، «التالي» لحد الآخر. هوية الجهاز ومعرّف الغرفة والمساعدين المقترنين بيفضلوا زي ما هما، فمش هتحتاج تعمل حساب Cloudflare جديد.", 368, 66));

            _lblStatus = new Label
            {
                Bounds = new Rectangle(20, 442, 585, 26),
                ForeColor = Color.FromArgb(134, 239, 172),
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                Text = ""
            };
            Controls.Add(_lblStatus);

            Button btnClose = new Button
            {
                Text = "إغلاق",
                Bounds = new Rectangle(505, 470, 100, 44),
                BackColor = Color.FromArgb(51, 65, 85),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 11f, FontStyle.Bold),
                DialogResult = DialogResult.OK
            };
            btnClose.FlatAppearance.BorderSize = 0;
            Controls.Add(btnClose);
        }

        private Panel MakeHeader()
        {
            Panel headerPanel = new Panel { Bounds = new Rectangle(0, 0, 640, 96), BackColor = Color.FromArgb(30, 41, 59) };
            PictureBox logoBox = new PictureBox { Bounds = new Rectangle(12, 8, 80, 80), SizeMode = PictureBoxSizeMode.Zoom, BackColor = Color.Transparent };
            try
            {
                using (Stream s = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("logo-tight.png"))
                    if (s != null) using (Image tmp = Image.FromStream(s)) logoBox.Image = new Bitmap(tmp);
            }
            catch { }
            Label title = new Label { Bounds = new Rectangle(100, 6, 528, 42), BackColor = Color.Transparent, ForeColor = Color.White, TextAlign = ContentAlignment.MiddleCenter, Font = new Font("Segoe UI", 20f, FontStyle.Bold), Text = "الإعدادات" };
            Label credit = new Label { Bounds = new Rectangle(100, 50, 528, 26), BackColor = Color.Transparent, ForeColor = Color.FromArgb(250, 204, 21), TextAlign = ContentAlignment.MiddleCenter, Font = new Font("Segoe UI", 9f, FontStyle.Bold), Text = "" };
            string creditText = "صمم هذا البرنامج (الكوبري) بواسطة مينا عطا — لدعمي عبر انستا باي: 00201221737865";
            credit.Paint += delegate(object s, PaintEventArgs a)
            {
                StringFormat f = new StringFormat();
                f.Alignment = StringAlignment.Center; f.LineAlignment = StringAlignment.Center;
                f.FormatFlags = StringFormatFlags.DirectionRightToLeft;
                f.SetDigitSubstitution(0, StringDigitSubstitute.None);
                using (SolidBrush br = new SolidBrush(credit.ForeColor)) a.Graphics.DrawString(creditText, credit.Font, br, credit.ClientRectangle, f);
            };
            headerPanel.Controls.Add(logoBox); headerPanel.Controls.Add(title); headerPanel.Controls.Add(credit);
            return headerPanel;
        }

        private static Label Hint(string text, int y, int h)
        {
            return new Label
            {
                Bounds = new Rectangle(44, y, 561, h),
                ForeColor = Color.FromArgb(148, 163, 184),
                Font = new Font("Segoe UI", 9.5f),
                Text = text
            };
        }

        private void ApplyStartWithWindows()
        {
            bool want = _chkStart.Checked;
            if (HostStartup.Set(want))
            {
                _lblStatus.ForeColor = Color.FromArgb(134, 239, 172);
                _lblStatus.Text = want ? "✔ البرنامج هيفتح مع الويندوز." : "✔ البرنامج مش هيفتح مع الويندوز.";
            }
            else
            {
                _chkStart.Checked = !want;
                _lblStatus.ForeColor = Color.FromArgb(248, 113, 113);
                _lblStatus.Text = "ماقدرتش أحفظ الخيار ده. جرّب تاني.";
            }
        }

        private void ApplyHideOnClose()
        {
            _settings.HideOnClose = _chkHide.Checked;
            _settings.Save();
            _lblStatus.ForeColor = Color.FromArgb(134, 239, 172);
            _lblStatus.Text = _chkHide.Checked ? "✔ القفل هيخفيه في الشريط تحت." : "✔ القفل هيقفل البرنامج.";
            EventHandler h = HideOnCloseChanged;
            if (h != null) h(this, EventArgs.Empty);
        }

        // test hook for CI screenshots
        public void PreviewState(string status) { _lblStatus.Text = status; }
    }
}
