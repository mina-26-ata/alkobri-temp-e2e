using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace AlKobri.Host
{
    // First-run guided setup for the public build (v4.1.0). Local only: nothing here talks to the network.
    // Step 2 creates this PC's identity/room and pre-fills the relay address. Step 3 opens Cloudflare sign-up in the
    // browser and remembers the email the user typed (it only tells the user's assistant WHICH account to use).
    // Step 4 copies a ready prompt for the user's own assistant. No passwords or tokens are ever asked for or put in the prompt.
    public static class SetupWizardInfo
    {
        public const string PackageUrl = "https://github.com/mina-26-ata/alkobri-temp-e2e/releases/tag/package-v4.1.0";
        public const string CloudflareSignUpUrl = "https://dash.cloudflare.com/sign-up";
        private static readonly Regex EmailRx = new Regex(@"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$", RegexOptions.Compiled);

        public static string SettingsPath()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AlKobri", "setup.json");
        }
        public static bool IsDone() { try { return File.Exists(SettingsPath()) && File.ReadAllText(SettingsPath()).Contains("\"done\":true"); } catch { return false; } }
        public static void MarkDone(string email)
        {
            string p = SettingsPath();
            Directory.CreateDirectory(Path.GetDirectoryName(p));
            File.WriteAllText(p, "{\"done\":true,\"email\":\"" + (email ?? "").Replace("\\", "").Replace("\"", "") + "\"}");
        }
        public static bool ValidEmail(string s) { return !string.IsNullOrEmpty(s) && s.Length <= 254 && EmailRx.IsMatch(s.Trim()); }

        // Deterministic workers.dev subdomain derived from this PC's room id, so the app knows its own relay address
        // before the assistant deploys it (the assistant registers exactly this subdomain on the user's account).
        public static string Subdomain(string roomId)
        {
            using (SHA256 h = SHA256.Create())
            {
                byte[] d = h.ComputeHash(Encoding.UTF8.GetBytes("alkobri-subdomain-v1:" + roomId));
                StringBuilder sb = new StringBuilder("alkobri-");
                for (int i = 0; i < 5; i++) sb.Append(d[i].ToString("x2"));
                return sb.ToString();
            }
        }
        public static string RelayHost(string roomId) { return "alkobri-relay." + Subdomain(roomId) + ".workers.dev"; }
        public static string RelayWssUrl(string roomId) { return "wss://" + RelayHost(roomId); }

        public static string BuildPrompt(string email, string roomId)
        {
            string sub = Subdomain(roomId);
            StringBuilder b = new StringBuilder();
            b.AppendLine("أنا نزلت برنامج «الكوبري» (ElKobri) على جهاز الويندوز بتاعي، وعايزك تكمّل إعداده وتشتغل بيه معايا. الكوبري بيخليك — المساعد الذكي بتاعي — تشوف شاشة جهازي وتتحكم في الماوس والكيبورد، وكل حاجة متشفرة من الطرف للطرف، وكله على حساب Cloudflare المجاني بتاعي أنا، من غير أي كارت. اقرأ الرسالة كلها الأول: فيها إيه هو البرنامج، وإزاي يتظبط، وإزاي تشتغل بيه بعد كده، وإيه القواعد.");
            b.AppendLine();
            b.AppendLine("بيانات الإعداد:");
            b.AppendLine("- إيميل حساب Cloudflare بتاعي: " + email.Trim());
            b.AppendLine("- معرّف الغرفة (Room ID) بتاع جهازي: " + roomId);
            b.AppendLine("- اسم النطاق الفرعي المطلوب على workers.dev: " + sub);
            b.AppendLine("- الوسيط لازم يبقى على الرابط: wss://alkobri-relay." + sub + ".workers.dev (البرنامج عندي مظبوط عليه بالفعل)");
            b.AppendLine("- حزمة الكوبري (فيها كود الوسيط worker/ والحارس keeper/ وأدوات التحكم controller/): " + PackageUrl);
            b.AppendLine();
            b.AppendLine("إيه هو الكوبري بالظبط:");
            b.AppendLine("- host/alkobri.exe: البرنامج اللي على جهازي. بيسجّل هوية الجهاز ومعرّف الغرفة، وبيستقبل طلباتك، ومش بيديك أي وصول غير لما أنا أوافق من على الجهاز.");
            b.AppendLine("- worker/: الوسيط (relay) — Worker على حسابي في Cloudflare. بيمرر الحزم المشفرة بس، ومش شايف شاشتي ولا بيفك التشفير، ومش محتاج أي مفتاح.");
            b.AppendLine("- keeper/: الحارس — Worker تاني على نفس الحساب، بيمسك ناحية الاتصال بتاعتك عشان الجلسة تفضل عايشة بين طلباتي بدل ما تفتح وتقفل كل مرة.");
            b.AppendLine("- controller/: عميل على ناحيتك بيوصّل الأوامر للوسيط أو للحارس، وبيرجّع صورة الشاشة.");
            b.AppendLine("- viewer/: عارض في المتصفح للتجربة بس. proto/: كود البروتوكول والتشفير المشترك.");
            b.AppendLine("- معرّف الغرفة (Room ID) هو عنوان جهازي على الوسيط. مش باسورد، بس متديش حد تاني يشتغل عليه.");
            b.AppendLine();
            b.AppendLine("اللي عايزك تعمله، بالترتيب:");
            b.AppendLine("1. نزّل الحزمة من اللينك فوق واقرأ ملف اقرأني-README.md جواها، ومعاه ASSISTANT-GUIDE.md.");
            b.AppendLine("2. ادخل على حساب Cloudflare بتاعي بالإيميل اللي فوق. أنا بنفسي هدوس Allow/السماح في صفحة تسجيل الدخول أو التفويض اللي هتفتحها. ممنوع تطلب مني الباسورد، وممنوع أبعتهولك في الشات، وممنوع أي حاجة مدفوعة. الخطة المجانية بس، ولو ظهر طلب دفع أو كارت وقّف فورًا وقولي.");
            b.AppendLine("3. سجّل النطاق الفرعي " + sub + " على حسابي (لو الحساب عنده نطاق فرعي تاني بالفعل، قولي وماتعملش حاجة لحد ما نتفق).");
            b.AppendLine("4. ارفع الوسيط (relay) باسم alkobri-relay، وارفع الحارس (keeper) على نفس الحساب. ولّد بنفسك كل الأسرار اللازمة (مفتاح الحارس وسر الأوامر)، واحفظها في مكان الأسرار بتاعك أنت بس، ومتعرضهاش في الشات ولا في أي ملف بتشاركه.");
            b.AppendLine("5. اتأكد إن الوسيط والحارس شغالين، وقولي بنتيجة بسيطة. البرنامج عندي بيبدأ يستقبل لوحده أول ما يفتح، فمش محتاج مني أدوس حاجة.");
            b.AppendLine("6. اقترن بجهازي. مفيش رمز مطلوب ومش محتاج تطلب مني أطلّع رمز: ابعت طلب اقتران عادي، وهتظهرلي نافذة موافقة على الجهاز فيها اسمك ورقم تأكيد (SAS) — أنا هطابق الرقم وأدوس موافقة. لو أنا اللي دُست «توليد رمز» وبعتلك الرمز، استخدمه في نفس الخطوة كتأكيد زيادة (الرمز صالح 5 دقايق).");
            b.AppendLine("7. من دلوقتي ولما أقولك «اتصل بالكوبري» اتصل بالغرفة بتاعتي وابعت طلب جلسة. الإقران المحفوظ هيتصل من غير نافذة موافقة جديدة طول ما البرنامج مفتوح عندي. قولي كل مرة بتتصل فيها ولما بتقطع. أنا أقدر أقطع كل حاجة في أي لحظة بالشريط الأحمر أو بقفل نافذة البرنامج، وأقدر أمسح الإقران المحفوظ من البرنامج في أي وقت.");
            b.AppendLine();
            b.AppendLine("إزاي تشتغل بيه بعد كده:");
            b.AppendLine("- أوامر الـ controller (أو نفسها من keeper-client): /connect {relay, roomId}، /pair (من غير رمز، أو بالرمز لو أنا بعتلك واحد)، /session، /shot أو GET /screenshot.png للصورة، /click {x,y}، /move، /drag، /wheel، /key {mods,key}، /type {text}، /batch {steps}، /state، /end.");
            b.AppendLine("- جدّد الجلسة كل حوالي 25 دقيقة وهي شغالة، واقفل بـ /end لما تخلص. سيبك من أي محاولة تفتح الاتصال وتقفله مع كل أمر: خليك على نفس الجلسة.");
            b.AppendLine("- الإحداثيات بتاعتك على صورة الشاشة اللي رجعتلك، مش على مقاس شاشة تانية. لو النافذة اللي عايزها مش باينة، قولي أفتحهالك.");
            b.AppendLine();
            b.AppendLine("إعدادات البرنامج اللي أنا بشوفها على جهازي:");
            b.AppendLine("- «فتح الاستقبال» و«إيقاف الاستقبال»: التحكم كله بيتقفل لما الاستقبال يتوقف.");
            b.AppendLine("- «توليد رمز»: اختياري — تأكيد زيادة للاقتران، صالح 5 دقايق. مش شرط ولا خطوة إجبارية.");
            b.AppendLine("- «إلغاء الاقتران»: بيمسح مساعد مقترن، وبعدها محتاج موافقة جديدة.");
            b.AppendLine("- «إيقاف فوري للجلسة» والشريط الأحمر اللي تحت: بيقطع كل حاجة في أي لحظة، وتحرير أي زرار مضغوط.");
            b.AppendLine("- وضع الملفات في الخلفية: مجلدات أنا اللي بسمح بيها بنفسي، قراءة أو قراءة وكتابة، ونسخة احتياطية قبل أي تعديل.");
            b.AppendLine("- «الإعدادات»: تشغيل مع الويندوز، وإخفاء عند الغلق (البرنامج يفضل في الشريط تحت جنب الساعة)، واستعادة الافتراضي.");
            b.AppendLine("- التحديثات: البرنامج بيسألني الأول قبل أي تحديث، والتحديث موقّع.");
            b.AppendLine();
            b.AppendLine("قواعد مهمة: الجهاز بتاعي بس، وما تفتحش أي حاجة غير اللي اتفقنا عليها. ما تستخدمش وسيط حد تاني، وما تحاولش تقترن من غير ما أكون فاتح البرنامج. ما تطلبش مني أي باسورد ولا مفتاح، وما تحفظش أسرار إلا في مكان الأسرار بتاعك. اقفل أي نافذة CMD فتحتها لما تخلص. وقولي فورًا لو أي خطوة وقفت أو محتاج مني حاجة.");
            b.AppendLine();
            b.AppendLine("لو حاجة وقفت:");
            b.AppendLine("- Host disconnected أو E_HOST_STOPPED: البرنامج عندي مقفول أو الاستقبال متوقف — قولي أفتحه أو أشغّل الاستقبال.");
            b.AppendLine("- E_PAIRING_CLOSED: الاستقبال مش شغال على جهازي، مفيش اقتران دلوقتي.");
            b.AppendLine("- E_UNPAIRED_PEER: الإقران مش محفوظ عندي — اطلب اقتران تاني وأنا هوافق.");
            b.AppendLine("- نافذة الموافقة مش ظاهرة: البرنامج ممكن يكون مستخبي في الشريط تحت جنب الساعة — قولي أفتحه.");
            b.AppendLine("- الأوامر مش بتنفذ على نوافذ المدير (Task Manager أو cmd بصلاحيات): ويندوز بيمنع ده، قولي أفتح البرنامج بصلاحيات مدير.");
            b.AppendLine("- الجلسة بتقطع من غير سبب: الوسيط بيعيد التشغيل لوحده أحيانًا — أعد طلب الجلسة، والإقران المحفوظ هيرجع من غير موافقة جديدة.");
            return b.ToString();
        }
    }

    public sealed class SetupWizardForm : Form
    {
        private readonly bool _preview;           // preview: no files written (used for screenshots in CI)
        private readonly string _roomId;
        private readonly Panel[] _pages = new Panel[4];
        private readonly Button _btnNext, _btnBack;
        private readonly Label _lblStep;
        private TextBox _txtEmail;
        private Label _lblEmailErr;
        private Label _lblCopied;
        private Label[] _deviceLines;
        private bool _deviceDone;
        private int _page;
        public bool Completed;
        public string Email;

        public SetupWizardForm(string roomId, bool preview)
        {
            _roomId = roomId; _preview = preview;
            Text = "الكوبري بواسطة مينا عطا — الإعداد الأول";
            Size = new Size(640, 640);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            BackColor = Color.FromArgb(15, 23, 42);
            ForeColor = Color.White;
            Font = new Font("Segoe UI", 10.5f);
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            Controls.Add(MakeHeader());
            _lblStep = new Label { Bounds = new Rectangle(20, 100, 585, 22), ForeColor = Color.FromArgb(148, 163, 184), TextAlign = ContentAlignment.MiddleRight };
            Controls.Add(_lblStep);

            for (int i = 0; i < 4; i++)
            {
                _pages[i] = new Panel { Bounds = new Rectangle(20, 128, 585, 380), Visible = false, BackColor = Color.FromArgb(15, 23, 42) };
                Controls.Add(_pages[i]);
            }
            BuildPage1(); BuildPage2(); BuildPage3(); BuildPage4();

            // RTL: "next" on the left, "back" on the right
            _btnNext = Btn("التالي", new Rectangle(20, 530, 200, 44), Color.FromArgb(14, 165, 233));
            _btnNext.ForeColor = Color.Black;
            _btnNext.Click += delegate { OnNext(); };
            _btnBack = Btn("رجوع", new Rectangle(505, 530, 100, 44), Color.FromArgb(51, 65, 85));
            _btnBack.Click += delegate { if (_page > 0) ShowPage(_page - 1); };
            Controls.Add(_btnNext); Controls.Add(_btnBack);
            ShowPage(0);
        }

        private static Button Btn(string t, Rectangle r, Color c)
        {
            Button b = new Button { Text = t, Bounds = r, BackColor = c, ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 11f, FontStyle.Bold) };
            b.FlatAppearance.BorderSize = 0;
            return b;
        }
        private static Label Lbl(string t, int y, int h, float size, Color col, bool bold)
        {
            return new Label { Text = t, Bounds = new Rectangle(0, y, 585, h), ForeColor = col, Font = new Font("Segoe UI", size, bold ? FontStyle.Bold : FontStyle.Regular) };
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
            Label title = new Label { Bounds = new Rectangle(100, 6, 528, 42), BackColor = Color.Transparent, ForeColor = Color.White, TextAlign = ContentAlignment.MiddleCenter, Font = new Font("Segoe UI", 20f, FontStyle.Bold), Text = "الكوبري" };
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

        private void BuildPage1()
        {
            Panel p = _pages[0];
            p.Controls.Add(Lbl("أهلًا بيك في الكوبري", 10, 36, 18f, Color.White, true));
            p.Controls.Add(new Label { Bounds = new Rectangle(0, 60, 585, 220), ForeColor = Color.FromArgb(226, 232, 240), Font = new Font("Segoe UI", 12f),
                Text = "الكوبري بيخلّي المساعد الذكي بتاعك يشوف شاشة جهازك ويتحكم فيه.\r\n\r\n" +
                       "• أول إقران محتاج موافقتك أنت من على الجهاز، ومطابقة رقم التأكيد، مرة واحدة بس.\r\n" +
                       "• بعدها الإقران المحفوظ بيرجع يتصل لوحده من غير نافذة موافقة جديدة طول ما البرنامج مفتوح، وتقدر تمسحه في أي وقت.\r\n" +
                       "• البرنامج بيبدأ يستقبل لوحده أول ما يفتح، وتقدر تخليه يفتح مع الويندوز ويفضل في الشريط تحت من «الإعدادات».\r\n" +
                       "• الشريط الأحمر أو قفل البرنامج = قطع كل حاجة فورًا.\r\n" +
                       "• كل حاجة متشفرة من الطرف للطرف، وكله مجاني من غير أي كارت.\r\n\r\n" +
                       "هنجهزه في 3 خطوات سهلة. دوس «التالي»." });
        }

        private void BuildPage2()
        {
            Panel p = _pages[1];
            p.Controls.Add(Lbl("الخطوة 1: تجهيز الجهاز", 10, 36, 16f, Color.White, true));
            p.Controls.Add(new Label { Bounds = new Rectangle(0, 52, 585, 50), ForeColor = Color.FromArgb(148, 163, 184), Text = "ده بيحصل لوحده على جهازك بس، ومفيش حاجة بتخرج على الإنترنت." });
            string[] lines = { "إنشاء هوية الجهاز المحمية", "إنشاء غرفة الجهاز", "حفظ الإعدادات المحلية", "تجهيز عنوان الوسيط الخاص بيك" };
            _deviceLines = new Label[lines.Length];
            for (int i = 0; i < lines.Length; i++)
            {
                _deviceLines[i] = new Label { Bounds = new Rectangle(20, 120 + i * 44, 545, 34), ForeColor = Color.FromArgb(148, 163, 184), Font = new Font("Segoe UI", 12f), Text = "…   " + lines[i], Tag = lines[i] };
                p.Controls.Add(_deviceLines[i]);
            }
        }

        private void BuildPage3()
        {
            Panel p = _pages[2];
            p.Controls.Add(Lbl("الخطوة 2: حساب Cloudflare المجاني", 10, 36, 16f, Color.White, true));
            p.Controls.Add(new Label { Bounds = new Rectangle(0, 50, 585, 70), ForeColor = Color.FromArgb(226, 232, 240),
                Text = "الوسيط بتاعك بيشتغل على حساب Cloudflare بتاعك أنت (مجاني، من غير كارت). لو معاكش حساب، دوس الزرار وسجّل." });
            Button open = Btn("فتح صفحة إنشاء حساب Cloudflare مجاني", new Rectangle(0, 125, 585, 42), Color.FromArgb(249, 115, 22));
            open.Click += delegate { try { System.Diagnostics.Process.Start(SetupWizardInfo.CloudflareSignUpUrl); } catch { } };
            p.Controls.Add(open);
            p.Controls.Add(new Label { Bounds = new Rectangle(0, 180, 585, 62), ForeColor = Color.FromArgb(250, 204, 21),
                Text = "مهم: احفظ الباسورد في مدير كلمات المرور أو في المتصفح. ما تبعتوش لأي حد، ولا للمساعد الذكي نفسه." });
            p.Controls.Add(new Label { Bounds = new Rectangle(0, 252, 585, 26), ForeColor = Color.White, Text = "الإيميل اللي سجلت بيه في Cloudflare:" });
            _txtEmail = new TextBox { Bounds = new Rectangle(0, 280, 585, 30), BackColor = Color.FromArgb(30, 41, 59), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle, RightToLeft = RightToLeft.No, Font = new Font("Segoe UI", 12f) };
            _txtEmail.TextChanged += delegate { UpdateNextState(); };
            p.Controls.Add(_txtEmail);
            _lblEmailErr = new Label { Bounds = new Rectangle(0, 314, 585, 26), ForeColor = Color.FromArgb(248, 113, 113), Text = "" };
            p.Controls.Add(_lblEmailErr);
            p.Controls.Add(new Label { Bounds = new Rectangle(0, 340, 585, 36), ForeColor = Color.FromArgb(148, 163, 184), Font = new Font("Segoe UI", 9f),
                Text = "الإيميل بس بيعرّف مساعدك أنهي حساب يستخدم. هتدوس بنفسك على «السماح» في صفحة Cloudflare." });
        }

        private void BuildPage4()
        {
            Panel p = _pages[3];
            p.Controls.Add(Lbl("الخطوة 3: ابعت الرسالة للمساعد", 10, 36, 16f, Color.White, true));
            p.Controls.Add(new Label { Bounds = new Rectangle(0, 52, 585, 90), ForeColor = Color.FromArgb(226, 232, 240),
                Text = "دوس الزرار، وبعدين الصق الرسالة في محادثة الإنستنكت (أو المساعد الذكي) بتاعك. هو هيفهم البرنامج ويجهّز الباقي ويتصل بجهازك لوحده، وبعد كده كل ما تقوله «اتصل بالكوبري» يتصل." });
            Button copy = Btn("نسخ البرومت للإنستنكت", new Rectangle(0, 160, 585, 56), Color.FromArgb(34, 197, 94));
            copy.ForeColor = Color.Black; copy.Font = new Font("Segoe UI", 14f, FontStyle.Bold);
            copy.Click += delegate
            {
                try { Clipboard.SetText(SetupWizardInfo.BuildPrompt(_txtEmail.Text, _roomId)); _lblCopied.Text = "✔ اتنسخ. الصقه في محادثة المساعد."; }
                catch { _lblCopied.Text = "ماقدرتش أنسخ. جرّب تاني."; }
            };
            p.Controls.Add(copy);
            p.Controls.Add(new Label { Bounds = new Rectangle(0, 222, 585, 56), ForeColor = Color.FromArgb(203, 213, 225), Font = new Font("Segoe UI", 9.5f),
                Text = "تقدر تلصق البرومت ده في أي مساعد ذكي بيقدر ينفذ أوامر وينشر على Cloudflare (زي Claude أو ChatGPT أو Antigravity وغيرهم). بس الأفضل تستخدم الإنستنكت، لأنه بيحفظ الأسرار في خزنته الآمنة وبيفضل يراقب الجهاز بعد كده." });
            _lblCopied = new Label { Bounds = new Rectangle(0, 282, 585, 28), ForeColor = Color.FromArgb(134, 239, 172), Font = new Font("Segoe UI", 11f, FontStyle.Bold), Text = "" };
            p.Controls.Add(_lblCopied);
            p.Controls.Add(new Label { Bounds = new Rectangle(0, 316, 585, 62), ForeColor = Color.FromArgb(148, 163, 184), Font = new Font("Segoe UI", 9f),
                Text = "الرسالة مفيهاش أي باسورد أو مفتاح سري، وفيها كل حاجة عن البرنامج: إيه هو، وإزاي يتظبط، وإزاي تشتغل بيه بعد كده. بعد ما المساعد يخلص، هتظهرلك نافذة موافقة على جهازك تطابق فيها رقم التأكيد وتدوس موافقة — مفيش رمز مطلوب. دوس «إنهاء» دلوقتي عشان تفتح البرنامج." });
        }

        private void ShowPage(int i)
        {
            _page = i;
            for (int k = 0; k < 4; k++) _pages[k].Visible = (k == i);
            _lblStep.Text = "صفحة " + (i + 1) + " من 4";
            _btnBack.Visible = i > 0 && !(i == 1);
            _btnNext.Text = i == 3 ? "إنهاء" : "التالي";
            if (i == 1 && !_deviceDone) RunDeviceSetup();
            UpdateNextState();
        }

        private void UpdateNextState()
        {
            if (_page == 1) { _btnNext.Enabled = _deviceDone; return; }
            if (_page == 2)
            {
                bool ok = SetupWizardInfo.ValidEmail(_txtEmail.Text);
                _btnNext.Enabled = ok;
                _lblEmailErr.Text = (_txtEmail.Text.Length > 0 && !ok) ? "اكتب الإيميل بشكل صحيح (مثال: name@gmail.com)" : "";
                return;
            }
            _btnNext.Enabled = true;
        }

        private void RunDeviceSetup()
        {
            _btnNext.Enabled = false;
            int step = 0;
            System.Windows.Forms.Timer t = new System.Windows.Forms.Timer { Interval = 450 };
            t.Tick += delegate
            {
                if (step < _deviceLines.Length)
                {
                    _deviceLines[step].ForeColor = Color.FromArgb(134, 239, 172);
                    _deviceLines[step].Text = "✔   " + (string)_deviceLines[step].Tag;
                    step++;
                    return;
                }
                t.Stop(); t.Dispose();
                _deviceDone = true;
                UpdateNextState();
            };
            // The real work is quick; the animation just lets the user see each step.
            if (_preview) { for (int i = 0; i < _deviceLines.Length; i++) { _deviceLines[i].ForeColor = Color.FromArgb(134, 239, 172); _deviceLines[i].Text = "✔   " + (string)_deviceLines[i].Tag; } _deviceDone = true; UpdateNextState(); t.Dispose(); return; }
            t.Start();
        }

        private void OnNext()
        {
            if (_page < 3) { ShowPage(_page + 1); return; }
            Completed = true;
            Email = _txtEmail.Text == null ? string.Empty : _txtEmail.Text.Trim();
            Close();
        }

        // test hook for CI screenshots
        public void PreviewShowPage(int i, string email) { if (email != null) _txtEmail.Text = email; ShowPage(i); }
        public void PreviewClickCopy() { _lblCopied.Text = "✔ اتنسخ. الصقه في محادثة المساعد."; }
    }
}
