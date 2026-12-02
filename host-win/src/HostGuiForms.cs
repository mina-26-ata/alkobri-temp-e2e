using System;
using System.Drawing;
using System.Windows.Forms;

namespace AlKobri.Host
{
    /// <summary>
    /// Always-on-top active session indicator bar with instant red Stop button.
    /// Displayed ONLY while a user-approved session is active.
    /// </summary>
    public sealed class ActiveSessionBannerForm : Form
    {
        private readonly Label _lblStatus;
        private readonly Button _btnStop;
        public event EventHandler StopClicked;

        public ActiveSessionBannerForm()
        {
            FormBorderStyle = FormBorderStyle.None;
            TopMost = true;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            BackColor = Color.FromArgb(127, 29, 29);
            ForeColor = Color.White;
            // Small and translucent, parked at the bottom-right of the working area so it never covers
            // browser tabs or title bars. Still always on top, red, and always shows the Stop button;
            // it turns fully opaque while the mouse is over it.
            // Windows enforces a ~39px minimum window height, so the window is 39px tall and a Region keeps only the
            // bottom 26px visible and clickable (the top 13px are not part of the window).
            Size = new Size(250, 39);
            Region = new Region(new Rectangle(0, 13, 250, 26));
            Opacity = 0.6;

            Rectangle workArea = Screen.PrimaryScreen.WorkingArea;
            Location = new Point(workArea.Right - Width - 8, workArea.Bottom - Height - 8);

            _lblStatus = new Label
            {
                AutoSize = false,
                TextAlign = ContentAlignment.MiddleRight,
                Font = new Font("Segoe UI", 8f, FontStyle.Bold),
                Bounds = new Rectangle(70, 15, 175, 22),
                Text = "جلسة تحكم نشطة"
            };

            _btnStop = new Button
            {
                Text = "إيقاف",
                BackColor = Color.FromArgb(239, 68, 68),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 8f, FontStyle.Bold),
                Bounds = new Rectangle(4, 15, 62, 22)
            };
            _btnStop.FlatAppearance.BorderSize = 0;
            _btnStop.Click += delegate
            {
                EventHandler h = StopClicked;
                if (h != null) h(this, EventArgs.Empty);
            };
            MouseEnter += delegate { Opacity = 1.0; };
            MouseLeave += delegate { if (!ClientRectangle.Contains(PointToClient(Cursor.Position))) Opacity = 0.6; };
            _lblStatus.MouseEnter += delegate { Opacity = 1.0; };
            _btnStop.MouseEnter += delegate { Opacity = 1.0; };

            Controls.Add(_lblStatus);
            Controls.Add(_btnStop);
        }

        public void SetAssistantLabel(string assistantLabel)
        {
            _lblStatus.Text = string.Format("متصل: {0}", assistantLabel);
        }
    }

    /// <summary>
    /// Local modal confirmation dialog shown on Windows for EVERY pairing or session request.
    /// Default focused button is Reject (`رفض`) with a 45-second auto-reject countdown.
    /// </summary>
    public sealed class LocalApprovalDialog : Form
    {
        private readonly Timer _timer;
        private readonly Button _btnReject;
        private int _secondsRemaining = 45;

        public LocalApprovalDialog(bool isPairing, string assistantLabel, string peerId, string sasDigits)
        {
            Text = isPairing ? "الكوبري — تأكيد إقران مساعد جديد" : "الكوبري — طلب جلسة تحكم عن بُعد";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            TopMost = true;
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            Size = new Size(470, isPairing ? 260 : 225);
            BackColor = Color.FromArgb(15, 23, 42);
            ForeColor = Color.White;

            string body = isPairing
                ? string.Format("يطلب «{0}» الاقتران بجهازك.\r\nهوية المساعد: {1}...\r\nرمز التحقق البصري (SAS): {2}\r\n\r\nتأكد من تطابق رمز SAS في واجهة المساعد قبل الموافقة.",
                    assistantLabel, peerId.Substring(0, Math.Min(16, peerId.Length)), sasDigits)
                : string.Format("يطلب المساعد المقترن «{0}» بدء جلسة عرض وتحكم الآن.\r\nهوية المساعد: {1}...\r\n\r\nهل تسمح ببدء هذه الجلسة؟",
                    assistantLabel, peerId.Substring(0, Math.Min(16, peerId.Length)));

            Label lblBody = new Label
            {
                Text = body,
                Font = new Font("Segoe UI", 10f, FontStyle.Regular),
                Bounds = new Rectangle(20, 18, 415, isPairing ? 130 : 100)
            };

            Button btnApprove = new Button
            {
                Text = isPairing ? "موافقة وحفظ الاقتران" : "السماح بالجلسة",
                DialogResult = DialogResult.OK,
                BackColor = Color.FromArgb(14, 165, 233),
                ForeColor = Color.Black,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                Bounds = new Rectangle(235, isPairing ? 165 : 130, 195, 36)
            };

            _btnReject = new Button
            {
                Text = "رفض (45 ث)",
                DialogResult = DialogResult.Cancel,
                BackColor = Color.FromArgb(239, 68, 68),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                Bounds = new Rectangle(25, isPairing ? 165 : 130, 195, 36)
            };

            Controls.Add(lblBody);
            Controls.Add(btnApprove);
            Controls.Add(_btnReject);

            AcceptButton = _btnReject; // Pressing Enter accidentally defaults to REJECT for safety
            CancelButton = _btnReject;

            _timer = new Timer { Interval = 1000 };
            _timer.Tick += delegate
            {
                _secondsRemaining--;
                if (_secondsRemaining <= 0)
                {
                    _timer.Stop();
                    DialogResult = DialogResult.Cancel;
                    Close();
                }
                else
                {
                    _btnReject.Text = string.Format("رفض ({0} ث)", _secondsRemaining);
                }
            };
            Shown += delegate
            {
                _btnReject.Focus();
                _timer.Start();
            };
            FormClosed += delegate { _timer.Stop(); _timer.Dispose(); };
        }
    }
}
