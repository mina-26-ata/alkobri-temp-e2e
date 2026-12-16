using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace AlKobri.Host
{
    public sealed class MainWindowForm : Form
    {
        private readonly DpapiHostStore _store;
        private readonly PersistedHostState _state;
        private readonly PairingAndHandshakeService _handshake;
        private readonly ITransportChannel _transport;
        private readonly ScreenTileProvider _screenProvider;
        private readonly NativeInputExecutor _inputExecutor;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();

        private readonly TextBox _txtRelayUrl;
        private readonly TextBox _txtRelayToken;
        private readonly TextBox _txtRoomId;
        private readonly TextBox _txtPairCode;
        private readonly Button _btnToggleListen;
        private readonly Button _btnStopSession;
        private readonly ListBox _lstPaired;
        private readonly TextBox _txtLog;
        private readonly Label _lblSessionBanner;
        private readonly System.Windows.Forms.Timer _frameTimer;

        private readonly AppSettings _appSettings;
        private readonly Button _btnSettings;
        private NotifyIcon _tray;
        private bool _reallyExit;
        private bool _trayTipShown;

        private ActiveSessionBannerForm _floatingBanner;
        private ActiveSessionContext _activeSession;
        // Background file mode (bounded file jobs over frames 0x20/0x21). Null means disabled;
        // enabling it is a separate explicit step: session approved AND the user picks the allowed folder
        // AND chooses read-only or writes-enabled. Example:
        //   _bgFsEngine = new BgFsEngine(allowedRoot, false, null, null); // read-only MVP
        private volatile BgFsRouter _bgRouter; // null = background mode off; roots are added one by one by the user
        private ListBox _lstBgRoots;
        private ComboBox _cmbBgMode;
        private Label _lblBgStatus;
        private bool _listening;
        private volatile bool _wantListening;
        private int _reconnecting;
        private long _reconnectCount;
        private long _rxDropped;
        private long _skippedFrames;
        private int _consecRxFail;
        private SessionIo _io;
        private Label _lblHealth;
        private System.Threading.Timer _watchdog;
        private bool _forceNextKeyframe;
        private long _lastViewerActivityMs;

        public MainWindowForm() : this(false) { }

        // preview: renders the real window for CI screenshots. It writes nothing to the user's profile, shows no
        // tray icon, starts no watchdog timer and does not listen.
        public MainWindowForm(bool preview)
        {
            _store = preview
                ? new DpapiHostStore(Path.Combine(Path.GetTempPath(), "alkobri-preview", "host-state.dpapi"))
                : new DpapiHostStore(null);
            _appSettings = preview ? new AppSettings() : AppSettings.Load();
            _state = _store.LoadOrCreate(
                HostCryptoPrimitives.CreateNewEcdsaP256PrivateBlob,
                delegate { return Base64Url.Encode(HostCryptoPrimitives.RandomBytes(16)); });

            _handshake = new PairingAndHandshakeService(_store, _state);
            _transport = new WsTransportChannel();
            _screenProvider = new ScreenTileProvider();
            _inputExecutor = new NativeInputExecutor(null, null, null);

            Text = "الكوبري بواسطة مينا عطا — v" + Updater.Version + " — مضيف مشاركة الشاشة والتحكم بيدك";
            try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(System.Windows.Forms.Application.ExecutablePath); } catch { }

            if (Program.PostUpdateFile != null) { Shown += delegate { try { System.IO.File.WriteAllText(Program.PostUpdateFile, "ok"); } catch { } }; }
            if (Program.AutoListen && !preview) { Shown += delegate { ToggleListeningAsync(); }; }
            Size = new Size(640, 812);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            BackColor = Color.FromArgb(15, 23, 42);
            ForeColor = Color.White;
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);

            _lblSessionBanner = new Label
            {
                Bounds = new Rectangle(150, 14, 455, 34),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(148, 163, 184),
                TextAlign = ContentAlignment.MiddleCenter,
                Font = new Font("Segoe UI", 10f, FontStyle.Bold),
                Text = "الحالة: متوقف — فتح البرنامج وحده لا يمنح أي وصول"
            };

            _btnSettings = MakeButton("الإعدادات", new Rectangle(20, 14, 120, 34), Color.FromArgb(51, 65, 85));
            _btnSettings.Click += delegate { OpenSettings(); };

            Label lblRelay = new Label { Text = "رابط وسيط الاتصال (WSS):", Bounds = new Rectangle(430, 60, 175, 24) };
            _txtRelayUrl = new TextBox
            {
                Bounds = new Rectangle(20, 58, 405, 28),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle,
                RightToLeft = RightToLeft.No,
                Text = string.IsNullOrEmpty(_state.RelayBaseUrl) ? "ws://127.0.0.1:8787" : _state.RelayBaseUrl
            };

            Label lblToken = new Label { Text = "مفتاح الوسيط (اختياري، مخفي):", Bounds = new Rectangle(405, 132, 200, 24) };
            _txtRelayToken = new TextBox
            {
                Bounds = new Rectangle(20, 130, 380, 28),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle,
                RightToLeft = RightToLeft.No,
                UseSystemPasswordChar = true,
                Text = _state.RelayToken ?? string.Empty
            };

            Label lblRoom = new Label { Text = "معرّف الغرفة (Room ID):", Bounds = new Rectangle(430, 96, 175, 24) };
            _txtRoomId = new TextBox
            {
                Bounds = new Rectangle(120, 94, 305, 28),
                ReadOnly = true,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(56, 189, 248),
                BorderStyle = BorderStyle.FixedSingle,
                RightToLeft = RightToLeft.No,
                Text = _state.RoomId
            };
            Button btnCopyRoom = MakeButton("نسخ الغرفة", new Rectangle(20, 93, 92, 29), Color.FromArgb(51, 65, 85));
            btnCopyRoom.Click += delegate { CopyTextSafe(_txtRoomId.Text); };

            _btnToggleListen = MakeButton("فتح الاستقبال", new Rectangle(320, 170, 285, 36), Color.FromArgb(14, 165, 233));
            _btnToggleListen.ForeColor = Color.Black;
            _btnToggleListen.Click += delegate { ToggleListeningAsync(); };

            _btnStopSession = MakeButton("إيقاف فوري للجلسة", new Rectangle(20, 170, 290, 36), Color.FromArgb(239, 68, 68));
            _btnStopSession.Enabled = false;
            _btnStopSession.Click += delegate { StopActiveSession("E_HOST_STOPPED"); };

            Label lblPair = new Label { Text = "رمز اقتران اختياري (5 دقائق):", Bounds = new Rectangle(410, 220, 195, 24) };
            _txtPairCode = new TextBox
            {
                Bounds = new Rectangle(215, 218, 190, 28),
                ReadOnly = true,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(34, 197, 94),
                BorderStyle = BorderStyle.FixedSingle,
                RightToLeft = RightToLeft.No
            };
            Button btnGenPair = MakeButton("توليد رمز", new Rectangle(118, 217, 90, 29), Color.FromArgb(51, 65, 85));
            btnGenPair.Click += delegate { GeneratePairingCode(); };
            Button btnCopyPair = MakeButton("نسخ الرمز", new Rectangle(20, 217, 90, 29), Color.FromArgb(51, 65, 85));
            btnCopyPair.Click += delegate { CopyTextSafe(_txtPairCode.Text); };

            Label lblPairedList = new Label { Text = "المساعدون المقترنون المسموح لهم بطلب جلسة:", Bounds = new Rectangle(300, 260, 305, 24) };
            _lstPaired = new ListBox
            {
                Bounds = new Rectangle(145, 286, 460, 105),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle
            };
            Button btnRevoke = MakeButton("إلغاء الاقتران", new Rectangle(20, 286, 115, 36), Color.FromArgb(185, 28, 28));
            btnRevoke.Click += delegate { RevokeSelectedPeer(); };

            // Background file mode: explicit, folder-scoped, off by default. The user picks the allowed
            // folder and a mode; the engine is only constructed on this explicit click and only answers
            // frames inside an approved E2EE session. In-place edit stays gated off in the engine.
            _lblBgStatus = new Label
            {
                Bounds = new Rectangle(20, 556, 585, 24),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(148, 163, 184),
                TextAlign = ContentAlignment.MiddleCenter,
                Text = "وضع الملفات في الخلفية: متوقف"
            };
            Button btnBgPick = MakeButton("إضافة مجلد", new Rectangle(20, 584, 115, 29), Color.FromArgb(14, 165, 233));
            btnBgPick.ForeColor = Color.Black;
            btnBgPick.Click += delegate { AddBackgroundRoot(); };
            _lstBgRoots = new ListBox
            {
                Bounds = new Rectangle(140, 584, 300, 64),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle,
                RightToLeft = RightToLeft.No,
                IntegralHeight = false
            };
            _cmbBgMode = new ComboBox
            {
                Bounds = new Rectangle(445, 584, 160, 28),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.White
            };
            _cmbBgMode.Items.Add("قراءة فقط");
            _cmbBgMode.Items.Add("قراءة + كتابة");
            _cmbBgMode.SelectedIndex = 0;
            Button _btnBgRemove = MakeButton("إزالة المحدد", new Rectangle(20, 618, 115, 30), Color.FromArgb(51, 65, 85));
            _btnBgRemove.Click += delegate { RemoveSelectedBackgroundRoot(); };
            Button _btnBgAll = MakeButton("تفعيل كل الجهاز (كل الأقراص)", new Rectangle(320, 654, 285, 30), Color.FromArgb(180, 83, 9));
            _btnBgAll.Click += delegate { EnableWholeDeviceMode(); };
            Button _btnBgStop = MakeButton("إيقاف وضع الملفات", new Rectangle(20, 654, 290, 30), Color.FromArgb(185, 28, 28));
            _btnBgStop.Click += delegate { DisableBackgroundMode(); };

            _lblHealth = new Label
            {
                Bounds = new Rectangle(20, 692, 585, 40),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(148, 163, 184),
                TextAlign = ContentAlignment.MiddleCenter,
                Font = new Font("Segoe UI", 9f, FontStyle.Regular),
                Text = "صحة الاتصال: —"
            };

            Label _lblCredit = new Label
            {
                Bounds = new Rectangle(14, 740, 610, 30),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(250, 204, 21),
                TextAlign = ContentAlignment.MiddleCenter,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                Text = ""
            };
            // v4.0.5: the phone number must stay in Western digits even on Arabic-locale Windows
            // (GDI digit substitution would turn it into Arabic-Indic). Draw the credit line
            // ourselves with StringDigitSubstitute.None.
            string creditText = "صمم هذا البرنامج (الكوبري) بواسطة مينا عطا — لدعمي عبر انستا باي: 00201221737865";
            _lblCredit.Paint += delegate(object creditSender, PaintEventArgs creditArgs)
            {
                StringFormat creditFmt = new StringFormat();
                creditFmt.Alignment = StringAlignment.Center;
                creditFmt.LineAlignment = StringAlignment.Center;
                creditFmt.FormatFlags = StringFormatFlags.DirectionRightToLeft;
                creditFmt.SetDigitSubstitution(0, StringDigitSubstitute.None);
                using (SolidBrush creditBrush = new SolidBrush(_lblCredit.ForeColor))
                {
                    creditArgs.Graphics.DrawString(creditText, _lblCredit.Font, creditBrush, _lblCredit.ClientRectangle, creditFmt);
                }
            };

            _txtLog = new TextBox
            {
                Bounds = new Rectangle(20, 406, 585, 135),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(2, 6, 23),
                ForeColor = Color.FromArgb(203, 213, 225),
                BorderStyle = BorderStyle.FixedSingle
            };

            Controls.AddRange(new Control[]
            {
                _btnSettings, _lblSessionBanner, lblRelay, _txtRelayUrl, lblToken, _txtRelayToken, lblRoom, _txtRoomId, btnCopyRoom,
                _btnToggleListen, _btnStopSession, lblPair, _txtPairCode, btnGenPair, btnCopyPair,
                lblPairedList, _lstPaired, btnRevoke, _txtLog,
                _lblHealth, _lblBgStatus, btnBgPick, _lstBgRoots, _cmbBgMode, _btnBgRemove, _btnBgAll, _btnBgStop
            });

            // v4.0.5 (Mina, Dec 7): top header block - logo + title + credit + instaPay
            foreach (Control existingCtl in Controls)
            {
                int oldTop = existingCtl.Top;
                existingCtl.Top = oldTop + 96 - (oldTop >= 541 ? 95 : 0);
            }
            // v4.2.0: the window must fit a 768-tall screen without cutting the health line at the bottom.
            _txtLog.Height = 45;
            Size = new Size(640, 770);

            Panel headerPanel = new Panel { Bounds = new Rectangle(0, 0, 640, 96), BackColor = Color.FromArgb(30, 41, 59) };
            PictureBox logoBox = new PictureBox { Bounds = new Rectangle(12, 8, 80, 80), SizeMode = PictureBoxSizeMode.Zoom, BackColor = Color.Transparent };
            try
            {
                System.Reflection.Assembly headerAsm = System.Reflection.Assembly.GetExecutingAssembly();
                using (System.IO.Stream logoStream = headerAsm.GetManifestResourceStream("logo-tight.png"))
                {
                    if (logoStream != null) { using (Image tmpLogo = Image.FromStream(logoStream)) { logoBox.Image = new Bitmap(tmpLogo); } }
                }
            }
            catch { }
            Label lblHeadTitle = new Label
            {
                Bounds = new Rectangle(100, 6, 528, 42),
                BackColor = Color.Transparent,
                ForeColor = Color.White,
                TextAlign = ContentAlignment.MiddleCenter,
                Font = new Font("Segoe UI", 20f, FontStyle.Bold),
                Text = "الكوبري"
            };
            Label lblHeadCredit = new Label
            {
                Bounds = new Rectangle(100, 50, 528, 26),
                BackColor = Color.Transparent,
                ForeColor = Color.FromArgb(250, 204, 21),
                TextAlign = ContentAlignment.MiddleCenter,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                Text = ""
            };
            string headCreditText = "صمم هذا البرنامج (الكوبري) بواسطة مينا عطا — لدعمي عبر انستا باي: 00201221737865";
            lblHeadCredit.Paint += delegate(object headSender, PaintEventArgs headArgs)
            {
                StringFormat headFmt = new StringFormat();
                headFmt.Alignment = StringAlignment.Center;
                headFmt.LineAlignment = StringAlignment.Center;
                headFmt.FormatFlags = StringFormatFlags.DirectionRightToLeft;
                headFmt.SetDigitSubstitution(0, StringDigitSubstitute.None);
                using (SolidBrush headBrush = new SolidBrush(lblHeadCredit.ForeColor))
                {
                    headArgs.Graphics.DrawString(headCreditText, lblHeadCredit.Font, headBrush, lblHeadCredit.ClientRectangle, headFmt);
                }
            };
            headerPanel.Controls.Add(logoBox);
            headerPanel.Controls.Add(lblHeadTitle);
            headerPanel.Controls.Add(lblHeadCredit);
            Controls.Add(headerPanel);

            _frameTimer = new System.Windows.Forms.Timer { Interval = 85 };
            _frameTimer.Tick += delegate { OnFrameTick(); };

            WireEvents();
            RefreshPairedList();
            if (!preview) _watchdog = new System.Threading.Timer(OnWatchdog, null, 3000, 3000);
        }

        private void WireEvents()
        {
            _handshake.LogMessage = AppendLogThreadSafe;
            _handshake.SendSignalingJson = delegate(string json)
            {
                _transport.SendJsonAsync(json);
            };
            _handshake.PromptLocalUserApproval = PromptApprovalOnUiThread;
            _handshake.SessionEstablished = OnSessionEstablishedOnUiThread;
            _handshake.SessionTerminated = delegate(string viewerSockId)
            {
                BeginInvoke((MethodInvoker)delegate
                {
                    if (_activeSession != null && (string.IsNullOrEmpty(viewerSockId) || _activeSession.ViewerSocketId == viewerSockId))
                    {
                        StopActiveSession("E_HOST_STOPPED");
                    }
                });
            };

            _transport.JsonMessageReceived += delegate(string text)
            {
                try { _handshake.HandleSignalingText(text); }
                catch (Exception ex) { AppendLogThreadSafe("خطأ تفاوض: " + ex.Message); }
            };
            _transport.BinaryFrameReceived += OnEncryptedBinaryReceived;
            _transport.Disconnected += delegate
            {
                BeginInvoke((MethodInvoker)delegate
                {
                    if (_listening || _wantListening)
                    {
                        StopActiveSession("NETWORK_LOST");
                        _listening = false;
                        _handshake.PairingOpen = false;
                        UpdateStatusBanner();
                        AppendLog("انقطع الاتصال بالوسيط؛ تم إيقاف التحكم وتحرير أي مفاتيح معلقة.");
                        if (_wantListening) StartReconnectLoop();
                    }
                });
            };

            FormClosing += delegate(object closingSender, FormClosingEventArgs closingArgs)
            {
                // v4.2.0 (Mina): "hide on close" keeps the program in the notification area instead of quitting.
                if (!_reallyExit && _appSettings.HideOnClose)
                {
                    closingArgs.Cancel = true;
                    HideToTray();
                    return;
                }
                DisposeTrayIcon();
                _handshake.PairingOpen = false;
                _wantListening = false;
                try { if (_watchdog != null) _watchdog.Dispose(); } catch { }
                _frameTimer.Stop();
                StopActiveSession("E_HOST_STOPPED");
                _transport.Dispose();
                _screenProvider.Dispose();
                _inputExecutor.Dispose();
            };
        }

        private async void ToggleListeningAsync()
        {
            if (_listening || _wantListening)
            {
                _wantListening = false;
                StopActiveSession("E_HOST_STOPPED");
                _listening = false;
                _handshake.PairingOpen = false;
                await _transport.CloseCleanAsync();
                UpdateStatusBanner();
                AppendLog("تم إغلاق الاستقبال يدويًا.");
                return;
            }

            _wantListening = true;
            if (Interlocked.Exchange(ref _reconnecting, 1) == 1) return;
            bool ok = false;
            try
            {
                _btnToggleListen.Enabled = false;
                ok = await TryConnectOnceAsync();
            }
            finally
            {
                _btnToggleListen.Enabled = true;
                Interlocked.Exchange(ref _reconnecting, 0);
            }
            if (!ok && _wantListening) StartReconnectLoop();
        }

        // One connect attempt: open the relay socket and register as host. Returns false on any failure.
        private async Task<bool> TryConnectOnceAsync()
        {
            string baseUrl = _txtRelayUrl.Text.Trim().TrimEnd('/');
            if (string.IsNullOrEmpty(baseUrl)) return false;
            _state.RelayBaseUrl = baseUrl;
            string relayToken = _txtRelayToken.Text.Trim();
            _state.RelayToken = relayToken;
            _store.Save(_state);
            _transport.RelayToken = relayToken;

            string fullUrl = baseUrl.Contains("/ws/room/")
                ? baseUrl
                : string.Format("{0}/ws/room/{1}?role=host&v=1", baseUrl, Uri.EscapeDataString(_state.RoomId));

            try
            {
                using (CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
                {
                    await _transport.ConnectAsync(new Uri(fullUrl), cts.Token);
                }
                _listening = true;
                // v4.2.0: receiving on = pairing open. A new assistant still needs the user's approval on the PC.
                _handshake.PairingOpen = true;
                await _transport.SendJsonAsync(_handshake.BuildHostRegisterJson());
                UpdateStatusBanner();
                AppendLog("تم الاتصال بالوسيط في وضع انتظار الطلبات الموقّعة.");
                return true;
            }
            catch (Exception ex)
            {
                string safeMsg = ex.Message ?? string.Empty;
                if (!string.IsNullOrEmpty(relayToken)) safeMsg = safeMsg.Replace(relayToken, "[REDACTED]");
                AppendLog("فشل الاتصال بالوسيط: " + safeMsg);
                return false;
            }
        }

        // Automatic reconnect with backoff (1s, 2s, 4s ... 30s) while the user wants the host listening.
        private async void StartReconnectLoop()
        {
            if (Interlocked.Exchange(ref _reconnecting, 1) == 1) return;
            try
            {
                int delayMs = 1000;
                while (_wantListening && !IsDisposed)
                {
                    await Task.Delay(delayMs);
                    if (!_wantListening || IsDisposed) break;
                    if (_listening && _transport.IsOpen) break;
                    bool ok = await TryConnectOnceAsync();
                    if (ok)
                    {
                        Interlocked.Increment(ref _reconnectCount);
                        AppendLog("تمت إعادة الاتصال بالوسيط تلقائيًا.");
                        break;
                    }
                    delayMs = Math.Min(delayMs * 2, 30000);
                }
            }
            catch (Exception ex)
            {
                AppendLog("خطأ إعادة الاتصال: " + ex.Message);
            }
            finally
            {
                Interlocked.Exchange(ref _reconnecting, 0);
            }
        }

        // Runs on its own thread, independent of the UI thread: stalled session, stalled send, dead socket, health line.
        private void OnWatchdog(object state)
        {
            try
            {
                if (IsDisposed) return;
                long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                ActiveSessionContext sess = _activeSession;
                SessionIo io = _io;
                if (sess != null)
                {
                    if (now - _lastViewerActivityMs > 15000L)
                    {
                        AppendLogThreadSafe("المراقب: لا نبضات من المساعد؛ إنهاء الجلسة.");
                        BeginInvoke((MethodInvoker)delegate { StopActiveSession("HEARTBEAT_TIMEOUT"); });
                    }
                    else if (io != null && io.SendStalledMs > 12000L)
                    {
                        AppendLogThreadSafe("المراقب: الإرسال متوقف أكثر من 12 ثانية؛ إعادة بناء الاتصال.");
                        _transport.Abort();
                    }
                }
                else if (_wantListening && _listening && !_transport.IsOpen)
                {
                    AppendLogThreadSafe("المراقب: الاتصال بالوسيط مفقود؛ إعادة الاتصال.");
                    BeginInvoke((MethodInvoker)delegate
                    {
                        _listening = false;
                        UpdateStatusBanner();
                        StartReconnectLoop();
                    });
                }
                else if (_wantListening && !_listening && Interlocked.CompareExchange(ref _reconnecting, 0, 0) == 0)
                {
                    BeginInvoke((MethodInvoker)delegate { StartReconnectLoop(); });
                }
                UpdateHealthLabel(now, sess, io);
            }
            catch { }
        }

        private void UpdateHealthLabel(long now, ActiveSessionContext sess, SessionIo io)
        {
            string state;
            if (sess != null) state = "جلسة نشطة";
            else if (_listening && _transport.IsOpen) state = "في الانتظار (متصل)";
            else if (_wantListening) state = "جاري إعادة الاتصال";
            else state = "متوقف";
            long kb = io != null ? io.BulkBytes / 1024L : 0L;
            long lateOk = 0;
            long idleSec = sess != null ? Math.Max(0L, (now - _lastViewerActivityMs) / 1000L) : 0L;
            long skipped = Interlocked.Read(ref _skippedFrames) + (io != null ? io.DroppedBulk : 0L);
            string text = "صحة الاتصال: " + state
                + "  |  طابور الإرسال: " + kb + " ك.ب"
                + "  |  لقطات متخطاة: " + skipped
                + "  |  حزم مرفوضة: " + Interlocked.Read(ref _rxDropped)
                + "  |  إعادة اتصال: " + Interlocked.Read(ref _reconnectCount)
                + "  |  آخر نبضة: " + idleSec + " ث" + (lateOk > 0 ? "" : "");
            Color col = Color.FromArgb(148, 163, 184);
            if (sess != null && idleSec > 5) col = Color.FromArgb(250, 204, 21);
            else if (sess != null) col = Color.FromArgb(134, 239, 172);
            else if (_wantListening && !_listening) col = Color.FromArgb(251, 146, 60);
            try
            {
                BeginInvoke((MethodInvoker)delegate
                {
                    _lblHealth.Text = text;
                    _lblHealth.ForeColor = col;
                });
            }
            catch { }
        }

        private void GeneratePairingCode()
        {
            if (!_listening)
            {
                AppendLog("افتح الاستقبال أولًا قبل توليد رمز الاقتران.");
                return;
            }
            _txtPairCode.Text = _handshake.CreatePairingSecretBase64Url();
            AppendLog("رمز اقتران اختياري صالح 5 دقايق ولمرة واحدة. الاقتران شغال من غير رمز أصلًا؛ الرمز ده تأكيد زيادة.");
        }

        private void RevokeSelectedPeer()
        {
            int idx = _lstPaired.SelectedIndex;
            if (idx < 0 || idx >= _state.PairedAssistants.Count) return;
            PairedAssistantEntry removed = _state.PairedAssistants[idx];
            _state.PairedAssistants.RemoveAt(idx);
            _store.Save(_state);
            if (_activeSession != null && _activeSession.ViewerPeerId == removed.PeerId)
            {
                StopActiveSession("E_UNPAIRED_PEER");
            }
            RefreshPairedList();
            AppendLog("تم إلغاء اقتران المساعد: " + removed.Label);
        }

        private bool PromptApprovalOnUiThread(bool isPairing, string label, string peerId, string sas)
        {
            if (InvokeRequired)
            {
                return (bool)Invoke(new Func<bool>(delegate { return ShowApprovalModal(isPairing, label, peerId, sas); }));
            }
            return ShowApprovalModal(isPairing, label, peerId, sas);
        }

        private bool ShowApprovalModal(bool isPairing, string label, string peerId, string sas)
        {
            // v4.0.1: audible alert while an approval request is waiting
            System.Media.SystemSounds.Exclamation.Play();
            System.Windows.Forms.Timer alertTimer = new System.Windows.Forms.Timer();
            alertTimer.Interval = 2000;
            alertTimer.Tick += delegate { System.Media.SystemSounds.Exclamation.Play(); };
            alertTimer.Start();
            try
            {
                using (LocalApprovalDialog dlg = new LocalApprovalDialog(isPairing, label, peerId, sas))
                {
                    DialogResult res = dlg.ShowDialog(this);
                    if (isPairing && res == DialogResult.OK)
                    {
                        BeginInvoke((MethodInvoker)RefreshPairedList);
                    }
                    return res == DialogResult.OK;
                }
            }
            finally
            {
                alertTimer.Stop();
                alertTimer.Dispose();
            }
        }

        private void OnSessionEstablishedOnUiThread(ActiveSessionContext ctx)
        {
            BeginInvoke((MethodInvoker)delegate
            {
                StopActiveSession("SUPERSEDED");
                _activeSession = ctx;
                _consecRxFail = 0;
                SessionIo oldIo = _io;
                _io = new SessionIo(_transport, ctx.Cipher, ProcessSessionCommand);
                if (oldIo != null) oldIo.Dispose();
                _inputExecutor.ResumeInput();
                _forceNextKeyframe = true;
                _lastViewerActivityMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

                _floatingBanner = new ActiveSessionBannerForm();
                _floatingBanner.SetAssistantLabel(ctx.ViewerLabel);
                _floatingBanner.StopClicked += delegate { StopActiveSession("E_HOST_STOPPED"); };
                _floatingBanner.Show();

                UpdateStatusBanner();
                _frameTimer.Start();
                SendImmediateScreenMetaAndKeyframe();
                AppendLog("بدأت جلسة التحكم بموافقتك المحلية مع: " + ctx.ViewerLabel);
            });
        }

        private void OnFrameTick()
        {
            ActiveSessionContext sess = _activeSession;
            SessionIo io = _io;
            if (sess == null || io == null) return;

            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (now - _lastViewerActivityMs > 15000L)
            {
                AppendLog("انقطعت نبضات الجلسة؛ تم قطع التحكم تلقائيًا وتحرير المفاتيح.");
                StopActiveSession("HEARTBEAT_TIMEOUT");
                return;
            }

            _inputExecutor.SweepExpiredLeases();

            // Backpressure: while the uplink is backed up, do not capture or queue more screen data.
            // Changed tiles keep accumulating in the capture state and go out once the backlog drains.
            if (io.Congested)
            {
                Interlocked.Increment(ref _skippedFrames);
                return;
            }

            try
            {
                ScreenFrameCaptureResult cap = _screenProvider.CaptureNext(_forceNextKeyframe);
                bool wasKey = _forceNextKeyframe;
                _forceNextKeyframe = false;

                if (cap.DimensionsChanged || wasKey)
                {
                    byte[] meta = WireFrameCodec.EncodeScreenMeta(
                        cap.FrameId, cap.OriginX, cap.OriginY, cap.Width, cap.Height, cap.DpiPercent, 0, 1);
                    io.EnqueueControl(meta);
                }

                if (cap.ChangedTiles.Count > 0)
                {
                    List<byte[]> chunks = WireFrameCodec.EncodeTileChunks(cap.FrameId, wasKey, cap.ChangedTiles, 60000);
                    for (int i = 0; i < chunks.Count; i++)
                    {
                        if (!io.EnqueueBulk(chunks[i], false))
                        {
                            // A dropped chunk leaves the viewer picture stale: resend a full keyframe once it drains.
                            _forceNextKeyframe = true;
                            break;
                        }
                    }
                }

                byte[] curBytes = WireFrameCodec.EncodeCursorPos(cap.CursorX, cap.CursorY, true);
                io.EnqueueCursor(curBytes);
            }
            catch (Exception ex)
            {
                AppendLog("تنبيه التقاط الشاشة: " + ex.Message);
            }
        }

        private void SendImmediateScreenMetaAndKeyframe()
        {
            OnFrameTick();
        }

        private void OnEncryptedBinaryReceived(byte[] wireBytes)
        {
            ActiveSessionContext sess = _activeSession;
            SessionIo io = _io;
            if (sess == null || io == null) return;

            byte[] plain;
            try
            {
                plain = sess.Cipher.Open(wireBytes);
                _consecRxFail = 0;
            }
            catch (ProtocolException pex)
            {
                // A late, duplicated or stale packet is dropped quietly: it must never end the session.
                Interlocked.Increment(ref _rxDropped);
                if (pex.Code == "E_REPLAY_DETECTED" || pex.Code == "E_STALE_EPOCH" || pex.Code == "E_HOST_STOPPED") return;
                RegisterBadPacket(pex.Message);
                return;
            }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _rxDropped);
                RegisterBadPacket(ex.Message);
                return;
            }

            if (plain.Length == 0) return;
            _lastViewerActivityMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

            byte msgType = plain[0];
            if (msgType == WireFrameCodec.MsgPing)
            {
                try
                {
                    ulong ts = WireFrameCodec.DecodePing(plain);
                    io.EnqueueControl(WireFrameCodec.EncodePong(ts, 0));
                }
                catch (Exception) { Interlocked.Increment(ref _rxDropped); }
            }
            else if (msgType == BgFrames.MsgFsRequest || msgType == WireFrameCodec.MsgInputCmd)
            {
                io.EnqueueCommand(plain);
            }
        }

        // Only a run of undecryptable packets (never a single one) ends the session.
        private void RegisterBadPacket(string detail)
        {
            int n = Interlocked.Increment(ref _consecRxFail);
            if (n >= 5)
            {
                AppendLogThreadSafe("تم رفض عدة حزم غير صالحة متتالية وإنهاء الجلسة: " + detail);
                BeginInvoke((MethodInvoker)delegate { StopActiveSession("E_SIG_INVALID"); });
            }
        }

        // Runs on the session command worker thread (never the receive loop), one command at a time, in order.
        private void ProcessSessionCommand(byte[] plain)
        {
            SessionIo io = _io;
            if (io == null || plain == null || plain.Length == 0) return;
            byte msgType = plain[0];

            if (msgType == BgFrames.MsgFsRequest)
            {
                // The whole plaintext is one inner FS frame (0x20 ...). The engine never throws and
                // always answers with a 0x21 result frame. A null engine means the mode is off, so the
                // request is refused with DISABLED instead of touching the disk.
                byte[] fsResult;
                BgFsRouter eng = _bgRouter;
                if (eng == null)
                    fsResult = BgFrames.EncodeResult(0, BgStatus.Disabled, new BgObject().Set("error", "background file mode is not enabled"), null);
                else
                    fsResult = eng.HandleFrame(plain);
                io.EnqueueBulk(fsResult, true);
                return;
            }

            if (msgType == WireFrameCodec.MsgInputCmd)
            {
                string jsonText = Encoding.UTF8.GetString(plain, 1, plain.Length - 1);
                Dictionary<string, object> cmd = _json.Deserialize<Dictionary<string, object>>(jsonText);
                if (cmd == null) return;

                uint cmdId = Convert.ToUInt32(cmd["cmd_id"]);
                string op = Convert.ToString(cmd["op"]);
                if (op == "request_keyframe")
                {
                    _forceNextKeyframe = true;
                    io.EnqueueControl(WireFrameCodec.EncodeInputAck(cmdId, NativeInputExecutor.AckOk, 0, 0));
                    return;
                }

                Rectangle primaryBounds = Screen.PrimaryScreen.Bounds;
                Rectangle virtualBounds = SystemInformation.VirtualScreen;
                InputExecutionResult res = _inputExecutor.ExecuteCommand(cmd, primaryBounds, virtualBounds);
                io.EnqueueControl(WireFrameCodec.EncodeInputAck(cmdId, res.AckStatus, res.InsertedCount, res.ExpectedCount));
                // v4.0.1 macro support: after an input_batch the caller usually wants one
                // fresh full frame instead of per-step screenshots; "keyframe_after": true
                // forces the next frame to be a keyframe so the post-macro screen arrives fast.
                object kfa;
                if (op == "input_batch" && cmd.TryGetValue("keyframe_after", out kfa) && kfa != null
                    && (Convert.ToString(kfa) == "true" || Convert.ToString(kfa) == "True"))
                {
                    _forceNextKeyframe = true;
                }
            }
        }

        private void StopActiveSession(string reasonCode)
        {
            _frameTimer.Stop();
            _inputExecutor.StopInput();

            if (_floatingBanner != null)
            {
                _floatingBanner.Close();
                _floatingBanner.Dispose();
                _floatingBanner = null;
            }

            ActiveSessionContext prev = _activeSession;
            _activeSession = null;
            SessionIo prevIo = _io;
            _io = null;
            if (prevIo != null) prevIo.Dispose();
            if (prev != null)
            {
                try
                {
                    if (reasonCode != "NETWORK_LOST" && reasonCode != "SUPERSEDED")
                    {
                        string endJson = _handshake.BuildSessionEndJson(prev.ViewerSocketId, prev.SessionId, reasonCode);
                        _transport.SendJsonAsync(endJson);
                    }
                }
                catch { }
                prev.Cipher.Dispose();
            }
            UpdateStatusBanner();
        }

        private void UpdateStatusBanner()
        {
            if (_activeSession != null)
            {
                _lblSessionBanner.BackColor = Color.FromArgb(127, 29, 29);
                _lblSessionBanner.ForeColor = Color.White;
                _lblSessionBanner.Text = "متصل الآن (تحكم نشط): " + _activeSession.ViewerLabel;
                _btnStopSession.Enabled = true;
                _btnToggleListen.Text = "إيقاف الاستقبال والاتصال";
            }
            else if (_listening)
            {
                _lblSessionBanner.BackColor = Color.FromArgb(20, 83, 45);
                _lblSessionBanner.ForeColor = Color.White;
                _lblSessionBanner.Text = "في انتظار طلب موقّع (لن يبدأ أي تحكم إلا بموافقتك المحلية)";
                _btnStopSession.Enabled = false;
                _btnToggleListen.Text = "إيقاف الاستقبال";
            }
            else
            {
                _lblSessionBanner.BackColor = Color.FromArgb(30, 41, 59);
                _lblSessionBanner.ForeColor = Color.FromArgb(148, 163, 184);
                _lblSessionBanner.Text = "الحالة: متوقف — فتح البرنامج وحده لا يمنح أي وصول";
                _btnStopSession.Enabled = false;
                _btnToggleListen.Text = "فتح الاستقبال";
            }
            UpdateTrayState();
        }

        // ---- v4.2.0: settings window, tray icon, start with Windows, restore defaults ----

        private void OpenSettings()
        {
            bool restore = false;
            using (SettingsForm f = new SettingsForm(_appSettings, false))
            {
                f.HideOnCloseChanged += delegate { if (_appSettings.HideOnClose) EnsureTrayIcon(); else DisposeTrayIcon(); };
                f.RestoreRequested += delegate { restore = true; f.Close(); };
                f.ShowDialog(this);
            }
            if (restore) RestoreDefaults();
        }

        private void EnsureTrayIcon()
        {
            if (_tray != null) return;
            try
            {
                Icon ico = null;
                try { ico = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
                if (ico == null) ico = SystemIcons.Application;
                ContextMenuStrip menu = new ContextMenuStrip();
                menu.RightToLeft = RightToLeft.Yes;
                ToolStripMenuItem miOpen = new ToolStripMenuItem("فتح الكوبري");
                miOpen.Click += delegate { ShowFromTray(); };
                ToolStripMenuItem miStop = new ToolStripMenuItem("إيقاف الجلسة فورًا");
                miStop.Click += delegate { StopActiveSession("E_HOST_STOPPED"); UpdateStatusBanner(); };
                ToolStripMenuItem miExit = new ToolStripMenuItem("خروج");
                miExit.Click += delegate { _reallyExit = true; Close(); };
                menu.Items.Add(miOpen);
                menu.Items.Add(miStop);
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add(miExit);
                _tray = new NotifyIcon { Icon = ico, Text = "الكوبري — شغال", ContextMenuStrip = menu, Visible = true };
                _tray.DoubleClick += delegate { ShowFromTray(); };
                UpdateTrayState();
            }
            catch { _tray = null; }
        }

        private void DisposeTrayIcon()
        {
            try
            {
                if (_tray != null) { _tray.Visible = false; _tray.Dispose(); }
            }
            catch { }
            _tray = null;
        }

        private void UpdateTrayState()
        {
            if (_tray == null) return;
            try
            {
                if (_activeSession != null) _tray.Text = "الكوبري — جلسة تحكم نشطة";
                else if (_listening) _tray.Text = "الكوبري — في انتظار (الاستقبال شغال)";
                else _tray.Text = "الكوبري — شغال";
            }
            catch { }
        }

        private void HideToTray()
        {
            EnsureTrayIcon();
            Hide();
            if (_tray != null && !_trayTipShown)
            {
                _trayTipShown = true;
                try { _tray.ShowBalloonTip(4000, "الكوبري", "البرنامج لسه شغال في الشريط تحت. دبل كليك على الأيقونة يفتحه تاني.", ToolTipIcon.Info); }
                catch { }
            }
        }

        private void ShowFromTray()
        {
            try
            {
                Show();
                WindowState = FormWindowState.Normal;
                Activate();
                BringToFront();
            }
            catch { }
        }

        // "Restore defaults": every setting back to first-run state, then the wizard from the beginning.
        // The device identity, the room id and the paired assistants stay, so nothing has to be re-created.
        private void RestoreDefaults()
        {
            DialogResult confirm = MessageBox.Show(this,
                "استعادة كل الإعدادات من الأول؟\n\nهيرجع: الإيميل، ورابط الوسيط، والخيارات (تشغيل مع الويندوز وإخفاء عند الغلق)، وهيفتح معالج الإعداد من جديد.\n\nهيفضل زي ما هو: هوية الجهاز، ومعرّف الغرفة، والمساعدون المقترنون — فمش هتحتاج تعمل حساب Cloudflare جديد.",
                "استعادة الافتراضي", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;

            _wantListening = false;
            StopActiveSession("E_HOST_STOPPED");
            _listening = false;
            _handshake.PairingOpen = false;
            try { _transport.CloseCleanAsync(); } catch { }

            HostStartup.Set(false);
            _appSettings.HideOnClose = false;
            _appSettings.Save();
            DisposeTrayIcon();

            try { File.Delete(SetupWizardInfo.SettingsPath()); } catch { }
            _state.RelayBaseUrl = SetupWizardInfo.RelayWssUrl(_state.RoomId);
            _state.RelayToken = string.Empty;
            _store.Save(_state);
            _txtRelayUrl.Text = _state.RelayBaseUrl;
            _txtRelayToken.Text = string.Empty;
            UpdateStatusBanner();
            AppendLog("تمت استعادة الإعدادات الافتراضية. معالج الإعداد هيفتح من الأول.");

            string email = null;
            try
            {
                Hide();
                using (SetupWizardForm w = new SetupWizardForm(_state.RoomId, false))
                {
                    w.ShowDialog();
                    if (w.Completed) { email = w.Email; SetupWizardInfo.MarkDone(email); }
                }
            }
            catch { }
            finally { Show(); Activate(); }
        }

        private void RefreshPairedList()
        {
            _lstPaired.Items.Clear();
            for (int i = 0; i < _state.PairedAssistants.Count; i++)
            {
                PairedAssistantEntry p = _state.PairedAssistants[i];
                _lstPaired.Items.Add(string.Format("{0}  [{1}...]", p.Label, p.PeerId.Substring(0, Math.Min(12, p.PeerId.Length))));
            }
        }

        private static void CopyTextSafe(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            try { Clipboard.SetText(text); } catch { }
        }

        private void AppendLogThreadSafe(string line)
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                BeginInvoke((MethodInvoker)delegate { AppendLog(line); });
                return;
            }
            AppendLog(line);
        }

        private void AppendLog(string line)
        {
            string stamped = string.Format("[{0}] {1}\r\n", DateTime.Now.ToString("HH:mm:ss"), line);
            _txtLog.AppendText(stamped);
        }

        // Each folder is its own explicit approval: pick it, confirm it, and it gets its own jailed engine
        // (own reparse/escape checks, fixed-NTFS rule, same-folder backups). Whole drives and overlapping
        // folders are refused. The mode chosen in the combo box applies to the folder being added.
        private void AddBackgroundRoot()
        {
            string folder = null;
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "اختر مجلد مشروع واحد تسمح به لوضع الملفات في الخلفية";
                dlg.ShowNewFolderButton = false;
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                folder = dlg.SelectedPath;
            }
            if (string.IsNullOrEmpty(folder) || !System.IO.Directory.Exists(folder))
            {
                AppendLog("وضع الملفات: اختر مجلدًا موجودًا.");
                return;
            }
            bool writes = _cmbBgMode.SelectedIndex == 1;
            string modeText = writes ? "قراءة + كتابة" : "قراءة فقط";
            DialogResult confirm = MessageBox.Show(this,
                "إضافة هذا المجلد لوضع الملفات في الخلفية؟\n\nالمجلد: " + folder + "\nالوضع: " + modeText +
                "\n\nملفات هذا المجلد فقط وما تحته، بدون تشغيل برامج. أي مجلد آخر مرتبط بالمشروع لازم تضيفه بنفسك بشكل منفصل. قبل أي تعديل بتتحفظ نسخة احتياطية في نفس المجلد.",
                "تأكيد إضافة مجلد", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;
            try
            {
                BgFsRouter router = _bgRouter;
                if (router == null) router = new BgFsRouter();
                // In-place edit stays enabled (Windows boundary suite passed on CI run 46544896951), only for
                // roots the user adds here; each edit still makes a same-folder backup first.
                string label = router.AddRoot(folder, writes, true);
                _bgRouter = router;
                RefreshBackgroundRootsUi();
                AppendLog("تمت إضافة المجلد (" + modeText + "): " + folder + " باسم: " + label);
            }
            catch (Exception ex)
            {
                AppendLog("رفض إضافة المجلد: " + ex.Message);
            }
        }

        // Whole-device mode, chosen by the user: every local fixed drive becomes reachable, each through its own
        // jailed engine. Visible state, explicit confirmation each time it is turned on, off by default and after
        // restart, no elevation: Windows permissions still apply. Edits still make a same-folder backup first.
        private void EnableWholeDeviceMode()
        {
            bool writes = _cmbBgMode.SelectedIndex == 1;
            string modeText = writes ? "قراءة + كتابة" : "قراءة فقط";
            DialogResult confirm = MessageBox.Show(this,
                "تفعيل وضع الملفات في الخلفية على كل الجهاز؟\n\nالوضع: " + modeText +
                "\n\nالمساعد يقدر يوصل لأي ملف في الأقراص الثابتة اللي حسابك ويندوز يسمحله بيها، من غير ما تختار مجلد. بدون تشغيل برامج. قبل أي تعديل بتتحفظ نسخة احتياطية في نفس المجلد، ولا بيتمسح أي ملف تلقائيًا. بيفضل شغال لحد ما تضغط إيقاف أو تقفل البرنامج.",
                "تأكيد وضع كل الجهاز", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;
            try
            {
                BgFsRouter router = new BgFsRouter();
                string[] notes;
                string[] drives = router.AddAllFixedDrives(writes, true, out notes);
                if (drives.Length == 0) { AppendLog("وضع كل الجهاز: مفيش أقراص ثابتة جاهزة."); return; }
                _bgRouter = router;
                RefreshBackgroundRootsUi();
                _lblBgStatus.Text = "وضع الملفات في الخلفية: كل الجهاز (" + modeText + ") — الأقراص: " + string.Join(" ", drives);
                AppendLog("تم تفعيل وضع كل الجهاز (" + modeText + "): " + string.Join(", ", drives));
                foreach (string n in notes) AppendLog("وضع كل الجهاز: " + n);
            }
            catch (Exception ex)
            {
                AppendLog("رفض وضع كل الجهاز: " + ex.Message);
            }
        }

        private void RemoveSelectedBackgroundRoot()
        {
            BgFsRouter router = _bgRouter;
            if (router == null || _lstBgRoots.SelectedItem == null) return;
            string item = _lstBgRoots.SelectedItem.ToString();
            int i = item.IndexOf(" = ");
            string label = i > 0 ? item.Substring(0, i) : item;
            router.RemoveRoot(label);
            if (router.Count == 0) _bgRouter = null;
            RefreshBackgroundRootsUi();
            AppendLog("تمت إزالة المجلد: " + label);
        }

        private void RefreshBackgroundRootsUi()
        {
            _lstBgRoots.Items.Clear();
            BgFsRouter router = _bgRouter;
            if (router == null) { _lblBgStatus.Text = "وضع الملفات في الخلفية: متوقف"; return; }
            foreach (string d in router.Describe()) _lstBgRoots.Items.Add(d);
            _lblBgStatus.Text = "وضع الملفات في الخلفية: شغّال على " + router.Count + " مجلد";
        }

        private void DisableBackgroundMode()
        {
            _bgRouter = null; // any in-flight upload is abandoned; staging is cleaned on next add
            RefreshBackgroundRootsUi();
            AppendLog("تم إيقاف وضع الملفات في الخلفية لكل المجلدات.");
        }

        private static Button MakeButton(string text, Rectangle bounds, Color back)
        {
            Button b = new Button
            {
                Text = text,
                Bounds = bounds,
                BackColor = back,
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold)
            };
            b.FlatAppearance.BorderSize = 0;
            return b;
        }
    }

    public static class Program
    {
        public static string PostUpdateFile;
        public static bool AutoListen;

        private static bool IsElevatedProcess()
        {
            try
            {
                using (System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                }
            }
            catch { return true; }
        }

        [STAThread]
        public static int Main(string[] args)
        {
            NativeInputExecutor.EnablePerMonitorDpiAwareness();

            if (args != null && args.Length > 0 && args[0] == "--self-test")
            {
                return RunOfflineSelfTest();
            }
            if (args != null && args.Length > 3 && args[0] == "--updater-selftest")
            {
                return Updater.SelfTest(args[1], args[2], args[3]);
            }
            if (args != null && args.Length > 1 && args[0] == "--wizard-shots")
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                return WizardShots(args[1]);
            }
            if (args != null && args.Length > 1 && args[0] == "--ui-shots")
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                return UiShots(args[1]);
            }
            if (args != null && args.Length > 1 && args[0] == "--updater-hold")
            {
                System.Threading.Thread.Sleep(int.Parse(args[1]) * 1000);
                return 0;
            }
            if (args != null && args.Length > 1 && args[0] == "--post-update")
            {
                PostUpdateFile = args[1];
                Updater.CleanupOldBestEffort();
            }
            else
            {
                Updater.CleanupOldBestEffort();
                if (Updater.TryUpdateAtStartup()) { return 0; }
            }

            // v4.0.5 (public): a non-elevated host cannot send input to administrator windows (UIPI silently
            // drops it). Public users have no scheduled task, so elevation uses the standard Windows consent:
            // relaunch this same exe once with the UAC prompt (Verb "runas"), which names the exe honestly.
            // If the user declines, the app still runs and listens; it just cannot control admin windows.
            // No persistence, no auto-start, nothing hidden.
            bool elevatedRetry = args != null && args.Length > 0 && args[0] == "--elevated";
            if (!elevatedRetry && !IsElevatedProcess())
            {
                try
                {
                    System.Diagnostics.ProcessStartInfo el = new System.Diagnostics.ProcessStartInfo(Updater.SelfPath(), "--elevated");
                    el.Verb = "runas";
                    el.UseShellExecute = true;
                    System.Diagnostics.Process.Start(el);
                    return 0;
                }
                catch (System.ComponentModel.Win32Exception) { /* UAC declined: continue without elevation */ }
                catch { }
            }
            AutoListen = true;

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (!SetupWizardInfo.IsDone()) { RunFirstRunWizard(); }
            Application.Run(new MainWindowForm());
            return 0;
        }

        // v4.1.0 (public): guided first-run setup. Step 2 creates identity + room and pre-fills the relay address.
        private static void RunFirstRunWizard()
        {
            try
            {
                DpapiHostStore store = new DpapiHostStore(null);
                PersistedHostState st = store.LoadOrCreate(
                    HostCryptoPrimitives.CreateNewEcdsaP256PrivateBlob,
                    delegate { return Base64Url.Encode(HostCryptoPrimitives.RandomBytes(16)); });
                if (string.IsNullOrEmpty(st.RelayBaseUrl) || st.RelayBaseUrl.StartsWith("ws://127.0.0.1"))
                {
                    st.RelayBaseUrl = SetupWizardInfo.RelayWssUrl(st.RoomId);
                    store.Save(st);
                }
                SetupWizardForm w = new SetupWizardForm(st.RoomId, false);
                Application.Run(w);
                if (w.Completed) { SetupWizardInfo.MarkDone(w.Email); }
            }
            catch { }
        }

        // CI helper: renders every wizard page to PNG with Form.DrawToBitmap, writes nothing else.
        private static int WizardShots(string dir)
        {
            System.IO.Directory.CreateDirectory(dir);
            SetupWizardForm f = new SetupWizardForm("AbCdEfGhIjKlMnOpQrStUw", true);
            f.Show();
            string[] emails = { null, null, "user@example.com", null };
            for (int i = 0; i < 4; i++)
            {
                f.PreviewShowPage(i, emails[i]);
                if (i == 3) f.PreviewClickCopy();
                Application.DoEvents(); System.Threading.Thread.Sleep(300); Application.DoEvents();
                using (Bitmap bmp = new Bitmap(f.Width, f.Height))
                {
                    f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                    bmp.Save(System.IO.Path.Combine(dir, "wizard-" + (i + 1) + ".png"), System.Drawing.Imaging.ImageFormat.Png);
                }
            }
            System.IO.File.WriteAllText(System.IO.Path.Combine(dir, "prompt.txt"), SetupWizardInfo.BuildPrompt("user@example.com", "AbCdEfGhIjKlMnOpQrStUw"), new UTF8Encoding(false));
            System.IO.File.WriteAllText(System.IO.Path.Combine(dir, "relay.txt"), SetupWizardInfo.RelayWssUrl("AbCdEfGhIjKlMnOpQrStUw"));
            f.Close();
            return 0;
        }

        // CI helper: renders the main window and the settings window to PNG. Writes nothing to the user profile.
        private static int UiShots(string dir)
        {
            System.IO.Directory.CreateDirectory(dir);
            MainWindowForm m = new MainWindowForm(true);
            m.Show();
            Application.DoEvents(); System.Threading.Thread.Sleep(500); Application.DoEvents();
            using (Bitmap bmp = new Bitmap(m.Width, m.Height))
            {
                m.DrawToBitmap(bmp, new Rectangle(0, 0, m.Width, m.Height));
                bmp.Save(System.IO.Path.Combine(dir, "main.png"), System.Drawing.Imaging.ImageFormat.Png);
            }
            AppSettings s = new AppSettings();
            s.HideOnClose = true;
            using (SettingsForm f = new SettingsForm(s, true))
            {
                f.Show();
                f.PreviewState("✔ القفل هيخفيه في الشريط تحت.");
                Application.DoEvents(); System.Threading.Thread.Sleep(400); Application.DoEvents();
                using (Bitmap bmp = new Bitmap(f.Width, f.Height))
                {
                    f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                    bmp.Save(System.IO.Path.Combine(dir, "settings.png"), System.Drawing.Imaging.ImageFormat.Png);
                }
                f.Close();
            }
            m.Close();
            return 0;
        }

        private static int RunOfflineSelfTest()
        {
            // 1. Verify E2EE ECDH + HKDF + AES-256-GCM + Transcript Signature round-trip
            byte[] hostPriv = HostCryptoPrimitives.CreateNewEcdsaP256PrivateBlob();
            byte[] hostSpki = HostCryptoPrimitives.ExportPublicSpkiFromCngBlob(hostPriv);
            byte[] tr = TranscriptBuilder.HostRegister("room_selftest_123456", hostSpki, true, 1700000000000UL);
            byte[] sig = HostCryptoPrimitives.SignTranscript(hostPriv, tr);
            if (!HostCryptoPrimitives.VerifyTranscript(hostSpki, tr, sig))
                return 2;

            byte[] aPriv, aSpki, bPriv, bSpki;
            P256EcdhMath.GenerateEphemeralKeyPair(out aPriv, out aSpki);
            P256EcdhMath.GenerateEphemeralKeyPair(out bPriv, out bSpki);
            byte[] z1 = P256EcdhMath.DeriveSharedSecretBigEndian(aPriv, bSpki);
            byte[] z2 = P256EcdhMath.DeriveSharedSecretBigEndian(bPriv, aSpki);
            if (!HostCryptoPrimitives.FixedTimeEquals(z1, z2))
                return 3;

            byte[] nh = HostCryptoPrimitives.RandomBytes(16);
            byte[] nv = HostCryptoPrimitives.RandomBytes(16);
            using (ManagedAes256Gcm gcm = new ManagedAes256Gcm(z1))
            {
                byte[] iv = HostCryptoPrimitives.RandomBytes(12);
                byte[] aad = Encoding.ASCII.GetBytes("AAD-TEST-14BYT");
                byte[] msg = Encoding.UTF8.GetBytes("اختبار تشفير الكوبري");
                byte[] enc = gcm.EncryptWithTag(iv, aad, msg);
                byte[] dec = gcm.DecryptAndVerify(iv, aad, enc, 0, enc.Length);
                if (!HostCryptoPrimitives.FixedTimeEquals(msg, dec))
                    return 7;
            }
            using (HostSessionCipher sc = new HostSessionCipher(z1, nh, nv, "selftest_sid"))
            {
                byte[] wire = sc.Seal(WireFrameCodec.EncodeScreenMeta(1, 0, 0, 1920, 1080, 125, 0, 1));
                if (wire.Length != 14 + 21 + 16)
                    return 8;
            }

            // 2. Verify full mouse execution pipeline (VIRTUALDESK 0..65535 + multi-monitor negative origin + partial rollback)
            List<WinInputStruct[]> calls = new List<WinInputStruct[]>();
            using (NativeInputExecutor exec = new NativeInputExecutor(null, delegate(WinInputStruct[] batch)
            {
                calls.Add(batch);
                return (uint)batch.Length;
            }, delegate { return true; }))
            {
                exec.ResumeInput();
                Dictionary<string, object> clickCmd = new Dictionary<string, object>();
                clickCmd["cmd_id"] = 1;
                clickCmd["op"] = "mouse_click";
                clickCmd["x"] = 960;
                clickCmd["y"] = 540;
                clickCmd["button"] = "left";
                clickCmd["count"] = 1;

                Rectangle captureBounds = new Rectangle(-1920, 0, 1920, 1080);
                Rectangle virtualBounds = new Rectangle(-1920, 0, 3840, 1080);
                InputExecutionResult res = exec.ExecuteCommand(clickCmd, captureBounds, virtualBounds);
                if (res.AckStatus != NativeInputExecutor.AckOk || calls.Count != 1)
                    return 4;

                WinInputStruct moveEv = calls[0][0];
                if (moveEv.U.Mi.DwFlags != NativeInputExecutor.MouseAbsVirtualMove)
                    return 5;
                int backProjX = (int)(((long)moveEv.U.Mi.Dx * 3840L) / 65536L);
                int backProjY = (int)(((long)moveEv.U.Mi.Dy * 1080L) / 65536L);
                if (backProjX != 960 || backProjY != 540)
                    return 6;
            }
            return 0;
        }
    }
}
