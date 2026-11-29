using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace AlKobri.CiHarness
{
    public static class WinUiTestHelper
    {
        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll")]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll")]
        private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool IsWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessage(IntPtr hWnd, uint msg, IntPtr wParam, StringBuilder lParam);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")]
        private static extern IntPtr SendMessageStr(IntPtr hWnd, uint msg, IntPtr wParam, string lParam);

        [DllImport("user32.dll")]
        private static extern bool MoveWindow(IntPtr hWnd, int x, int y, int w, int h, bool repaint);

        [DllImport("user32.dll")]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern short GetAsyncKeyState(int vKey);

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        private static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

        private const uint BM_CLICK = 0x00F5;
        private const uint WM_GETTEXT = 0x000D;
        private const uint WM_GETTEXTLENGTH = 0x000E;
        private const uint WM_CLOSE = 0x0010;
        private const uint WM_SETTEXT = 0x000C;
        private const uint EM_GETPASSWORDCHAR = 0x00D2;

        [STAThread]
        public static int Main(string[] args)
        {
            try { SetProcessDPIAware(); } catch { }
            JavaScriptSerializer json = new JavaScriptSerializer();

            if (args == null || args.Length == 0)
            {
                Console.WriteLine("{\"error\":\"missing command\"}");
                return 1;
            }

            string cmd = args[0];
            try
            {
                if (cmd == "spike-check")
                {
                    string outPng = args.Length > 1 ? args[1] : "spike.png";
                    return RunSpikeCheck(outPng, json);
                }
                if (cmd == "screenshot")
                {
                    CaptureDesktopPng(args[1]);
                    Console.WriteLine("{\"ok\":true}");
                    return 0;
                }
                if (cmd == "host-read-and-click")
                {
                    int pid = int.Parse(args[1]);
                    string buttonSubstr = args[2];
                    return ClickButtonInProcessAndDumpFields(pid, buttonSubstr, json);
                }
                if (cmd == "set-relay")
                {
                    // set-relay <pid> <url>   (token comes from env ALKOBRI_CI_RELAY_TOKEN, never argv; empty = clear)
                    int pid = int.Parse(args[1]);
                    return SetRelayFields(pid, args[2], Environment.GetEnvironmentVariable("ALKOBRI_CI_RELAY_TOKEN") ?? "");
                }
                if (cmd == "click-modal")
                {
                    int pid = int.Parse(args[1]);
                    string titleSubstr = args[2];
                    string btnSubstr = args[3];
                    return ClickModalButton(pid, titleSubstr, btnSubstr, json);
                }
                if (cmd == "position-notepad")
                {
                    int pid = int.Parse(args[1]);
                    int x = int.Parse(args[2]);
                    int y = int.Parse(args[3]);
                    int w = int.Parse(args[4]);
                    int h = int.Parse(args[5]);
                    return PositionProcessMainWindow(pid, x, y, w, h, json);
                }
                if (cmd == "read-notepad")
                {
                    int pid = int.Parse(args[1]);
                    return ReadNotepadText(pid, json);
                }
                if (cmd == "close-window")
                {
                    int pid = int.Parse(args[1]);
                    IntPtr main = FindProcessTopWindow(pid, null);
                    if (main != IntPtr.Zero) SendMessage(main, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                    Console.WriteLine("{\"ok\":true}");
                    return 0;
                }
                if (cmd == "key-and-prtsc-audit")
                {
                    return AuditModifierKeysAndPrintScreen(json);
                }
            }
            catch (Exception ex)
            {
                Dictionary<string, object> err = new Dictionary<string, object>();
                err["ok"] = false;
                err["error"] = ex.Message;
                Console.WriteLine(json.Serialize(err));
                return 1;
            }

            Console.WriteLine("{\"ok\":false,\"error\":\"unknown command\"}");
            return 1;
        }

        private static int RunSpikeCheck(string pngPath, JavaScriptSerializer json)
        {
            int sessionId = Process.GetCurrentProcess().SessionId;
            IntPtr hDesk = OpenInputDesktop(0, false, 0x0100);
            bool inputDeskOk = hDesk != IntPtr.Zero;
            if (inputDeskOk) CloseDesktop(hDesk);

            Process[] explorers = Process.GetProcessesByName("explorer");
            bool explorerInSession = false;
            for (int i = 0; i < explorers.Length; i++)
            {
                if (explorers[i].SessionId == sessionId) explorerInSession = true;
            }

            Rectangle bounds = Screen.PrimaryScreen.Bounds;
            int uniqueColors = 0;
            bool captureOk = false;
            string capErr = null;

            try
            {
                using (Bitmap bmp = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format24bppRgb))
                using (Graphics g = Graphics.FromImage(bmp))
                {
                    g.CopyFromScreen(bounds.X, bounds.Y, 0, 0, bounds.Size, CopyPixelOperation.SourceCopy);
                    bmp.Save(pngPath, ImageFormat.Png);
                    HashSet<int> colors = new HashSet<int>();
                    for (int y = 0; y < bounds.Height; y += 20)
                    {
                        for (int x = 0; x < bounds.Width; x += 20)
                        {
                            colors.Add(bmp.GetPixel(x, y).ToArgb());
                        }
                    }
                    uniqueColors = colors.Count;
                    captureOk = uniqueColors > 1;
                }
            }
            catch (Exception ex)
            {
                capErr = ex.Message;
            }

            Dictionary<string, object> res = new Dictionary<string, object>();
            res["ok"] = (sessionId > 0 && inputDeskOk && captureOk);
            res["sessionId"] = sessionId;
            res["inputDesktopAccessible"] = inputDeskOk;
            res["explorerRunningInSession"] = explorerInSession;
            res["screenWidth"] = bounds.Width;
            res["screenHeight"] = bounds.Height;
            res["sampledUniqueColors"] = uniqueColors;
            res["captureError"] = capErr;
            Console.WriteLine(json.Serialize(res));
            return (sessionId > 0 && inputDeskOk && captureOk) ? 0 : 2;
        }

        private static void CaptureDesktopPng(string path)
        {
            Rectangle b = Screen.PrimaryScreen.Bounds;
            using (Bitmap bmp = new Bitmap(b.Width, b.Height, PixelFormat.Format24bppRgb))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.CopyFromScreen(b.X, b.Y, 0, 0, b.Size, CopyPixelOperation.SourceCopy);
                string dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                bmp.Save(path, ImageFormat.Png);
            }
        }

        private static int ClickButtonInProcessAndDumpFields(int pid, string buttonSubstr, JavaScriptSerializer json)
        {
            IntPtr mainWnd = FindProcessTopWindow(pid, "الكوبري");
            if (mainWnd == IntPtr.Zero) mainWnd = FindProcessTopWindow(pid, null);
            if (mainWnd == IntPtr.Zero)
            {
                Console.WriteLine("{\"ok\":false,\"error\":\"main window not found\"}");
                return 1;
            }

            List<IntPtr> children = GetChildWindows(mainWnd);
            bool clicked = false;
            if (buttonSubstr != "NONE")
            {
                for (int i = 0; i < children.Count; i++)
                {
                    string txt = ReadControlText(children[i]);
                    if (txt.Contains(buttonSubstr))
                    {
                        SendMessage(children[i], BM_CLICK, IntPtr.Zero, IntPtr.Zero);
                        clicked = true;
                        break;
                    }
                }
            }

            Thread.Sleep(250);
            children = GetChildWindows(mainWnd);
            List<string> editValues = new List<string>();
            List<string> labelValues = new List<string>();
            for (int i = 0; i < children.Count; i++)
            {
                string cls = GetWndClass(children[i]);
                string val = ReadControlText(children[i]);
                if (cls.IndexOf("EDIT", StringComparison.OrdinalIgnoreCase) >= 0)
                    editValues.Add(val);
                else
                    labelValues.Add(val);
            }

            Dictionary<string, object> res = new Dictionary<string, object>();
            res["ok"] = (buttonSubstr == "NONE" || clicked);
            res["clicked"] = clicked;
            res["edits"] = editValues;
            res["labels"] = labelValues;
            Console.WriteLine(json.Serialize(res));
            return (buttonSubstr == "NONE" || clicked) ? 0 : 1;
        }

        private static int ClickModalButton(int pid, string titleSubstr, string btnSubstr, JavaScriptSerializer json)
        {
            IntPtr modal = FindProcessTopWindow(pid, titleSubstr);
            if (modal == IntPtr.Zero)
            {
                Console.WriteLine("{\"ok\":false,\"foundModal\":false}");
                return 1;
            }

            List<IntPtr> children = GetChildWindows(modal);
            string dialogBody = "";
            for (int i = 0; i < children.Count; i++)
            {
                string t = ReadControlText(children[i]);
                if (t.Length > dialogBody.Length) dialogBody = t;
            }
            // Only real Button controls are candidates: the body label also contains the word "موافقة".
            List<string> seen = new List<string>();
            for (int i = 0; i < children.Count; i++)
            {
                string cls = GetWndClass(children[i]);
                string t = ReadControlText(children[i]);
                bool isButton = cls.IndexOf("BUTTON", StringComparison.OrdinalIgnoreCase) >= 0;
                seen.Add(cls + "|" + t);
                if (isButton && t.Contains(btnSubstr))
                {
                    SendMessage(children[i], BM_CLICK, IntPtr.Zero, IntPtr.Zero);
                    bool closed = false;
                    for (int p = 0; p < 20; p++)
                    {
                        Thread.Sleep(100);
                        if (!IsWindow(modal) || !IsWindowVisible(modal)) { closed = true; break; }
                    }
                    Dictionary<string, object> ok = new Dictionary<string, object>();
                    ok["ok"] = closed;
                    ok["foundModal"] = true;
                    ok["clickedButtonText"] = t;
                    ok["modalClosed"] = closed;
                    ok["dialogBody"] = dialogBody;
                    Console.WriteLine(json.Serialize(ok));
                    return closed ? 0 : 1;
                }
            }

            {
                Dictionary<string, object> nf = new Dictionary<string, object>();
                nf["ok"] = false; nf["foundModal"] = true; nf["error"] = "button not found"; nf["controls"] = seen;
                Console.WriteLine(json.Serialize(nf));
                return 1;
            }
        }

        // Sets the relay URL edit (text contains "://") and the masked token edit (has a password char).
        // Prints only booleans: never the token.
        private static bool IsRelayUrlText(string t)
        {
            return t != null && t.IndexOf('\n') < 0 && (t.StartsWith("ws://") || t.StartsWith("wss://"));
        }

        private static int SetRelayFields(int pid, string url, string token)
        {
            IntPtr mainWnd = FindProcessTopWindow(pid, "الكوبري");
            if (mainWnd == IntPtr.Zero) mainWnd = FindProcessTopWindow(pid, null);
            if (mainWnd == IntPtr.Zero) { Console.WriteLine("{\"ok\":false,\"error\":\"main window not found\"}"); return 1; }
            bool urlSet = false, tokSet = false;
            List<IntPtr> kids = GetChildWindows(mainWnd);
            for (int i = 0; i < kids.Count; i++)
            {
                if (GetWndClass(kids[i]).IndexOf("EDIT", StringComparison.OrdinalIgnoreCase) < 0) continue;
                bool masked = SendMessage(kids[i], EM_GETPASSWORDCHAR, IntPtr.Zero, IntPtr.Zero) != IntPtr.Zero;
                if (masked) { SendMessageStr(kids[i], WM_SETTEXT, IntPtr.Zero, token); tokSet = true; }
                else if (IsRelayUrlText(ReadControlText(kids[i]))) { SendMessageStr(kids[i], WM_SETTEXT, IntPtr.Zero, url); urlSet = true; }
            }
            Console.WriteLine("{\"ok\":" + ((urlSet && tokSet) ? "true" : "false") + ",\"urlSet\":" + (urlSet ? "true" : "false") + ",\"tokenFieldMasked\":" + (tokSet ? "true" : "false") + "}");
            return (urlSet && tokSet) ? 0 : 1;
        }

        private static int PositionProcessMainWindow(int pid, int x, int y, int w, int h, JavaScriptSerializer json)
        {
            IntPtr wnd = FindProcessTopWindow(pid, null);
            if (wnd == IntPtr.Zero)
            {
                Console.WriteLine("{\"ok\":false}");
                return 1;
            }
            MoveWindow(wnd, x, y, w, h, true);
            SetForegroundWindow(wnd);
            Console.WriteLine("{\"ok\":true}");
            return 0;
        }

        private static int ReadNotepadText(int pid, JavaScriptSerializer json)
        {
            IntPtr wnd = FindProcessTopWindow(pid, null);
            if (wnd == IntPtr.Zero)
            {
                Console.WriteLine("{\"ok\":false,\"error\":\"notepad window missing\"}");
                return 1;
            }
            List<IntPtr> children = GetChildWindows(wnd);
            string text = "";
            for (int i = 0; i < children.Count; i++)
            {
                string cls = GetWndClass(children[i]);
                if (cls.IndexOf("Edit", StringComparison.OrdinalIgnoreCase) >= 0 || cls.IndexOf("RichEdit", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    text = ReadControlText(children[i]);
                    if (text.Length > 0) break;
                }
            }
            Dictionary<string, object> res = new Dictionary<string, object>();
            res["ok"] = true;
            res["text"] = text;
            Console.WriteLine(json.Serialize(res));
            return 0;
        }

        private static int AuditModifierKeysAndPrintScreen(JavaScriptSerializer json)
        {
            int[] vks = new int[] { 0x5B, 0x5C, 0x10, 0x11, 0x12, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x01, 0x02 };
            List<int> stuck = new List<int>();
            for (int i = 0; i < vks.Length; i++)
            {
                if ((GetAsyncKeyState(vks[i]) & 0x8000) != 0)
                    stuck.Add(vks[i]);
            }

            bool clipboardHasImage = false;
            try
            {
                Clipboard.Clear();
                keybd_event(0x2C, 0x37, 0x0001, UIntPtr.Zero); // VK_SNAPSHOT down
                keybd_event(0x2C, 0x37, 0x0001 | 0x0002, UIntPtr.Zero); // VK_SNAPSHOT up
                Thread.Sleep(350);
                clipboardHasImage = Clipboard.ContainsImage();
            }
            catch { }

            Dictionary<string, object> res = new Dictionary<string, object>();
            res["ok"] = (stuck.Count == 0);
            res["stuckVirtualKeys"] = stuck;
            res["printScreenCapturedToClipboard"] = clipboardHasImage;
            Console.WriteLine(json.Serialize(res));
            return 0;
        }

        private static IntPtr FindProcessTopWindow(int targetPid, string titleContains)
        {
            IntPtr found = IntPtr.Zero;
            EnumWindows(delegate(IntPtr hWnd, IntPtr lParam)
            {
                if (!IsWindowVisible(hWnd)) return true;
                uint wndPid;
                GetWindowThreadProcessId(hWnd, out wndPid);
                if ((int)wndPid != targetPid) return true;
                string title = GetWndTitle(hWnd);
                if (string.IsNullOrEmpty(titleContains) || title.Contains(titleContains))
                {
                    found = hWnd;
                    return false;
                }
                return true;
            }, IntPtr.Zero);
            return found;
        }

        private static List<IntPtr> GetChildWindows(IntPtr parent)
        {
            List<IntPtr> list = new List<IntPtr>();
            EnumChildWindows(parent, delegate(IntPtr hWnd, IntPtr lParam)
            {
                list.Add(hWnd);
                return true;
            }, IntPtr.Zero);
            return list;
        }

        private static string GetWndTitle(IntPtr hWnd)
        {
            StringBuilder sb = new StringBuilder(512);
            GetWindowText(hWnd, sb, sb.Capacity);
            return sb.ToString();
        }

        private static string GetWndClass(IntPtr hWnd)
        {
            StringBuilder sb = new StringBuilder(256);
            GetClassName(hWnd, sb, sb.Capacity);
            return sb.ToString();
        }

        private static string ReadControlText(IntPtr hWnd)
        {
            int len = (int)SendMessage(hWnd, WM_GETTEXTLENGTH, IntPtr.Zero, IntPtr.Zero);
            if (len <= 0) return GetWndTitle(hWnd);
            StringBuilder sb = new StringBuilder(len + 2);
            SendMessage(hWnd, WM_GETTEXT, new IntPtr(sb.Capacity), sb);
            return sb.ToString();
        }
    }
}
