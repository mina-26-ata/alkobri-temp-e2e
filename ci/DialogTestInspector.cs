using System;
using System.Collections.Generic;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Automation;

namespace AlKobri.CiTestTools
{
    /// <summary>
    /// Standard WPF/WinForms UI Automation test inspector for CI verification.
    /// Records window lookup, child button lookup, InvokePattern execution,
    /// and post-invoke dialog closure verification as structured JSON.
    /// </summary>
    public static class DialogTestInspector
    {
        [STAThread]
        public static int Main(string[] args)
        {
            JavaScriptSerializer json = new JavaScriptSerializer();
            Dictionary<string, object> report = new Dictionary<string, object>();

            if (args == null || args.Length < 3)
            {
                report["ok"] = false;
                report["error"] = "Usage: DialogTestInspector <mode:inspect|invoke> <pid> <windowTitlePart> [buttonNamePart]";
                Console.WriteLine(json.Serialize(report));
                return 1;
            }

            string mode = args[0];
            int targetPid = int.Parse(args[1]);
            string titlePart = args[2];
            string buttonPart = args.Length > 3 ? args[3] : string.Empty;

            try
            {
                Condition pidCond = new PropertyCondition(AutomationElement.ProcessIdProperty, targetPid);
                AutomationElementCollection topWindows = AutomationElement.RootElement.FindAll(TreeScope.Children, pidCond);

                List<string> discoveredWindows = new List<string>();
                AutomationElement matchedWindow = null;

                for (int i = 0; i < topWindows.Count; i++)
                {
                    AutomationElement win = topWindows[i];
                    string name = SafeName(win);
                    discoveredWindows.Add(name);
                    if (!string.IsNullOrEmpty(name) && name.Contains(titlePart))
                    {
                        matchedWindow = win;
                    }
                }

                report["processWindows"] = discoveredWindows;
                report["foundWindow"] = (matchedWindow != null);

                if (matchedWindow == null)
                {
                    report["ok"] = false;
                    Console.WriteLine(json.Serialize(report));
                    return 1;
                }

                report["windowTitle"] = SafeName(matchedWindow);
                report["windowHandle"] = matchedWindow.Current.NativeWindowHandle;

                AutomationElementCollection buttons = matchedWindow.FindAll(
                    TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button));

                List<Dictionary<string, object>> buttonInfos = new List<Dictionary<string, object>>();
                AutomationElement targetButton = null;

                for (int i = 0; i < buttons.Count; i++)
                {
                    AutomationElement b = buttons[i];
                    string bName = SafeName(b);
                    Dictionary<string, object> bi = new Dictionary<string, object>();
                    bi["name"] = bName;
                    bi["enabled"] = b.Current.IsEnabled;
                    bi["handle"] = b.Current.NativeWindowHandle;
                    buttonInfos.Add(bi);

                    if (!string.IsNullOrEmpty(buttonPart) && bName.Contains(buttonPart))
                    {
                        targetButton = b;
                    }
                }

                report["buttons"] = buttonInfos;
                report["foundButton"] = (targetButton != null);

                if (mode == "inspect")
                {
                    report["ok"] = true;
                    Console.WriteLine(json.Serialize(report));
                    return 0;
                }

                if (targetButton == null)
                {
                    report["ok"] = false;
                    report["error"] = "Target button not found in window";
                    Console.WriteLine(json.Serialize(report));
                    return 1;
                }

                report["targetButtonName"] = SafeName(targetButton);
                report["targetButtonEnabled"] = targetButton.Current.IsEnabled;

                bool invokeCalled = false;
                string invokeError = null;
                try
                {
                    matchedWindow.SetFocus();
                    Thread.Sleep(80);
                    object patternObj;
                    if (targetButton.TryGetCurrentPattern(InvokePattern.Pattern, out patternObj))
                    {
                        ((InvokePattern)patternObj).Invoke();
                        invokeCalled = true;
                    }
                    else
                    {
                        invokeError = "InvokePattern not supported on control";
                    }
                }
                catch (Exception ex)
                {
                    invokeError = ex.Message;
                }

                report["invokeDispatched"] = invokeCalled;
                report["invokeError"] = invokeError;

                // Poll up to 2000ms to confirm the modal window actually closed after Invoke()
                bool closedConfirmed = false;
                for (int poll = 0; poll < 20; poll++)
                {
                    Thread.Sleep(100);
                    if (!IsWindowStillOpen(targetPid, titlePart))
                    {
                        closedConfirmed = true;
                        break;
                    }
                }

                report["windowClosedConfirmed"] = closedConfirmed;
                report["hostMainStateAfter"] = ReadMainWindowSummary(targetPid);
                report["ok"] = (invokeCalled && closedConfirmed);

                Console.WriteLine(json.Serialize(report));
                return (invokeCalled && closedConfirmed) ? 0 : 2;
            }
            catch (Exception ex)
            {
                report["ok"] = false;
                report["error"] = ex.Message;
                Console.WriteLine(json.Serialize(report));
                return 1;
            }
        }

        private static bool IsWindowStillOpen(int pid, string titlePart)
        {
            Condition pidCond = new PropertyCondition(AutomationElement.ProcessIdProperty, pid);
            AutomationElementCollection wins = AutomationElement.RootElement.FindAll(TreeScope.Children, pidCond);
            for (int i = 0; i < wins.Count; i++)
            {
                string n = SafeName(wins[i]);
                if (!string.IsNullOrEmpty(n) && n.Contains(titlePart))
                    return true;
            }
            return false;
        }

        private static Dictionary<string, object> ReadMainWindowSummary(int pid)
        {
            Dictionary<string, object> summary = new Dictionary<string, object>();
            Condition pidCond = new PropertyCondition(AutomationElement.ProcessIdProperty, pid);
            AutomationElementCollection wins = AutomationElement.RootElement.FindAll(TreeScope.Children, pidCond);
            List<string> openTitles = new List<string>();
            List<string> textLabels = new List<string>();

            for (int i = 0; i < wins.Count; i++)
            {
                AutomationElement w = wins[i];
                openTitles.Add(SafeName(w));
                AutomationElementCollection texts = w.FindAll(
                    TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text));
                for (int t = 0; t < texts.Count; t++)
                {
                    string tn = SafeName(texts[t]);
                    if (!string.IsNullOrEmpty(tn)) textLabels.Add(tn);
                }
            }
            summary["openWindows"] = openTitles;
            summary["labels"] = textLabels;
            return summary;
        }

        private static string SafeName(AutomationElement el)
        {
            try { return el.Current.Name ?? string.Empty; }
            catch { return string.Empty; }
        }
    }
}
