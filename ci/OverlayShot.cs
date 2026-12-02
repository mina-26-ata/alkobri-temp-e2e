// Renders the session overlay with Form.DrawToBitmap (works on a headless runner) and writes PNGs:
// overlay-raw.png (3x zoom of the pill at full opacity) and overlay-blend.png (the pill alpha-blended at its real
// 0.6 opacity over a browser-tab-bar-like backdrop, to judge readability and tab coverage at true size).
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Windows.Forms;
using AlKobri.Host;

public static class OverlayShot
{
    [STAThread]
    public static int Main(string[] args)
    {
        string dir = args.Length > 0 ? args[0] : ".";
        ActiveSessionBannerForm f = new ActiveSessionBannerForm();
        f.SetAssistantLabel("الكوبري");
        f.Show(); // controls only render through DrawToBitmap once the form is visible
        Application.DoEvents();
        System.Threading.Thread.Sleep(500);
        Application.DoEvents();
        Bitmap full = new Bitmap(f.Width, f.Height);
        f.DrawToBitmap(full, new Rectangle(0, 0, f.Width, f.Height));
        Bitmap pill = full.Clone(new Rectangle(0, 13, f.Width, f.Height - 13), full.PixelFormat); // the visible Region
        Bitmap big = new Bitmap(pill.Width * 3, pill.Height * 3);
        using (Graphics g = Graphics.FromImage(big)) { g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.NearestNeighbor; g.DrawImage(pill, 0, 0, big.Width, big.Height); }
        big.Save(System.IO.Path.Combine(dir, "overlay-raw.png"), ImageFormat.Png);

        // Mock 1280x400 desktop: browser tab bar on top, page body below, taskbar line at the bottom; pill at the real
        // bottom-right position (8px margin) with real opacity.
        int W = 1280, H = 400;
        Bitmap desk = new Bitmap(W, H);
        using (Graphics g = Graphics.FromImage(desk))
        {
            g.Clear(Color.White);
            g.FillRectangle(new SolidBrush(Color.FromArgb(222, 225, 230)), 0, 0, W, 40);
            for (int i = 0; i < 4; i++)
            {
                g.FillRectangle(new SolidBrush(i == 0 ? Color.White : Color.FromArgb(235, 237, 240)), 8 + i * 190, 6, 184, 34);
                g.DrawString("Tab " + (i + 1) + "  x", new Font("Segoe UI", 9f), Brushes.Black, 20 + i * 190, 14);
            }
            g.FillRectangle(new SolidBrush(Color.FromArgb(245, 246, 248)), 0, 40, W, H - 40 - 40);
            g.DrawString("page content, text, buttons, and a form field under the pill", new Font("Segoe UI", 11f), Brushes.Black, 20, 60);
            g.DrawString("[ a button near the bottom-right corner ]", new Font("Segoe UI", 11f), Brushes.Black, W - 330, H - 100);
            g.FillRectangle(new SolidBrush(Color.FromArgb(30, 30, 40)), 0, H - 40, W, 40);
        }
        float a = (float)f.Opacity;
        int px = W - pill.Width - 8, py = H - 40 - pill.Height - 8;
        for (int y = 0; y < pill.Height; y++)
            for (int x = 0; x < pill.Width; x++)
            {
                Color s = pill.GetPixel(x, y), d = desk.GetPixel(px + x, py + y);
                desk.SetPixel(px + x, py + y, Color.FromArgb((int)(s.R * a + d.R * (1 - a)), (int)(s.G * a + d.G * (1 - a)), (int)(s.B * a + d.B * (1 - a))));
            }
        desk.Save(System.IO.Path.Combine(dir, "overlay-blend.png"), ImageFormat.Png);
        foreach (string n in new string[] { "overlay-raw.png", "overlay-blend.png" })
            Console.WriteLine("B64 " + n + " " + Convert.ToBase64String(System.IO.File.ReadAllBytes(System.IO.Path.Combine(dir, n))));
        f.Close();
        Console.WriteLine("opacity=" + f.Opacity + " window=" + f.Width + "x" + f.Height + " visible=" + pill.Width + "x" + pill.Height + " TopMost=" + f.TopMost);
        return 0;
    }
}
