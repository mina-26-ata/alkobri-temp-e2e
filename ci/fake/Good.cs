using System;
using System.IO;
public static class P
{
    public static int Main(string[] a)
    {
        if (a.Length > 1 && a[0] == "--post-update") { File.WriteAllText(a[1], "ok"); System.Threading.Thread.Sleep(1500); }
        return 0;
    }
}
