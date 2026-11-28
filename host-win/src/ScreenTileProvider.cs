using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace AlKobri.Host
{
    public sealed class ScreenFrameCaptureResult
    {
        public uint FrameId;
        public int OriginX;
        public int OriginY;
        public ushort Width;
        public ushort Height;
        public ushort DpiPercent;
        public ushort CursorX;
        public ushort CursorY;
        public bool DimensionsChanged;
        public List<ScreenTileRecord> ChangedTiles;
    }

    /// <summary>
    /// Captures the primary display during an explicitly approved remote-assistance session,
    /// partitions into 128x128 tiles, hashes pixel blocks to send only changed regions,
    /// and encodes dirty tiles as JPEG (`codec = 1`).
    /// </summary>
    public sealed class ScreenTileProvider : IDisposable
    {
        private const int TileSize = 128;
        private Bitmap _frameBitmap;
        private ulong[] _prevTileHashes;
        private int _lastW;
        private int _lastH;
        private uint _frameCounter;
        private readonly ImageCodecInfo _jpegEncoder;
        private readonly EncoderParameters _jpegParams;

        public ScreenTileProvider()
        {
            _jpegEncoder = FindJpegCodec();
            _jpegParams = new EncoderParameters(1);
            _jpegParams.Param[0] = new EncoderParameter(Encoder.Quality, 75L);
        }

        public ScreenFrameCaptureResult CaptureNext(bool forceKeyframe)
        {
            Rectangle bounds = Screen.PrimaryScreen.Bounds;
            int w = bounds.Width;
            int h = bounds.Height;
            bool dimsChanged = (w != _lastW || h != _lastH);

            if (_frameBitmap == null || dimsChanged)
            {
                if (_frameBitmap != null) _frameBitmap.Dispose();
                _frameBitmap = new Bitmap(w, h, PixelFormat.Format24bppRgb);
                int cols = (w + TileSize - 1) / TileSize;
                int rows = (h + TileSize - 1) / TileSize;
                _prevTileHashes = new ulong[cols * rows];
                _lastW = w;
                _lastH = h;
                forceKeyframe = true;
            }

            using (Graphics g = Graphics.FromImage(_frameBitmap))
            {
                g.CopyFromScreen(bounds.X, bounds.Y, 0, 0, bounds.Size, CopyPixelOperation.SourceCopy);
                ushort dpi = 100;
                try
                {
                    // Graphics.FromImage(bitmap).DpiX is the bitmap's 96 dpi, not the screen's.
                    using (Graphics sg = Graphics.FromHwnd(IntPtr.Zero))
                        dpi = (ushort)Math.Round((sg.DpiX / 96.0) * 100.0);
                }
                catch { }

                List<ScreenTileRecord> dirty = ExtractDirtyTiles(forceKeyframe);
                Point cur = Cursor.Position;
                int cx = Math.Max(0, Math.Min(w - 1, cur.X - bounds.X));
                int cy = Math.Max(0, Math.Min(h - 1, cur.Y - bounds.Y));

                _frameCounter++;
                return new ScreenFrameCaptureResult
                {
                    FrameId = _frameCounter,
                    OriginX = bounds.X,
                    OriginY = bounds.Y,
                    Width = (ushort)w,
                    Height = (ushort)h,
                    DpiPercent = dpi == 0 ? (ushort)100 : dpi,
                    CursorX = (ushort)cx,
                    CursorY = (ushort)cy,
                    DimensionsChanged = dimsChanged,
                    ChangedTiles = dirty
                };
            }
        }

        private List<ScreenTileRecord> ExtractDirtyTiles(bool forceAll)
        {
            List<ScreenTileRecord> result = new List<ScreenTileRecord>();
            int w = _frameBitmap.Width;
            int h = _frameBitmap.Height;
            int cols = (w + TileSize - 1) / TileSize;
            int rows = (h + TileSize - 1) / TileSize;

            BitmapData locked = _frameBitmap.LockBits(
                new Rectangle(0, 0, w, h),
                ImageLockMode.ReadOnly,
                PixelFormat.Format24bppRgb);

            List<Rectangle> changedRects = new List<Rectangle>();
            try
            {
                int stride = locked.Stride;
                byte[] rowBuf = new byte[TileSize * 3];

                for (int ty = 0; ty < rows; ty++)
                {
                    int y = ty * TileSize;
                    int th = Math.Min(TileSize, h - y);
                    for (int tx = 0; tx < cols; tx++)
                    {
                        int x = tx * TileSize;
                        int tw = Math.Min(TileSize, w - x);
                        int idx = ty * cols + tx;

                        ulong hash = ComputeTileHash(locked.Scan0, stride, x, y, tw, th, rowBuf);
                        if (forceAll || _prevTileHashes[idx] != hash)
                        {
                            _prevTileHashes[idx] = hash;
                            changedRects.Add(new Rectangle(x, y, tw, th));
                        }
                    }
                }
            }
            finally
            {
                _frameBitmap.UnlockBits(locked);
            }

            for (int i = 0; i < changedRects.Count; i++)
            {
                Rectangle r = changedRects[i];
                using (Bitmap tileBmp = _frameBitmap.Clone(r, PixelFormat.Format24bppRgb))
                using (MemoryStream ms = new MemoryStream())
                {
                    if (_jpegEncoder != null)
                        tileBmp.Save(ms, _jpegEncoder, _jpegParams);
                    else
                        tileBmp.Save(ms, ImageFormat.Png);

                    result.Add(new ScreenTileRecord
                    {
                        X = (ushort)r.X,
                        Y = (ushort)r.Y,
                        W = (ushort)r.Width,
                        H = (ushort)r.Height,
                        ImageBytes = ms.ToArray()
                    });
                }
            }
            return result;
        }

        private static ulong ComputeTileHash(IntPtr scan0, int stride, int x, int y, int tw, int th, byte[] rowBuf)
        {
            const ulong fnvOffset = 14695981039346656037UL;
            const ulong fnvPrime = 1099511628211UL;
            ulong h = fnvOffset;
            int bytesPerRow = tw * 3;

            for (int row = 0; row < th; row += 2)
            {
                IntPtr rowPtr = new IntPtr(scan0.ToInt64() + (long)(y + row) * stride + x * 3);
                Marshal.Copy(rowPtr, rowBuf, 0, bytesPerRow);
                for (int b = 0; b < bytesPerRow; b += 3)
                {
                    h ^= rowBuf[b];
                    h *= fnvPrime;
                    h ^= rowBuf[b + 1];
                    h *= fnvPrime;
                    h ^= rowBuf[b + 2];
                    h *= fnvPrime;
                }
            }
            return h;
        }

        private static ImageCodecInfo FindJpegCodec()
        {
            ImageCodecInfo[] codecs = ImageCodecInfo.GetImageEncoders();
            for (int i = 0; i < codecs.Length; i++)
            {
                if (string.Equals(codecs[i].MimeType, "image/jpeg", StringComparison.OrdinalIgnoreCase))
                    return codecs[i];
            }
            return null;
        }

        public void Dispose()
        {
            if (_frameBitmap != null)
            {
                _frameBitmap.Dispose();
                _frameBitmap = null;
            }
            if (_jpegParams != null)
            {
                _jpegParams.Dispose();
            }
        }
    }
}
