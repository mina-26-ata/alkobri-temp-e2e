using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace AlKobri.Host
{
    public static class Base64Url
    {
        public static string Encode(byte[] data)
        {
            if (data == null) throw new ArgumentNullException("data");
            string b64 = Convert.ToBase64String(data);
            return b64.Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }

        public static byte[] Decode(string text)
        {
            if (text == null) throw new ArgumentNullException("text");
            string padded = text.Replace('-', '+').Replace('_', '/');
            int mod = padded.Length % 4;
            if (mod == 2) padded += "==";
            else if (mod == 3) padded += "=";
            else if (mod == 1) throw new FormatException("Invalid base64url length");
            return Convert.FromBase64String(padded);
        }
    }

    public static class TranscriptBuilder
    {
        private static readonly byte[] SigDomain = Encoding.ASCII.GetBytes("ALKOBRI-SIG-v1\0");
        private static readonly byte[] PairHmacDomain = Encoding.ASCII.GetBytes("ALKOBRI-PAIR-TOKEN-v1\0");

        public static byte[] U8(byte v)
        {
            return new byte[] { v };
        }

        public static byte[] U32Be(uint v)
        {
            return new byte[]
            {
                (byte)(v >> 24),
                (byte)(v >> 16),
                (byte)(v >> 8),
                (byte)v
            };
        }

        public static byte[] U64Be(ulong v)
        {
            return new byte[]
            {
                (byte)(v >> 56),
                (byte)(v >> 48),
                (byte)(v >> 40),
                (byte)(v >> 32),
                (byte)(v >> 24),
                (byte)(v >> 16),
                (byte)(v >> 8),
                (byte)v
            };
        }

        public static byte[] Utf8(string s)
        {
            return Encoding.UTF8.GetBytes(s ?? string.Empty);
        }

        public static byte[] BuildSigningTranscript(string msgType, params byte[][] fields)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                ms.Write(SigDomain, 0, SigDomain.Length);
                byte[] typeBytes = Encoding.ASCII.GetBytes(msgType + "\0");
                ms.Write(typeBytes, 0, typeBytes.Length);
                for (int i = 0; i < fields.Length; i++)
                {
                    byte[] f = fields[i] ?? new byte[0];
                    byte[] lenBytes = U32Be((uint)f.Length);
                    ms.Write(lenBytes, 0, 4);
                    if (f.Length > 0) ms.Write(f, 0, f.Length);
                }
                return ms.ToArray();
            }
        }

        public static byte[] BuildPairTokenHmacInput(string challengeId, byte[] hostSpki, byte[] viewerSpki)
        {
            byte[] ch = Utf8(challengeId);
            using (MemoryStream ms = new MemoryStream())
            {
                ms.Write(PairHmacDomain, 0, PairHmacDomain.Length);
                WriteField(ms, ch);
                WriteField(ms, hostSpki);
                WriteField(ms, viewerSpki);
                return ms.ToArray();
            }
        }

        private static void WriteField(MemoryStream ms, byte[] field)
        {
            byte[] len = U32Be((uint)field.Length);
            ms.Write(len, 0, 4);
            ms.Write(field, 0, field.Length);
        }

        public static byte[] HostRegister(string roomId, byte[] hostSpki, bool pairingOpen, ulong tsMs)
        {
            return BuildSigningTranscript(
                "host_register",
                U8(1),
                Utf8(roomId),
                hostSpki,
                U8(pairingOpen ? (byte)1 : (byte)0),
                U64Be(tsMs));
        }

        public static byte[] HostChallenge(string roomId, string challengeId, byte[] nonceH, byte[] hostSpki, byte[] viewerSpki, ulong expiresAtMs)
        {
            return BuildSigningTranscript(
                "host_challenge",
                U8(1),
                Utf8(roomId),
                Utf8(challengeId),
                nonceH,
                hostSpki,
                viewerSpki,
                U64Be(expiresAtMs));
        }

        public static byte[] PairRequest(string roomId, string challengeId, byte[] nonceH, byte[] nonceV, byte[] hostSpki, byte[] viewerSpki, string viewerLabel, byte[] pairTokenHmac)
        {
            return BuildSigningTranscript(
                "pair_request",
                U8(1),
                Utf8(roomId),
                Utf8(challengeId),
                nonceH,
                nonceV,
                hostSpki,
                viewerSpki,
                Utf8(viewerLabel),
                pairTokenHmac);
        }

        public static byte[] PairConfirm(string roomId, string challengeId, byte[] hostSpki, byte[] viewerSpki, string sas6Digits)
        {
            return BuildSigningTranscript(
                "pair_confirm",
                U8(1),
                Utf8(roomId),
                Utf8(challengeId),
                hostSpki,
                viewerSpki,
                Utf8(sas6Digits));
        }

        public static byte[] SessionRequest(string roomId, string challengeId, byte[] nonceH, byte[] nonceV, byte[] hostSpki, byte[] viewerSpki, byte[] viewerEphemSpki)
        {
            return BuildSigningTranscript(
                "session_request",
                U8(1),
                Utf8(roomId),
                Utf8(challengeId),
                nonceH,
                nonceV,
                hostSpki,
                viewerSpki,
                viewerEphemSpki);
        }

        public static byte[] SessionApproved(
            string roomId,
            string sessionId,
            string challengeId,
            byte[] nonceH,
            byte[] nonceV,
            byte[] hostSpki,
            byte[] viewerSpki,
            byte[] viewerEphemSpki,
            byte[] hostEphemSpki,
            string dtlsFpSha256)
        {
            return BuildSigningTranscript(
                "session_approved",
                U8(1),
                Utf8(roomId),
                Utf8(sessionId),
                Utf8(challengeId),
                nonceH,
                nonceV,
                hostSpki,
                viewerSpki,
                viewerEphemSpki,
                hostEphemSpki,
                Utf8(dtlsFpSha256 ?? string.Empty));
        }

        public static byte[] SessionEnd(string sessionId, string reasonCode, ulong tsMs)
        {
            return BuildSigningTranscript(
                "session_end",
                U8(1),
                Utf8(sessionId),
                Utf8(reasonCode),
                U64Be(tsMs));
        }

        public static byte[] SasV1(string roomId, byte[] nonceH, byte[] nonceV, byte[] hostSpki, byte[] viewerSpki)
        {
            return BuildSigningTranscript(
                "sas_v1",
                Utf8(roomId),
                nonceH,
                nonceV,
                hostSpki,
                viewerSpki);
        }
    }

    public struct ScreenTileRecord
    {
        public ushort X;
        public ushort Y;
        public ushort W;
        public ushort H;
        public byte[] ImageBytes;
    }

    public static class WireFrameCodec
    {
        public const byte MsgScreenMeta = 0x01;
        public const byte MsgFrameTiles = 0x02;
        public const byte MsgCursorPos = 0x03;
        public const byte MsgPing = 0x04;
        public const byte MsgPong = 0x05;
        public const byte MsgInputAck = 0x06;
        public const byte MsgInputCmd = 0x10;

        public static byte[] EncodeScreenMeta(uint frameId, int originX, int originY, ushort captureW, ushort captureH, ushort dpiPercent, byte monitorIdx, byte codec)
        {
            byte[] b = new byte[21];
            b[0] = MsgScreenMeta;
            WriteU32Be(b, 1, frameId);
            WriteU32Be(b, 5, unchecked((uint)originX));
            WriteU32Be(b, 9, unchecked((uint)originY));
            WriteU16Be(b, 13, captureW);
            WriteU16Be(b, 15, captureH);
            WriteU16Be(b, 17, dpiPercent);
            b[19] = monitorIdx;
            b[20] = codec;
            return b;
        }

        public static List<byte[]> EncodeTileChunks(uint frameId, bool isKeyframe, List<ScreenTileRecord> tiles, int maxChunkBytes)
        {
            List<List<ScreenTileRecord>> batches = new List<List<ScreenTileRecord>>();
            List<ScreenTileRecord> current = new List<ScreenTileRecord>();
            int currentBytes = 10;

            for (int i = 0; i < tiles.Count; i++)
            {
                ScreenTileRecord t = tiles[i];
                int recLen = 12 + t.ImageBytes.Length;
                if (current.Count > 0 && currentBytes + recLen > maxChunkBytes)
                {
                    batches.Add(current);
                    current = new List<ScreenTileRecord>();
                    currentBytes = 10;
                }
                current.Add(t);
                currentBytes += recLen;
            }
            if (current.Count > 0 || batches.Count == 0)
            {
                batches.Add(current);
            }

            List<byte[]> packets = new List<byte[]>(batches.Count);
            for (int c = 0; c < batches.Count; c++)
            {
                List<ScreenTileRecord> batch = batches[c];
                using (MemoryStream ms = new MemoryStream())
                {
                    byte[] hdr = new byte[10];
                    hdr[0] = MsgFrameTiles;
                    WriteU32Be(hdr, 1, frameId);
                    hdr[5] = (byte)c;
                    hdr[6] = (byte)batches.Count;
                    hdr[7] = isKeyframe ? (byte)1 : (byte)0;
                    WriteU16Be(hdr, 8, (ushort)batch.Count);
                    ms.Write(hdr, 0, 10);

                    byte[] th = new byte[12];
                    for (int j = 0; j < batch.Count; j++)
                    {
                        ScreenTileRecord t = batch[j];
                        WriteU16Be(th, 0, t.X);
                        WriteU16Be(th, 2, t.Y);
                        WriteU16Be(th, 4, t.W);
                        WriteU16Be(th, 6, t.H);
                        WriteU32Be(th, 8, (uint)t.ImageBytes.Length);
                        ms.Write(th, 0, 12);
                        ms.Write(t.ImageBytes, 0, t.ImageBytes.Length);
                    }
                    packets.Add(ms.ToArray());
                }
            }
            return packets;
        }

        public static byte[] EncodeCursorPos(ushort x, ushort y, bool visible)
        {
            byte[] b = new byte[6];
            b[0] = MsgCursorPos;
            WriteU16Be(b, 1, x);
            WriteU16Be(b, 3, y);
            b[5] = visible ? (byte)1 : (byte)0;
            return b;
        }

        public static ulong DecodePing(byte[] payload)
        {
            if (payload == null || payload.Length != 9 || payload[0] != MsgPing)
                throw new InvalidDataException("Invalid PING frame");
            return ReadU64Be(payload, 1);
        }

        public static byte[] EncodePong(ulong echoTsMs, uint queueDepth)
        {
            byte[] b = new byte[13];
            b[0] = MsgPong;
            WriteU64Be(b, 1, echoTsMs);
            WriteU32Be(b, 9, queueDepth);
            return b;
        }

        public static byte[] EncodeInputAck(uint cmdId, byte status, ushort inserted, ushort expected)
        {
            byte[] b = new byte[10];
            b[0] = MsgInputAck;
            WriteU32Be(b, 1, cmdId);
            b[5] = status;
            WriteU16Be(b, 6, inserted);
            WriteU16Be(b, 8, expected);
            return b;
        }

        public static void WriteU16Be(byte[] b, int off, ushort v)
        {
            b[off] = (byte)(v >> 8);
            b[off + 1] = (byte)v;
        }

        public static void WriteU32Be(byte[] b, int off, uint v)
        {
            b[off] = (byte)(v >> 24);
            b[off + 1] = (byte)(v >> 16);
            b[off + 2] = (byte)(v >> 8);
            b[off + 3] = (byte)v;
        }

        public static void WriteU64Be(byte[] b, int off, ulong v)
        {
            b[off] = (byte)(v >> 56);
            b[off + 1] = (byte)(v >> 48);
            b[off + 2] = (byte)(v >> 40);
            b[off + 3] = (byte)(v >> 32);
            b[off + 4] = (byte)(v >> 24);
            b[off + 5] = (byte)(v >> 16);
            b[off + 6] = (byte)(v >> 8);
            b[off + 7] = (byte)v;
        }

        public static uint ReadU32Be(byte[] b, int off)
        {
            return ((uint)b[off] << 24)
                 | ((uint)b[off + 1] << 16)
                 | ((uint)b[off + 2] << 8)
                 | b[off + 3];
        }

        public static ulong ReadU64Be(byte[] b, int off)
        {
            return ((ulong)ReadU32Be(b, off) << 32) | ReadU32Be(b, off + 4);
        }
    }
}
