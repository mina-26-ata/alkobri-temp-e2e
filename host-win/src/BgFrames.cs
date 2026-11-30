// Background mode inner frames (ALKOBRI-PROTO v1 inner types 0x20 / 0x21). Mirrors the JS reference model.
// FS_REQUEST = [0x20][reqId:u32 BE][op:u8][metaLen:u32 BE][meta JSON utf8][payload]; FS_RESULT uses 0x21 and a status byte.
using System;
using System.Text;

namespace AlKobri.Host
{
    public class BgFrameException : Exception
    {
        public readonly string Code;
        public BgFrameException(string code, string m) : base(m) { Code = code; }
    }

    public class BgFrame
    {
        public byte Type;
        public uint ReqId;
        public byte Code;      // op for requests, status for results
        public BgObject Meta;
        public byte[] Payload;
    }

    public static class BgOp { public const byte List = 1, Stat = 2, Read = 3, Put = 4; }

    public static class BgStatus
    {
        public const byte Ok = 0, BadFrame = 1, BadPath = 2, NotFound = 3, Exists = 4, Conflict = 5, TooLarge = 6,
            HashMismatch = 7, Disabled = 8, UnknownOp = 9, IoError = 10, Busy = 11;

        public static string Name(byte s)
        {
            switch (s)
            {
                case Ok: return "OK";
                case BadFrame: return "BAD_FRAME";
                case BadPath: return "BAD_PATH";
                case NotFound: return "NOT_FOUND";
                case Exists: return "EXISTS";
                case Conflict: return "CONFLICT";
                case TooLarge: return "TOO_LARGE";
                case HashMismatch: return "HASH_MISMATCH";
                case Disabled: return "DISABLED";
                case UnknownOp: return "UNKNOWN_OP";
                case IoError: return "IO_ERROR";
                case Busy: return "BUSY";
                default: return "#" + s;
            }
        }
    }

    public static class BgFrames
    {
        public const byte MsgFsRequest = 0x20;
        public const byte MsgFsResult = 0x21;
        public const int WirePacketCap = 524288;     // whole encrypted packet (crypto-e2ee MAX_WIRE_PACKET_BYTES)
        public const int InnerFrameMax = 458752;     // 448 KiB, leaves 64 KiB for AAD(14)+tag(16)+unverified overhead
        public const int HeaderLen = 10;
        public const int MaxMetaBytes = 8192;
        public const int ChunkPayloadMax = 262144;

        public static byte[] EncodeRequest(uint reqId, byte op, BgObject meta, byte[] payload) { return Build(MsgFsRequest, reqId, op, meta, payload); }
        public static byte[] EncodeResult(uint reqId, byte status, BgObject meta, byte[] payload) { return Build(MsgFsResult, reqId, status, meta, payload); }

        static byte[] Build(byte type, uint reqId, byte code, BgObject meta, byte[] payload)
        {
            byte[] mb = Encoding.UTF8.GetBytes(BgJson.Write(meta == null ? new BgObject() : meta));
            if (mb.Length > MaxMetaBytes) throw new BgFrameException("E_META_TOO_LARGE", "meta too large");
            byte[] p = payload == null ? new byte[0] : payload;
            long total = (long)HeaderLen + mb.Length + p.Length;
            if (total > InnerFrameMax) throw new BgFrameException("E_FRAME_TOO_LARGE", "frame " + total + " > " + InnerFrameMax);
            byte[] o = new byte[total];
            o[0] = type;
            o[1] = (byte)(reqId >> 24); o[2] = (byte)(reqId >> 16); o[3] = (byte)(reqId >> 8); o[4] = (byte)reqId;
            o[5] = code;
            o[6] = (byte)(mb.Length >> 24); o[7] = (byte)(mb.Length >> 16); o[8] = (byte)(mb.Length >> 8); o[9] = (byte)mb.Length;
            Buffer.BlockCopy(mb, 0, o, HeaderLen, mb.Length);
            Buffer.BlockCopy(p, 0, o, HeaderLen + mb.Length, p.Length);
            return o;
        }

        public static BgFrame Decode(byte[] b)
        {
            if (b == null || b.Length < HeaderLen) throw new BgFrameException("E_BAD_FRAME", "short frame");
            if (b.Length > InnerFrameMax) throw new BgFrameException("E_FRAME_TOO_LARGE", "frame too large");
            byte type = b[0];
            if (type != MsgFsRequest && type != MsgFsResult) throw new BgFrameException("E_BAD_FRAME", "unknown type");
            uint reqId = ((uint)b[1] << 24) | ((uint)b[2] << 16) | ((uint)b[3] << 8) | b[4];
            long metaLen = ((long)b[6] << 24) | ((long)b[7] << 16) | ((long)b[8] << 8) | b[9];
            if (metaLen > MaxMetaBytes || HeaderLen + metaLen > b.Length) throw new BgFrameException("E_BAD_FRAME", "bad meta length");
            BgObject meta;
            try
            {
                string json = new UTF8Encoding(false, true).GetString(b, HeaderLen, (int)metaLen);
                meta = BgJson.ParseObject(json);
            }
            catch (BgJsonException) { throw new BgFrameException("E_BAD_FRAME", "meta not valid JSON"); }
            catch (ArgumentException) { throw new BgFrameException("E_BAD_FRAME", "meta not valid UTF-8"); }
            int off = HeaderLen + (int)metaLen;
            byte[] payload = new byte[b.Length - off];
            Buffer.BlockCopy(b, off, payload, 0, payload.Length);
            BgFrame f = new BgFrame();
            f.Type = type; f.ReqId = reqId; f.Code = b[5]; f.Meta = meta; f.Payload = payload;
            return f;
        }
    }
}
