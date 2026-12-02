using System;
using System.Numerics;
using System.Security.Cryptography;

namespace AlKobri.Host
{
    /// <summary>
    /// Managed NIST P-256 ECDH key agreement and NIST SP 800-38D AES-256-GCM
    /// authenticated session cipher (`ALKOBRI-E2EE v1`).
    /// </summary>
    public static class P256EcdhMath
    {
        private static readonly BigInteger P = ParseHexUnsigned("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
        private static readonly BigInteger B = ParseHexUnsigned("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");
        private static readonly BigInteger Gx = ParseHexUnsigned("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");
        private static readonly BigInteger Gy = ParseHexUnsigned("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
        private static readonly BigInteger N = ParseHexUnsigned("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");

        public static void GenerateEphemeralKeyPair(out byte[] privScalar32, out byte[] pubSpki91)
        {
            byte[] cngPriv = HostCryptoPrimitives.CreateNewEcdsaP256PrivateBlob();
            pubSpki91 = HostCryptoPrimitives.ExportPublicSpkiFromCngBlob(cngPriv);
            privScalar32 = new byte[32];
            Buffer.BlockCopy(cngPriv, 72, privScalar32, 0, 32);
            Array.Clear(cngPriv, 0, cngPriv.Length);
        }

        public static byte[] DeriveSharedSecretBigEndian(byte[] myPrivScalar32, byte[] peerSpki91)
        {
            HostCryptoPrimitives.ValidateP256Spki(peerSpki91);
            byte[] xBytes = new byte[32];
            byte[] yBytes = new byte[32];
            Buffer.BlockCopy(peerSpki91, 27, xBytes, 0, 32);
            Buffer.BlockCopy(peerSpki91, 59, yBytes, 0, 32);

            BigInteger d = FromBigEndianUnsigned(myPrivScalar32);
            BigInteger qx = FromBigEndianUnsigned(xBytes);
            BigInteger qy = FromBigEndianUnsigned(yBytes);

            if (d <= BigInteger.Zero || d >= N)
                throw new ProtocolException("E_SIG_INVALID", "Invalid local ECDH scalar");
            if (!IsOnCurve(qx, qy))
                throw new ProtocolException("E_SIG_INVALID", "Peer ECDH public point is not on P-256");

            BigInteger rx, ry;
            ScalarMultiply(d, qx, qy, out rx, out ry);
            return ToBigEndian32(rx);
        }

        private static bool IsOnCurve(BigInteger x, BigInteger y)
        {
            if (x < BigInteger.Zero || x >= P || y < BigInteger.Zero || y >= P) return false;
            BigInteger lhs = Mod(y * y);
            BigInteger rhs = Mod(Mod(x * x * x) - Mod(3 * x) + B);
            return lhs == rhs;
        }

        private static void ScalarMultiply(BigInteger k, BigInteger px, BigInteger py, out BigInteger outX, out BigInteger outY)
        {
            bool accInf = true;
            BigInteger ax = BigInteger.Zero;
            BigInteger ay = BigInteger.Zero;
            BigInteger bx = px;
            BigInteger by = py;

            for (int bit = 0; bit < 256; bit++)
            {
                if (((k >> bit) & BigInteger.One) == BigInteger.One)
                {
                    PointAdd(accInf, ax, ay, false, bx, by, out accInf, out ax, out ay);
                }
                PointDouble(false, bx, by, out bx, out by);
            }
            if (accInf) throw new ProtocolException("E_SIG_INVALID", "ECDH resulted in point at infinity");
            outX = ax;
            outY = ay;
        }

        private static void PointAdd(bool pInf, BigInteger x1, BigInteger y1, bool qInf, BigInteger x2, BigInteger y2,
            out bool rInf, out BigInteger rx, out BigInteger ry)
        {
            if (pInf) { rInf = qInf; rx = x2; ry = y2; return; }
            if (qInf) { rInf = pInf; rx = x1; ry = y1; return; }
            if (x1 == x2)
            {
                if (Mod(y1 + y2) == BigInteger.Zero)
                {
                    rInf = true; rx = BigInteger.Zero; ry = BigInteger.Zero; return;
                }
                rInf = false;
                PointDouble(false, x1, y1, out rx, out ry);
                return;
            }
            BigInteger slope = Mod(Mod(y2 - y1) * ModInverse(Mod(x2 - x1)));
            rx = Mod(slope * slope - x1 - x2);
            ry = Mod(slope * (x1 - rx) - y1);
            rInf = false;
        }

        private static void PointDouble(bool pInf, BigInteger x, BigInteger y, out BigInteger rx, out BigInteger ry)
        {
            if (pInf || y == BigInteger.Zero) { rx = BigInteger.Zero; ry = BigInteger.Zero; return; }
            BigInteger num = Mod(3 * Mod(x * x) - 3);
            BigInteger den = ModInverse(Mod(2 * y));
            BigInteger slope = Mod(num * den);
            rx = Mod(slope * slope - 2 * x);
            ry = Mod(slope * (x - rx) - y);
        }

        private static BigInteger Mod(BigInteger v)
        {
            BigInteger r = v % P;
            return r < BigInteger.Zero ? r + P : r;
        }

        private static BigInteger ModInverse(BigInteger a)
        {
            return BigInteger.ModPow(Mod(a), P - 2, P);
        }

        private static BigInteger FromBigEndianUnsigned(byte[] be)
        {
            byte[] le = new byte[be.Length + 1];
            for (int i = 0; i < be.Length; i++) le[i] = be[be.Length - 1 - i];
            le[be.Length] = 0;
            return new BigInteger(le);
        }

        private static byte[] ToBigEndian32(BigInteger v)
        {
            byte[] le = v.ToByteArray();
            byte[] be = new byte[32];
            int count = Math.Min(32, le.Length);
            for (int i = 0; i < count; i++)
            {
                be[31 - i] = le[i];
            }
            return be;
        }

        private static BigInteger ParseHexUnsigned(string hex)
        {
            byte[] raw = new byte[hex.Length / 2];
            for (int i = 0; i < raw.Length; i++)
                raw[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return FromBigEndianUnsigned(raw);
        }
    }

    /// <summary>
    /// Pure safe managed NIST SP 800-38D AES-256-GCM (96-bit IV, 128-bit tag).
    /// </summary>
    public sealed class ManagedAes256Gcm : IDisposable
    {
        private readonly Aes _aes;
        private readonly ICryptoTransform _ecbEncryptor;
        private readonly byte[] _hSubkey;

        public ManagedAes256Gcm(byte[] key32)
        {
            if (key32 == null || key32.Length != 32) throw new ArgumentException("AES-256 key must be 32 bytes");
            _aes = Aes.Create();
            _aes.KeySize = 256;
            _aes.Mode = CipherMode.ECB;
            _aes.Padding = PaddingMode.None;
            _aes.Key = key32;
            _ecbEncryptor = _aes.CreateEncryptor();
            _hSubkey = EncryptSingleBlock(new byte[16]);
        }

        public byte[] EncryptWithTag(byte[] iv12, byte[] aad, byte[] plaintext)
        {
            if (iv12 == null || iv12.Length != 12) throw new ArgumentException("IV must be 12 bytes");
            byte[] j0 = new byte[16];
            Buffer.BlockCopy(iv12, 0, j0, 0, 12);
            j0[15] = 1;

            byte[] ciphertext = CtrXor(Inc32(j0), plaintext);
            byte[] s = GHash(aad ?? new byte[0], ciphertext);
            byte[] encJ0 = EncryptSingleBlock(j0);
            byte[] outBuf = new byte[ciphertext.Length + 16];
            Buffer.BlockCopy(ciphertext, 0, outBuf, 0, ciphertext.Length);
            for (int i = 0; i < 16; i++) outBuf[ciphertext.Length + i] = (byte)(s[i] ^ encJ0[i]);
            return outBuf;
        }

        public byte[] DecryptAndVerify(byte[] iv12, byte[] aad, byte[] ciphertextAndTag, int offset, int length)
        {
            if (length < 16) throw new ProtocolException("E_SIG_INVALID", "Truncated GCM payload");
            int ctLen = length - 16;
            byte[] ct = new byte[ctLen];
            if (ctLen > 0) Buffer.BlockCopy(ciphertextAndTag, offset, ct, 0, ctLen);
            byte[] tag = new byte[16];
            Buffer.BlockCopy(ciphertextAndTag, offset + ctLen, tag, 0, 16);

            byte[] j0 = new byte[16];
            Buffer.BlockCopy(iv12, 0, j0, 0, 12);
            j0[15] = 1;

            byte[] s = GHash(aad ?? new byte[0], ct);
            byte[] encJ0 = EncryptSingleBlock(j0);
            byte[] expectedTag = new byte[16];
            for (int i = 0; i < 16; i++) expectedTag[i] = (byte)(s[i] ^ encJ0[i]);

            if (!HostCryptoPrimitives.FixedTimeEquals(tag, expectedTag))
                throw new ProtocolException("E_SIG_INVALID", "AES-256-GCM tag verification failed");

            return CtrXor(Inc32(j0), ct);
        }

        private byte[] EncryptSingleBlock(byte[] block16)
        {
            byte[] output = new byte[16];
            _ecbEncryptor.TransformBlock(block16, 0, 16, output, 0);
            return output;
        }

        private byte[] CtrXor(byte[] initialCounter16, byte[] input)
        {
            byte[] output = new byte[input.Length];
            byte[] ctr = (byte[])initialCounter16.Clone();
            int offset = 0;
            while (offset < input.Length)
            {
                byte[] keystream = EncryptSingleBlock(ctr);
                int take = Math.Min(16, input.Length - offset);
                for (int i = 0; i < take; i++)
                    output[offset + i] = (byte)(input[offset + i] ^ keystream[i]);
                offset += take;
                ctr = Inc32(ctr);
            }
            return output;
        }

        private static byte[] Inc32(byte[] block16)
        {
            byte[] next = (byte[])block16.Clone();
            uint c = WireFrameCodec.ReadU32Be(next, 12) + 1U;
            WireFrameCodec.WriteU32Be(next, 12, c);
            return next;
        }

        private byte[] GHash(byte[] aad, byte[] ct)
        {
            byte[] y = new byte[16];
            ProcessGHashBlocks(ref y, aad);
            ProcessGHashBlocks(ref y, ct);

            byte[] lenBlock = new byte[16];
            WireFrameCodec.WriteU64Be(lenBlock, 0, (ulong)aad.Length * 8UL);
            WireFrameCodec.WriteU64Be(lenBlock, 8, (ulong)ct.Length * 8UL);
            for (int i = 0; i < 16; i++) y[i] ^= lenBlock[i];
            y = Gf128Multiply(y, _hSubkey);
            return y;
        }

        private void ProcessGHashBlocks(ref byte[] y, byte[] data)
        {
            int off = 0;
            while (off < data.Length)
            {
                int take = Math.Min(16, data.Length - off);
                for (int i = 0; i < take; i++) y[i] ^= data[off + i];
                y = Gf128Multiply(y, _hSubkey);
                off += take;
            }
        }

        private static byte[] Gf128Multiply(byte[] x, byte[] h)
        {
            byte[] z = new byte[16];
            byte[] v = (byte[])h.Clone();
            for (int i = 0; i < 128; i++)
            {
                int byteIdx = i >> 3;
                int bitMask = 0x80 >> (i & 7);
                if ((x[byteIdx] & bitMask) != 0)
                {
                    for (int b = 0; b < 16; b++) z[b] ^= v[b];
                }
                bool lsb = (v[15] & 1) != 0;
                for (int b = 15; b > 0; b--)
                {
                    v[b] = (byte)((v[b] >> 1) | ((v[b - 1] & 1) << 7));
                }
                v[0] >>= 1;
                if (lsb) v[0] ^= 0xE1;
            }
            return z;
        }

        public void Dispose()
        {
            Array.Clear(_hSubkey, 0, _hSubkey.Length);
            _ecbEncryptor.Dispose();
            _aes.Dispose();
        }
    }

    public sealed class HostSessionCipher : IDisposable
    {
        public const int MaxWirePacketBytes = 524288;
        private const byte ProtoVersion = 0x01;
        private const byte DirH2V = 0x01;
        private const byte DirV2H = 0x02;

        private readonly object _sync = new object();
        private ManagedAes256Gcm _txGcm;
        private ManagedAes256Gcm _rxGcm;
        private readonly byte[] _txIvPrefix;
        private readonly byte[] _rxIvPrefix;
        private uint _txEpoch = 1;
        private ulong _txSeq = 0;
        private uint _rxCurrentEpoch = 1;
        private bool _hasRxSeq = false;
        private ulong _rxMaxSeq = 0;
        private ulong _rxWindow = 0; // bit i set => packet (max - i) already accepted
        public long LatePacketsAccepted;
        public long ReplaysDropped;
        private bool _disposed = false;

        public HostSessionCipher(byte[] sharedSecretZ, byte[] nonceH, byte[] nonceV, string sessionId)
        {
            byte[] salt = new byte[32];
            Buffer.BlockCopy(nonceH, 0, salt, 0, 16);
            Buffer.BlockCopy(nonceV, 0, salt, 16, 16);

            byte[] okmH2V = HostCryptoPrimitives.HkdfSha256(sharedSecretZ, salt, "alkobri-v1-h2v:" + sessionId, 36);
            byte[] okmV2H = HostCryptoPrimitives.HkdfSha256(sharedSecretZ, salt, "alkobri-v1-v2h:" + sessionId, 36);

            byte[] keyH2V = new byte[32];
            _txIvPrefix = new byte[4];
            Buffer.BlockCopy(okmH2V, 0, keyH2V, 0, 32);
            Buffer.BlockCopy(okmH2V, 32, _txIvPrefix, 0, 4);

            byte[] keyV2H = new byte[32];
            _rxIvPrefix = new byte[4];
            Buffer.BlockCopy(okmV2H, 0, keyV2H, 0, 32);
            Buffer.BlockCopy(okmV2H, 32, _rxIvPrefix, 0, 4);

            _txGcm = new ManagedAes256Gcm(keyH2V);
            _rxGcm = new ManagedAes256Gcm(keyV2H);

            Array.Clear(keyH2V, 0, 32);
            Array.Clear(keyV2H, 0, 32);
            Array.Clear(okmH2V, 0, 36);
            Array.Clear(okmV2H, 0, 36);
        }

        public byte[] Seal(byte[] plaintext)
        {
            lock (_sync)
            {
                EnsureAlive();
                if (14 + plaintext.Length + 16 > MaxWirePacketBytes)
                    throw new ProtocolException("E_PAYLOAD_TOO_LARGE", "Outgoing packet exceeds 512 KiB");
                if (_txSeq >= ((1UL << 48) - 1UL))
                    throw new ProtocolException("E_HOST_STOPPED", "Sequence limit reached");

                ulong seq = _txSeq++;
                byte[] aad = new byte[14];
                aad[0] = ProtoVersion;
                aad[1] = DirH2V;
                WireFrameCodec.WriteU32Be(aad, 2, _txEpoch);
                WireFrameCodec.WriteU64Be(aad, 6, seq);

                byte[] iv = new byte[12];
                Buffer.BlockCopy(_txIvPrefix, 0, iv, 0, 4);
                WireFrameCodec.WriteU64Be(iv, 4, seq);

                byte[] ctAndTag = _txGcm.EncryptWithTag(iv, aad, plaintext);
                byte[] wire = new byte[14 + ctAndTag.Length];
                Buffer.BlockCopy(aad, 0, wire, 0, 14);
                Buffer.BlockCopy(ctAndTag, 0, wire, 14, ctAndTag.Length);
                return wire;
            }
        }

        public byte[] Open(byte[] wire)
        {
            lock (_sync)
            {
                EnsureAlive();
                if (wire == null || wire.Length < 30 || wire.Length > MaxWirePacketBytes)
                    throw new ProtocolException("E_SIG_INVALID", "Invalid wire frame size");

                if (wire[0] != ProtoVersion)
                    throw new ProtocolException("E_PROTO_VERSION", "Unsupported wire version");
                if (wire[1] != DirV2H)
                    throw new ProtocolException("E_SIG_INVALID", "Unexpected direction");

                uint pktEpoch = WireFrameCodec.ReadU32Be(wire, 2);
                ulong pktSeq = WireFrameCodec.ReadU64Be(wire, 6);

                if (pktEpoch < _rxCurrentEpoch)
                    throw new ProtocolException("E_STALE_EPOCH", "Packet from retired epoch");
                if (_hasRxSeq && pktSeq <= _rxMaxSeq)
                {
                    // Sliding 64-packet window: a late packet is fine once; a duplicate or very old one is dropped.
                    ulong behind = _rxMaxSeq - pktSeq;
                    if (behind >= 64UL)
                    {
                        ReplaysDropped++;
                        throw new ProtocolException("E_REPLAY_DETECTED", "Packet too old for replay window");
                    }
                    if ((_rxWindow & (1UL << (int)behind)) != 0UL)
                    {
                        ReplaysDropped++;
                        throw new ProtocolException("E_REPLAY_DETECTED", "Duplicate packet seq");
                    }
                }

                byte[] aad = new byte[14];
                Buffer.BlockCopy(wire, 0, aad, 0, 14);
                byte[] iv = new byte[12];
                Buffer.BlockCopy(_rxIvPrefix, 0, iv, 0, 4);
                WireFrameCodec.WriteU64Be(iv, 4, pktSeq);

                byte[] plain = _rxGcm.DecryptAndVerify(iv, aad, wire, 14, wire.Length - 14);
                _rxCurrentEpoch = pktEpoch;
                if (!_hasRxSeq)
                {
                    _rxMaxSeq = pktSeq;
                    _rxWindow = 1UL;
                    _hasRxSeq = true;
                }
                else if (pktSeq > _rxMaxSeq)
                {
                    ulong shift = pktSeq - _rxMaxSeq;
                    _rxWindow = shift >= 64UL ? 1UL : ((_rxWindow << (int)shift) | 1UL);
                    _rxMaxSeq = pktSeq;
                }
                else
                {
                    _rxWindow |= 1UL << (int)(_rxMaxSeq - pktSeq);
                    LatePacketsAccepted++;
                }
                return plain;
            }
        }

        private void EnsureAlive()
        {
            if (_disposed) throw new ProtocolException("E_HOST_STOPPED", "Session cipher disposed");
        }

        public void Dispose()
        {
            lock (_sync)
            {
                if (_disposed) return;
                _disposed = true;
                Array.Clear(_txIvPrefix, 0, _txIvPrefix.Length);
                Array.Clear(_rxIvPrefix, 0, _rxIvPrefix.Length);
                if (_txGcm != null) { _txGcm.Dispose(); _txGcm = null; }
                if (_rxGcm != null) { _rxGcm.Dispose(); _rxGcm = null; }
            }
        }
    }
}
