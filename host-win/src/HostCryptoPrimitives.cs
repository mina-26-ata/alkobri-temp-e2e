using System;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace AlKobri.Host
{
    public sealed class ProtocolException : Exception
    {
        public string Code { get; private set; }

        public ProtocolException(string code, string message) : base(message)
        {
            Code = code;
        }
    }

    /// <summary>
    /// Standard W3C WebCrypto-compatible ECDSA P-256, ECDH P-256, HKDF-SHA256, and AES-256-GCM
    /// for Al-Kobri authenticated session channels (`ALKOBRI-E2EE v1`).
    /// </summary>
    public static class HostCryptoPrimitives
    {
        // RFC 5480 SubjectPublicKeyInfo 27-byte prefix for uncompressed P-256 public key (0x04 || X[32] || Y[32])
        private static readonly byte[] P256SpkiPrefix = new byte[]
        {
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04
        };

        public static byte[] RandomBytes(int length)
        {
            byte[] buf = new byte[length];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(buf);
            }
            return buf;
        }

        public static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= (a[i] ^ b[i]);
            return diff == 0;
        }

        public static byte[] CreateNewEcdsaP256PrivateBlob()
        {
            CngKeyCreationParameters p = new CngKeyCreationParameters
            {
                ExportPolicy = CngExportPolicies.AllowPlaintextExport
            };
            using (CngKey key = CngKey.Create(CngAlgorithm.ECDsaP256, null, p))
            {
                return key.Export(CngKeyBlobFormat.EccPrivateBlob);
            }
        }

        public static byte[] ExportPublicSpkiFromCngBlob(byte[] cngBlob)
        {
            if (cngBlob == null || cngBlob.Length < 72)
                throw new ArgumentException("Invalid P-256 CNG blob");
            byte[] spki = new byte[91];
            Buffer.BlockCopy(P256SpkiPrefix, 0, spki, 0, 27);
            Buffer.BlockCopy(cngBlob, 8, spki, 27, 64);
            return spki;
        }

        public static byte[] SpkiToEcdsaPublicBlob(byte[] spki)
        {
            ValidateP256Spki(spki);
            byte[] blob = new byte[72];
            // BCRYPT_ECDSA_PUBLIC_P256_MAGIC = 0x31534345 ("ECS1"), cbKey = 32
            blob[0] = 0x45; blob[1] = 0x43; blob[2] = 0x53; blob[3] = 0x31;
            blob[4] = 0x20; blob[5] = 0x00; blob[6] = 0x00; blob[7] = 0x00;
            Buffer.BlockCopy(spki, 27, blob, 8, 64);
            return blob;
        }

        public static void ValidateP256Spki(byte[] spki)
        {
            if (spki == null || spki.Length != 91)
                throw new ProtocolException("E_SIG_INVALID", "Invalid P-256 SPKI length");
            for (int i = 0; i < P256SpkiPrefix.Length; i++)
            {
                if (spki[i] != P256SpkiPrefix[i])
                    throw new ProtocolException("E_SIG_INVALID", "Invalid P-256 SPKI header");
            }
        }

        public static string ComputePeerId(byte[] spki)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(spki);
                StringBuilder sb = new StringBuilder(32);
                for (int i = 0; i < 16; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        public static byte[] SignTranscript(byte[] privateCngBlob, byte[] transcript)
        {
            using (CngKey key = CngKey.Import(privateCngBlob, CngKeyBlobFormat.EccPrivateBlob))
            using (ECDsaCng dsa = new ECDsaCng(key))
            {
                dsa.HashAlgorithm = CngAlgorithm.Sha256;
                return dsa.SignData(transcript);
            }
        }

        public static bool VerifyTranscript(byte[] publicSpki, byte[] transcript, byte[] sig64)
        {
            if (sig64 == null || sig64.Length != 64) return false;
            byte[] pubBlob = SpkiToEcdsaPublicBlob(publicSpki);
            using (CngKey key = CngKey.Import(pubBlob, CngKeyBlobFormat.EccPublicBlob))
            using (ECDsaCng dsa = new ECDsaCng(key))
            {
                dsa.HashAlgorithm = CngAlgorithm.Sha256;
                return dsa.VerifyData(transcript, sig64);
            }
        }

        public static byte[] ComputePairTokenHmac(byte[] pairSecret, string challengeId, byte[] hostSpki, byte[] viewerSpki)
        {
            byte[] input = TranscriptBuilder.BuildPairTokenHmacInput(challengeId, hostSpki, viewerSpki);
            using (HMACSHA256 hmac = new HMACSHA256(pairSecret))
            {
                return hmac.ComputeHash(input);
            }
        }

        public static string ComputeSas6Digits(string roomId, byte[] nonceH, byte[] nonceV, byte[] hostSpki, byte[] viewerSpki)
        {
            byte[] tr = TranscriptBuilder.SasV1(roomId, nonceH, nonceV, hostSpki, viewerSpki);
            using (SHA256 sha = SHA256.Create())
            {
                byte[] d = sha.ComputeHash(tr);
                uint val = WireFrameCodec.ReadU32Be(d, 0) % 1000000U;
                return val.ToString("D6");
            }
        }

        public static byte[] HkdfSha256(byte[] ikm, byte[] salt, string infoText, int outputLen)
        {
            byte[] prk;
            using (HMACSHA256 extract = new HMACSHA256(salt))
            {
                prk = extract.ComputeHash(ikm);
            }
            byte[] info = Encoding.UTF8.GetBytes(infoText);
            byte[] okm = new byte[outputLen];
            byte[] prev = new byte[0];
            int offset = 0;
            byte counter = 1;

            while (offset < outputLen)
            {
                using (HMACSHA256 expand = new HMACSHA256(prk))
                {
                    byte[] blockInput = new byte[prev.Length + info.Length + 1];
                    Buffer.BlockCopy(prev, 0, blockInput, 0, prev.Length);
                    Buffer.BlockCopy(info, 0, blockInput, prev.Length, info.Length);
                    blockInput[blockInput.Length - 1] = counter++;
                    prev = expand.ComputeHash(blockInput);
                    int take = Math.Min(prev.Length, outputLen - offset);
                    Buffer.BlockCopy(prev, 0, okm, offset, take);
                    offset += take;
                }
            }
            Array.Clear(prk, 0, prk.Length);
            return okm;
        }
    }
}
