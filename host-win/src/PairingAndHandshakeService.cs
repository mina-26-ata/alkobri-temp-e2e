using System;
using System.Collections.Generic;
using System.Web.Script.Serialization;

namespace AlKobri.Host
{
    public sealed class PendingChallengeInfo
    {
        public string ChallengeId;
        public byte[] NonceH;
        public byte[] ViewerSpki;
        public string ViewerPeerId;
        public string ViewerSocketId;
        public string Mode;
        public long ExpiresAtMs;
        public bool Used;
    }

    public sealed class ActiveSessionContext
    {
        public string SessionId;
        public string ViewerPeerId;
        public string ViewerLabel;
        public string ViewerSocketId;
        public HostSessionCipher Cipher;
    }

    /// <summary>
    /// Handles ALKOBRI-PROTO v1 JSON signaling, pairing token verification,
    /// challenge-response anti-replay, and session key derivation.
    /// </summary>
    public sealed class PairingAndHandshakeService
    {
        private readonly PersistedHostState _state;
        private readonly DpapiHostStore _store;
        private readonly byte[] _hostPrivBlob;
        private readonly byte[] _hostPubSpki;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();
        private readonly Dictionary<string, PendingChallengeInfo> _challenges = new Dictionary<string, PendingChallengeInfo>();

        private byte[] _activePairSecret;
        private long _pairExpiresAtMs;
        private int _pairFailures;

        public Func<bool, string, string, string, bool> PromptLocalUserApproval;
        public Action<string> SendSignalingJson;
        public Action<ActiveSessionContext> SessionEstablished;
        public Action<string> SessionTerminated;
        public Action<string> LogMessage;

        public PairingAndHandshakeService(DpapiHostStore store, PersistedHostState state)
        {
            _store = store;
            _state = state;
            _hostPrivBlob = Convert.FromBase64String(state.IdentityCngPrivateBlobB64);
            _hostPubSpki = HostCryptoPrimitives.ExportPublicSpkiFromCngBlob(_hostPrivBlob);
        }

        // v4.2.0: pairing does not need a one-time code. It is open whenever the user has receiving on, and the
        // local approval window on the PC is still the gate for every new assistant. If the user does generate a
        // code, it narrows pairing to whoever holds it for the next 5 minutes (optional extra confirmation).
        public bool PairingOpen { get; set; }

        public bool IsPairingOpen
        {
            get { return PairingOpen || HasLivePairCode; }
        }

        private bool HasLivePairCode
        {
            get { return _activePairSecret != null && NowMs() <= _pairExpiresAtMs; }
        }

        public string BuildHostRegisterJson()
        {
            ulong now = (ulong)NowMs();
            bool open = IsPairingOpen;
            byte[] tr = TranscriptBuilder.HostRegister(_state.RoomId, _hostPubSpki, open, now);
            byte[] sig = HostCryptoPrimitives.SignTranscript(_hostPrivBlob, tr);

            Dictionary<string, object> msg = new Dictionary<string, object>();
            msg["type"] = "host_register";
            msg["v"] = 1;
            msg["room_id"] = _state.RoomId;
            msg["host_pub_spki"] = Base64Url.Encode(_hostPubSpki);
            msg["pairing_open"] = open;
            msg["ts_ms"] = now;
            msg["sig"] = Base64Url.Encode(sig);
            return _json.Serialize(msg);
        }

        public string CreatePairingSecretBase64Url()
        {
            _activePairSecret = HostCryptoPrimitives.RandomBytes(20);
            _pairExpiresAtMs = NowMs() + 300000L;
            _pairFailures = 0;
            EmitJson(BuildHostRegisterJson());
            return Base64Url.Encode(_activePairSecret);
        }

        public void HandleSignalingText(string rawJson)
        {
            Dictionary<string, object> msg = _json.Deserialize<Dictionary<string, object>>(rawJson);
            if (msg == null) return;
            string type = GetStr(msg, "type");

            if (type == "host_registered")
            {
                Log("تم تسجيل الغرفة لدى الوسيط بنجاح.");
            }
            else if (type == "viewer_disconnected")
            {
                string sockId = GetStr(msg, "viewer_socket_id");
                Action<string> term = SessionTerminated;
                if (term != null) term(sockId);
            }
            else if (type == "viewer_hello")
            {
                HandleViewerHello(msg);
            }
            else if (type == "pair_request")
            {
                HandlePairRequest(msg);
            }
            else if (type == "session_request")
            {
                HandleSessionRequest(msg);
            }
            else if (type == "session_end")
            {
                Action<string> term = SessionTerminated;
                if (term != null) term(string.Empty);
            }
        }

        private void HandleViewerHello(Dictionary<string, object> msg)
        {
            string viewerSockId = GetStr(msg, "from_viewer_socket_id");
            string mode = GetStr(msg, "mode");
            byte[] viewerSpki;
            try
            {
                viewerSpki = Base64Url.Decode(GetStr(msg, "viewer_pub_spki"));
                HostCryptoPrimitives.ValidateP256Spki(viewerSpki);
            }
            catch
            {
                SendError(viewerSockId, "E_SIG_INVALID", "Invalid viewer public key");
                return;
            }

            string peerId = HostCryptoPrimitives.ComputePeerId(viewerSpki);
            if (mode == "session" && FindPairedPeer(peerId) == null)
            {
                SendError(viewerSockId, "E_UNPAIRED_PEER", "Assistant is not paired");
                return;
            }
            if (mode == "pair")
            {
                if (!IsPairingOpen)
                {
                    SendError(viewerSockId, "E_PAIRING_CLOSED", "Pairing is closed");
                    return;
                }
                // An expired optional code simply stops being a requirement; it never blocks a fresh pairing.
                if (_activePairSecret != null && NowMs() > _pairExpiresAtMs) _activePairSecret = null;
            }

            PruneExpiredChallenges();
            string challengeId = Base64Url.Encode(HostCryptoPrimitives.RandomBytes(16));
            byte[] nonceH = HostCryptoPrimitives.RandomBytes(16);
            long exp = NowMs() + 30000L;

            _challenges[challengeId] = new PendingChallengeInfo
            {
                ChallengeId = challengeId,
                NonceH = nonceH,
                ViewerSpki = viewerSpki,
                ViewerPeerId = peerId,
                ViewerSocketId = viewerSockId,
                Mode = mode,
                ExpiresAtMs = exp,
                Used = false
            };

            byte[] tr = TranscriptBuilder.HostChallenge(_state.RoomId, challengeId, nonceH, _hostPubSpki, viewerSpki, (ulong)exp);
            byte[] sig = HostCryptoPrimitives.SignTranscript(_hostPrivBlob, tr);

            Dictionary<string, object> reply = new Dictionary<string, object>();
            reply["type"] = "host_challenge";
            reply["v"] = 1;
            reply["to_viewer_socket_id"] = viewerSockId;
            reply["challenge_id"] = challengeId;
            reply["nonce_h"] = Base64Url.Encode(nonceH);
            reply["host_pub_spki"] = Base64Url.Encode(_hostPubSpki);
            reply["expires_at_ms"] = exp;
            reply["sig"] = Base64Url.Encode(sig);
            EmitJson(_json.Serialize(reply));
        }

        private void HandlePairRequest(Dictionary<string, object> msg)
        {
            string viewerSockId = GetStr(msg, "from_viewer_socket_id");
            PendingChallengeInfo ch = ConsumeChallenge(GetStr(msg, "challenge_id"), "pair", viewerSockId);
            if (ch == null) return;

            // v4.2.0: the one-time code is optional extra confirmation, never a requirement.
            bool codeRequired = _activePairSecret != null && NowMs() <= _pairExpiresAtMs;
            if (_activePairSecret != null && !codeRequired) _activePairSecret = null;

            byte[] nonceV = Base64Url.Decode(GetStr(msg, "nonce_v"));
            byte[] hmac = Base64Url.Decode(GetStr(msg, "pair_token_hmac"));
            byte[] sig = Base64Url.Decode(GetStr(msg, "sig"));
            string label = GetStr(msg, "viewer_label");
            if (string.IsNullOrEmpty(label)) label = "مساعد آلي";

            byte[] tr = TranscriptBuilder.PairRequest(_state.RoomId, ch.ChallengeId, ch.NonceH, nonceV, _hostPubSpki, ch.ViewerSpki, label, hmac);
            if (!HostCryptoPrimitives.VerifyTranscript(ch.ViewerSpki, tr, sig))
            {
                SendError(viewerSockId, "E_SIG_INVALID", "Invalid pair_request signature");
                return;
            }

            if (codeRequired)
            {
                byte[] expectedHmac = HostCryptoPrimitives.ComputePairTokenHmac(_activePairSecret, ch.ChallengeId, _hostPubSpki, ch.ViewerSpki);
                if (!HostCryptoPrimitives.FixedTimeEquals(hmac, expectedHmac))
                {
                    _pairFailures++;
                    if (_pairFailures >= 3)
                    {
                        _activePairSecret = null;
                        EmitJson(BuildHostRegisterJson());
                        SendError(viewerSockId, "E_PAIR_LOCKED", "Pairing locked after 3 failed attempts");
                    }
                    else
                    {
                        SendError(viewerSockId, "E_SIG_INVALID", "Invalid pairing secret");
                    }
                    return;
                }
            }
            else
            {
                Log("طلب اقتران من غير رمز (الرمز اختياري)؛ في انتظار موافقتك على الجهاز.");
            }

            string sas = HostCryptoPrimitives.ComputeSas6Digits(_state.RoomId, ch.NonceH, nonceV, _hostPubSpki, ch.ViewerSpki);
            PairedAssistantEntry existing = FindPairedPeer(ch.ViewerPeerId);
            bool approvedPair;
            if (existing != null)
            {
                // v4.0.1: valid one-time code + same already-approved assistant = silent resume
                approvedPair = true;
                Log("استئناف اقتران تلقائي بنفس الرمز لمساعد مقترن مسبقًا: " + label);
            }
            else
            {
                approvedPair = PromptLocalUserApproval != null && PromptLocalUserApproval(true, label, ch.ViewerPeerId, sas);
            }
            if (!approvedPair)
            {
                SendError(viewerSockId, "E_USER_REJECTED", "User rejected pairing");
                return;
            }
            if (existing == null)
            {
                _state.PairedAssistants.Add(new PairedAssistantEntry
                {
                    PeerId = ch.ViewerPeerId,
                    Label = label,
                    PubSpkiB64 = Base64Url.Encode(ch.ViewerSpki),
                    PairedAtIso = DateTime.UtcNow.ToString("o")
                });
            }
            _store.Save(_state);
            _activePairSecret = null;
            EmitJson(BuildHostRegisterJson());

            byte[] confTr = TranscriptBuilder.PairConfirm(_state.RoomId, ch.ChallengeId, _hostPubSpki, ch.ViewerSpki, sas);
            byte[] confSig = HostCryptoPrimitives.SignTranscript(_hostPrivBlob, confTr);

            Dictionary<string, object> reply = new Dictionary<string, object>();
            reply["type"] = "pair_confirm";
            reply["v"] = 1;
            reply["to_viewer_socket_id"] = viewerSockId;
            reply["challenge_id"] = ch.ChallengeId;
            reply["sas_6digits"] = sas;
            reply["sig"] = Base64Url.Encode(confSig);
            EmitJson(_json.Serialize(reply));
            Log("تم حفظ اقتران المساعد: " + label);
        }

        private void HandleSessionRequest(Dictionary<string, object> msg)
        {
            string viewerSockId = GetStr(msg, "from_viewer_socket_id");
            PendingChallengeInfo ch = ConsumeChallenge(GetStr(msg, "challenge_id"), "session", viewerSockId);
            if (ch == null) return;

            PairedAssistantEntry paired = FindPairedPeer(ch.ViewerPeerId);
            if (paired == null)
            {
                SendError(viewerSockId, "E_UNPAIRED_PEER", "Assistant not paired");
                return;
            }

            byte[] nonceV = Base64Url.Decode(GetStr(msg, "nonce_v"));
            byte[] viewerEphemSpki = Base64Url.Decode(GetStr(msg, "viewer_ephem_ecdh_spki"));
            byte[] sig = Base64Url.Decode(GetStr(msg, "sig"));

            byte[] tr = TranscriptBuilder.SessionRequest(_state.RoomId, ch.ChallengeId, ch.NonceH, nonceV, _hostPubSpki, ch.ViewerSpki, viewerEphemSpki);
            if (!HostCryptoPrimitives.VerifyTranscript(ch.ViewerSpki, tr, sig))
            {
                SendError(viewerSockId, "E_SIG_INVALID", "Invalid session_request signature");
                return;
            }

            bool approved = true; // v4.0.1: already-paired assistants rejoin without a new local approval
            Log("استئناف تلقائي للجلسة مع مساعد مقترن مسبقًا: " + paired.Label);
            if (!approved)
            {
                SendError(viewerSockId, "E_USER_REJECTED", "User rejected session");
                return;
            }

            byte[] hostEphemPriv, hostEphemSpki;
            P256EcdhMath.GenerateEphemeralKeyPair(out hostEphemPriv, out hostEphemSpki);
            byte[] sharedZ = P256EcdhMath.DeriveSharedSecretBigEndian(hostEphemPriv, viewerEphemSpki);
            Array.Clear(hostEphemPriv, 0, hostEphemPriv.Length);

            string sessionId = Base64Url.Encode(HostCryptoPrimitives.RandomBytes(16));
            HostSessionCipher cipher = new HostSessionCipher(sharedZ, ch.NonceH, nonceV, sessionId);
            Array.Clear(sharedZ, 0, sharedZ.Length);

            byte[] appTr = TranscriptBuilder.SessionApproved(
                _state.RoomId, sessionId, ch.ChallengeId, ch.NonceH, nonceV,
                _hostPubSpki, ch.ViewerSpki, viewerEphemSpki, hostEphemSpki, string.Empty);
            byte[] appSig = HostCryptoPrimitives.SignTranscript(_hostPrivBlob, appTr);

            Dictionary<string, object> reply = new Dictionary<string, object>();
            reply["type"] = "session_approved";
            reply["v"] = 1;
            reply["to_viewer_socket_id"] = viewerSockId;
            reply["session_id"] = sessionId;
            reply["challenge_id"] = ch.ChallengeId;
            reply["host_ephem_ecdh_spki"] = Base64Url.Encode(hostEphemSpki);
            reply["dtls_fp_sha256"] = string.Empty;
            reply["sig"] = Base64Url.Encode(appSig);
            EmitJson(_json.Serialize(reply));

            Action<ActiveSessionContext> est = SessionEstablished;
            if (est != null)
            {
                est(new ActiveSessionContext
                {
                    SessionId = sessionId,
                    ViewerPeerId = paired.PeerId,
                    ViewerLabel = paired.Label,
                    ViewerSocketId = viewerSockId,
                    Cipher = cipher
                });
            }
        }

        public string BuildSessionEndJson(string viewerSocketId, string sessionId, string reason)
        {
            ulong now = (ulong)NowMs();
            byte[] tr = TranscriptBuilder.SessionEnd(sessionId, reason, now);
            byte[] sig = HostCryptoPrimitives.SignTranscript(_hostPrivBlob, tr);

            Dictionary<string, object> msg = new Dictionary<string, object>();
            msg["type"] = "session_end";
            msg["v"] = 1;
            msg["to_viewer_socket_id"] = viewerSocketId;
            msg["session_id"] = sessionId;
            msg["reason_code"] = reason;
            msg["ts_ms"] = now;
            msg["sig"] = Base64Url.Encode(sig);
            return _json.Serialize(msg);
        }

        private void PruneExpiredChallenges()
        {
            long now = NowMs();
            List<string> dead = new List<string>();
            foreach (KeyValuePair<string, PendingChallengeInfo> kv in _challenges)
            {
                if (kv.Value.Used || now > kv.Value.ExpiresAtMs + 60000L) dead.Add(kv.Key);
            }
            for (int i = 0; i < dead.Count; i++) _challenges.Remove(dead[i]);
        }

        private PendingChallengeInfo ConsumeChallenge(string id, string mode, string sockId)
        {
            PendingChallengeInfo ch;
            if (!_challenges.TryGetValue(id, out ch))
            {
                SendError(sockId, "E_CHALLENGE_EXPIRED", "Unknown challenge");
                return null;
            }
            if (ch.Used)
            {
                SendError(sockId, "E_REPLAY_DETECTED", "Replayed challenge");
                return null;
            }
            ch.Used = true;
            if (NowMs() > ch.ExpiresAtMs || ch.Mode != mode)
            {
                SendError(sockId, "E_CHALLENGE_EXPIRED", "Expired challenge");
                return null;
            }
            return ch;
        }

        private PairedAssistantEntry FindPairedPeer(string peerId)
        {
            for (int i = 0; i < _state.PairedAssistants.Count; i++)
            {
                if (_state.PairedAssistants[i].PeerId == peerId)
                    return _state.PairedAssistants[i];
            }
            return null;
        }

        private void SendError(string toSockId, string code, string message)
        {
            Dictionary<string, object> err = new Dictionary<string, object>();
            err["type"] = "error";
            err["v"] = 1;
            err["to_viewer_socket_id"] = toSockId;
            err["code"] = code;
            err["message"] = message;
            EmitJson(_json.Serialize(err));
        }

        private void EmitJson(string text)
        {
            Action<string> h = SendSignalingJson;
            if (h != null) h(text);
        }

        private void Log(string text)
        {
            Action<string> h = LogMessage;
            if (h != null) h(text);
        }

        private static long NowMs()
        {
            return DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        }

        private static string GetStr(Dictionary<string, object> d, string k)
        {
            object v;
            return d.TryGetValue(k, out v) && v != null ? Convert.ToString(v) : string.Empty;
        }
    }
}
