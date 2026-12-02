using System;
using System.IO;
using System.Net.WebSockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AlKobri.Host
{
    public interface ITransportChannel : IDisposable
    {
        event Action<string> JsonMessageReceived;
        event Action<byte[]> BinaryFrameReceived;
        event Action Disconnected;

        // Optional relay credential, sent as a WebSocket subprotocol (never in the URL). Not logged.
        string RelayToken { get; set; }
        Task ConnectAsync(Uri uri, CancellationToken ct);
        Task SendJsonAsync(string jsonText);
        Task SendBinaryAsync(byte[] payload);
        Task CloseCleanAsync();
        bool IsOpen { get; }
        void Abort();
    }

    /// <summary>
    /// Standard TLS 1.2+ outbound WebSocket client wrapper (`System.Net.WebSockets.ClientWebSocket`).
    /// </summary>
    public sealed class WsTransportChannel : ITransportChannel
    {
        private ClientWebSocket _ws;
        private CancellationTokenSource _loopCts;
        private readonly SemaphoreSlim _sendLock = new SemaphoreSlim(1, 1);

        public event Action<string> JsonMessageReceived;
        public event Action<byte[]> BinaryFrameReceived;
        public event Action Disconnected;

        public string RelayToken { get; set; }

        public bool IsOpen
        {
            get
            {
                ClientWebSocket s = _ws;
                return s != null && s.State == WebSocketState.Open;
            }
        }

        public void Abort()
        {
            ClientWebSocket s = _ws;
            if (s != null)
            {
                try { s.Abort(); } catch { }
            }
        }

        public async Task ConnectAsync(Uri uri, CancellationToken ct)
        {
            await CloseCleanAsync().ConfigureAwait(false);
            System.Net.ServicePointManager.SecurityProtocol |= System.Net.SecurityProtocolType.Tls12;

            _ws = new ClientWebSocket();
            _ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
            if (!string.IsNullOrEmpty(RelayToken))
            {
                _ws.Options.AddSubProtocol("alkobri.v1");
                _ws.Options.AddSubProtocol("tok." + RelayToken);
            }
            await _ws.ConnectAsync(uri, ct).ConfigureAwait(false);

            _loopCts = new CancellationTokenSource();
            ClientWebSocket loopSock = _ws;
            CancellationToken loopToken = _loopCts.Token;
            Task unused = Task.Run(() => ReadLoopAsync(loopSock, loopToken));
        }

        public async Task SendJsonAsync(string jsonText)
        {
            byte[] data = Encoding.UTF8.GetBytes(jsonText);
            await SendRawAsync(data, WebSocketMessageType.Text).ConfigureAwait(false);
        }

        public async Task SendBinaryAsync(byte[] payload)
        {
            await SendRawAsync(payload, WebSocketMessageType.Binary).ConfigureAwait(false);
        }

        private async Task SendRawAsync(byte[] data, WebSocketMessageType msgType)
        {
            ClientWebSocket sock = _ws;
            if (sock == null || sock.State != WebSocketState.Open) return;

            await _sendLock.WaitAsync().ConfigureAwait(false);
            try
            {
                if (sock.State == WebSocketState.Open)
                {
                    ArraySegment<byte> seg = new ArraySegment<byte>(data);
                    await sock.SendAsync(seg, msgType, true, CancellationToken.None).ConfigureAwait(false);
                }
            }
            finally
            {
                _sendLock.Release();
            }
        }

        private async Task ReadLoopAsync(ClientWebSocket sock, CancellationToken ct)
        {
            byte[] buf = new byte[65536];
            try
            {
                while (!ct.IsCancellationRequested && sock.State == WebSocketState.Open)
                {
                    using (MemoryStream ms = new MemoryStream())
                    {
                        WebSocketReceiveResult res;
                        do
                        {
                            res = await sock.ReceiveAsync(new ArraySegment<byte>(buf), ct).ConfigureAwait(false);
                            if (res.MessageType == WebSocketMessageType.Close)
                            {
                                if (object.ReferenceEquals(sock, _ws)) RaiseDisconnected();
                                return;
                            }
                            if (res.Count > 0)
                            {
                                ms.Write(buf, 0, res.Count);
                                if (ms.Length > HostSessionCipher.MaxWirePacketBytes + 65536)
                                    throw new InvalidDataException("Frame exceeds max allowed bytes");
                            }
                        } while (!res.EndOfMessage);

                        byte[] full = ms.ToArray();
                        if (res.MessageType == WebSocketMessageType.Text)
                        {
                            Action<string> h = JsonMessageReceived;
                            if (h != null) h(Encoding.UTF8.GetString(full));
                        }
                        else if (res.MessageType == WebSocketMessageType.Binary)
                        {
                            Action<byte[]> hb = BinaryFrameReceived;
                            if (hb != null) hb(full);
                        }
                    }
                }
            }
            catch
            {
                // Socket closed or network dropped
            }
            // A superseded socket (closed on purpose during a reconnect) must not report a disconnect.
            if (!object.ReferenceEquals(sock, _ws)) return;
            RaiseDisconnected();
        }

        private void RaiseDisconnected()
        {
            Action h = Disconnected;
            if (h != null) h();
        }

        public async Task CloseCleanAsync()
        {
            ClientWebSocket sock = _ws;
            _ws = null;
            if (_loopCts != null)
            {
                _loopCts.Cancel();
                _loopCts.Dispose();
                _loopCts = null;
            }
            if (sock != null)
            {
                try
                {
                    if (sock.State == WebSocketState.Open)
                    {
                        await sock.CloseAsync(WebSocketCloseStatus.NormalClosure, "Closed", CancellationToken.None).ConfigureAwait(false);
                    }
                }
                catch { }
                sock.Dispose();
            }
        }

        public void Dispose()
        {
            CloseCleanAsync().GetAwaiter().GetResult();
            _sendLock.Dispose();
        }
    }
}
