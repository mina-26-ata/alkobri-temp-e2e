using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;

namespace AlKobri.Host
{
    /// <summary>
    /// Per-session ordered I/O. One writer thread seals and sends, so packet numbers are assigned in
    /// the same order the packets go on the wire (no more late/out-of-order packets). Two lanes: the
    /// control lane (acks, pongs, screen meta, cursor) always goes first; the bulk lane (screen tiles,
    /// file data) has a byte cap so a slow uplink can never push acks or heartbeats behind a backlog.
    /// Commands are handled on a separate worker thread so the receive loop keeps answering pings.
    /// </summary>
    public sealed class SessionIo : IDisposable
    {
        public const long MaxBulkBytes = 2L * 1024L * 1024L;
        public const long CongestedBytes = 768L * 1024L;
        private const int MaxCursorBacklog = 8;
        private const int MaxPendingCommands = 256;

        private readonly ITransportChannel _transport;
        private readonly HostSessionCipher _cipher;
        private readonly Action<byte[]> _commandHandler;
        private readonly object _lock = new object();
        private readonly Queue<byte[]> _control = new Queue<byte[]>();
        private readonly Queue<byte[]> _bulk = new Queue<byte[]>();
        private readonly AutoResetEvent _signal = new AutoResetEvent(false);
        private readonly BlockingCollection<byte[]> _commands = new BlockingCollection<byte[]>(MaxPendingCommands);
        private readonly Thread _writer;
        private readonly Thread _worker;
        private long _bulkBytes;
        private volatile bool _stop;
        private long _sendStartTick;

        public long DroppedBulk;
        public long DroppedCommands;
        public long SendErrors;
        public long SentPackets;

        public SessionIo(ITransportChannel transport, HostSessionCipher cipher, Action<byte[]> commandHandler)
        {
            _transport = transport;
            _cipher = cipher;
            _commandHandler = commandHandler;
            _writer = new Thread(WriterLoop);
            _writer.IsBackground = true;
            _writer.Name = "alkobri-writer";
            _writer.Start();
            _worker = new Thread(CommandLoop);
            _worker.IsBackground = true;
            _worker.Name = "alkobri-commands";
            _worker.Start();
        }

        public long BulkBytes { get { lock (_lock) { return _bulkBytes; } } }
        public bool Congested { get { lock (_lock) { return _bulkBytes > CongestedBytes; } } }

        /// <summary>Milliseconds the writer has been inside one send call, 0 when idle.</summary>
        public long SendStalledMs
        {
            get
            {
                long start = Interlocked.Read(ref _sendStartTick);
                if (start == 0) return 0;
                return (long)(unchecked((uint)Environment.TickCount - (uint)start));
            }
        }

        public void EnqueueControl(byte[] plain)
        {
            if (_stop || plain == null) return;
            lock (_lock) { _control.Enqueue(plain); }
            _signal.Set();
        }

        /// <summary>Cursor updates are disposable: only the newest few are kept when the lane is busy.</summary>
        public void EnqueueCursor(byte[] plain)
        {
            if (_stop || plain == null) return;
            lock (_lock)
            {
                if (_control.Count > MaxCursorBacklog) return;
                _control.Enqueue(plain);
            }
            _signal.Set();
        }

        /// <summary>Returns false when the bulk backlog is full and the item was dropped (unless forced).</summary>
        public bool EnqueueBulk(byte[] plain, bool force)
        {
            if (_stop || plain == null) return true;
            lock (_lock)
            {
                if (!force && _bulkBytes + plain.Length > MaxBulkBytes)
                {
                    DroppedBulk++;
                    return false;
                }
                _bulk.Enqueue(plain);
                _bulkBytes += plain.Length;
            }
            _signal.Set();
            return true;
        }

        public void EnqueueCommand(byte[] plain)
        {
            if (_stop || plain == null) return;
            bool ok = false;
            try { ok = _commands.TryAdd(plain); }
            catch { ok = false; }
            if (!ok) Interlocked.Increment(ref DroppedCommands);
        }

        private void WriterLoop()
        {
            while (!_stop)
            {
                byte[] item = null;
                lock (_lock)
                {
                    if (_control.Count > 0)
                    {
                        item = _control.Dequeue();
                    }
                    else if (_bulk.Count > 0)
                    {
                        item = _bulk.Dequeue();
                        _bulkBytes -= item.Length;
                    }
                }
                if (item == null)
                {
                    _signal.WaitOne(200);
                    continue;
                }
                try
                {
                    byte[] wire = _cipher.Seal(item);
                    int t = Environment.TickCount;
                    Interlocked.Exchange(ref _sendStartTick, t == 0 ? 1L : (long)(uint)t);
                    _transport.SendBinaryAsync(wire).GetAwaiter().GetResult();
                    Interlocked.Increment(ref SentPackets);
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref SendErrors);
                    if (_stop) return;
                    Thread.Sleep(20);
                }
                finally
                {
                    Interlocked.Exchange(ref _sendStartTick, 0L);
                }
            }
        }

        private void CommandLoop()
        {
            while (!_stop)
            {
                byte[] plain = null;
                try
                {
                    if (!_commands.TryTake(out plain, 250)) continue;
                }
                catch (Exception)
                {
                    return;
                }
                try { _commandHandler(plain); }
                catch (Exception) { Interlocked.Increment(ref SendErrors); }
            }
        }

        public void Dispose()
        {
            _stop = true;
            _signal.Set();
            try { _commands.CompleteAdding(); } catch { }
        }
    }
}
