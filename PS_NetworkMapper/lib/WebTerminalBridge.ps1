# The C# half of the in-browser terminal (lib\WebTerminal.ps1), as a here-string for Add-Type.
# PowerShell script blocks cannot run on the threads SSH.NET and the WebSocket pumps use (no runspace
# there), so everything that runs on those threads is C#: the WebSocket <-> PTY pump with its send
# queue and backpressure, the small JSON control-frame parser, the host-key policy, and the SSH.NET
# glue. The glue reaches SSH.NET by reflection only, so this compiles with no reference to it and the
# same source serves Windows PowerShell 5.1 (C# 5, .NET Framework) and pwsh 7 (.NET 8).
#
# C# 5 only (Windows PowerShell's csc.exe): no $"", ?., =>-bodied members, nameof or out var.
# ASCII only.

$script:MapperTerminalBridgeSource = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.WebSockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PsnmTerminal
{
    // Flat JSON objects only: {"type":"resize","cols":120,"rows":40}. Nested objects and arrays are
    // refused (null), which is all the control protocol needs and keeps the parser small.
    public static class FlatJson
    {
        public static Dictionary<string, object> Parse(string text)
        {
            if (text == null) return null;
            int i = 0;
            SkipWs(text, ref i);
            if (i >= text.Length || text[i] != '{') return null;
            i++;
            Dictionary<string, object> result = new Dictionary<string, object>(StringComparer.Ordinal);
            SkipWs(text, ref i);
            if (i < text.Length && text[i] == '}') { i++; SkipWs(text, ref i); return i == text.Length ? result : null; }
            while (true)
            {
                SkipWs(text, ref i);
                string key = ReadString(text, ref i);
                if (key == null) return null;
                SkipWs(text, ref i);
                if (i >= text.Length || text[i] != ':') return null;
                i++;
                SkipWs(text, ref i);
                object value;
                if (!ReadValue(text, ref i, out value)) return null;
                result[key] = value;
                SkipWs(text, ref i);
                if (i >= text.Length) return null;
                if (text[i] == ',') { i++; continue; }
                if (text[i] == '}') { i++; break; }
                return null;
            }
            SkipWs(text, ref i);
            return i == text.Length ? result : null;
        }

        static void SkipWs(string s, ref int i)
        {
            while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
        }

        static bool ReadValue(string s, ref int i, out object value)
        {
            value = null;
            if (i >= s.Length) return false;
            char c = s[i];
            if (c == '"') { string str = ReadString(s, ref i); value = str; return str != null; }
            if (Match(s, ref i, "true")) { value = true; return true; }
            if (Match(s, ref i, "false")) { value = false; return true; }
            if (Match(s, ref i, "null")) { value = null; return true; }
            int start = i;
            while (i < s.Length && "+-0123456789.eE".IndexOf(s[i]) >= 0) i++;
            if (i == start) return false;
            double d;
            if (!double.TryParse(s.Substring(start, i - start), NumberStyles.Float, CultureInfo.InvariantCulture, out d)) return false;
            value = d;
            return true;
        }

        static bool Match(string s, ref int i, string word)
        {
            if (string.CompareOrdinal(s, i, word, 0, word.Length) != 0) return false;
            i += word.Length;
            return true;
        }

        static string ReadString(string s, ref int i)
        {
            if (i >= s.Length || s[i] != '"') return null;
            i++;
            StringBuilder sb = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) return null;
                char e = s[i++];
                switch (e)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        if (i + 4 > s.Length) return null;
                        int code;
                        if (!int.TryParse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code)) return null;
                        sb.Append((char)code);
                        i += 4;
                        break;
                    default: return null;
                }
            }
            return null;
        }

        public static string Quote(string s)
        {
            if (s == null) return "null";
            StringBuilder sb = new StringBuilder(s.Length + 2);
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20 || c == '<' || c == '>' || c == '&' || c > 0x7e) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }

        public static string GetString(Dictionary<string, object> o, string key)
        {
            object v;
            if (o == null || !o.TryGetValue(key, out v)) return null;
            return v as string;
        }

        // Whole numbers only, in [min, max]; anything else is null.
        public static int? GetInt(Dictionary<string, object> o, string key, int min, int max)
        {
            object v;
            if (o == null || !o.TryGetValue(key, out v) || !(v is double)) return null;
            double d = (double)v;
            if (d != Math.Floor(d) || d < min || d > max) return null;
            return (int)d;
        }
    }

    // Trust on first use, per switch IP. The decision is made here, on SSH.NET's thread, from what the
    // known-hosts file held when the session started.
    public static class HostKeyPolicy
    {
        public static string Fingerprint(byte[] keyBlob)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return "SHA256:" + Convert.ToBase64String(sha.ComputeHash(keyBlob)).TrimEnd('=');
            }
        }

        public static string FingerprintOfBase64(string keyBase64)
        {
            if (string.IsNullOrEmpty(keyBase64)) return null;
            try { return Fingerprint(Convert.FromBase64String(keyBase64)); } catch (FormatException) { return null; }
        }

        // new      - nothing stored for this switch: trust, and the caller stores it
        // match    - the stored key: trust
        // replaced - a different key, but the user explicitly accepted exactly this fingerprint: trust,
        //            and the caller replaces the stored key
        // changed  - a different key (or algorithm) than the stored one: refuse
        public static string Decide(string knownAlgorithm, string knownKeyBase64, string algorithm, string keyBase64, string acceptFingerprint)
        {
            if (string.IsNullOrEmpty(knownKeyBase64)) return "new";
            if (string.Equals(knownAlgorithm, algorithm, StringComparison.Ordinal) && string.Equals(knownKeyBase64, keyBase64, StringComparison.Ordinal)) return "match";
            string presented = FingerprintOfBase64(keyBase64);
            if (!string.IsNullOrEmpty(acceptFingerprint) && presented != null && string.Equals(acceptFingerprint, presented, StringComparison.Ordinal)) return "replaced";
            return "changed";
        }
    }

    public static class Upgrade
    {
        // HttpListenerContext.AcceptWebSocketAsync, waited for. Throws PlatformNotSupportedException
        // where the runtime has no server WebSockets (http.sys before Windows 8).
        public static WebSocket Accept(HttpListenerContext context, int timeoutMs)
        {
            Task<HttpListenerWebSocketContext> task = context.AcceptWebSocketAsync(null, 16384, TimeSpan.FromSeconds(25));
            try
            {
                if (!task.Wait(timeoutMs)) throw new TimeoutException("The WebSocket upgrade did not complete in time.");
            }
            catch (AggregateException ex)
            {
                throw ex.GetBaseException();
            }
            return task.Result.WebSocket;
        }
    }

    // One terminal session's WebSocket side. A sender thread owns every SendAsync (WebSockets allow
    // one send at a time); the PTY reader thread queues output and blocks above HighWaterBytes, so a
    // browser that stops reading stops the SSH reads too and the switch's own flow control holds the
    // rest. Control frames go out in order, ahead of waiting output. Nothing here logs or keeps terminal content.
    public sealed class Bridge : IDisposable
    {
        sealed class Frame
        {
            public byte[] Data;
            public WebSocketMessageType Type;
        }

        readonly WebSocket _ws;
        readonly object _lock = new object();
        readonly LinkedList<Frame> _queue = new LinkedList<Frame>();
        readonly Queue<Frame> _control = new Queue<Frame>();
        readonly long _highWater;
        readonly Thread _sender;
        readonly byte[] _recvBuf = new byte[16384];
        readonly MemoryStream _message = new MemoryStream();
        long _queuedBytes;
        bool _senderExit;
        volatile bool _stopping;
        string _endReason;
        Task<WebSocketReceiveResult> _pendingReceive;
        bool _closeReceived;

        public long BytesFromClient;
        public long BytesToClient;
        public long PeakQueuedBytes;
        public int ResizeCount;
        public int LastCols;
        public int LastRows;
        public DateTime StartedUtc;
        public DateTime LastInputUtc;
        public int SendTimeoutMs = 30000;
        public int MaxInputMessageBytes = 1048576;
        public int MaxControlMessageBytes = 16384;
        public int MaxOutputChunkBytes = 65536;
        public volatile bool SenderFailed;

        public Bridge(WebSocket ws, long highWaterBytes)
        {
            _ws = ws;
            _highWater = highWaterBytes > 4096 ? highWaterBytes : 4096;
            StartedUtc = DateTime.UtcNow;
            LastInputUtc = StartedUtc;
            _sender = new Thread(SendLoop);
            _sender.IsBackground = true;
            _sender.Name = "psnm-terminal-send";
            _sender.Start();
        }

        public string EndReason { get { lock (_lock) { return _endReason; } } }
        public bool Stopping { get { return _stopping; } }
        public long QueuedBytes { get { lock (_lock) { return _queuedBytes; } } }
        public WebSocketState State { get { return _ws.State; } }

        // The first reason wins: a later "remote-closed" after "idle-timeout" does not overwrite it.
        public void RequestStop(string reason)
        {
            lock (_lock)
            {
                if (_endReason == null) _endReason = reason;
                _stopping = true;
                Monitor.PulseAll(_lock);
            }
        }

        public void SendControl(string json)
        {
            byte[] data = Encoding.UTF8.GetBytes(json);
            lock (_lock)
            {
                if (_senderExit) return;
                Frame f = new Frame();
                f.Data = data;
                f.Type = WebSocketMessageType.Text;
                _control.Enqueue(f);
                Monitor.PulseAll(_lock);
            }
        }

        // Queues terminal output. Blocks while the queue is over the high-water mark; false when the
        // session is stopping (the data is dropped - nobody will read it).
        public bool SendBinary(byte[] data)
        {
            lock (_lock)
            {
                while (_queuedBytes > _highWater && !_stopping) Monitor.Wait(_lock, 500);
                if (_stopping || _senderExit) return false;
                Frame f = new Frame();
                f.Data = data;
                f.Type = WebSocketMessageType.Binary;
                _queue.AddLast(f);
                _queuedBytes += data.Length;
                if (_queuedBytes > PeakQueuedBytes) PeakQueuedBytes = _queuedBytes;
                Monitor.PulseAll(_lock);
            }
            return true;
        }

        void SendLoop()
        {
            while (true)
            {
                byte[] payload;
                WebSocketMessageType type;
                lock (_lock)
                {
                    while (_control.Count == 0 && _queue.Count == 0 && !_senderExit) Monitor.Wait(_lock);
                    if (_control.Count == 0 && _queue.Count == 0) return;
                    Frame first;
                    if (_control.Count > 0) first = _control.Dequeue();
                    else { first = _queue.First.Value; _queue.RemoveFirst(); }
                    type = first.Type;
                    if (type == WebSocketMessageType.Binary)
                    {
                        // Coalesce queued output into one frame, up to the chunk size.
                        int total = first.Data.Length;
                        LinkedListNode<Frame> node = _queue.First;
                        List<Frame> merged = new List<Frame>();
                        merged.Add(first);
                        while (node != null && node.Value.Type == WebSocketMessageType.Binary && total + node.Value.Data.Length <= MaxOutputChunkBytes)
                        {
                            total += node.Value.Data.Length;
                            merged.Add(node.Value);
                            LinkedListNode<Frame> next = node.Next;
                            _queue.Remove(node);
                            node = next;
                        }
                        payload = new byte[total];
                        int at = 0;
                        foreach (Frame m in merged) { Buffer.BlockCopy(m.Data, 0, payload, at, m.Data.Length); at += m.Data.Length; }
                        _queuedBytes -= total;
                        Monitor.PulseAll(_lock);
                    }
                    else
                    {
                        payload = first.Data;
                    }
                }
                try
                {
                    Task t = _ws.SendAsync(new ArraySegment<byte>(payload), type, true, CancellationToken.None);
                    if (!t.Wait(SendTimeoutMs))
                    {
                        Fail("client-stalled");
                        return;
                    }
                    if (type == WebSocketMessageType.Binary) Interlocked.Add(ref BytesToClient, payload.Length);
                }
                catch (Exception)
                {
                    Fail("client-lost");
                    return;
                }
            }
        }

        void Fail(string reason)
        {
            SenderFailed = true;
            lock (_lock)
            {
                _senderExit = true;
                _control.Clear();
                _queue.Clear();
                _queuedBytes = 0;
                if (_endReason == null) _endReason = reason;
                _stopping = true;
                Monitor.PulseAll(_lock);
            }
        }

        // One whole message: 0 timeout, 1 text, 2 binary, 3 close, 4 too large, -1 broken socket.
        public int Receive(int timeoutMs, out byte[] payload)
        {
            payload = null;
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (true)
            {
                if (_closeReceived) return 3;
                if (_pendingReceive == null)
                {
                    try { _pendingReceive = _ws.ReceiveAsync(new ArraySegment<byte>(_recvBuf), CancellationToken.None); }
                    catch (Exception) { return -1; }
                }
                int remaining = (int)Math.Max(0, (deadline - DateTime.UtcNow).TotalMilliseconds);
                bool done;
                try { done = _pendingReceive.Wait(remaining); }
                catch (Exception) { _pendingReceive = null; return -1; }
                if (!done) return 0;
                WebSocketReceiveResult r = _pendingReceive.Result;
                _pendingReceive = null;
                if (r.MessageType == WebSocketMessageType.Close) { _closeReceived = true; return 3; }
                int limit = r.MessageType == WebSocketMessageType.Text ? MaxControlMessageBytes : MaxInputMessageBytes;
                if (_message.Length + r.Count > limit) { _message.SetLength(0); return 4; }
                _message.Write(_recvBuf, 0, r.Count);
                if (r.EndOfMessage)
                {
                    payload = _message.ToArray();
                    _message.SetLength(0);
                    return r.MessageType == WebSocketMessageType.Text ? 1 : 2;
                }
            }
        }

        // The handshake: the next text message, skipping any early keystrokes. Null on timeout;
        // "" when the browser closed or the socket broke.
        public string ReceiveControl(int timeoutMs)
        {
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (true)
            {
                int remaining = (int)Math.Max(0, (deadline - DateTime.UtcNow).TotalMilliseconds);
                byte[] payload;
                int kind = Receive(remaining, out payload);
                if (kind == 1) return Encoding.UTF8.GetString(payload);
                if (kind == 0) return null;
                if (kind == 2) continue;
                return "";
            }
        }

        // Pumps until the session ends; returns the end reason. pty is the SSH shell stream (or a
        // test fake); resizer has a public bool Resize(int cols, int rows). The stream is disposed
        // on the way out, which is what unblocks the reader thread.
        public string Run(Stream pty, object resizer, int idleTimeoutSec, int maxDurationSec, int warnBeforeSec)
        {
            MethodInfo resize = null;
            if (resizer != null) resize = resizer.GetType().GetMethod("Resize", new Type[] { typeof(int), typeof(int) });
            StartedUtc = DateTime.UtcNow;
            LastInputUtc = StartedUtc;
            Thread reader = new Thread(delegate () { ReadLoop(pty); });
            reader.IsBackground = true;
            reader.Name = "psnm-terminal-read";
            reader.Start();
            bool idleWarned = false;
            bool maxWarned = false;
            while (!_stopping)
            {
                byte[] payload;
                int kind = Receive(500, out payload);
                DateTime now = DateTime.UtcNow;
                if (kind == 2)
                {
                    LastInputUtc = now;
                    idleWarned = false;
                    Interlocked.Add(ref BytesFromClient, payload.Length);
                    try
                    {
                        pty.Write(payload, 0, payload.Length);
                        pty.Flush();
                    }
                    catch (Exception)
                    {
                        RequestStop("remote-closed");
                    }
                }
                else if (kind == 1)
                {
                    HandleControl(Encoding.UTF8.GetString(payload), resizer, resize);
                }
                else if (kind == 3) RequestStop("client-closed");
                else if (kind == 4) RequestStop("protocol-error");
                else if (kind == -1) RequestStop("client-lost");
                if (_stopping) break;
                if (idleTimeoutSec > 0)
                {
                    double idleFor = (now - LastInputUtc).TotalSeconds;
                    if (idleFor >= idleTimeoutSec) RequestStop("idle-timeout");
                    else if (!idleWarned && warnBeforeSec > 0 && idleTimeoutSec - idleFor <= warnBeforeSec)
                    {
                        idleWarned = true;
                        SendControl("{\"type\":\"notice\",\"code\":\"idle-warning\",\"seconds\":" + ((int)Math.Ceiling(idleTimeoutSec - idleFor)).ToString(CultureInfo.InvariantCulture) + "}");
                    }
                }
                if (maxDurationSec > 0)
                {
                    double ranFor = (now - StartedUtc).TotalSeconds;
                    if (ranFor >= maxDurationSec) RequestStop("max-duration");
                    else if (!maxWarned && warnBeforeSec > 0 && maxDurationSec - ranFor <= warnBeforeSec * 5)
                    {
                        maxWarned = true;
                        SendControl("{\"type\":\"notice\",\"code\":\"max-duration-warning\",\"seconds\":" + ((int)Math.Ceiling(maxDurationSec - ranFor)).ToString(CultureInfo.InvariantCulture) + "}");
                    }
                }
            }
            try { pty.Dispose(); } catch (Exception) { }
            reader.Join(3000);
            return EndReason;
        }

        void ReadLoop(Stream pty)
        {
            byte[] buf = new byte[32768];
            while (!_stopping)
            {
                int n;
                try { n = pty.Read(buf, 0, buf.Length); }
                catch (ObjectDisposedException) { n = 0; }
                catch (Exception) { n = -1; }
                if (n <= 0)
                {
                    RequestStop(n == 0 ? "remote-closed" : "remote-error");
                    return;
                }
                byte[] copy = new byte[n];
                Buffer.BlockCopy(buf, 0, copy, 0, n);
                if (!SendBinary(copy)) return;
            }
        }

        void HandleControl(string text, object resizer, MethodInfo resize)
        {
            Dictionary<string, object> o = FlatJson.Parse(text);
            string type = FlatJson.GetString(o, "type");
            if (type == "resize")
            {
                int? cols = FlatJson.GetInt(o, "cols", 2, 1000);
                int? rows = FlatJson.GetInt(o, "rows", 1, 500);
                if (cols == null || rows == null) { SendControl("{\"type\":\"error\",\"code\":\"bad-resize\",\"message\":\"cols must be 2-1000 and rows 1-500.\"}"); return; }
                if (cols.Value == LastCols && rows.Value == LastRows) return;
                LastCols = cols.Value;
                LastRows = rows.Value;
                bool ok = false;
                if (resize != null)
                {
                    try { ok = (bool)resize.Invoke(resizer, new object[] { cols.Value, rows.Value }); } catch (Exception) { ok = false; }
                }
                if (ok) ResizeCount++;
                return;
            }
            if (type == "ping")
            {
                int? t = FlatJson.GetInt(o, "t", 0, int.MaxValue);
                string echo = t == null ? "null" : t.Value.ToString(CultureInfo.InvariantCulture);
                SendControl("{\"type\":\"pong\",\"t\":" + echo + "}");
                return;
            }
            if (type == "close")
            {
                RequestStop("user-closed");
                return;
            }
            SendControl("{\"type\":\"error\",\"code\":\"bad-control\",\"message\":\"Unknown control frame.\"}");
        }

        // Sends what is queued (the final control frames), then the WebSocket close handshake.
        public void Close(string reason, int timeoutMs)
        {
            RequestStop(reason);
            lock (_lock)
            {
                _senderExit = true;
                Monitor.PulseAll(_lock);
            }
            bool drained = _sender.Join(timeoutMs);
            try
            {
                if (drained && !SenderFailed && (_ws.State == WebSocketState.Open || _ws.State == WebSocketState.CloseReceived))
                {
                    string why = reason == null ? "closed" : reason;
                    if (why.Length > 60) why = why.Substring(0, 60);
                    Task t = _ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, why, CancellationToken.None);
                    t.Wait(timeoutMs);
                    // The browser answers with its own close frame; give it a moment.
                    DateTime until = DateTime.UtcNow.AddMilliseconds(Math.Min(timeoutMs, 2000));
                    while (!_closeReceived && _ws.State != WebSocketState.Closed && DateTime.UtcNow < until)
                    {
                        byte[] ignored;
                        int kind = Receive(200, out ignored);
                        if (kind == 3 || kind == -1) break;
                    }
                }
            }
            catch (Exception) { }
            if (_ws.State != WebSocketState.Closed) { try { _ws.Abort(); } catch (Exception) { } }
        }

        public void Dispose()
        {
            RequestStop("disposed");
            lock (_lock) { _senderExit = true; Monitor.PulseAll(_lock); }
            try { _ws.Dispose(); } catch (Exception) { }
        }
    }

    // SSH.NET, by reflection: ConnectionInfo with keyboard-interactive then password auth, a host-key
    // check on SSH.NET's own thread (HostKeyPolicy), an xterm-256color shell stream, and window-change
    // requests through the shell stream's channel (SSH.NET 2024.1.0 has no public resize call; its
    // ShellStream._channel is an IChannelSession with SendWindowChangeRequest, which is what the
    // public ShellStream.ChangeWindowSize of later versions calls). The version is pinned and the DLL
    // hash-checked, so the private member is a known quantity; CanResize says whether it was found.
    public sealed class SshTransport : IDisposable
    {
        object _client;
        Stream _stream;
        object _channel;
        MethodInfo _windowChange;
        string _user;
        string _password;
        string _knownAlgorithm;
        string _knownKey;
        string _acceptFingerprint;
        int _promptRounds;
        readonly StringBuilder _banner = new StringBuilder();

        public string HostKeyAlgorithm;
        public string HostKey;
        public string HostKeyFingerprint;
        public string HostKeyDecision;
        public string ErrorCode;
        public string ErrorMessage;

        public Stream Stream { get { return _stream; } }
        public bool CanResize { get { return _channel != null && _windowChange != null; } }
        public string Banner { get { lock (_banner) { return _banner.ToString(); } } }

        public static SshTransport Open(Assembly sshNet, string host, int port, string user, SecureString password,
            string knownAlgorithm, string knownKey, string acceptFingerprint, int cols, int rows, int connectTimeoutSec, int keepAliveSec)
        {
            SshTransport t = new SshTransport();
            t._user = user;
            t._knownAlgorithm = knownAlgorithm;
            t._knownKey = knownKey;
            t._acceptFingerprint = acceptFingerprint;
            t._password = ToPlain(password);
            try
            {
                Type tAuth = sshNet.GetType("Renci.SshNet.AuthenticationMethod", true);
                Type tPassword = sshNet.GetType("Renci.SshNet.PasswordAuthenticationMethod", true);
                Type tKeyboard = sshNet.GetType("Renci.SshNet.KeyboardInteractiveAuthenticationMethod", true);
                Type tInfo = sshNet.GetType("Renci.SshNet.ConnectionInfo", true);
                Type tClient = sshNet.GetType("Renci.SshNet.SshClient", true);

                object keyboard = Activator.CreateInstance(tKeyboard, new object[] { user });
                Hook(keyboard, "AuthenticationPrompt", t, "OnPrompt");
                object passwordMethod = Activator.CreateInstance(tPassword, new object[] { user, t._password });
                Array methods = Array.CreateInstance(tAuth, 2);
                methods.SetValue(keyboard, 0);
                methods.SetValue(passwordMethod, 1);
                object info = Activator.CreateInstance(tInfo, new object[] { host, port, user, methods });
                tInfo.GetProperty("Timeout").SetValue(info, TimeSpan.FromSeconds(connectTimeoutSec), null);
                Hook(info, "AuthenticationBanner", t, "OnBanner");

                t._client = Activator.CreateInstance(tClient, new object[] { info });
                tClient.GetProperty("KeepAliveInterval").SetValue(t._client, TimeSpan.FromSeconds(keepAliveSec), null);
                Hook(t._client, "HostKeyReceived", t, "OnHostKey");
                tClient.GetMethod("Connect", Type.EmptyTypes).Invoke(t._client, null);

                MethodInfo create = tClient.GetMethod("CreateShellStream", new Type[] { typeof(string), typeof(uint), typeof(uint), typeof(uint), typeof(uint), typeof(int) });
                t._stream = (Stream)create.Invoke(t._client, new object[] { "xterm-256color", (uint)cols, (uint)rows, (uint)0, (uint)0, 65536 });

                FieldInfo channelField = t._stream.GetType().GetField("_channel", BindingFlags.NonPublic | BindingFlags.Instance);
                Type tChannel = sshNet.GetType("Renci.SshNet.Channels.IChannelSession", false);
                if (channelField != null && tChannel != null)
                {
                    t._channel = channelField.GetValue(t._stream);
                    t._windowChange = tChannel.GetMethod("SendWindowChangeRequest", new Type[] { typeof(uint), typeof(uint), typeof(uint), typeof(uint) });
                }
            }
            catch (Exception ex)
            {
                Exception inner = ex;
                while ((inner is TargetInvocationException || inner is AggregateException) && inner.InnerException != null) inner = inner.InnerException;
                t.Classify(inner);
                t.CloseQuietly();
            }
            finally
            {
                t._password = null;
            }
            return t;
        }

        void Classify(Exception ex)
        {
            string name = ex.GetType().Name;
            if (HostKeyDecision == "changed")
            {
                ErrorCode = "hostkey-changed";
                ErrorMessage = "The switch presented a different host key than the one stored for it.";
            }
            else if (name == "SshAuthenticationException")
            {
                ErrorCode = "auth-failed";
                ErrorMessage = "The switch refused the username or password.";
            }
            else if (name == "SshOperationTimeoutException" || ex is TimeoutException)
            {
                ErrorCode = "timeout";
                ErrorMessage = "The switch did not answer in time.";
            }
            else if (ex is System.Net.Sockets.SocketException)
            {
                ErrorCode = "unreachable";
                ErrorMessage = "Could not reach the switch on its SSH port: " + ex.Message;
            }
            else
            {
                ErrorCode = "ssh-error";
                ErrorMessage = "SSH failed: " + ex.Message;
            }
        }

        static void Hook(object target, string eventName, SshTransport owner, string methodName)
        {
            EventInfo e = target.GetType().GetEvent(eventName);
            MethodInfo m = typeof(SshTransport).GetMethod(methodName, BindingFlags.Instance | BindingFlags.Public);
            Delegate d = Delegate.CreateDelegate(e.EventHandlerType, owner, m);
            e.AddEventHandler(target, d);
        }

        static object Prop(object o, string name)
        {
            PropertyInfo p = o.GetType().GetProperty(name);
            return p == null ? null : p.GetValue(o, null);
        }

        public void OnHostKey(object sender, EventArgs e)
        {
            byte[] key = Prop(e, "HostKey") as byte[];
            string algorithm = Prop(e, "HostKeyName") as string;
            string keyBase64 = key == null ? "" : Convert.ToBase64String(key);
            string decision = HostKeyPolicy.Decide(_knownAlgorithm, _knownKey, algorithm, keyBase64, _acceptFingerprint);
            if (HostKeyDecision == null)
            {
                HostKeyAlgorithm = algorithm;
                HostKey = keyBase64;
                HostKeyFingerprint = key == null ? null : HostKeyPolicy.Fingerprint(key);
                HostKeyDecision = decision;
            }
            // A re-key later in the session must present the key trusted now.
            if (decision != "changed") { _knownAlgorithm = algorithm; _knownKey = keyBase64; _acceptFingerprint = null; }
            e.GetType().GetProperty("CanTrust").SetValue(e, decision != "changed", null);
        }

        // Keyboard-interactive: the password for hidden prompts, the username for echoed ones. Two
        // rounds at most, so a wrong password is not retried against the AAA server's lockout count.
        public void OnPrompt(object sender, EventArgs e)
        {
            _promptRounds++;
            System.Collections.IEnumerable prompts = Prop(e, "Prompts") as System.Collections.IEnumerable;
            if (prompts == null) return;
            foreach (object p in prompts)
            {
                bool echoed = (Prop(p, "IsEchoed") as bool?) == true;
                string answer = _promptRounds > 2 ? "" : (echoed ? _user : _password);
                p.GetType().GetProperty("Response").SetValue(p, answer, null);
            }
        }

        public void OnBanner(object sender, EventArgs e)
        {
            string text = Prop(e, "BannerMessage") as string;
            if (string.IsNullOrEmpty(text)) return;
            lock (_banner) { if (_banner.Length < 8192) _banner.Append(text); }
        }

        public bool Resize(int cols, int rows)
        {
            if (!CanResize) return false;
            try { return (bool)_windowChange.Invoke(_channel, new object[] { (uint)cols, (uint)rows, (uint)0, (uint)0 }); }
            catch (Exception) { return false; }
        }

        static string ToPlain(SecureString s)
        {
            if (s == null) return "";
            IntPtr p = IntPtr.Zero;
            try
            {
                p = Marshal.SecureStringToGlobalAllocUnicode(s);
                return Marshal.PtrToStringUni(p);
            }
            finally
            {
                if (p != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(p);
            }
        }

        void CloseQuietly()
        {
            try { if (_stream != null) _stream.Dispose(); } catch (Exception) { }
            try
            {
                if (_client != null)
                {
                    MethodInfo disconnect = _client.GetType().GetMethod("Disconnect", Type.EmptyTypes);
                    if (disconnect != null) disconnect.Invoke(_client, null);
                }
            }
            catch (Exception) { }
            try { IDisposable d = _client as IDisposable; if (d != null) d.Dispose(); } catch (Exception) { }
            _stream = null;
            _client = null;
            _channel = null;
        }

        public void Dispose()
        {
            CloseQuietly();
        }
    }
}
'@
