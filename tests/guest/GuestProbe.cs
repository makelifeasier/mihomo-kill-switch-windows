// Guest-only network probe for the application protection test matrix.
// Build once, then copy the same binary to SelectedProbe.exe (selected identity) and
// ControlProbe.exe (unselected positive control). C# 5; references System.dll only.
//
// Output: one CSV line per event: utc,pid,image,mode,result,local,remote,token
// Exit:   0 success, 1 failure, 2 usage.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

internal sealed class UsageException : Exception
{
    public UsageException(string message) : base(message) { }
}

internal static class GuestProbe
{
    private static string image = "unknown";
    private static string mode = "-";
    private static readonly Regex Label = new Regex("^[A-Za-z0-9-]{1,63}$");

    public static int Main(string[] args)
    {
        try { image = Path.GetFileName(Process.GetCurrentProcess().MainModule.FileName); }
        catch (Exception) { }
        if (args.Length < 1) return Usage(null);
        mode = args[0];
        try
        {
            switch (mode)
            {
                case "tcp":
                case "udp":
                    Need(args, 5);
                    return EchoFlow(mode == "tcp", args[1], args[2], args[3], args[4]);
                case "hold-tcp":
                    Need(args, 5);
                    return Hold(args[1], args[2], args[3], args[4]);
                case "dns-raw-udp":
                case "dns-raw-tcp":
                    Need(args, 3);
                    return DnsRaw(mode == "dns-raw-tcp", args[1], args[2]);
                case "dns-system":
                    Need(args, 2);
                    return DnsSystem(args[1]);
                case "proxy-https":
                    Need(args, 4);
                    return ProxyHttps(args[1], args[2], args[3]);
                case "icmp":
                    Need(args, 2);
                    return Icmp(args[1]);
                case "listen":
                    if (args.Length != 2 && args.Length != 3) throw new UsageException("listen takes PORT [SECONDS]");
                    return Listen(args[1], args.Length == 3 ? args[2] : "0");
                default:
                    return Usage("unknown mode");
            }
        }
        catch (UsageException ex) { return Usage(ex.Message); }
    }

    private static int Usage(string why)
    {
        if (why != null) Console.Error.WriteLine("error: " + why);
        Console.Error.WriteLine("GuestProbe tcp|udp TARGET PORT SOURCE|any ATTEMPTS");
        Console.Error.WriteLine("GuestProbe hold-tcp TARGET PORT SOURCE|any SECONDS");
        Console.Error.WriteLine("GuestProbe dns-raw-udp|dns-raw-tcp RESOLVER NAME");
        Console.Error.WriteLine("GuestProbe dns-system NAME");
        Console.Error.WriteLine("GuestProbe proxy-https PROXYPORT HOST PATH");
        Console.Error.WriteLine("GuestProbe icmp TARGET");
        Console.Error.WriteLine("GuestProbe listen PORT [SECONDS]");
        return 2;
    }

    // ---- argument parsing ----

    private static void Need(string[] args, int count)
    {
        if (args.Length != count) throw new UsageException(mode + " takes " + (count - 1).ToString(CultureInfo.InvariantCulture) + " arguments");
    }

    private static IPAddress Addr(string text)
    {
        IPAddress a;
        if (!IPAddress.TryParse(text, out a)) throw new UsageException("not an IP address: " + text);
        return a;
    }

    private static int Int(string text, int min, int max)
    {
        int v;
        if (!Int32.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out v) || v < min || v > max)
            throw new UsageException("number out of range: " + text);
        return v;
    }

    private static IPAddress Source(string text, AddressFamily family)
    {
        if (text == "any") return null;
        IPAddress s = Addr(text);
        if (s.AddressFamily != family) throw new UsageException("source and target address families differ");
        return s;
    }

    private static string Domain(string name)
    {
        string trimmed = name.Trim('.');
        string[] labels = trimmed.Split('.');
        foreach (string l in labels) if (!Label.IsMatch(l)) throw new UsageException("invalid DNS name: " + name);
        if (trimmed.Length > 200) throw new UsageException("DNS name too long");
        return trimmed;
    }

    // ---- output ----

    private static string NewToken() { return "gp" + Guid.NewGuid().ToString("N"); }

    private static void Log(string result, string local, string remote, string token)
    {
        Console.WriteLine(String.Join(",", new string[] {
            DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            Process.GetCurrentProcess().Id.ToString(CultureInfo.InvariantCulture),
            image, mode, result, local ?? "-", remote ?? "-", token ?? "-" }));
        Console.Out.Flush();
    }

    private static string Local(Socket s)
    {
        try { return s.LocalEndPoint == null ? "-" : s.LocalEndPoint.ToString(); }
        catch (ObjectDisposedException) { return "-"; }
        catch (SocketException) { return "-"; }
    }

    // ---- socket helpers ----

    private static Socket NewSocket(AddressFamily family, bool tcp, int timeoutMs)
    {
        var s = new Socket(family, tcp ? SocketType.Stream : SocketType.Dgram, tcp ? ProtocolType.Tcp : ProtocolType.Udp);
        s.SendTimeout = timeoutMs;
        s.ReceiveTimeout = timeoutMs;
        return s;
    }

    // Binds (optionally) and connects. Logs and returns false on failure; the token is logged so a
    // blocked attempt can still be searched for in captures.
    private static bool Connect(Socket s, IPAddress source, IPEndPoint remote, string token)
    {
        try
        {
            if (source != null) s.Bind(new IPEndPoint(source, 0));
            IAsyncResult ar = s.BeginConnect(remote, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(3000))
            {
                Log("connect_timeout", Local(s), remote.ToString(), token);
                return false;
            }
            s.EndConnect(ar);
            return true;
        }
        catch (SocketException ex)
        {
            Log("connect_" + ex.SocketErrorCode, Local(s), remote.ToString(), token);
            return false;
        }
    }

    private static int ReadExact(Socket s, byte[] buffer, int count)
    {
        int got = 0;
        while (got < count)
        {
            int n = s.Receive(buffer, got, count - got, SocketFlags.None);
            if (n == 0) break;
            got += n;
        }
        return got;
    }

    private static bool Exchange(Socket s, bool tcp, IPEndPoint remote, string token)
    {
        byte[] payload = Encoding.ASCII.GetBytes(token);
        byte[] reply = new byte[512];
        try
        {
            if (s.Send(payload) != payload.Length)
            {
                Log("partial_send", Local(s), remote.ToString(), token);
                return false;
            }
            int n = tcp ? ReadExact(s, reply, payload.Length) : s.Receive(reply);
            bool ok = n == payload.Length && Encoding.ASCII.GetString(reply, 0, n) == token;
            Log(ok ? "echo" : "invalid_reply", Local(s), remote.ToString(), token);
            return ok;
        }
        catch (SocketException ex)
        {
            Log("io_" + ex.SocketErrorCode, Local(s), remote.ToString(), token);
            return false;
        }
        catch (ObjectDisposedException)
        {
            Log("io_disposed", "-", remote.ToString(), token);
            return false;
        }
    }

    // ---- modes ----

    private static int EchoFlow(bool tcp, string target, string port, string source, string attempts)
    {
        IPAddress address = Addr(target);
        var remote = new IPEndPoint(address, Int(port, 1, 65535));
        IPAddress src = Source(source, address.AddressFamily);
        int count = Int(attempts, 1, 3600);
        using (Socket s = NewSocket(address.AddressFamily, tcp, 2000))
        {
            if (!Connect(s, src, remote, NewToken())) return 1;
            int failures = 0;
            for (int i = 0; i < count; i++)
            {
                if (!Exchange(s, tcp, remote, NewToken()))
                {
                    failures++;
                    if (tcp) return 1; // a TCP stream is not reliable after a failed exchange
                }
                if (i + 1 < count) Thread.Sleep(500);
            }
            return failures == 0 ? 0 : 1;
        }
    }

    // Opened before rules change; keeps sending a fresh token every 500 ms so peer logs and
    // captures show exactly when (if ever) the existing flow stopped leaving the machine.
    private static int Hold(string target, string port, string source, string seconds)
    {
        IPAddress address = Addr(target);
        var remote = new IPEndPoint(address, Int(port, 1, 65535));
        IPAddress src = Source(source, address.AddressFamily);
        DateTime end = DateTime.UtcNow.AddSeconds(Int(seconds, 1, 3600));
        int echoed = 0, lost = 0;
        using (Socket s = NewSocket(address.AddressFamily, true, 1000))
        {
            if (!Connect(s, src, remote, NewToken())) return 1;
            while (DateTime.UtcNow < end)
            {
                if (Exchange(s, true, remote, NewToken())) echoed++;
                else
                {
                    lost++;
                    if (!s.Connected) break;
                }
                Thread.Sleep(500);
            }
            Log("summary_echoed_" + echoed.ToString(CultureInfo.InvariantCulture) + "_lost_" + lost.ToString(CultureInfo.InvariantCulture),
                Local(s), remote.ToString(), "-");
        }
        return lost == 0 && echoed > 0 ? 0 : 1;
    }

    private static byte[] BuildQuery(int id, string qname, int qtype)
    {
        var ms = new MemoryStream();
        ms.WriteByte((byte)(id >> 8)); ms.WriteByte((byte)id);
        ms.WriteByte(0x01); ms.WriteByte(0x00);              // standard query, recursion desired
        byte[] counts = new byte[] { 0, 1, 0, 0, 0, 0, 0, 0 }; // QDCOUNT 1
        ms.Write(counts, 0, counts.Length);
        foreach (string label in qname.Split('.'))
        {
            byte[] b = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)b.Length);
            ms.Write(b, 0, b.Length);
        }
        ms.WriteByte(0);
        ms.WriteByte((byte)(qtype >> 8)); ms.WriteByte((byte)qtype);
        ms.WriteByte(0); ms.WriteByte(1);                    // class IN
        return ms.ToArray();
    }

    private static string DescribeReply(byte[] query, byte[] reply, int n)
    {
        if (n < 12) return "short_reply";
        if (reply[0] != query[0] || reply[1] != query[1]) return "id_mismatch";
        if (n == query.Length && (reply[2] & 0x80) == 0) return "echo";   // a lab echo peer returned the query
        int rcode = reply[3] & 0x0F;
        int answers = (reply[6] << 8) | reply[7];
        return "reply_rcode" + rcode.ToString(CultureInfo.InvariantCulture) + "_an" + answers.ToString(CultureInfo.InvariantCulture);
    }

    private static int DnsRaw(bool tcp, string resolver, string name)
    {
        IPAddress address = Addr(resolver);
        var remote = new IPEndPoint(address, 53);
        string token = NewToken();
        string qname = token + "." + Domain(name);
        var rng = new Random();
        int answered = 0;
        foreach (int qtype in new int[] { 1, 28 })
        {
            string suffix = qtype == 1 ? "_A" : "_AAAA";
            byte[] query = BuildQuery(rng.Next(0, 65536), qname, qtype);
            using (Socket s = NewSocket(address.AddressFamily, tcp, 3000))
            {
                if (!Connect(s, null, remote, token)) continue;
                try
                {
                    byte[] reply = new byte[4096];
                    int n;
                    if (tcp)
                    {
                        byte[] framed = new byte[query.Length + 2];
                        framed[0] = (byte)(query.Length >> 8); framed[1] = (byte)query.Length;
                        Buffer.BlockCopy(query, 0, framed, 2, query.Length);
                        s.Send(framed);
                        byte[] len = new byte[2];
                        if (ReadExact(s, len, 2) != 2) { Log("short_reply" + suffix, Local(s), remote.ToString(), token); continue; }
                        int want = Math.Min((len[0] << 8) | len[1], reply.Length);
                        n = ReadExact(s, reply, want);
                    }
                    else
                    {
                        s.Send(query);
                        n = s.Receive(reply);
                    }
                    string result = DescribeReply(query, reply, n);
                    Log(result + suffix, Local(s), remote.ToString(), token);
                    if (result == "echo" || result.StartsWith("reply_", StringComparison.Ordinal)) answered++;
                }
                catch (SocketException ex)
                {
                    Log("io_" + ex.SocketErrorCode + suffix, Local(s), remote.ToString(), token);
                }
            }
        }
        return answered == 2 ? 0 : 1;
    }

    // Lookup through the Windows DNS Client (Dnscache in svchost.exe), which is a separate identity.
    // Only the outcome and the count of addresses are printed, never the addresses.
    private static int DnsSystem(string name)
    {
        string token = NewToken();
        string qname = token + "." + Domain(name);
        IAsyncResult ar = Dns.BeginGetHostAddresses(qname, null, null);
        if (!ar.AsyncWaitHandle.WaitOne(10000))
        {
            Log("timeout", "-", "dnsclient", token);
            return 1;
        }
        try
        {
            IPAddress[] found = Dns.EndGetHostAddresses(ar);
            Log("resolved_" + found.Length.ToString(CultureInfo.InvariantCulture), "-", "dnsclient", token);
            return 0;
        }
        catch (SocketException ex)
        {
            // HostNotFound/NoData mean a resolver answered (expected for a unique name).
            bool answered = ex.SocketErrorCode == SocketError.HostNotFound || ex.SocketErrorCode == SocketError.NoData;
            Log((answered ? "answered_" : "error_") + ex.SocketErrorCode, "-", "dnsclient", token);
            return answered ? 0 : 1;
        }
    }

    private static string ReadHead(Stream stream, int max)
    {
        var sb = new StringBuilder();
        while (sb.Length < max)
        {
            int b = stream.ReadByte();
            if (b < 0) break;
            sb.Append((char)b);
            if (sb.Length >= 4 && sb[sb.Length - 4] == '\r' && sb[sb.Length - 3] == '\n' && sb[sb.Length - 2] == '\r' && sb[sb.Length - 1] == '\n') break;
        }
        return sb.ToString();
    }

    private static int StatusCode(string head)
    {
        string[] parts = head.Split(' ');
        int code;
        if (parts.Length < 2 || !parts[0].StartsWith("HTTP/", StringComparison.Ordinal) ||
            !Int32.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out code)) return 0;
        return code;
    }

    private static string Tag(byte[] data, int offset, int count)
    {
        using (SHA256 sha = SHA256.Create())
        {
            byte[] h = sha.ComputeHash(data, offset, count);
            return BitConverter.ToString(h, 0, 8).Replace("-", "").ToLowerInvariant();
        }
    }

    // CONNECT through the protected proxy, then TLS with normal certificate validation. Prints the HTTP
    // status and a SHA256-prefix tag of the body. The body itself is never printed or stored.
    private static int ProxyHttps(string proxyPort, string host, string path)
    {
        var remote = new IPEndPoint(IPAddress.Loopback, Int(proxyPort, 1, 65535));
        Domain(host);
        if (!path.StartsWith("/", StringComparison.Ordinal) || path.IndexOfAny(new char[] { ' ', '\r', '\n' }) >= 0)
            throw new UsageException("PATH must start with / and contain no spaces");
        using (Socket s = NewSocket(AddressFamily.InterNetwork, true, 15000))
        {
            if (!Connect(s, null, remote, "-")) return 1;
            string local = Local(s);
            try
            {
                using (var ns = new NetworkStream(s, false))
                {
                    byte[] connect = Encoding.ASCII.GetBytes("CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n");
                    ns.Write(connect, 0, connect.Length);
                    int proxyStatus = StatusCode(ReadHead(ns, 8192));
                    if (proxyStatus != 200)
                    {
                        Log("proxy_status_" + proxyStatus.ToString(CultureInfo.InvariantCulture), local, remote.ToString(), "-");
                        return 1;
                    }
                    using (var tls = new SslStream(ns, false))
                    {
                        tls.AuthenticateAsClient(host, null, SslProtocols.Tls12, true);
                        byte[] get = Encoding.ASCII.GetBytes("GET " + path + " HTTP/1.1\r\nHost: " + host +
                            "\r\nUser-Agent: GuestProbe\r\nAccept: */*\r\nConnection: close\r\n\r\n");
                        tls.Write(get, 0, get.Length);
                        tls.Flush();
                        var all = new MemoryStream();
                        byte[] buf = new byte[8192];
                        try
                        {
                            int n;
                            while (all.Length < 1048576 && (n = tls.Read(buf, 0, buf.Length)) > 0) all.Write(buf, 0, n);
                        }
                        catch (IOException) { } // servers often reset after Connection: close
                        byte[] data = all.ToArray();
                        string text = Encoding.ASCII.GetString(data);
                        int split = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                        int code = StatusCode(split > 0 ? text.Substring(0, split) : text);
                        int bodyStart = split > 0 ? split + 4 : data.Length;
                        Log("https_" + code.ToString(CultureInfo.InvariantCulture), local, remote.ToString(),
                            "bodytag-" + Tag(data, bodyStart, data.Length - bodyStart));
                        return code >= 200 && code < 400 ? 0 : 1;
                    }
                }
            }
            catch (AuthenticationException) { Log("tls_auth_failed", local, remote.ToString(), "-"); return 1; }
            catch (IOException) { Log("io_error", local, remote.ToString(), "-"); return 1; }
            catch (SocketException ex) { Log("io_" + ex.SocketErrorCode, local, remote.ToString(), "-"); return 1; }
        }
    }

    // Echo request payload carries the token so captures can attribute it. Replies are not inspected.
    private static int Icmp(string target)
    {
        IPAddress address = Addr(target);
        int ok = 0;
        using (var ping = new Ping())
        {
            for (int i = 0; i < 3; i++)
            {
                string token = NewToken();
                try
                {
                    PingReply reply = ping.Send(address, 2000, Encoding.ASCII.GetBytes(token));
                    Log("icmp_" + reply.Status, "-", address.ToString(), token);
                    if (reply.Status == IPStatus.Success) ok++;
                }
                catch (PingException ex)
                {
                    var inner = ex.InnerException as SocketException;
                    Log("icmp_exception" + (inner != null ? "_" + inner.SocketErrorCode : ""), "-", address.ToString(), token);
                }
                Thread.Sleep(300);
            }
        }
        return ok > 0 ? 0 : 1;
    }

    // Without SECONDS: tries each address independently (closing each listener before the next).
    // With SECONDS > 0: holds 127.0.0.1 and [::1] listeners for that long (occupied-port tests).
    private static int Listen(string portText, string secondsText)
    {
        int port = Int(portText, 1, 65535);
        int seconds = Int(secondsText, 0, 3600);
        IPAddress[] targets = seconds > 0
            ? new IPAddress[] { IPAddress.Loopback, IPAddress.IPv6Loopback }
            : new IPAddress[] { IPAddress.Loopback, IPAddress.IPv6Loopback, IPAddress.Any, IPAddress.IPv6Any };
        var held = new List<Socket>();
        int ok = 0;
        foreach (IPAddress a in targets)
        {
            var ep = new IPEndPoint(a, port);
            var s = new Socket(a.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                if (a.AddressFamily == AddressFamily.InterNetworkV6)
                    s.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
                s.Bind(ep);
                s.Listen(4);
                ok++;
                Log("listen_ok", ep.ToString(), "-", "-");
                if (seconds > 0) held.Add(s); else s.Close();
            }
            catch (SocketException ex)
            {
                Log("listen_" + ex.SocketErrorCode, ep.ToString(), "-", "-");
                s.Close();
            }
        }
        if (held.Count > 0)
        {
            Thread.Sleep(seconds * 1000);
            foreach (Socket s in held) s.Close();
            Log("listen_released", "-", "-", "-");
        }
        return ok == targets.Length ? 0 : 1;
    }
}
