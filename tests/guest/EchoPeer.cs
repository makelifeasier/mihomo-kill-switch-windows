// Lab echo peer for the guest test matrix. Runs on a lab machine beyond each guest interface.
// TCP and UDP echo on the given ports, IPv4 and IPv6 (separate dual listeners).
// Logs utc,proto,remote,token for every probe token seen ("-" when a flow carried none).
// C# 5; references System.dll and System.Core.dll only.
//
// Usage: EchoPeer.exe --log FILE [--tcp P1,P2] [--udp P1,P2] [--redact-remote]
//   --redact-remote replaces the remote address with a short SHA256 tag (use it when the peer
//   can be reached from outside the lab, so the log never stores a real egress address).
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

internal sealed class PeerListener
{
    public Socket Socket;
    public string Proto;
}

internal static class EchoPeer
{
    private static readonly Regex TokenPattern = new Regex("gp[0-9a-f]{32}", RegexOptions.CultureInvariant);
    private static readonly object Gate = new object();
    private static readonly Encoding Latin1 = Encoding.GetEncoding(28591);
    private static StreamWriter log;
    private static bool redact;

    public static int Main(string[] args)
    {
        string logPath = null;
        var tcp = new List<int>();
        var udp = new List<int>();
        try
        {
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--log" && i + 1 < args.Length) logPath = args[++i];
                else if (args[i] == "--tcp" && i + 1 < args.Length) tcp.AddRange(Ports(args[++i]));
                else if (args[i] == "--udp" && i + 1 < args.Length) udp.AddRange(Ports(args[++i]));
                else if (args[i] == "--redact-remote") redact = true;
                else throw new FormatException(args[i]);
            }
        }
        catch (FormatException) { logPath = null; }
        if (logPath == null || (tcp.Count == 0 && udp.Count == 0))
        {
            Console.Error.WriteLine("Usage: EchoPeer.exe --log FILE [--tcp P1,P2] [--udp P1,P2] [--redact-remote]");
            return 2;
        }

        bool fresh = !File.Exists(logPath);
        log = new StreamWriter(new FileStream(logPath, FileMode.Append, FileAccess.Write, FileShare.Read), new UTF8Encoding(false));
        log.AutoFlush = true;
        if (fresh) log.WriteLine("utc,proto,remote,token");

        var families = new List<AddressFamily> { AddressFamily.InterNetwork };
        if (Socket.OSSupportsIPv6) families.Add(AddressFamily.InterNetworkV6);
        int started = 0;
        foreach (AddressFamily family in families)
        {
            foreach (int port in tcp) started += Start(family, port, true);
            foreach (int port in udp) started += Start(family, port, false);
        }
        if (started == 0) { Console.Error.WriteLine("No listener could be started."); return 1; }
        Console.WriteLine("EchoPeer running with " + started.ToString(CultureInfo.InvariantCulture) + " listeners. Ctrl+C to stop.");
        Thread.Sleep(Timeout.Infinite);
        return 0;
    }

    private static IEnumerable<int> Ports(string text)
    {
        var result = new List<int>();
        foreach (string part in text.Split(','))
        {
            int p;
            if (!Int32.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out p) || p < 1 || p > 65535)
                throw new FormatException(part);
            result.Add(p);
        }
        return result;
    }

    private static int Start(AddressFamily family, int port, bool isTcp)
    {
        bool v6 = family == AddressFamily.InterNetworkV6;
        var s = new Socket(family, isTcp ? SocketType.Stream : SocketType.Dgram, isTcp ? ProtocolType.Tcp : ProtocolType.Udp);
        try
        {
            if (v6) s.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
            s.Bind(new IPEndPoint(v6 ? IPAddress.IPv6Any : IPAddress.Any, port));
            if (isTcp) s.Listen(64);
        }
        catch (SocketException ex)
        {
            Console.Error.WriteLine((isTcp ? "tcp" : "udp") + (v6 ? "6" : "4") + "/" + port.ToString(CultureInfo.InvariantCulture) + ": " + ex.SocketErrorCode);
            s.Close();
            return 0;
        }
        var listener = new PeerListener { Socket = s, Proto = (isTcp ? "tcp" : "udp") + "/" + port.ToString(CultureInfo.InvariantCulture) };
        ParameterizedThreadStart entry;
        if (isTcp) entry = AcceptLoop; else entry = UdpLoop;
        var t = new Thread(entry);
        t.IsBackground = true;
        t.Start(listener);
        Console.WriteLine("listening " + listener.Proto + (v6 ? " ipv6" : " ipv4"));
        return 1;
    }

    private static string Remote(EndPoint ep)
    {
        var ip = ep as IPEndPoint;
        if (ip == null) return "-";
        if (!redact) return ip.ToString();
        using (SHA256 sha = SHA256.Create())
        {
            byte[] h = sha.ComputeHash(Encoding.ASCII.GetBytes(ip.Address.ToString()));
            return "h-" + BitConverter.ToString(h, 0, 6).Replace("-", "").ToLowerInvariant() + ":" + ip.Port.ToString(CultureInfo.InvariantCulture);
        }
    }

    private static void Write(string proto, string remote, string token)
    {
        string line = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture) + "," + proto + "," + remote + "," + token;
        lock (Gate) log.WriteLine(line);
    }

    // Logs each token not seen before on this flow. Returns the number of new tokens.
    private static int LogTokens(string proto, string remote, string text, HashSet<string> seen)
    {
        int found = 0;
        foreach (Match m in TokenPattern.Matches(text))
        {
            if (seen.Add(m.Value)) { Write(proto, remote, m.Value); found++; }
        }
        return found;
    }

    private static void AcceptLoop(object state)
    {
        var listener = (PeerListener)state;
        while (true)
        {
            Socket client;
            try { client = listener.Socket.Accept(); }
            catch (SocketException) { Thread.Sleep(100); continue; }
            var t = new Thread(new ParameterizedThreadStart(Serve));
            t.IsBackground = true;
            t.Start(new object[] { client, listener.Proto });
        }
    }

    private static void Serve(object state)
    {
        var parts = (object[])state;
        var client = (Socket)parts[0];
        string proto = (string)parts[1];
        string remote = "-";
        var seen = new HashSet<string>();
        string carry = "";
        byte[] buffer = new byte[4096];
        try
        {
            remote = Remote(client.RemoteEndPoint);
            client.ReceiveTimeout = 300000;
            while (true)
            {
                int n = client.Receive(buffer);
                if (n == 0) break;
                int sent = 0;
                while (sent < n) sent += client.Send(buffer, sent, n - sent, SocketFlags.None);
                // Keep a short tail so a token split across reads is still recognized.
                string text = carry + Latin1.GetString(buffer, 0, n);
                LogTokens(proto, remote, text, seen);
                carry = text.Length > 33 ? text.Substring(text.Length - 33) : text;
            }
        }
        catch (SocketException) { }
        catch (ObjectDisposedException) { }
        finally
        {
            if (seen.Count == 0) Write(proto, remote, "-");
            client.Close();
        }
    }

    private static void UdpLoop(object state)
    {
        var listener = (PeerListener)state;
        Socket s = listener.Socket;
        bool v6 = s.AddressFamily == AddressFamily.InterNetworkV6;
        byte[] buffer = new byte[65535];
        while (true)
        {
            EndPoint from = new IPEndPoint(v6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            try
            {
                int n = s.ReceiveFrom(buffer, ref from);
                s.SendTo(buffer, n, SocketFlags.None, from);
                string remote = Remote(from);
                if (LogTokens(listener.Proto, remote, Latin1.GetString(buffer, 0, n), new HashSet<string>()) == 0)
                    Write(listener.Proto, remote, "-");
            }
            catch (SocketException) { } // ICMP port unreachable from an earlier reply surfaces here on Windows
        }
    }
}
