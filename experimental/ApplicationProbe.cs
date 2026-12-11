using System;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

// Run identical copies under different image paths. Use an echo peer on each
// intended interface; a successful local send alone is not evidence of delivery.
internal static class ApplicationProbe
{
    public static int Main(string[] args)
    {
        IPAddress address;
        IPAddress source;
        int port;
        int attempts;
        if (args.Length != 5 || (args[0] != "tcp" && args[0] != "udp") ||
            !IPAddress.TryParse(args[1], out address) ||
            !Int32.TryParse(args[2], out port) || port < 1 || port > 65535 ||
            !IPAddress.TryParse(args[3], out source) || source.AddressFamily != address.AddressFamily ||
            !Int32.TryParse(args[4], out attempts) || attempts < 1 || attempts > 3600)
        {
            Console.Error.WriteLine("Usage: Probe.exe tcp|udp target-ip port source-ip attempts");
            return 2;
        }

        bool tcp = args[0] == "tcp";
        using (var socket = new Socket(address.AddressFamily, tcp ? SocketType.Stream : SocketType.Dgram,
            tcp ? ProtocolType.Tcp : ProtocolType.Udp))
        {
            socket.SendTimeout = 1000;
            socket.ReceiveTimeout = 1000;
            var target = new IPEndPoint(address, port);
            try
            {
                socket.Bind(new IPEndPoint(source, 0));
                var connect = socket.BeginConnect(target, null, null);
                using (var completion = connect.AsyncWaitHandle)
                {
                    if (!completion.WaitOne(2000))
                    {
                        Log("connect_timeout", args[0], socket.LocalEndPoint, target, "-");
                        return 1;
                    }
                    socket.EndConnect(connect);
                }
            }
            catch (SocketException error)
            {
                Log("connect_" + error.SocketErrorCode, args[0], socket.LocalEndPoint, target, "-");
                return 1;
            }

            for (int i = 0; i < attempts; i++)
            {
                string token = Guid.NewGuid().ToString("N");
                byte[] payload = Encoding.ASCII.GetBytes(token);
                byte[] response = new byte[payload.Length];
                try
                {
                    if (socket.Send(payload) != payload.Length)
                        throw new InvalidOperationException("Partial probe send.");
                    int bytesRead = socket.Receive(response);
                    if (tcp)
                    {
                        while (bytesRead > 0 && bytesRead < response.Length)
                        {
                            int next = socket.Receive(response, bytesRead, response.Length - bytesRead, SocketFlags.None);
                            if (next == 0) break;
                            bytesRead += next;
                        }
                    }
                    bool echoed = bytesRead == payload.Length && Encoding.ASCII.GetString(response) == token;
                    Log(echoed ? "echo" : "invalid_reply", args[0], socket.LocalEndPoint, target, token);
                    if (!echoed) return 1;
                }
                catch (SocketException error)
                {
                    Log("io_" + error.SocketErrorCode, args[0], socket.LocalEndPoint, target, token);
                    return 1;
                }
                if (i + 1 < attempts) Thread.Sleep(500);
            }
            return 0;
        }
    }

    private static void Log(string result, string protocol, EndPoint local, EndPoint remote, string token)
    {
        Console.WriteLine(String.Join(",", DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            Process.GetCurrentProcess().Id.ToString(CultureInfo.InvariantCulture),
            protocol, result, Convert.ToString(local), Convert.ToString(remote), token));
    }
}
