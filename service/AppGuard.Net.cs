// Socket attribution from the IP Helper owner-PID tables, and pure classifiers over snapshots.
// Classifiers never return or log observed remote addresses; they report counts and match indexes.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace MihomoAppGuard
{
    public enum SocketProtocol { Tcp, Udp }

    public sealed class SocketRow
    {
        public SocketProtocol Protocol;
        public IPAddress LocalAddress;
        public int LocalPort;
        public IPAddress RemoteAddress;  // null for UDP
        public int RemotePort;
        public int State;                // MIB_TCP_STATE; 0 for UDP
        public int Pid;

        public const int StateListen = 2;
        public const int StateEstablished = 5;
    }

    public interface ISocketTable
    {
        List<SocketRow> Snapshot();
        /// <summary>Full Win32 image path, or null when the process exited or cannot be opened.</summary>
        string ImageOf(int pid);
    }

    public sealed class IpHelperSocketTable : ISocketTable
    {
        private const int AfInet = 2, AfInet6 = 23;
        private const int TcpTableOwnerPidAll = 5;
        private const int UdpTableOwnerPid = 1;
        private const uint ErrorInsufficientBuffer = 122;

        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, int reserved);
        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, int reserved);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);

        public List<SocketRow> Snapshot()
        {
            var rows = new List<SocketRow>();
            ReadTcp(AfInet, rows);
            ReadTcp(AfInet6, rows);
            ReadUdp(AfInet, rows);
            ReadUdp(AfInet6, rows);
            return rows;
        }

        public string ImageOf(int pid)
        {
            if (pid <= 4) return null;
            IntPtr h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
            }
            finally { CloseHandle(h); }
        }

        private delegate uint TableReader(IntPtr table, ref int size);

        private static IntPtr ReadTable(TableReader reader)
        {
            int size = 0;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                IntPtr mem = size == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(size);
                uint r = reader(mem, ref size);
                if (r == 0 && mem != IntPtr.Zero) return mem;
                if (mem != IntPtr.Zero) Marshal.FreeHGlobal(mem);
                if (r != ErrorInsufficientBuffer && !(r == 0 && mem == IntPtr.Zero)) throw new Win32Exception((int)r);
                size += 4096;
            }
            throw new InvalidOperationException("Socket table kept growing.");
        }

        private static void ReadTcp(int af, List<SocketRow> rows)
        {
            IntPtr table = ReadTable(delegate(IntPtr t, ref int s) { return GetExtendedTcpTable(t, ref s, false, af, TcpTableOwnerPidAll, 0); });
            try
            {
                int count = Marshal.ReadInt32(table);
                int rowSize = af == AfInet ? 24 : 56;
                IntPtr p = IntPtr.Add(table, 4);
                for (int i = 0; i < count; i++, p = IntPtr.Add(p, rowSize))
                {
                    var row = new SocketRow { Protocol = SocketProtocol.Tcp };
                    if (af == AfInet)
                    {
                        row.State = Marshal.ReadInt32(p, 0);
                        row.LocalAddress = new IPAddress((uint)Marshal.ReadInt32(p, 4));
                        row.LocalPort = Port(Marshal.ReadInt32(p, 8));
                        row.RemoteAddress = new IPAddress((uint)Marshal.ReadInt32(p, 12));
                        row.RemotePort = Port(Marshal.ReadInt32(p, 16));
                        row.Pid = Marshal.ReadInt32(p, 20);
                    }
                    else
                    {
                        row.LocalAddress = new IPAddress(Bytes(p, 0, 16), (uint)Marshal.ReadInt32(p, 16));
                        row.LocalPort = Port(Marshal.ReadInt32(p, 20));
                        row.RemoteAddress = new IPAddress(Bytes(p, 24, 16), (uint)Marshal.ReadInt32(p, 40));
                        row.RemotePort = Port(Marshal.ReadInt32(p, 44));
                        row.State = Marshal.ReadInt32(p, 48);
                        row.Pid = Marshal.ReadInt32(p, 52);
                    }
                    rows.Add(row);
                }
            }
            finally { Marshal.FreeHGlobal(table); }
        }

        private static void ReadUdp(int af, List<SocketRow> rows)
        {
            IntPtr table = ReadTable(delegate(IntPtr t, ref int s) { return GetExtendedUdpTable(t, ref s, false, af, UdpTableOwnerPid, 0); });
            try
            {
                int count = Marshal.ReadInt32(table);
                int rowSize = af == AfInet ? 12 : 28;
                IntPtr p = IntPtr.Add(table, 4);
                for (int i = 0; i < count; i++, p = IntPtr.Add(p, rowSize))
                {
                    var row = new SocketRow { Protocol = SocketProtocol.Udp };
                    if (af == AfInet)
                    {
                        row.LocalAddress = new IPAddress((uint)Marshal.ReadInt32(p, 0));
                        row.LocalPort = Port(Marshal.ReadInt32(p, 4));
                        row.Pid = Marshal.ReadInt32(p, 8);
                    }
                    else
                    {
                        row.LocalAddress = new IPAddress(Bytes(p, 0, 16), (uint)Marshal.ReadInt32(p, 16));
                        row.LocalPort = Port(Marshal.ReadInt32(p, 20));
                        row.Pid = Marshal.ReadInt32(p, 24);
                    }
                    rows.Add(row);
                }
            }
            finally { Marshal.FreeHGlobal(table); }
        }

        private static int Port(int raw) { return ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF); }

        private static byte[] Bytes(IntPtr p, int offset, int length)
        {
            var b = new byte[length];
            Marshal.Copy(IntPtr.Add(p, offset), b, 0, length);
            return b;
        }
    }

    public enum ListenerVerdict { Owned, NotListening, Foreign }

    public sealed class ListenerResult
    {
        public ListenerVerdict Verdict;
        public int ForeignListenerCount;
        public string Detail;
    }

    public enum FirstHopVerdict { Match, Mismatch, NoActiveUpstream, NotObservable, ProxyNotRunning }

    public sealed class FirstHopResult
    {
        public FirstHopVerdict Verdict;
        public int ObservedPeers;
        public int MatchedPeers;
        public int UnexpectedPeers;
        public string Detail;
    }

    public sealed class SelectedSocketAudit
    {
        public int SelectedProcesses;
        public int ProtectedPathSockets;   // established to 127.0.0.1:port
        public int OtherLoopbackSockets;   // inbound or other loopback (allowed for accept only)
        public int NonLoopbackSockets;     // must be 0 while rules are effective
        public int UnattributedProcesses;  // owners whose image could not be read
    }

    public static class SocketClassifier
    {
        public static bool IsLoopback(IPAddress ip)
        {
            if (ip == null) return false;
            // Dual-stack sockets appear in the IPv6 table as IPv4-mapped addresses.
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            return IPAddress.IsLoopback(ip);
        }

        /// <summary>Every TCP listener on the protected port (any address, IPv4 or IPv6) must belong to the proxy image.</summary>
        public static ListenerResult CheckListener(IList<SocketRow> rows, int port, string proxyImage, Func<int, string> imageOf, int expectedPid = 0)
        {
            int owned = 0, foreign = 0;
            foreach (SocketRow r in rows)
            {
                if (r.Protocol != SocketProtocol.Tcp || r.State != SocketRow.StateListen || r.LocalPort != port) continue;
                string image = imageOf(r.Pid);
                if ((expectedPid == 0 || r.Pid == expectedPid) && image != null &&
                    string.Equals(image, proxyImage, StringComparison.OrdinalIgnoreCase)) owned++;
                else foreign++;
            }
            if (foreign > 0) return new ListenerResult { Verdict = ListenerVerdict.Foreign, ForeignListenerCount = foreign,
                Detail = "The protected port has a listener that is not the protected proxy image." };
            if (owned == 0) return new ListenerResult { Verdict = ListenerVerdict.NotListening, Detail = "No listener on the protected port." };
            return new ListenerResult { Verdict = ListenerVerdict.Owned, Detail = "Protected port is owned by the protected proxy image." };
        }

        public static bool HasProxyConnection(IList<SocketRow> rows, int expectedPid, int proxyPort, IPEndPoint client)
        {
            foreach (SocketRow r in rows)
                if (r.Pid == expectedPid && r.Protocol == SocketProtocol.Tcp && r.State == SocketRow.StateEstablished &&
                    r.LocalPort == proxyPort && SameAddress(IPAddress.Loopback, r.LocalAddress) &&
                    r.RemotePort == client.Port && SameAddress(client.Address, r.RemoteAddress)) return true;
            return false;
        }

        /// <summary>
        /// Compares the established upstream TCP peers of the protected proxy process with the configured first hops.
        /// Loopback peers are its clients and are ignored. UDP peers are not in the socket table.
        /// </summary>
        public static FirstHopResult CheckFirstHop(IList<SocketRow> rows, int proxyPid, IList<HopEndpoint> hops)
        {
            if (proxyPid <= 0) return new FirstHopResult { Verdict = FirstHopVerdict.ProxyNotRunning, Detail = "Protected proxy is not running." };
            bool anyTcpHop = false;
            foreach (HopEndpoint h in hops) if (h.Protocol == "tcp") anyTcpHop = true;
            var result = new FirstHopResult();
            foreach (SocketRow r in rows)
            {
                if (r.Pid != proxyPid || r.Protocol != SocketProtocol.Tcp || r.State != SocketRow.StateEstablished) continue;
                if (IsLoopback(r.RemoteAddress)) continue;
                result.ObservedPeers++;
                bool matched = false;
                foreach (HopEndpoint h in hops)
                    if (h.Protocol == "tcp" && h.Port == r.RemotePort && SameAddress(h.ParsedAddress, r.RemoteAddress)) { matched = true; break; }
                if (matched) result.MatchedPeers++; else result.UnexpectedPeers++;
            }
            if (result.UnexpectedPeers > 0)
            {
                result.Verdict = FirstHopVerdict.Mismatch;
                result.Detail = result.UnexpectedPeers + " upstream socket(s) of the protected proxy do not match a configured first hop.";
            }
            else if (result.ObservedPeers > 0)
            {
                result.Verdict = FirstHopVerdict.Match;
                result.Detail = "All " + result.ObservedPeers + " observed upstream socket(s) match a configured first hop.";
            }
            else if (!anyTcpHop)
            {
                result.Verdict = FirstHopVerdict.NotObservable;
                result.Detail = "First hops use UDP; peers are not observable from the socket table.";
            }
            else
            {
                result.Verdict = FirstHopVerdict.NoActiveUpstream;
                result.Detail = "No established upstream socket to observe. Generate protected traffic and check again.";
            }
            return result;
        }

        public static bool SameAddress(IPAddress expected, IPAddress observed)
        {
            if (expected == null || observed == null) return false;
            if (observed.AddressFamily == AddressFamily.InterNetworkV6 && observed.IsIPv4MappedToIPv6) observed = observed.MapToIPv4();
            if (observed.AddressFamily == AddressFamily.InterNetworkV6) observed = new IPAddress(observed.GetAddressBytes()); // drop scope
            return expected.Equals(observed);
        }

        public static SelectedSocketAudit AuditSelected(IList<SocketRow> rows, ICollection<string> selectedImages, int proxyPort, Func<int, string> imageOf)
        {
            var audit = new SelectedSocketAudit();
            var images = new Dictionary<int, string>();
            var selectedPids = new HashSet<int>();
            foreach (SocketRow r in rows)
            {
                string image;
                if (!images.TryGetValue(r.Pid, out image))
                {
                    image = imageOf(r.Pid);
                    images[r.Pid] = image;
                    if (image == null && r.Pid > 4) audit.UnattributedProcesses++;
                }
                if (image == null || !Contains(selectedImages, image)) continue;
                selectedPids.Add(r.Pid);
                if (r.Protocol != SocketProtocol.Tcp || r.State != SocketRow.StateEstablished) continue;
                if (IsLoopback(r.RemoteAddress))
                {
                    if (r.RemotePort == proxyPort) audit.ProtectedPathSockets++;
                    else audit.OtherLoopbackSockets++;
                }
                else audit.NonLoopbackSockets++;
            }
            audit.SelectedProcesses = selectedPids.Count;
            return audit;
        }

        private static bool Contains(ICollection<string> set, string value)
        {
            foreach (string s in set) if (string.Equals(s, value, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
    }
}
