// Protected proxy supervision and route verification.
// The egress observer only ever opens a socket to IPv4 loopback; there is no direct fallback.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace MihomoAppGuard
{
    public enum EgressVerdict { Match, Mismatch, MissingExpectation, NotConfigured, ProxyUnavailable, ProxyRefused, Timeout, TlsFailure, HttpError, Malformed, Error }

    public sealed class EgressResult
    {
        public EgressVerdict Verdict;
        public string Detail;
        // Keyed hash of the observed address, stable for one service lifetime. Lets drift be seen without logging the IP.
        public string ObservedTag;
        public DateTime AtUtc = DateTime.UtcNow;
    }

    public sealed class EgressObserver
    {
        public const int MaxResponseBytes = 16 * 1024;
        private static readonly byte[] TagKey = NewKey();
        private readonly int proxyPort;
        private readonly Uri observer;
        private readonly int timeoutMs;
        private readonly Func<Stream, string, Stream> secureWrap;

        /// <param name="secureWrap">Production passes null (SslStream with default certificate validation).
        /// Offline tests pass an identity wrapper to exercise CONNECT and parsing against loopback fixtures.</param>
        public EgressObserver(int proxyPort, Uri observer, int timeoutMs, Func<Stream, string, Stream> secureWrap)
        {
            this.proxyPort = proxyPort;
            this.observer = observer;
            this.timeoutMs = timeoutMs;
            this.secureWrap = secureWrap;
        }

        private static byte[] NewKey()
        {
            var key = new byte[32];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(key);
            return key;
        }

        public static string Tag(IPAddress ip)
        {
            using (var h = new HMACSHA256(TagKey))
                return BitConverter.ToString(h.ComputeHash(ip.GetAddressBytes()), 0, 4).Replace("-", "").ToLowerInvariant();
        }

        public EgressResult Check(IList<string> expectedExitIps, Func<IPEndPoint, bool> acceptPeer = null)
        {
            if (observer == null) return new EgressResult { Verdict = EgressVerdict.NotConfigured, Detail = "No egress observer configured." };
            var clock = Stopwatch.StartNew();
            string body;
            try
            {
                using (var client = new TcpClient(AddressFamily.InterNetwork))
                {
                    client.NoDelay = true;
                    IAsyncResult connect = client.BeginConnect(IPAddress.Loopback, proxyPort, null, null);
                    if (!connect.AsyncWaitHandle.WaitOne(Remaining(clock)))
                        return Fail(EgressVerdict.Timeout, "Timed out connecting to the protected proxy.");
                    try { client.EndConnect(connect); }
                    catch (SocketException) { return Fail(EgressVerdict.ProxyUnavailable, "The protected proxy is not accepting connections."); }

                    if (acceptPeer != null && !acceptPeer((IPEndPoint)client.Client.LocalEndPoint))
                        return Fail(EgressVerdict.ProxyUnavailable, "The connected peer is not the supervised protected proxy.");

                    NetworkStream raw = client.GetStream();
                    raw.ReadTimeout = timeoutMs;
                    raw.WriteTimeout = timeoutMs;
                    string authority = observer.Host + ":" + observer.Port.ToString(CultureInfo.InvariantCulture);
                    Write(raw, "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\nProxy-Connection: close\r\n\r\n");
                    string connectHead = ReadHead(raw, clock);
                    if (connectHead == null) return Fail(EgressVerdict.Malformed, "The protected proxy returned an incomplete CONNECT response.");
                    if (!Regex.IsMatch(connectHead, @"^HTTP/1\.[01] 200\b"))
                        return Fail(EgressVerdict.ProxyRefused, "The protected proxy refused the tunnel (" + FirstLine(connectHead) + ").");

                    Stream secure;
                    try
                    {
                        if (secureWrap != null) secure = secureWrap(raw, observer.Host);
                        else
                        {
                            var ssl = new SslStream(raw, false);
                            ssl.ReadTimeout = timeoutMs;
                            ssl.WriteTimeout = timeoutMs;
                            // The csc-built executable can inherit old .NET Framework protocol defaults.
                            ssl.AuthenticateAsClient(observer.Host, null, System.Security.Authentication.SslProtocols.Tls12, false);
                            secure = ssl;
                        }
                    }
                    catch (System.Security.Authentication.AuthenticationException ex)
                    { return Fail(EgressVerdict.TlsFailure, "TLS to the observer failed: " + ex.Message); }

                    using (secure)
                    {
                        Write(secure, "GET " + observer.PathAndQuery + " HTTP/1.1\r\nHost: " + observer.Host +
                            "\r\nUser-Agent: MihomoAppGuard-verify\r\nAccept: text/plain, application/json\r\nConnection: close\r\n\r\n");
                        byte[] response = ReadAll(secure, clock);
                        string text = Encoding.UTF8.GetString(response);
                        int split = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                        if (split < 0) return Fail(EgressVerdict.Malformed, "Observer response has no header terminator.");
                        string head = text.Substring(0, split);
                        if (!Regex.IsMatch(head, @"^HTTP/1\.[01] 200\b")) return Fail(EgressVerdict.HttpError, "Observer returned " + FirstLine(head) + ".");
                        if (Regex.IsMatch(head, @"(?im)^Transfer-Encoding:\s*chunked")) return Fail(EgressVerdict.Malformed, "Chunked observer responses are not accepted.");
                        body = text.Substring(split + 4);
                    }
                }
            }
            catch (TimeoutException) { return Fail(EgressVerdict.Timeout, "The egress check timed out."); }
            catch (IOException ex)
            {
                var se = ex.InnerException as SocketException;
                if (se != null && se.SocketErrorCode == SocketError.TimedOut) return Fail(EgressVerdict.Timeout, "The egress check timed out.");
                return Fail(EgressVerdict.Error, "Egress check I/O failed: " + ex.Message);
            }
            catch (SocketException ex) { return Fail(EgressVerdict.Error, "Egress check socket error: " + ex.SocketErrorCode); }
            catch (InvalidDataException ex) { return Fail(EgressVerdict.Malformed, ex.Message); }

            IPAddress observed = ParseObservedAddress(body);
            if (observed == null) return Fail(EgressVerdict.Malformed, "Observer body does not contain exactly one IP address.");
            string tag = Tag(observed);
            if (expectedExitIps == null || expectedExitIps.Count == 0)
                return new EgressResult { Verdict = EgressVerdict.MissingExpectation, ObservedTag = tag,
                    Detail = "Egress observed through the protected path, but no expected exit IP is configured." };
            foreach (string e in expectedExitIps)
            {
                IPAddress exp;
                if (IPAddress.TryParse(e, out exp) && SocketClassifier.SameAddress(exp, observed))
                    return new EgressResult { Verdict = EgressVerdict.Match, ObservedTag = tag,
                        Detail = "Observed exit address matches an expected exit IP. This is an address match only; it does not establish route attribution or address type." };
            }
            return new EgressResult { Verdict = EgressVerdict.Mismatch, ObservedTag = tag,
                Detail = "Observed exit address is not in the expected set (address withheld; tag " + tag + ")." };
        }

        /// <summary>Accepts a bare address, a Cloudflare-trace style "ip=" line, or a small JSON object with "ip".</summary>
        public static IPAddress ParseObservedAddress(string body)
        {
            if (body == null) return null;
            string trimmed = body.Trim();
            if (trimmed.Length == 0 || trimmed.Length > 4096) return null;
            var candidates = new List<string>();
            Match json = Regex.Match(trimmed, "^\\{\\s*\"(?:ip|origin|address)\"\\s*:\\s*\"([^\"]{2,64})\"\\s*(?:,[^{}]*)?\\}$", RegexOptions.IgnoreCase);
            if (json.Success) candidates.Add(json.Groups[1].Value);
            else
            {
                foreach (Match m in Regex.Matches(trimmed, @"(?m)^ip=(\S+)\s*$")) candidates.Add(m.Groups[1].Value);
                if (candidates.Count == 0 && trimmed.IndexOf('\n') < 0) candidates.Add(trimmed);
            }
            if (candidates.Count != 1) return null;
            IPAddress ip;
            if (!IPAddress.TryParse(candidates[0], out ip) || candidates[0].IndexOf('%') >= 0) return null;
            if (ip.AddressFamily != AddressFamily.InterNetwork && ip.AddressFamily != AddressFamily.InterNetworkV6) return null;
            return ip;
        }

        private int Remaining(Stopwatch clock)
        {
            long left = timeoutMs - clock.ElapsedMilliseconds;
            if (left <= 0) throw new TimeoutException();
            return (int)left;
        }

        private static void Write(Stream s, string text)
        {
            byte[] b = Encoding.ASCII.GetBytes(text);
            s.Write(b, 0, b.Length);
            s.Flush();
        }

        private string ReadHead(Stream s, Stopwatch clock)
        {
            var buffer = new List<byte>();
            var one = new byte[1];
            while (buffer.Count < 8192)
            {
                Remaining(clock);
                int n = s.Read(one, 0, 1);
                if (n <= 0) return null;
                buffer.Add(one[0]);
                int c = buffer.Count;
                if (c >= 4 && buffer[c - 4] == 13 && buffer[c - 3] == 10 && buffer[c - 2] == 13 && buffer[c - 1] == 10)
                    return Encoding.ASCII.GetString(buffer.ToArray());
            }
            throw new InvalidDataException("CONNECT response headers are too large.");
        }

        private byte[] ReadAll(Stream s, Stopwatch clock)
        {
            var ms = new MemoryStream();
            var buf = new byte[4096];
            while (true)
            {
                Remaining(clock);
                int n = s.Read(buf, 0, buf.Length);
                if (n <= 0) break;
                ms.Write(buf, 0, n);
                if (ms.Length > MaxResponseBytes) throw new InvalidDataException("Observer response is too large.");
            }
            return ms.ToArray();
        }

        private static string FirstLine(string head)
        {
            int i = head.IndexOf('\r');
            string line = i < 0 ? head : head.Substring(0, i);
            return line.Length > 64 ? line.Substring(0, 64) : line;
        }

        private static EgressResult Fail(EgressVerdict v, string detail) { return new EgressResult { Verdict = v, Detail = detail }; }
    }

    /// <summary>Tracks one check's history and reports drift (match lost) and recovery (match regained).</summary>
    public sealed class CheckTracker
    {
        public string Name;
        public string LastVerdict = "NOT_RUN";
        public string LastDetail = "";
        public DateTime? LastRunUtc;
        public DateTime? LastMatchUtc;
        public int ConsecutiveNonMatches;
        public string LastEvent = "";
        public string LastTag;

        public string Record(string verdict, bool isMatch, string detail, string tag)
        {
            string evt = "";
            bool hadMatch = LastVerdict == "Match";
            if (LastRunUtc.HasValue && hadMatch && !isMatch) evt = "DRIFT";
            else if (LastRunUtc.HasValue && !hadMatch && isMatch && LastVerdict != "NOT_RUN") evt = "RECOVERED";
            else if (isMatch && LastTag != null && tag != null && tag != LastTag) evt = "CHANGED_WITHIN_EXPECTED_SET";
            LastVerdict = verdict;
            LastDetail = detail ?? "";
            LastRunUtc = DateTime.UtcNow;
            if (isMatch) { LastMatchUtc = LastRunUtc; ConsecutiveNonMatches = 0; } else ConsecutiveNonMatches++;
            if (tag != null) LastTag = tag;
            if (evt.Length > 0) LastEvent = evt + " at " + LastRunUtc.Value.ToString("u", CultureInfo.InvariantCulture);
            return evt;
        }
    }

    public sealed class LintResult
    {
        public List<string> Errors = new List<string>();
        public List<string> Warnings = new List<string>();
    }

    /// <summary>
    /// Conservative text checks on the dedicated proxy config. They are advisory except for settings that would
    /// expose the protected path. Egress is enforced by WFP pinning regardless of what the config says.
    /// Config contents are never echoed because they contain credentials.
    /// </summary>
    public static class ProtectedConfigLint
    {
        public static bool HasSystemDnsListener(string yaml)
        {
            Match dns = Regex.Match(yaml, @"(?m)^dns:[ \t]*(?:#[^\r\n]*)?\r?\n((?: +[^\r\n]*\r?(?:\n|$))*)");
            return dns.Success &&
                Regex.IsMatch(dns.Groups[1].Value, @"(?m)^  enable:[ \t]*true[ \t]*(?:#[^\r\n]*)?\r?$") &&
                Regex.IsMatch(dns.Groups[1].Value, @"(?m)^  listen:[ \t]*(?:127\.0\.0\.1:53|'127\.0\.0\.1:53'|""127\.0\.0\.1:53"")[ \t]*(?:#[^\r\n]*)?\r?$");
        }

        public static LintResult Check(string yaml, int port)
        {
            var r = new LintResult();
            if (yaml == null) { r.Errors.Add("Protected proxy config is unreadable."); return r; }
            string p = port.ToString(CultureInfo.InvariantCulture);
            if (Regex.IsMatch(yaml, @"(?m)^allow-lan:\s*true\b")) r.Errors.Add("allow-lan must be false for the protected proxy.");
            Match ctl = Regex.Match(yaml, @"(?m)^external-controller:\s*['""]?([^\s'""#]+)");
            if (ctl.Success && !Regex.IsMatch(ctl.Groups[1].Value, @"^(127\.0\.0\.1|\[::1\]|localhost):\d+$"))
                r.Errors.Add("external-controller must be absent or bound to loopback.");
            if (Regex.IsMatch(yaml, @"(?ms)^tun:\s*\r?\n(?:[ \t]+[^\r\n]*\r?\n)*?[ \t]+enable:\s*true\b"))
                r.Errors.Add("The protected proxy must not enable TUN.");
            if (Regex.IsMatch(yaml, @"(?m)^bind-address:\s*['""]?(\*|0\.0\.0\.0|::)['""]?\s*$"))
                r.Errors.Add("bind-address must be 127.0.0.1.");
            bool hasPort = Regex.IsMatch(yaml, @"(?m)^(mixed-port|port|socks-port):\s*" + p + @"\s*$") ||
                           Regex.IsMatch(yaml, @"(?m)^\s+port:\s*" + p + @"\s*$");
            if (!hasPort) r.Warnings.Add("No listener on the protected port was found in the config text.");
            if (!Regex.IsMatch(yaml, @"(?m)^\s*-?\s*dialer-proxy:")) r.Warnings.Add("No dialer-proxy found; the path is not a chained double hop.");
            if (!Regex.IsMatch(yaml, @"(?m)^interface-name:")) r.Warnings.Add("interface-name is not set; protected proxy egress may enter another TUN. Check per-interface captures.");
            foreach (Match m in Regex.Matches(yaml, @"(?m)^\s*-?\s*server:\s*['""]?([^\s'""#,}]+)"))
            {
                IPAddress ip;
                if (!IPAddress.TryParse(m.Groups[1].Value, out ip))
                {
                    r.Warnings.Add("A proxy server is a host name. Its lookup is outside the protected path; prefer IP literals.");
                    break;
                }
            }
            if (Regex.IsMatch(yaml, @"(?m)^\s*-\s*['""]?MATCH\s*,\s*DIRECT")) r.Warnings.Add("A MATCH,DIRECT rule exists. WFP pinning blocks DIRECT egress, so those requests will fail closed.");
            return r;
        }
    }

    public static class FileTrust
    {
        private static readonly string[] TrustedWriters = {
            "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        };
        private const FileSystemRights WriteMask = FileSystemRights.WriteData | FileSystemRights.AppendData |
            FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

        /// <summary>Returns null when the file and its ancestors are writable only by SYSTEM, Administrators or TrustedInstaller.</summary>
        public static string UntrustedWriter(string path)
        {
            FileSystemInfo cur = new FileInfo(path);
            if (!cur.Exists) return "missing: " + path;
            int depth = 0;
            while (cur != null)
            {
                if ((cur.Attributes & FileAttributes.ReparsePoint) != 0) return "reparse point: " + cur.FullName;
                FileSystemSecurity sec = cur is FileInfo ? (FileSystemSecurity)((FileInfo)cur).GetAccessControl() : ((DirectoryInfo)cur).GetAccessControl();
                if (depth < 2)
                {
                    // The owner holds implicit WRITE_DAC, so the file and its directory must be owned by a trusted principal.
                    var owner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                    if (owner == null || Array.IndexOf(TrustedWriters, owner.Value) < 0)
                        return "owner " + (owner == null ? "unknown" : owner.Value) + " of " + cur.FullName + " is not trusted";
                }
                depth++;
                foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                {
                    if (rule.AccessControlType != AccessControlType.Allow) continue;
                    if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                    if ((rule.FileSystemRights & WriteMask) == 0) continue;
                    // Ancestors only matter for delete/rename of the child, not for creating siblings.
                    if (!(cur is FileInfo) && cur.FullName != Path.GetDirectoryName(path) &&
                        (rule.FileSystemRights & (FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                          FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) == 0) continue;
                    string sid = rule.IdentityReference.Value;
                    if (Array.IndexOf(TrustedWriters, sid) < 0) return sid + " can modify " + cur.FullName;
                }
                cur = cur is FileInfo ? (FileSystemInfo)((FileInfo)cur).Directory : ((DirectoryInfo)cur).Parent;
            }
            return null;
        }

        public static string UntrustedExecutor(string path)
        {
            var file = new FileInfo(path);
            foreach (FileSystemAccessRule rule in file.GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType == AccessControlType.Allow &&
                    (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                    (rule.FileSystemRights & FileSystemRights.ExecuteFile) != 0 &&
                    Array.IndexOf(TrustedWriters, rule.IdentityReference.Value) < 0)
                    return rule.IdentityReference.Value + " can execute " + path;
            }
            return null;
        }

        public static string Sha256(string path)
        {
            using (var sha = SHA256.Create())
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
        }
    }

    public enum ProxyState { Stopped, Starting, Running, Backoff, Unavailable }

    /// <summary>
    /// Kill-on-close job: when the host process exits for any reason (stop, crash, session host killed by the tray),
    /// Windows terminates the protected proxy too, so no unsupervised instance keeps the protected port.
    /// </summary>
    internal sealed class KillOnCloseJob : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits
        {
            public long PerProcessUserTimeLimit; public long PerJobUserTimeLimit; public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize; public UIntPtr MaximumWorkingSetSize; public uint ActiveProcessLimit;
            public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct IoCounters { public ulong R, W, O, RB, WB, OB; }
        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimits
        {
            public BasicLimits Basic; public IoCounters Io; public UIntPtr ProcessMemoryLimit; public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed; public UIntPtr PeakJobMemoryUsed;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr job, int infoClass, ref ExtendedLimits info, int length);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);

        private IntPtr handle;

        public KillOnCloseJob()
        {
            handle = CreateJobObject(IntPtr.Zero, null);
            if (handle == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
            var info = new ExtendedLimits();
            info.Basic.LimitFlags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if (!SetInformationJobObject(handle, 9 /* JobObjectExtendedLimitInformation */, ref info, Marshal.SizeOf(typeof(ExtendedLimits))))
            {
                var error = new System.ComponentModel.Win32Exception();
                CloseHandle(handle);
                handle = IntPtr.Zero;
                throw error;
            }
        }

        public void Assign(Process p)
        {
            if (!AssignProcessToJobObject(handle, p.Handle)) throw new System.ComponentModel.Win32Exception();
        }

        public void Dispose()
        {
            if (handle != IntPtr.Zero) { CloseHandle(handle); handle = IntPtr.Zero; }
        }
    }

    /// <summary>
    /// Runs the dedicated protected Mihomo process. It never starts when the protected port has a foreign
    /// listener or another instance of the protected image is running, and it restarts with backoff on exit.
    /// </summary>
    public sealed class ProxySupervisor : IDisposable
    {
        private readonly object gate = new object();
        private readonly ISocketTable sockets;
        private readonly string workDir;
        private ProtectedProxySettings settings;
        private Process process;
        private KillOnCloseJob job;
        private string startedConfigHash;
        private int backoffSeconds = 2;
        private DateTime nextAttemptUtc = DateTime.MinValue;
        private bool stopping;

        public ProxyState State = ProxyState.Stopped;
        public string Detail = "Not started.";
        public DateTime? LastExitUtc;
        public int? LastExitCode;
        public int RestartCount;
        public bool ConfigDrift;
        public List<string> LintWarnings = new List<string>();

        public ProxySupervisor(ISocketTable sockets, string workDir)
        {
            this.sockets = sockets;
            this.workDir = workDir;
        }

        public int Pid
        {
            get
            {
                lock (gate)
                {
                    try { return process != null && !process.HasExited ? process.Id : 0; }
                    catch (InvalidOperationException) { return 0; }
                }
            }
        }

        public void Configure(ProtectedProxySettings next)
        {
            lock (gate)
            {
                // An explicit apply also reloads a config that drifted since start.
                bool changed = settings == null || next == null || settings.Executable != next.Executable ||
                               settings.Config != next.Config || settings.Port != next.Port || ConfigDrift;
                settings = next;
                stopping = next == null;
                if (changed) { StopProcess(); backoffSeconds = 2; nextAttemptUtc = DateTime.MinValue; }
                if (next == null) { State = ProxyState.Stopped; Detail = "Application protection is off."; }
            }
        }

        /// <summary>Called periodically by the engine. Starts, restarts, or reports the protected proxy.</summary>
        public void Tick()
        {
            lock (gate)
            {
                if (settings == null || stopping) return;
                if (process != null)
                {
                    bool exited;
                    try { exited = process.HasExited; } catch (InvalidOperationException) { exited = true; }
                    if (!exited)
                    {
                        State = ProxyState.Running;
                        CheckDrift();
                        return;
                    }
                    try { LastExitCode = process.ExitCode; } catch (InvalidOperationException) { LastExitCode = null; }
                    LastExitUtc = DateTime.UtcNow;
                    process.Dispose();
                    process = null;
                    State = ProxyState.Backoff;
                    Detail = "Protected proxy exited; protected applications fail closed until it restarts.";
                    nextAttemptUtc = DateTime.UtcNow.AddSeconds(backoffSeconds);
                    backoffSeconds = Math.Min(15, backoffSeconds * 2);
                    return;
                }
                if (DateTime.UtcNow < nextAttemptUtc) return;
                try { TryStart(); }
                catch (Exception ex) { Unavailable("Protected proxy check failed: " + ex.GetType().Name + ": " + ex.Message); }
            }
        }

        private void TryStart()
        {
            State = ProxyState.Starting;
            string why = FileTrust.UntrustedWriter(settings.Executable) ?? FileTrust.UntrustedWriter(settings.Config) ??
                FileTrust.UntrustedExecutor(settings.Executable);
            if (why != null) { Unavailable("Protected proxy files are not admin-only: " + why); return; }
            string yaml;
            try { yaml = File.ReadAllText(settings.Config); }
            catch (IOException ex) { Unavailable("Cannot read protected proxy config: " + ex.Message); return; }
            catch (UnauthorizedAccessException ex) { Unavailable("Cannot read protected proxy config: " + ex.Message); return; }
            LintResult lint = ProtectedConfigLint.Check(yaml, settings.Port);
            LintWarnings = lint.Warnings;
            if (lint.Errors.Count > 0) { Unavailable("Protected proxy config rejected: " + string.Join(" ", lint.Errors.ToArray())); return; }

            List<SocketRow> rows = sockets.Snapshot();
            ListenerResult listener = SocketClassifier.CheckListener(rows, settings.Port, settings.Executable, sockets.ImageOf);
            if (listener.Verdict == ListenerVerdict.Foreign) { Unavailable("Protected port is occupied by another program."); return; }
            if (listener.Verdict == ListenerVerdict.Owned) { Unavailable("Another instance of the protected proxy image already listens on the protected port."); return; }
            foreach (Process other in Process.GetProcesses())
            {
                using (other)
                {
                    if (other.Id <= 4) continue;
                    string image = sockets.ImageOf(other.Id);
                    if (image != null && string.Equals(image, settings.Executable, StringComparison.OrdinalIgnoreCase))
                    { Unavailable("An instance of the protected proxy image was started outside the service."); return; }
                }
            }

            // The dedicated proxy is supervised separately from the shared TUN core.
            // Its WFP plan limits egress to configured first hops, including when both cores use the same binary.
            string dedicatedModePolicy = Path.Combine(workDir, "dedicated-interlock.json");
            new FilePolicyStore(dedicatedModePolicy).Save("{\"mode\":\"off\"}");
            var psi = new ProcessStartInfo {
                FileName = settings.Executable,
                Arguments = "-d \"" + workDir + "\" -f \"" + settings.Config + "\"",
                WorkingDirectory = workDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = false,
                RedirectStandardError = false
            };
            psi.EnvironmentVariables["MIHOMO_KILLSWITCH_INTERLOCK_POLICY"] = dedicatedModePolicy;
            psi.EnvironmentVariables.Remove("MIHOMO_KILLSWITCH_INTERLOCK_BROKER");
            try
            {
                startedConfigHash = FileTrust.Sha256(settings.Config);
                if (job == null) job = new KillOnCloseJob();
                process = Process.Start(psi);
                try { job.Assign(process); }
                catch (System.ComponentModel.Win32Exception ex)
                {
                    StopProcess();
                    Unavailable("Could not bind the protected proxy lifetime to its host: " + ex.Message);
                    return;
                }
                RestartCount++;
                State = ProxyState.Running;
                ConfigDrift = false;
                Detail = "Protected proxy started.";
            }
            catch (System.ComponentModel.Win32Exception ex) { Unavailable("Protected proxy failed to start: " + ex.Message); }
        }

        private void CheckDrift()
        {
            try { ConfigDrift = startedConfigHash != null && FileTrust.Sha256(settings.Config) != startedConfigHash; }
            catch (IOException) { ConfigDrift = true; }
            catch (UnauthorizedAccessException) { ConfigDrift = true; }
            Detail = ConfigDrift
                ? "Protected proxy config changed on disk since start. The running process still uses the old config; apply again to reload."
                : "Protected proxy running.";
        }

        private void Unavailable(string why)
        {
            State = ProxyState.Unavailable;
            Detail = why;
            nextAttemptUtc = DateTime.UtcNow.AddSeconds(backoffSeconds);
            backoffSeconds = Math.Min(15, backoffSeconds * 2);
        }

        private void StopProcess()
        {
            if (process == null) return;
            try { if (!process.HasExited) { process.Kill(); process.WaitForExit(5000); } }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
            process.Dispose();
            process = null;
        }

        public void Dispose()
        {
            lock (gate)
            {
                stopping = true;
                StopProcess();
                if (job != null) { job.Dispose(); job = null; }
                State = ProxyState.Stopped;
            }
        }
    }
}
