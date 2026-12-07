// Local named-pipe protocol between the tray/CLI and the single rule writer.
// Frame: 4-byte little-endian length (1..65536) followed by a UTF-8 JSON object.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace MihomoAppGuard
{
    public static class AppGuardConstants
    {
        public const string ServiceName = "MihomoAppGuard";
        public const string ServiceDisplayName = "Mihomo Kill Switch Application Protection";
        public const string PipeName = "MihomoAppGuard.v1";
        public const int MaxFrameBytes = 64 * 1024;
        public const int RequestTimeoutMs = 5000;
        public const int MaxPipeInstances = 4;
    }

    public sealed class IpcException : Exception
    {
        public IpcException(string message) : base(message) { }
    }

    public static class Framing
    {
        public static void WriteFrame(Stream s, string json)
        {
            byte[] body = Encoding.UTF8.GetBytes(json);
            if (body.Length < 1 || body.Length > AppGuardConstants.MaxFrameBytes) throw new IpcException("Frame size out of range.");
            byte[] head = BitConverter.GetBytes(body.Length);
            if (!BitConverter.IsLittleEndian) Array.Reverse(head);
            s.Write(head, 0, 4);
            s.Write(body, 0, body.Length);
            s.Flush();
        }

        /// <summary>Reads one frame with a total deadline. Rejects bad lengths before allocating.</summary>
        public static string ReadFrame(Stream s, int timeoutMs)
        {
            var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            byte[] head = ReadExactly(s, 4, deadline);
            if (!BitConverter.IsLittleEndian) Array.Reverse(head);
            int length = BitConverter.ToInt32(head, 0);
            if (length < 1 || length > AppGuardConstants.MaxFrameBytes) throw new IpcException("Frame length " + length + " is out of range.");
            byte[] body = ReadExactly(s, length, deadline);
            try { return new UTF8Encoding(false, true).GetString(body); }
            catch (DecoderFallbackException) { throw new IpcException("Frame is not valid UTF-8."); }
        }

        private static byte[] ReadExactly(Stream s, int count, DateTime deadline)
        {
            var buffer = new byte[count];
            int read = 0;
            while (read < count)
            {
                int left = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                if (left <= 0) throw new TimeoutException("Timed out reading a frame.");
                IAsyncResult ar = s.BeginRead(buffer, read, count - read, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(left)) throw new TimeoutException("Timed out reading a frame.");
                int n = s.EndRead(ar);
                if (n <= 0) throw new IpcException("Peer closed the connection mid-frame.");
                read += n;
            }
            return buffer;
        }
    }

    /// <summary>Decides whether a connected caller may change policy. Status needs no authorization.</summary>
    public interface ICallerAuthorizer
    {
        bool MayMutate(NamedPipeServerStream pipe, out string caller);
    }

    /// <summary>Policy mutations require an elevated local administrator (or SYSTEM), checked by impersonating the client.</summary>
    public sealed class ElevatedAdminAuthorizer : ICallerAuthorizer
    {
        public bool MayMutate(NamedPipeServerStream pipe, out string caller)
        {
            bool allowed = false;
            string name = "unknown";
            try
            {
                pipe.RunAsClient(delegate
                {
                    using (WindowsIdentity id = WindowsIdentity.GetCurrent(TokenAccessLevels.Query))
                    {
                        name = id.Name;
                        // A filtered (non-elevated) admin token carries Administrators as deny-only, so IsInRole is false.
                        allowed = id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                    }
                });
            }
            catch (IOException) { allowed = false; }
            catch (UnauthorizedAccessException) { allowed = false; }
            catch (SecurityException) { allowed = false; }
            caller = name;
            return allowed;
        }
    }

    public interface IRequestHandler
    {
        /// <summary>Returns the response object. Must be thread-safe; mutating commands are serialized inside.</summary>
        Dictionary<string, object> Handle(string command, Dictionary<string, object> request, bool mayMutate, string caller);
    }

    public sealed class PipeServer : IDisposable
    {
        private static readonly string[] MutatingCommands = { "apply", "disable", "verify-now", "get-policy", "sync-rule-boundary", "mode-interlock-hold", "mode-interlock-conflict", "mode-interlock-stage", "mode-interlock-confirm", "mode-interlock-off" };
        private static readonly string[] KnownCommands = { "status", "apply", "disable", "verify-now", "get-policy", "sync-rule-boundary", "mode-interlock-hold", "mode-interlock-conflict", "mode-interlock-stage", "mode-interlock-confirm", "mode-interlock-off", "mode-interlock-status" };

        private readonly string pipeName;
        private readonly IRequestHandler handler;
        private readonly ICallerAuthorizer authorizer;
        private readonly List<Thread> workers = new List<Thread>();
        private volatile bool stopping;
        private readonly int requestTimeoutMs;

        public PipeServer(string pipeName, IRequestHandler handler, ICallerAuthorizer authorizer, int requestTimeoutMs)
        {
            this.pipeName = pipeName;
            this.handler = handler;
            this.authorizer = authorizer;
            this.requestTimeoutMs = requestTimeoutMs;
        }

        public static PipeSecurity BuildSecurity()
        {
            var sec = new PipeSecurity();
            // Remote callers are refused outright; this pipe is local-only.
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            // The hosting identity (SYSTEM for the service, the elevated administrator for a session host) needs
            // CreateNewInstance for its own additional instances. Clients verify the server process image anyway.
            using (WindowsIdentity self = WindowsIdentity.GetCurrent())
                sec.AddAccessRule(new PipeAccessRule(self.User, PipeAccessRights.FullControl, AccessControlType.Allow));
            // Local users may read status. They are not granted CreateNewInstance, so they cannot add server instances.
            var clientRights = PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes |
                               PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), clientRights, AccessControlType.Allow));
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), clientRights, AccessControlType.Allow));
            return sec;
        }

        public void Start()
        {
            for (int i = 0; i < AppGuardConstants.MaxPipeInstances; i++)
            {
                var t = new Thread(Serve) { IsBackground = true, Name = "AppGuard pipe " + i };
                workers.Add(t);
                t.Start();
            }
        }

        private void Serve()
        {
            while (!stopping)
            {
                NamedPipeServerStream pipe = null;
                try
                {
                    pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, AppGuardConstants.MaxPipeInstances,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, AppGuardConstants.MaxFrameBytes + 4, BuildSecurity());
                    IAsyncResult ar = pipe.BeginWaitForConnection(null, null);
                    while (!ar.AsyncWaitHandle.WaitOne(500)) if (stopping) return;
                    pipe.EndWaitForConnection(ar);
                    HandleOne(pipe);
                }
                catch (IOException) { Thread.Sleep(50); }
                catch (ObjectDisposedException) { }
                catch (UnauthorizedAccessException) { Thread.Sleep(1000); }
                catch (Exception) { Thread.Sleep(200); } // a worker thread must never take the host down
                finally
                {
                    // Close without DisconnectNamedPipe: disconnecting discards a reply the client has not read yet,
                    // while closing the handle leaves buffered data readable.
                    if (pipe != null) pipe.Dispose();
                }
            }
        }

        internal void HandleOne(NamedPipeServerStream pipe)
        {
            Dictionary<string, object> response;
            try
            {
                string text = Framing.ReadFrame(pipe, requestTimeoutMs);
                response = Dispatch(text, pipe);
            }
            catch (TimeoutException) { response = Error("timeout", "Request was not received in time."); }
            catch (IpcException ex) { response = Error("bad_frame", ex.Message); }
            catch (Exception ex) { response = Error("internal_error", ex.GetType().Name + ": " + ex.Message); }
            string json;
            try { json = new JavaScriptSerializer { MaxJsonLength = AppGuardConstants.MaxFrameBytes }.Serialize(response); }
            catch (InvalidOperationException) { json = "{\"Ok\":false,\"Code\":\"response_too_large\"}"; }
            try { Framing.WriteFrame(pipe, json); }
            catch (IOException) { }
            catch (IpcException) { Framing.WriteFrame(pipe, "{\"Ok\":false,\"Code\":\"response_too_large\"}"); }
        }

        private Dictionary<string, object> Dispatch(string text, NamedPipeServerStream pipe)
        {
            Dictionary<string, object> request;
            try { request = PolicyJson.ParseValue(text) as Dictionary<string, object>; }
            catch (PolicyException ex) { return Error("malformed", ex.Message); }
            if (request == null) return Error("malformed", "Request must be a JSON object.");
            object cmdObj;
            string command = request.TryGetValue("Command", out cmdObj) ? cmdObj as string : null;
            if (command == null) return Error("malformed", "Command is required.");
            if (Array.IndexOf(KnownCommands, command) < 0) return Error("unknown_command", "Unknown command.");
            bool mutating = Array.IndexOf(MutatingCommands, command) >= 0;
            string caller = "";
            bool mayMutate = false;
            if (mutating)
            {
                mayMutate = authorizer.MayMutate(pipe, out caller);
                if (!mayMutate) return Error("access_denied", "This command requires an elevated administrator.");
            }
            try { return handler.Handle(command, request, mayMutate, caller); }
            catch (PolicyException ex) { return Error("invalid_policy", ex.Message); }
        }

        public static Dictionary<string, object> Error(string code, string message)
        {
            var d = new Dictionary<string, object>();
            d["Ok"] = false;
            d["Code"] = code;
            d["Error"] = message;
            return d;
        }

        public void Dispose()
        {
            stopping = true;
            foreach (Thread t in workers) t.Join(2000);
        }
    }

    /// <summary>Client used by the tray and CLI. Verifies the server process image before trusting any reply.</summary>
    public static class AppGuardClient
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out int pid);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManager(string machine, string database, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatusEx(IntPtr service, int infoLevel, out ServiceStatusProcess status,
            int size, out int needed);
        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr service);

        [StructLayout(LayoutKind.Sequential)]
        private struct ServiceStatusProcess
        {
            public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode;
            public uint CheckPoint, WaitHint, ProcessId, ServiceFlags;
        }

        public const PipeAccessRights ClientRights = PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes;

        public static string ServerImage(NamedPipeClientStream pipe)
        {
            int pid;
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out pid)) return null;
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
            }
            finally { CloseHandle(h); }
        }

        private static bool IsInstalledServiceProcess(NamedPipeClientStream pipe)
        {
            // A standard user might be denied image queries on the LocalSystem process.
            // SCM supplies the PID of the exact registered service to callers with query-status permission.
            int pipePid;
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out pipePid) || pipePid <= 0) return false;
            try { return GetRunningServicePid(AppGuardConstants.ServiceName) == pipePid; }
            catch (System.ComponentModel.Win32Exception) { return false; }
        }

        internal static int GetRunningServicePid(string serviceName)
        {
            IntPtr manager = OpenSCManager(null, null, 1); // SC_MANAGER_CONNECT
            if (manager == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
            try
            {
                IntPtr service = OpenService(manager, serviceName, 4); // SERVICE_QUERY_STATUS
                if (service == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 1060) return 0; // Optional packaged service is not installed.
                    throw new System.ComponentModel.Win32Exception(error);
                }
                try
                {
                    ServiceStatusProcess status;
                    int needed;
                    if (!QueryServiceStatusEx(service, 0, out status, Marshal.SizeOf(typeof(ServiceStatusProcess)), out needed))
                        throw new System.ComponentModel.Win32Exception();
                    return status.CurrentState == 4 ? (int)status.ProcessId : 0; // SERVICE_RUNNING
                }
                finally { CloseServiceHandle(service); }
            }
            finally { CloseServiceHandle(manager); }
        }

        /// <param name="expectedServerImage">Full path of the installed service executable. Null skips the check (tests only).</param>
        public static string Send(string pipeName, string requestJson, string expectedServerImage, int timeoutMs,
            bool allowInstalledServicePid = false, int? responseTimeoutMs = null)
        {
            // Explicit rights: PipeDirection.InOut would request GENERIC_WRITE, which includes FILE_CREATE_PIPE_INSTANCE
            // (the same bit as FILE_APPEND_DATA). The pipe ACL deliberately withholds that right from clients.
            using (var pipe = new NamedPipeClientStream(".", pipeName, ClientRights, PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification, HandleInheritability.None))
            {
                try { pipe.Connect(timeoutMs); }
                catch (TimeoutException) { throw new IpcException("The application protection service is not reachable."); }
                if (expectedServerImage != null)
                {
                    string image = ServerImage(pipe);
                    bool verified = image != null
                        ? string.Equals(image, expectedServerImage, StringComparison.OrdinalIgnoreCase)
                        : allowInstalledServicePid && pipeName == AppGuardConstants.PipeName && IsInstalledServiceProcess(pipe);
                    if (!verified)
                        throw new IpcException("The pipe is not served by the installed application protection service.");
                }
                Framing.WriteFrame(pipe, requestJson);
                return Framing.ReadFrame(pipe, responseTimeoutMs ?? timeoutMs);
            }
        }

        public static Dictionary<string, object> Call(string command, Dictionary<string, object> extra, string expectedServerImage, int timeoutMs)
        {
            var req = extra != null ? new Dictionary<string, object>(extra) : new Dictionary<string, object>();
            req["Command"] = command;
            var json = new JavaScriptSerializer { MaxJsonLength = AppGuardConstants.MaxFrameBytes };
            string reply = Send(AppGuardConstants.PipeName, json.Serialize(req), expectedServerImage, timeoutMs);
            var d = PolicyJson.ParseValue(reply) as Dictionary<string, object>;
            if (d == null) throw new IpcException("Malformed reply.");
            return d;
        }
    }
}
