// Entry point for MihomoAppGuard.exe: the Windows service, the tray-bound session host, and CLI verbs.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace MihomoAppGuard
{
    public sealed class AppGuardService : ServiceBase
    {
        private AppGuardEngine engine;
        private PipeServer server;
        private IRuleExecutor executor;

        public AppGuardService()
        {
            ServiceName = AppGuardConstants.ServiceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = true;
        }

        protected override void OnStart(string[] args)
        {
            // Two package policy commands and their helper restarts can outlast the default SCM wait hint.
            RequestAdditionalTime(300000);
            // Take ownership of the machine-state directory before reading anything from it.
            FilePolicyStore.EnsureProtectedDirectory(FilePolicyStore.DefaultDirectory);
            HostParts parts = Program.CreateHost(Hosting.Persistent);
            executor = parts.Executor;
            engine = parts.Engine;
            engine.Start(true);
            server = new PipeServer(AppGuardConstants.PipeName, engine, new ElevatedAdminAuthorizer(), AppGuardConstants.RequestTimeoutMs);
            server.Start();
        }

        protected override void OnStop() { Shutdown(); }
        protected override void OnShutdown() { Shutdown(); }

        // Stopping the service (crash, upgrade, SCM stop, OS shutdown) leaves persistent rules in place.
        // Protected applications fail closed until the service starts again or a user disables protection.
        private void Shutdown()
        {
            if (server != null) { server.Dispose(); server = null; }
            if (engine != null) { engine.Dispose(); engine = null; }
            if (executor != null) { executor.Dispose(); executor = null; }
        }
    }

    public sealed class HostParts
    {
        public IRuleExecutor Executor;
        public AppGuardEngine Engine;
    }

    public static class Program
    {
        public const string SessionPipeName = AppGuardConstants.PipeName + ".session";

        public static string ExePath { get { return Assembly.GetExecutingAssembly().Location; } }
        public static string InstallRoot { get { return Path.GetDirectoryName(ExePath); } }
        public static string PolicyPath { get { return Path.Combine(FilePolicyStore.DefaultDirectory, "app-policy.json"); } }

        public static HostParts CreateHost(Hosting hosting)
        {
            var executor = new WfpRuleExecutor(hosting);
            var sockets = new IpHelperSocketTable();
            string work = Path.Combine(FilePolicyStore.DefaultDirectory, "protected-run");
            var supervisor = new ProxySupervisor(sockets, work);
            var options = new EngineOptions {
                InstallRoot = InstallRoot,
                HandoverPlanInstalled = IsPlanInstalled,
                CleanupUnusedPackageTags = PackageTagPolicy.CleanupUnused,
                ConfigurePackageTag = delegate(string family, bool enabled) {
                    var tag = new PackageTagPolicy(family);
                    if (enabled)
                    {
                        tag.SetInstalled(true);
                        PackageProcessTags.RequireTaggedProcesses(tag.Family, tag.Tag);
                    }
                    else tag.RemoveIfUnused();
                },
                VerifyPackageTag = family => new PackageTagPolicy(family).VerifyInstalled(),
                VerifyPackageProcesses = family => PackageProcessTags.RequireTaggedProcesses(
                    family, RulePlanner.PackageTagForFamily(family), false),
                ConfigureSystemDns = hosting == Hosting.Persistent ? (Action<bool>)SystemDnsPolicy.SetLoopbackRoute : null
            };
            var store = new FilePolicyStore(PolicyPath) { UntrustedWriter = FileTrust.UntrustedWriter };
            var engine = new AppGuardEngine(hosting, executor, store, sockets, supervisor, options);
            return new HostParts { Executor = executor, Engine = engine };
        }

        private static bool IsPlanInstalled(RulePlan plan, IList<byte[]> expectedAppIds)
        {
            using (var reader = new WfpRuleExecutor(plan.Hosting))
            {
                InstalledState state = reader.Inspect(plan);
                if (!state.Complete) return false;
                for (int i = 0; i < expectedAppIds.Count; i++)
                {
                    byte[] id;
                    if (!state.InstalledAppIds.TryGetValue(i, out id) ||
                        !System.Linq.Enumerable.SequenceEqual(id, expectedAppIds[i])) return false;
                }
                return true;
            }
        }

        public static int Main(string[] args)
        {
            if (args.Length == 0)
            {
                ServiceBase.Run(new AppGuardService());
                return 0;
            }
            try
            {
                switch (args[0])
                {
                    case "--session": return RunSession(args);
                    case "--emergency-remove": return EmergencyRemove();
                    case "--status": return Client("status", null, Has(args, "--session"));
                    case "--disable": return Client("disable", null, Has(args, "--session"));
                    case "--verify-now": return Client("verify-now", null, Has(args, "--session"));
                    case "--get-policy": return Client("get-policy", null, Has(args, "--session"));
                    case "--launch-protected-package":
                        if (args.Length < 2) return Usage();
                        return LaunchProtectedPackage(args[1], Has(args, "--session"));
                    case "--apply":
                    {
                        if (args.Length < 2) return Usage();
                        var extra = new Dictionary<string, object>();
                        extra["Policy"] = PolicyJson.ParseValue(File.ReadAllText(args[1], Encoding.UTF8));
                        return Client("apply", extra, Has(args, "--session"));
                    }
                    case "--uninstall-check": return UninstallCheck();
                    default: return Usage();
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("ERROR: " + ex.Message);
                return 1;
            }
        }

        private static bool Has(string[] args, string flag)
        {
            return Array.IndexOf(args, flag) > 0;
        }

        private static int Usage()
        {
            Console.Error.WriteLine("MihomoAppGuard.exe [--status|--disable|--verify-now|--get-policy] [--session]");
            Console.Error.WriteLine("MihomoAppGuard.exe --apply POLICY.json [--session]");
            Console.Error.WriteLine("MihomoAppGuard.exe --launch-protected-package PACKAGE_FAMILY [--session]  (ordinary desktop user)");
            Console.Error.WriteLine("MihomoAppGuard.exe --session --parent PID   (tray-bound host; rules end when PID exits)");
            Console.Error.WriteLine("MihomoAppGuard.exe --emergency-remove       (elevated; removes product-owned rules only)");
            Console.Error.WriteLine("MihomoAppGuard.exe --uninstall-check        (exit 0 when no product rules remain)");
            return 2;
        }

        private static bool IsElevated()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        private static int Client(string command, Dictionary<string, object> extra, bool session)
        {
            string pipe = session ? SessionPipeName : AppGuardConstants.PipeName;
            var req = extra != null ? new Dictionary<string, object>(extra) : new Dictionary<string, object>();
            req["Command"] = command;
            var json = new JavaScriptSerializer { MaxJsonLength = AppGuardConstants.MaxFrameBytes };
            // verify-now can run a 15 s egress check plus a first-hop check; leave room for both.
            // App Control may refresh two policies and restart two packaged helpers.
            // Keep the pipe connection deadline short while allowing the serialized mutation to finish.
            int responseTimeout = command == "apply" || command == "disable" ? 600000 : 45000;
            string reply = AppGuardClient.Send(pipe, json.Serialize(req), ExePath, 30000,
                responseTimeoutMs: responseTimeout);
            Console.WriteLine(reply);
            var d = PolicyJson.ParseValue(reply) as Dictionary<string, object>;
            object ok;
            return d != null && d.TryGetValue("Ok", out ok) && ok is bool && (bool)ok ? 0 : 1;
        }

        [ComImport, Guid("2e941141-7f97-4756-ba1d-9decde894a3d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IApplicationActivationManager
        {
            [PreserveSig]
            int ActivateApplication([MarshalAs(UnmanagedType.LPWStr)] string app,
                [MarshalAs(UnmanagedType.LPWStr)] string arguments, uint options, out uint processId);
        }

        private static int LaunchProtectedPackage(string packageFamily, bool session)
        {
            string family = PolicyJson.NormalizeSupportedPackageFamily(packageFamily);
            int desktopSession;
            using (Process self = Process.GetCurrentProcess()) desktopSession = self.SessionId;
            if (desktopSession == 0 || IsElevated())
                throw new InvalidOperationException("Launch as the ordinary user in the interactive desktop session.");

            var json = new JavaScriptSerializer { MaxJsonLength = AppGuardConstants.MaxFrameBytes };
            string pipe = session ? SessionPipeName : AppGuardConstants.PipeName;
            string request = json.Serialize(new Dictionary<string, object> { { "Command", "status" } });
            var reply = PolicyJson.ParseValue(AppGuardClient.Send(pipe, request, ExePath, 5000, !session)) as Dictionary<string, object>;
            int port = ProtectedPackageLaunchPort(reply, family);

            bool chatgpt = family == "OpenAI.Codex_2p2nqsd0c76g0";
            string processName = chatgpt ? "ChatGPT" : "Claude";
            Process[] candidates = Process.GetProcessesByName(processName);
            try
            {
                foreach (Process candidate in candidates)
                    if (candidate.SessionId == desktopSession)
                        throw new InvalidOperationException("Close the existing " + processName + " desktop app before starting with protected settings.");
            }
            finally { foreach (Process candidate in candidates) candidate.Dispose(); }

            string arguments = "--proxy-server=http://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture);
            var clsid = new Guid("45ba127d-10a8-46ea-8ab7-56ea9078943c");
            var activation = (IApplicationActivationManager)Activator.CreateInstance(Type.GetTypeFromCLSID(clsid, true));
            try
            {
                uint pid;
                Marshal.ThrowExceptionForHR(activation.ActivateApplication(family + (chatgpt ? "!App" : "!Claude"), arguments, 0, out pid));
                Console.WriteLine("App launch requested with the dedicated proxy. ICE candidate addresses are controlled by the application.");
            }
            finally { Marshal.ReleaseComObject(activation); }
            return 0;
        }

        internal static int ProtectedPackageLaunchPort(Dictionary<string, object> reply, string family)
        {
            object ok, raw;
            var state = reply != null && reply.TryGetValue("Ok", out ok) && Object.Equals(ok, true) &&
                reply.TryGetValue("Status", out raw) ? raw as Dictionary<string, object> : null;
            if (state != null && state.TryGetValue("RulesActive", out raw) && Object.Equals(raw, true) &&
                state.TryGetValue("ProxyListenerVerified", out raw) && Object.Equals(raw, true) &&
                state.TryGetValue("Identities", out raw))
            {
                var entries = raw as System.Collections.IEnumerable;
                if (entries != null)
                {
                    foreach (object entry in entries)
                    {
                        var identity = entry as Dictionary<string, object>;
                        if (identity == null || !identity.TryGetValue("PackageFamily", out raw) || !Object.Equals(raw, family) ||
                            !identity.TryGetValue("Verified", out raw) || !Object.Equals(raw, true)) continue;
                        var proxy = state.TryGetValue("Proxy", out raw) ? raw as Dictionary<string, object> : null;
                        if (proxy != null && proxy.TryGetValue("Port", out raw) && raw is int && (int)raw > 0 && (int)raw <= 65535)
                            return (int)raw;
                    }
                }
            }
            throw new InvalidOperationException("The selected package and the protected proxy listener must both be verified before launch.");
        }

        /// <summary>
        /// Idempotent and usable when the service is broken: removes only product-owned persistent and prototype
        /// objects, then records the policy as disabled so a restarted service does not reinstall them.
        /// </summary>
        private static int EmergencyRemove()
        {
            if (!IsElevated()) { Console.Error.WriteLine("ERROR: run from an elevated administrator prompt."); return 1; }
            int exit = 0;
            // A running service would re-install its in-memory plan on its next self-heal, so stop it first.
            // Its persistent rules stay until the removal below; a session host must be stopped by closing its tray.
            try
            {
                using (var sc = new ServiceController(AppGuardConstants.ServiceName))
                {
                    if (sc.Status != ServiceControllerStatus.Stopped)
                    {
                        if (sc.Status != ServiceControllerStatus.StopPending) sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                        Console.WriteLine("service: stopped (start it again with: sc start " + AppGuardConstants.ServiceName + ")");
                    }
                }
            }
            catch (InvalidOperationException ex)
            {
                var error = ex.InnerException as System.ComponentModel.Win32Exception;
                if (error == null || error.NativeErrorCode != 1060)
                {
                    Console.Error.WriteLine("service: could not confirm stop (" + ex.Message + "); rules retained");
                    return 1;
                }
                Console.WriteLine("service: not installed");
            }
            catch (System.ServiceProcess.TimeoutException)
            {
                Console.Error.WriteLine("service: did not stop within 30 s; rules retained");
                return 1;
            }
            try
            {
                var store = new FilePolicyStore(PolicyPath);
                string json = store.Load();
                if (json != null)
                {
                    AppPolicy p;
                    try { p = PolicyJson.Parse(json).Policy; }
                    catch (PolicyException) { p = AppPolicy.CreateDisabledDefault(); }
                    p.Enabled = false;
                    store.Save(PolicyJson.Serialize(p));
                    Console.WriteLine("policy: marked disabled");
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("policy: could not mark disabled; rules retained: " + ex.Message);
                return 1;
            }
            if (!TryEmergencyCleanup("DNS route", () => SystemDnsPolicy.SetLoopbackRoute(false))) exit = 1;
            bool rulesRemoved = TryEmergencyCleanup("WFP rules", delegate {
                foreach (string line in WfpRuleExecutor.EmergencyRemove()) Console.WriteLine(line);
                if (WfpRuleExecutor.AnyProductObjectsPresent()) throw new InvalidOperationException("Product WFP objects remain.");
            });
            if (!rulesRemoved) exit = 1;
            // If rules remain, removing their package identity tags could create a direct path.
            if (rulesRemoved && !TryEmergencyCleanup("package tags", () => PackageTagPolicy.CleanupAll(false))) exit = 1;
            Console.WriteLine(exit == 0 ? "EMERGENCY_REMOVE_OK" : "EMERGENCY_REMOVE_INCOMPLETE");
            return exit;
        }

        private static bool TryEmergencyCleanup(string step, Action cleanup)
        {
            try { cleanup(); return true; }
            catch (Exception ex)
            {
                Console.Error.WriteLine(step + ": " + ex.Message + " (safe to retry)");
                return false;
            }
        }

        private static int UninstallCheck()
        {
            bool present = WfpRuleExecutor.AnyProductObjectsPresent();
            if (!present)
            {
                try
                {
                    PackageTagPolicy.CleanupAll(true);
                    SystemDnsPolicy.RequireNoOwnedRoute();
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("Application protection cleanup could not be verified: " + ex.Message);
                    return 3;
                }
            }
            Console.WriteLine(present ? "APP_RULES_PRESENT" : "APP_RULES_ABSENT");
            return present ? 3 : 0;
        }

        private static int RunSession(string[] args)
        {
            if (!IsElevated()) { Console.Error.WriteLine("ERROR: the session host must run elevated."); return 1; }
            int parentIndex = Array.IndexOf(args, "--parent");
            int parentPid;
            if (parentIndex < 0 || parentIndex + 1 >= args.Length || !int.TryParse(args[parentIndex + 1], NumberStyles.None, CultureInfo.InvariantCulture, out parentPid))
                return Usage();
            Process parent;
            try { parent = Process.GetProcessById(parentPid); }
            catch (ArgumentException) { Console.Error.WriteLine("ERROR: parent process is not running."); return 1; }

            using (var singleton = new Mutex(false, @"Global\MihomoAppGuardSessionHost"))
            {
                bool owned;
                try { owned = singleton.WaitOne(0); }
                catch (AbandonedMutexException) { owned = true; }
                if (!owned) { Console.Error.WriteLine("ERROR: a session host is already running."); return 1; }
                try
                {
                    FilePolicyStore.EnsureProtectedDirectory(FilePolicyStore.DefaultDirectory);
                    HostParts parts = CreateHost(Hosting.Session);
                    using (parts.Executor)
                    using (parts.Engine)
                    using (var server = new PipeServer(SessionPipeName, parts.Engine, new ElevatedAdminAuthorizer(), AppGuardConstants.RequestTimeoutMs))
                    {
                        parts.Engine.Start(true);
                        server.Start();
                        Console.WriteLine("SESSION_HOST_READY");
                        // Rules end with this process: when the tray exits, the dynamic WFP session closes.
                        parent.WaitForExit();
                    }
                }
                finally
                {
                    try { PackageTagPolicy.CleanupUnused(); }
                    finally { singleton.ReleaseMutex(); }
                }
            }
            return 0;
        }
    }

}
