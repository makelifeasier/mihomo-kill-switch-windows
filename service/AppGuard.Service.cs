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
        private ModeTransitionBroker modeBroker;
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
            modeBroker = new ModeTransitionBroker(engine);
            modeBroker.ProtectServiceTransition(false);
            engine.Start(true);
            server = new PipeServer(AppGuardConstants.PipeName, modeBroker, new ElevatedAdminAuthorizer(), AppGuardConstants.RequestTimeoutMs);
            server.Start();
        }

        protected override void OnStop() { Shutdown(); }
        protected override void OnShutdown() { Shutdown(); }

        // Stopping the service (crash, upgrade, SCM stop, OS shutdown) leaves persistent rules in place.
        // Protected applications fail closed until the service starts again or a user disables protection.
        private void Shutdown()
        {
            if (modeBroker != null) { modeBroker.ProtectServiceTransition(true); modeBroker = null; }
            if (server != null) { server.Dispose(); server = null; }
            if (engine != null) { engine.Dispose(); engine = null; }
            if (executor != null) { executor.Dispose(); executor = null; }
        }
    }

    internal sealed class ModeTransitionBroker : IRequestHandler
    {
        private static readonly string[] ClaudeHosts = {
            "claude.ai", "claude.com", "anthropic.com", "api.anthropic.com", "anthropic.auth0.com",
            "claudeusercontent.com", "claudemcpcontent.com", "clau.de", "claude.app", "claude.dev", "ant.dev"
        };

        private readonly IRequestHandler applications;
        private readonly FilePolicyStore store;
        private readonly object modeLock = new object();
        private bool shuttingDown;

        public ModeTransitionBroker(IRequestHandler applications)
        {
            this.applications = applications;
            string path = Path.Combine(FilePolicyStore.DefaultDirectory, "mode-interlock.json");
            store = new FilePolicyStore(path) { UntrustedWriter = FileTrust.UntrustedWriter };
        }

        private static string Value(Dictionary<string, object> data, string key)
        {
            object item;
            return data != null && data.TryGetValue(key, out item) ? item as string : null;
        }

        private static void RequireHeld()
        {
            if (!ClashKillSwitch.PersistentModeHoldVerified()) ClashKillSwitch.SetPersistentModeHold(true);
            if (!ClashKillSwitch.PersistentModeHoldVerified())
                throw new InvalidOperationException("Could not verify the mode interlock in WFP.");
        }

        internal void ProtectServiceTransition(bool stopping)
        {
            lock (modeLock)
            {
                shuttingDown = stopping;
                Dictionary<string, object> policy;
                try { policy = ReadPolicy(); }
                catch (PolicyException)
                {
                    RequireHeld();
                    return;
                }
                string mode = Value(policy, "mode");
                if ((mode == "global" && (stopping || !ClashKillSwitch.HasGlobalPacketPolicy())) ||
                    (mode == "rule" && !ClashKillSwitch.RuleBoundaryVerified()))
                    RequireHeld();
            }
        }

        private static void InstallRuleBoundary(Dictionary<string, object> request)
        {
            uint interfaceIndex;
            string core = Value(request, "Core");
            if (!UInt32.TryParse(Value(request, "InterfaceIndex"), out interfaceIndex) || interfaceIndex == 0 ||
                String.IsNullOrEmpty(core) || !Path.IsPathRooted(core) || FileTrust.UntrustedWriter(core) != null)
                throw new PolicyException("Rule mode must confirm a live TUN interface and an approved core image.");

            string manifest = Path.Combine(Path.GetDirectoryName(Program.ExePath), "managed-core.sha256");
            if (FileTrust.UntrustedWriter(manifest) != null || new FileInfo(manifest).Length > 80 ||
                !String.Equals(File.ReadAllText(manifest).Trim(), FileTrust.Sha256(core), StringComparison.OrdinalIgnoreCase))
                throw new PolicyException("Rule mode core does not match the installed approval.");

            string path = Path.Combine(FilePolicyStore.DefaultDirectory, "rule-relay.json");
            var relayStore = new FilePolicyStore(path) { UntrustedWriter = FileTrust.UntrustedWriter };
            string relayJson = relayStore.Load();
            if (relayJson == null)
            {
                ClashKillSwitch.SetRuleBoundary(true, interfaceIndex, core, addApplicationHops: WfpRuleExecutor.AddApplicationRuleFirstHops);
            }
            else
            {
                var relay = PolicyJson.ParseValue(relayJson) as Dictionary<string, object>;
                string image = Value(relay, "Executable");
                string expectedHash = Value(relay, "Sha256");
                string protocol = Value(relay, "Protocol");
                ushort port;
                System.Net.IPAddress address;
                if (relay == null || String.IsNullOrEmpty(image) || !Path.IsPathRooted(image) ||
                    String.Equals(Path.GetFullPath(core), Path.GetFullPath(image), StringComparison.OrdinalIgnoreCase) ||
                    FileTrust.UntrustedWriter(image) != null || String.IsNullOrEmpty(expectedHash) ||
                    !String.Equals(expectedHash, FileTrust.Sha256(image), StringComparison.OrdinalIgnoreCase) ||
                    !System.Net.IPAddress.TryParse(Value(relay, "Address"), out address) ||
                    System.Net.IPAddress.IsLoopback(address) || (address.IsIPv4MappedToIPv6 || address.IsIPv6Multicast) ||
                    address.Equals(System.Net.IPAddress.Any) || address.Equals(System.Net.IPAddress.IPv6Any) ||
                    !UInt16.TryParse(Value(relay, "Port"), out port) || port == 0 ||
                    (protocol != "tcp" && protocol != "udp"))
                    throw new PolicyException("The configured Rule relay is not pinned to an approved executable and endpoint.");

                ClashKillSwitch.SetRuleBoundary(true, interfaceIndex, core, image, address, port,
                    protocol == "tcp" ? (byte)6 : (byte)17, WfpRuleExecutor.AddApplicationRuleFirstHops);
            }
            if (!ClashKillSwitch.RuleBoundaryVerified())
                throw new InvalidOperationException("The Rule egress boundary could not be verified.");
        }

        private static bool SyncSessionRuleBoundary()
        {
            if (!WfpRuleExecutor.SessionPlanExists()) return true;
            try
            {
                string result = AppGuardClient.Send(Program.SessionPipeName, "{\"Command\":\"sync-rule-boundary\"}",
                    Program.ExePath, 500, responseTimeoutMs: 2500);
                var reply = PolicyJson.ParseValue(result) as Dictionary<string, object>;
                object ok;
                return reply != null && reply.TryGetValue("Ok", out ok) && ok is bool && (bool)ok;
            }
            catch (Exception)
            {
                // The new Rule boundary still blocks the session proxy if its owner is busy or has exited.
                // The session's regular integrity check retries the reconciliation.
                return false;
            }
        }

        private static void RemoveRuleBoundary()
        {
            if (ClashKillSwitch.RuleBoundaryHasObjects())
                ClashKillSwitch.SetRuleBoundary(false, 0, null);
            if (ClashKillSwitch.RuleBoundaryHasObjects())
                throw new InvalidOperationException("The Rule egress boundary still exists.");
        }

        private void StorePolicy(Dictionary<string, object> policy)
        {
            store.Save(new JavaScriptSerializer().Serialize(policy));
        }

        private Dictionary<string, object> ReadPolicy()
        {
            string current = store.Load();
            if (current == null) return null;

            var parsed = PolicyJson.ParseValue(current) as Dictionary<string, object>;
            if (parsed == null) throw new PolicyException("Invalid mode interlock policy.");
            return parsed;
        }

        public Dictionary<string, object> Handle(string command, Dictionary<string, object> request, bool mayMutate, string caller)
        {
            if (!command.StartsWith("mode-interlock-", StringComparison.Ordinal))
                return applications.Handle(command, request, mayMutate, caller);

            lock (modeLock)
            {
                if (command != "mode-interlock-status")
                {
                    if (shuttingDown) return PipeServer.Error("service_stopping", "Mode protection is stopping and will keep its network hold.");
                    if (!mayMutate) return PipeServer.Error("access_denied", "An elevated caller is required.");
                }

                Dictionary<string, object> policy = null;
                bool awaitingGlobal = false;
                bool? sessionRuleBoundaryReady = null;
                switch (command)
                {
                    case "mode-interlock-stage":
                        string mode = Value(request, "Mode");
                        object enableClaude;
                        bool claude = request.TryGetValue("Claude", out enableClaude) && enableClaude is bool && (bool)enableClaude;
                        if ((mode != "global" && mode != "rule") || (mode == "global" && claude))
                            return PipeServer.Error("invalid_mode", "Claude protection is only available under Rule protection.");
                        RequireHeld();
                        policy = new Dictionary<string, object> {
                            { "mode", mode },
                            { "generation", Guid.NewGuid().ToString("N") },
                            { "broker", Program.ExePath },
                            { "claudeHosts", claude ? ClaudeHosts : new string[0] }
                        };
                        StorePolicy(policy);
                        break;
                    case "mode-interlock-hold":
                        RequireHeld();
                        break;
                    case "mode-interlock-conflict":
                        RequireHeld();
                        policy = ReadPolicy();
                        if (policy != null)
                        {
                            // A late confirmation from a rejected mutation must not open this hold.
                            policy["generation"] = Guid.NewGuid().ToString("N");
                            StorePolicy(policy);
                        }
                        break;
                    case "mode-interlock-confirm":
                        policy = ReadPolicy();
                        string generation = Value(request, "Generation");
                        if (policy == null || String.IsNullOrEmpty(generation) ||
                            !String.Equals(generation, Value(policy, "generation"), StringComparison.Ordinal) ||
                            !String.Equals(Value(request, "Mode"), Value(policy, "mode"), StringComparison.Ordinal))
                            return PipeServer.Error("stale_mode", "This confirmation does not match the current protective transition.");

                        if (Value(policy, "mode") == "global" && !ClashKillSwitch.HasGlobalPacketPolicy())
                        {
                            RequireHeld();
                            awaitingGlobal = true;
                            break;
                        }

                        if (Value(policy, "mode") == "rule")
                        {
                            RequireHeld();
                            InstallRuleBoundary(request);
                            sessionRuleBoundaryReady = SyncSessionRuleBoundary();
                        }
                        else if (ClashKillSwitch.RuleBoundaryHasObjects())
                        {
                            RequireHeld();
                            RemoveRuleBoundary();
                        }

                        policy["generation"] = Guid.NewGuid().ToString("N");
                        StorePolicy(policy);
                        ClashKillSwitch.SetPersistentModeHold(false);
                        if (ClashKillSwitch.ModeInterlockHasObjects())
                            return PipeServer.Error("hold_remains", "The mode interlock is still installed.");
                        break;
                    case "mode-interlock-off":
                        RequireHeld();
                        policy = new Dictionary<string, object> { { "mode", "off" }, { "claudeHosts", new string[0] } };
                        StorePolicy(policy);
                        RemoveRuleBoundary();
                        ClashKillSwitch.SetPersistentModeHold(false);
                        if (ClashKillSwitch.ModeInterlockHasObjects())
                            return PipeServer.Error("hold_remains", "The mode interlock is still installed.");
                        break;
                    case "mode-interlock-status":
                        policy = ReadPolicy();
                        break;
                    default:
                        return PipeServer.Error("unknown_command", "Unknown mode interlock command.");
                }

                object rawHosts;
                var protectedHosts = policy != null && policy.TryGetValue("claudeHosts", out rawHosts)
                    ? rawHosts as System.Collections.IList : null;
                return new Dictionary<string, object> {
                    { "Ok", true }, { "Held", ClashKillSwitch.PersistentModeHoldVerified() },
                    { "AwaitingGlobal", awaitingGlobal },
                    { "SessionRuleBoundaryReady", sessionRuleBoundaryReady },
                    { "RuleBoundary", ClashKillSwitch.RuleBoundaryVerified() },
                    { "Claude", protectedHosts != null && protectedHosts.Count != 0 },
                    { "Mode", Value(policy, "mode") }
                };
            }
        }
    }

    public sealed class HostParts
    {
        public IRuleExecutor Executor;
        public AppGuardEngine Engine;
    }

    public static class Program
    {
        private const int ReadResponseTimeoutMs = 45000;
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
                    case "--mode-interlock-hold": return Client("mode-interlock-hold", null, false);
                    case "--mode-interlock-status": return Client("mode-interlock-status", null, false);
                    case "--mode-interlock-off": return Client("mode-interlock-off", null, false);
                    case "--mode-interlock-conflict": return Client("mode-interlock-conflict", null, false);
                    case "--mode-interlock-stage":
                        if (args.Length < 2 || args.Length > 3 || (args.Length == 3 && args[2] != "--claude")) return Usage();
                        return Client("mode-interlock-stage", new Dictionary<string, object> { { "Mode", args[1] }, { "Claude", args.Length == 3 } }, false);
                    case "--mode-interlock-confirm":
                        if (args.Length != 3 && args.Length != 5) return Usage();
                        var confirmation = new Dictionary<string, object> { { "Mode", args[1] }, { "Generation", args[2] } };
                        if (args.Length == 5)
                        {
                            confirmation["Core"] = args[3];
                            confirmation["InterfaceIndex"] = args[4];
                        }
                        return Client("mode-interlock-confirm", confirmation, false);
                    case "--emergency-release-mode":
                        if (!IsElevated()) throw new UnauthorizedAccessException("An elevated caller is required.");
                        ClashKillSwitch.SetRuleBoundary(false, 0, null);
                        ClashKillSwitch.SetPersistentModeHold(false);
                        return ClashKillSwitch.ModeInterlockHasObjects() || ClashKillSwitch.RuleBoundaryHasObjects() ? 3 : 0;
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
            bool modeInterlock = command.StartsWith("mode-interlock-", StringComparison.Ordinal);
            int responseTimeout = modeInterlock ? 6000 : (command == "apply" || command == "disable" ? 600000 : ReadResponseTimeoutMs);
            int connectTimeout = modeInterlock ? 2500 : 30000;
            // Read-only service clients include the unelevated Windows link dispatcher.
            // When Windows denies image queries, authenticate its server PID through SCM.
            bool allowServicePid = !session && (command == "status" || command == "mode-interlock-status");
            string reply = AppGuardClient.Send(pipe, json.Serialize(req), ExePath, connectTimeout,
                allowInstalledServicePid: allowServicePid, responseTimeoutMs: responseTimeout);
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
            string response = AppGuardClient.Send(pipe, request, ExePath, 5000, !session,
                responseTimeoutMs: ReadResponseTimeoutMs);
            var reply = PolicyJson.ParseValue(response) as Dictionary<string, object>;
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
            if (ClashKillSwitch.ModeInterlockHasObjects() || ClashKillSwitch.RuleBoundaryHasObjects())
            {
                Console.WriteLine("MODE_INTERLOCK_PRESENT");
                return 3;
            }
            bool present = WfpRuleExecutor.AnyProductObjectsPresent();
            if (!present)
            {
                try
                {
                    PackageTagPolicy.CleanupAll(true);
                    SystemDnsPolicy.RequireNoOwnedRoute();
                    ClashKillSwitch.PruneInactiveRuleBoundary();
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
