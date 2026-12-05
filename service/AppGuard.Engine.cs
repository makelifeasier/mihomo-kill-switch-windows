// The single writer for application rules. Holds the last effective policy and never loosens
// enforcement because of a verification result.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace MihomoAppGuard
{
    public interface IPolicyStore
    {
        /// <summary>Returns null when no policy file exists.</summary>
        string Load();
        /// <summary>Atomically replaces the stored policy.</summary>
        void Save(string json);
    }

    public sealed class FilePolicyStore : IPolicyStore
    {
        private readonly string path;
        public FilePolicyStore(string path) { this.path = path; }
        public string PathName { get { return path; } }

        public static string DefaultDirectory
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "MihomoKillSwitch"); }
        }

        /// <summary>Optional trust check run before loading (production: FileTrust.UntrustedWriter).</summary>
        public Func<string, string> UntrustedWriter;

        public string Load()
        {
            if (!File.Exists(path)) return null;
            if (UntrustedWriter != null)
            {
                string why = UntrustedWriter(path);
                if (why != null) throw new PolicyException("Stored policy is not admin-only (" + why + ") and was not loaded.");
            }
            var info = new FileInfo(path);
            if (info.Length > PolicyJson.MaxDocumentBytes) throw new PolicyException("Stored policy is too large.");
            return File.ReadAllText(path, new UTF8Encoding(false, true));
        }

        public void Save(string json)
        {
            string dir = Path.GetDirectoryName(path);
            LockDirectory(dir);
            string temp = Path.Combine(dir, ".app-policy-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                File.WriteAllText(temp, json, new UTF8Encoding(false));
                if (File.Exists(path)) File.Replace(temp, path, null);
                else File.Move(temp, path);
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }

        /// <summary>
        /// Machine policy lives in a directory owned by Administrators and writable only by SYSTEM and Administrators;
        /// users get no access. Also locks the pending\ and protected\ subdirectories the tray and the user write into.
        /// </summary>
        public static void EnsureProtectedDirectory(string dir)
        {
            LockDirectory(dir);
            foreach (string sub in new[] { "pending", "protected" }) LockDirectory(Path.Combine(dir, sub));
        }

        internal static void LockDirectory(string dir)
        {
            Directory.CreateDirectory(dir);
            if ((new DirectoryInfo(dir).Attributes & FileAttributes.ReparsePoint) != 0)
                throw new PolicyException("Refusing a reparse point at " + dir + ".");
            var sec = new DirectorySecurity();
            sec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            Directory.SetAccessControl(dir, sec);
        }
    }

    public sealed class EngineOptions
    {
        public string InstallRoot;                          // directory of the service executable
        public IPathFacts PathFacts = new RealPathFacts();
        public Func<string, string> UntrustedWriter = FileTrust.UntrustedWriter;
        public Func<string, string> UntrustedExecutor = FileTrust.UntrustedExecutor;
        public Func<RulePlan, IList<byte[]>, bool> HandoverPlanInstalled;
        public Func<int, int, Uri, EgressObserver> ObserverFactory = delegate(int port, int timeout, Uri uri) { return new EgressObserver(port, uri, timeout, null); };
        public int EgressTimeoutMs = 15000;
    }

    public sealed class AppGuardEngine : IRequestHandler, IDisposable
    {
        private readonly Hosting hosting;
        private readonly IRuleExecutor executor;
        private readonly IPolicyStore store;
        private readonly ISocketTable sockets;
        private readonly ProxySupervisor supervisor;
        private readonly EngineOptions options;

        private readonly object writeGate = new object();   // serializes every rule mutation
        private readonly object stateGate = new object();   // guards the fields below

        private AppPolicy effective = AppPolicy.CreateDisabledDefault();
        private RulePlan effectivePlan;
        private List<byte[]> effectiveAppIds;
        private string lastError = "";
        private DateTime? lastAppliedUtc;
        private List<string> warnings = new List<string>();
        private string lastEvent = "";
        private bool inconsistent;
        private CheckTracker firstHop = new CheckTracker { Name = "FirstHop" };
        private CheckTracker egress = new CheckTracker { Name = "Egress" };
        private DateTime nextFirstHopUtc = DateTime.MinValue;
        private DateTime nextEgressUtc = DateTime.MinValue;
        private DateTime nextInspectUtc = DateTime.MinValue;
        private Timer timer;
        private int ticking;
        private int firstHopPid;
        private int egressPid;

        public AppGuardEngine(Hosting hosting, IRuleExecutor executor, IPolicyStore store, ISocketTable sockets,
            ProxySupervisor supervisor, EngineOptions options)
        {
            if (executor.Hosting != hosting) throw new ArgumentException("Executor hosting mismatch.");
            this.hosting = hosting;
            this.executor = executor;
            this.store = store;
            this.sockets = sockets;
            this.supervisor = supervisor;
            this.options = options;
        }

        public Hosting Hosting { get { return hosting; } }

        /// <summary>
        /// Startup reconciliation. Existing persistent rules are never removed because the policy file is
        /// missing or unreadable; a stop, crash or upgrade is not a user disable.
        /// </summary>
        public void Start(bool startTimer)
        {
            lock (writeGate)
            {
                AppPolicy stored;
                try
                {
                    string json = store.Load();
                    if (json == null) stored = AppPolicy.CreateDisabledDefault();
                    else
                    {
                        PolicyParseResult parsed = PolicyJson.Parse(json);
                        stored = parsed.Policy;
                        if (parsed.Migrated) SetWarning(parsed.MigrationNote);
                    }
                }
                catch (Exception ex)
                {
                    List<Guid> present = SafeListFilters();
                    SetError("Stored policy is unreadable (" + ex.Message + "). " +
                        (present.Count > 0 ? "Existing application rules were retained." : "No application rules are installed."));
                    inconsistent = present.Count > 0;
                    if (startTimer) StartTimer();
                    return;
                }

                bool hostedHere = stored.Enabled && (hosting == Hosting.Session || stored.ServiceHosting);
                if (!hostedHere)
                {
                    List<Guid> leftovers = SafeListFilters();
                    lock (stateGate)
                    {
                        effective = stored;
                        if (leftovers.Count > 0)
                        {
                            inconsistent = true;
                            lastError = "Application rules are present but the stored policy does not host them here. They were retained. " +
                                        "Disable again or run the emergency recovery command to remove them.";
                        }
                    }
                }
                else
                {
                    try { ApplyLocked(stored, "startup"); }
                    catch (Exception ex) { AdoptInstalledRules(stored, ex); }
                }
            }
            if (startTimer) StartTimer();
        }

        /// <summary>
        /// Startup could not re-validate the stored policy (for example a selected program is missing). Keep the
        /// installed rules, report the policy as enabled and inconsistent, adopt the installed identities so
        /// self-heal can still work, and keep supervising the protected proxy. Nothing is loosened.
        /// </summary>
        private void AdoptInstalledRules(AppPolicy stored, Exception cause)
        {
            RulePlan plan = null;
            List<byte[]> ids = null;
            try
            {
                plan = RulePlanner.Build(stored, hosting);
                InstalledState st = executor.Inspect(plan);
                var adopted = new List<byte[]>();
                for (int i = 0; i < plan.Identities.Count; i++)
                {
                    byte[] id;
                    if (!st.InstalledAppIds.TryGetValue(i, out id)) { adopted = null; break; }
                    adopted.Add(id);
                }
                ids = adopted;
                if (ids == null) plan = null;
            }
            catch (Exception) { plan = null; ids = null; }
            lock (stateGate)
            {
                effective = stored;
                effectivePlan = plan;
                effectiveAppIds = ids;
                inconsistent = true;
                lastError = "Startup could not re-validate the stored policy (" + cause.Message + "). Installed rules were retained" +
                    (plan != null ? " and are monitored." : "; they could not be matched to the policy. Apply again or disable.");
            }
            // Reconciliation failed. Keep existing restrictions, but do not start an unverified proxy.
            supervisor.Configure(null);
        }

        private void StartTimer()
        {
            timer = new Timer(delegate { Tick(); }, null, 1000, 5000);
        }

        private List<Guid> SafeListFilters()
        {
            try { return executor.ListProductFilters(); }
            catch (Exception) { return new List<Guid>(); }
        }

        public void Tick()
        {
            if (Interlocked.Exchange(ref ticking, 1) == 1) return;
            try
            {
                // Each stage is isolated so one failure cannot starve the others.
                try { supervisor.Tick(); } catch (Exception ex) { SetError("Proxy supervision failed: " + ex.Message); }
                DateTime now = DateTime.UtcNow;
                if (now >= nextInspectUtc)
                {
                    nextInspectUtc = now.AddSeconds(30);
                    try { SelfHeal(); } catch (Exception ex) { SetError("Rule inspection failed: " + ex.Message); }
                }
                if (now >= nextFirstHopUtc)
                {
                    nextFirstHopUtc = now.AddSeconds(60);
                    try { RunFirstHopCheck(); } catch (Exception ex) { SetError("First-hop check failed: " + ex.Message); }
                }
                if (now >= nextEgressUtc)
                {
                    int interval;
                    lock (stateGate) interval = effective.Verification.IntervalSeconds;
                    nextEgressUtc = now.AddSeconds(Math.Max(60, interval));
                    try { RunEgressCheck(); } catch (Exception ex) { SetError("Egress check failed: " + ex.Message); }
                }
            }
            finally { Interlocked.Exchange(ref ticking, 0); }
        }

        /// <summary>Re-installs rules that disappeared outside the product while the policy is enabled here.</summary>
        internal void SelfHeal()
        {
            lock (writeGate)
            {
                RulePlan plan; List<byte[]> ids;
                lock (stateGate) { plan = effectivePlan; ids = effectiveAppIds; }
                if (plan == null) return;
                InstalledState st = executor.Inspect(plan);
                if (st.Complete) return;
                try
                {
                    executor.Replace(plan, ids);
                    SetEvent("Rules were incomplete (" + st.MissingKeys.Count + " missing, " + st.UnexpectedKeys.Count + " unexpected) and were re-applied.");
                }
                catch (Exception ex) { SetError("Rules are incomplete and re-applying failed: " + ex.Message); }
            }
        }

        public void Apply(AppPolicy requested)
        {
            lock (writeGate) ApplyLocked(requested, "apply");
        }

        private void ApplyLocked(AppPolicy requested, string reason)
        {
            AppPolicy next = requested.Clone();
            List<string> newWarnings = PolicyValidator.Validate(next, options.PathFacts);

            if (!next.Enabled) { DisableLocked(next); return; }

            CheckInstallLayout(next);
            List<byte[]> ids = ResolveIdentities(next);
            if (hosting == Hosting.Persistent && !next.ServiceHosting)
            {
                // Handover to a tray-hosted session: never drop persistent rules until session rules exist.
                RulePlan sessionPlan = RulePlanner.Build(next, Hosting.Session);
                if (options.HandoverPlanInstalled == null || !options.HandoverPlanInstalled(sessionPlan, ids))
                    throw new PolicyException("The session host has not installed this complete policy; persistent rules were kept.");
                store.Save(PolicyJson.Serialize(next));
                executor.RemoveAll();
                supervisor.Configure(null);
                lock (stateGate)
                {
                    effective = next; effectivePlan = null; effectiveAppIds = null; lastError = ""; inconsistent = false;
                    lastAppliedUtc = DateTime.UtcNow; warnings = newWarnings;
                }
                SetEvent("Service hosting turned off. Protection now lasts only while the session host (tray) runs.");
                return;
            }

            RulePlan plan = RulePlanner.Build(next, hosting);
            RulePlanner.AssertInvariants(plan);

            RulePlan previousPlan; List<byte[]> previousIds;
            lock (stateGate) { previousPlan = effectivePlan; previousIds = effectiveAppIds; }

            bool alreadyInstalled = false;
            if (reason == "startup")
            {
                // A restart or upgrade must not churn rules that already match the stored policy.
                InstalledState st = executor.Inspect(plan);
                alreadyInstalled = st.Complete;
                for (int i = 0; alreadyInstalled && i < ids.Count; i++)
                {
                    byte[] installedId;
                    alreadyInstalled = st.InstalledAppIds.TryGetValue(i, out installedId) && installedId.SequenceEqual(ids[i]);
                }
            }
            if (!alreadyInstalled) executor.Replace(plan, ids); // atomic; throws with previous rules intact
            try
            {
                if (reason != "startup") store.Save(PolicyJson.Serialize(next));
            }
            catch (Exception saveError)
            {
                string rollback;
                try
                {
                    if (previousPlan != null) executor.Replace(previousPlan, previousIds);
                    else executor.RemoveAll();
                    rollback = "previous rules restored";
                }
                catch (Exception rbError)
                {
                    lock (stateGate) inconsistent = true;
                    rollback = "restoring previous rules also failed (" + rbError.Message + "); the new rules remain active";
                    lock (stateGate) { effectivePlan = plan; effectiveAppIds = ids; }
                }
                throw new PolicyException("Saving the policy failed (" + saveError.Message + "); " + rollback + ".");
            }

            supervisor.Configure(next.ProtectedProxy);
            lock (stateGate)
            {
                effective = next; effectivePlan = plan; effectiveAppIds = ids;
                lastError = ""; inconsistent = false; lastAppliedUtc = DateTime.UtcNow; warnings = newWarnings;
                firstHop = new CheckTracker { Name = "FirstHop" };
                egress = new CheckTracker { Name = "Egress" };
                firstHopPid = egressPid = 0;
                if (supervisor.LintWarnings != null) warnings.AddRange(supervisor.LintWarnings);
            }
            nextFirstHopUtc = DateTime.UtcNow.AddSeconds(10);
            nextEgressUtc = DateTime.UtcNow.AddSeconds(20);
        }

        public void Disable()
        {
            lock (writeGate)
            {
                AppPolicy next;
                lock (stateGate) next = effective.Clone();
                next.Enabled = false;
                DisableLocked(next);
            }
        }

        /// <summary>Explicit user disable: remove rules first, then record the disabled policy.</summary>
        private void DisableLocked(AppPolicy next)
        {
            executor.RemoveAll();
            supervisor.Configure(null);
            try { store.Save(PolicyJson.Serialize(next)); }
            catch (Exception ex)
            {
                lock (stateGate) { effectivePlan = null; effectiveAppIds = null; effective = next; inconsistent = true; }
                throw new PolicyException("Rules were removed, but saving the disabled policy failed (" + ex.Message +
                    "). The service will not reinstall them unless the stored policy still says enabled; check status after restart.");
            }
            lock (stateGate)
            {
                effective = next; effectivePlan = null; effectiveAppIds = null;
                lastError = ""; inconsistent = false; lastAppliedUtc = DateTime.UtcNow;
            }
            SetEvent("Application protection disabled by an administrator.");
        }

        private void CheckInstallLayout(AppPolicy p)
        {
            if (options.InstallRoot == null) return;
            string protectedDir = Path.Combine(options.InstallRoot, "protected") + "\\";
            if (!p.ProtectedProxy.Executable.StartsWith(protectedDir, StringComparison.OrdinalIgnoreCase))
                throw new PolicyException("The protected proxy must be a dedicated copy under " + protectedDir +
                    " so a shared Mihomo instance cannot serve the protected path.");
            foreach (string path in new[] { p.ProtectedProxy.Executable, p.ProtectedProxy.Config })
            {
                string why = options.UntrustedWriter(path);
                if (why != null) throw new PolicyException("Protected proxy files must be writable only by administrators: " + why);
            }
            string execution = options.UntrustedExecutor(p.ProtectedProxy.Executable);
            if (execution != null)
                throw new PolicyException("The protected proxy executable must be restricted to administrators and SYSTEM: " + execution);
        }

        private List<byte[]> ResolveIdentities(AppPolicy p)
        {
            var ids = new List<byte[]>();
            var paths = new List<string>();
            foreach (SelectedIdentity a in p.Applications) paths.Add(a.Path);
            paths.Add(p.ProtectedProxy.Executable);
            for (int i = 0; i < paths.Count; i++)
            {
                byte[] id;
                try { id = executor.ResolveAppId(paths[i]); }
                catch (Exception ex) { throw new PolicyException("Cannot resolve identity for " + paths[i] + ": " + ex.Message); }
                for (int j = 0; j < ids.Count; j++)
                    if (ids[j].SequenceEqual(id))
                        throw new PolicyException("Duplicate identity: " + paths[i] + " and " + paths[j] + " resolve to the same image.");
                ids.Add(id);
            }
            return ids;
        }

        public void RunFirstHopCheck()
        {
            AppPolicy p; RulePlan plan;
            lock (stateGate) { p = effective; plan = effectivePlan; }
            if (!p.Enabled || p.ProtectedProxy == null || plan == null) return;
            int pid = supervisor.Pid;
            FirstHopResult r = SocketClassifier.CheckFirstHop(sockets.Snapshot(), pid, p.ProtectedProxy.FirstHops);
            lock (stateGate)
            {
                if (!ReferenceEquals(plan, effectivePlan)) return;
                firstHopPid = pid;
                firstHop.Record(r.Verdict.ToString(), r.Verdict == FirstHopVerdict.Match, r.Detail, null);
            }
        }

        public void RunEgressCheck()
        {
            AppPolicy p; RulePlan plan;
            lock (stateGate) { p = effective; plan = effectivePlan; }
            if (!p.Enabled || p.ProtectedProxy == null || plan == null) return;
            if (p.Verification.ObserverUrl == null)
            {
                lock (stateGate) egress.Record("NotConfigured", false, "No egress observer configured; final egress is unverified.", null);
                return;
            }
            int pid = supervisor.Pid;
            if (!TrustedListener(p.ProtectedProxy, pid) || !executor.Inspect(plan).Complete)
            {
                lock (stateGate) if (ReferenceEquals(plan, effectivePlan))
                    egress.Record("ProxyUnavailable", false, "No verified protected listener with complete application rules.", null);
                return;
            }
            EgressObserver obs = options.ObserverFactory(p.ProtectedProxy.Port, options.EgressTimeoutMs, new Uri(p.Verification.ObserverUrl));
            EgressResult r = obs.Check(p.Verification.ExpectedExitIps, delegate(System.Net.IPEndPoint client)
            {
                return supervisor.Pid == pid && executor.Inspect(plan).Complete &&
                    SocketClassifier.HasProxyConnection(sockets.Snapshot(), pid, p.ProtectedProxy.Port, client);
            });
            // Verification never changes rules: a failure leaves enforcement exactly as it was.
            bool listenerStillTrusted = TrustedListener(p.ProtectedProxy, pid) && executor.Inspect(plan).Complete;
            lock (stateGate)
            {
                if (!ReferenceEquals(plan, effectivePlan)) return;
                egressPid = listenerStillTrusted ? pid : 0;
                if (listenerStillTrusted)
                    egress.Record(r.Verdict.ToString(), r.Verdict == EgressVerdict.Match, r.Detail, r.ObservedTag);
                else egress.Record("ProxyUnavailable", false, "The protected listener or policy changed during verification.", null);
            }
        }

        private bool TrustedListener(ProtectedProxySettings proxy, int pid)
        {
            return pid > 0 && supervisor.Pid == pid && !supervisor.ConfigDrift &&
                SocketClassifier.CheckListener(sockets.Snapshot(), proxy.Port, proxy.Executable, sockets.ImageOf, pid).Verdict == ListenerVerdict.Owned;
        }

        private void SetError(string message) { lock (stateGate) lastError = message; }
        private void SetWarning(string message) { lock (stateGate) warnings.Add(message); }
        private void SetEvent(string message)
        {
            lock (stateGate) lastEvent = DateTime.UtcNow.ToString("u", CultureInfo.InvariantCulture) + " " + message;
        }

        public Dictionary<string, object> BuildStatus()
        {
            AppPolicy p; RulePlan plan; List<byte[]> ids; string err; DateTime? applied; List<string> warn; string evt; bool incon;
            lock (stateGate)
            {
                p = effective; plan = effectivePlan; ids = effectiveAppIds; err = lastError; applied = lastAppliedUtc;
                warn = new List<string>(warnings); evt = lastEvent; incon = inconsistent;
            }
            var s = new Dictionary<string, object>();
            s["Hosting"] = hosting.ToString();
            s["Lifetime"] = hosting == Hosting.Persistent
                ? "Service-managed persistent rules. They stay when the tray exits, the service stops or crashes, and across upgrades and reboots; only an explicit disable removes them."
                : "Session-hosted rules. They end when the session host (tray) exits.";
            s["PolicyEnabled"] = p.Enabled;
            s["ServiceHostingSetting"] = p.ServiceHosting;
            s["PolicyFingerprint"] = p.Enabled ? p.Fingerprint() : "";
            s["LastAppliedUtc"] = applied.HasValue ? applied.Value.ToString("u", CultureInfo.InvariantCulture) : "";
            s["LastError"] = err;
            s["LastEvent"] = evt;
            s["Warnings"] = warn.ToArray();
            s["Inconsistent"] = incon;

            InstalledState installed = null;
            string rulesState;
            try
            {
                installed = executor.Inspect(plan);
                if (plan == null) rulesState = installed.PresentKeys.Count + installed.UnexpectedKeys.Count > 0 ? "UnexpectedRulesPresent" : "Off";
                else rulesState = installed.Complete ? "Active" : "Incomplete";
            }
            catch (Exception ex) { rulesState = "Unknown"; err = err + " Rule inspection failed: " + ex.Message; s["LastError"] = err; }
            s["RulesActive"] = rulesState == "Active";
            s["RulesState"] = rulesState;
            if (installed != null)
            {
                s["RulesPresent"] = installed.PresentKeys.Count;
                s["RulesMissing"] = installed.MissingKeys.Count;
                s["RulesUnexpected"] = installed.UnexpectedKeys.Count;
            }

            var identities = new List<object>();
            bool allVerified = plan != null;
            var selectedImages = new List<string>();
            if (plan != null)
            {
                for (int i = 0; i < plan.Identities.Count; i++)
                {
                    PlanIdentity pi = plan.Identities[i];
                    if (pi.Kind == PlanIdentityKind.Selected) selectedImages.Add(pi.Path);
                    var d = new Dictionary<string, object>();
                    d["Path"] = pi.Path;
                    d["Kind"] = pi.Kind == PlanIdentityKind.Selected ? pi.Role.ToString() : "ProtectedProxy";
                    bool present = options.PathFacts.FileExists(pi.Path);
                    d["Present"] = present;
                    bool verified = false;
                    string detail;
                    byte[] installedId = null;
                    if (installed != null) installed.InstalledAppIds.TryGetValue(i, out installedId);
                    if (!present) detail = "Executable is missing. Rules still match this path if the file returns.";
                    else if (installedId == null) detail = "Installed rule for this identity was not found.";
                    else
                    {
                        try
                        {
                            byte[] current = executor.ResolveAppId(pi.Path);
                            verified = current.SequenceEqual(installedId);
                            detail = verified ? "Path resolves to the identity in the installed rules." : "Path now resolves to a different identity; apply again.";
                        }
                        catch (Exception ex) { detail = "Identity could not be resolved: " + ex.Message; }
                    }
                    d["Verified"] = verified;
                    d["Detail"] = detail;
                    if (!verified) allVerified = false;
                    identities.Add(d);
                }
            }
            s["IdentityVerified"] = allVerified;
            s["Identities"] = identities.ToArray();

            var proxy = new Dictionary<string, object>();
            bool listenerVerified = false;
            int proxyPid = supervisor.Pid;
            if (p.Enabled && p.ProtectedProxy != null && plan != null)
            {
                proxy["Port"] = p.ProtectedProxy.Port;
                proxy["State"] = supervisor.State.ToString();
                proxy["Detail"] = supervisor.Detail;
                proxy["ConfigDrift"] = supervisor.ConfigDrift;
                proxy["Restarts"] = supervisor.RestartCount;
                proxy["LastExitUtc"] = supervisor.LastExitUtc.HasValue ? supervisor.LastExitUtc.Value.ToString("u", CultureInfo.InvariantCulture) : "";
                var hops = new List<object>();
                foreach (HopEndpoint h in p.ProtectedProxy.FirstHops) hops.Add(h.ToString()); // protocol/port only, no address
                proxy["FirstHops"] = hops.ToArray();
                try
                {
                    ListenerResult lr = SocketClassifier.CheckListener(sockets.Snapshot(), p.ProtectedProxy.Port, p.ProtectedProxy.Executable, sockets.ImageOf);
                    proxy["Listener"] = lr.Verdict.ToString();
                    listenerVerified = rulesState == "Active" && allVerified && TrustedListener(p.ProtectedProxy, proxyPid);
                }
                catch (Exception ex) { proxy["Listener"] = "Unknown: " + ex.Message; }
            }
            s["ProxyListenerVerified"] = listenerVerified;
            s["Proxy"] = proxy;
            lock (stateGate)
            {
                s["ProxyPathVerified"] = listenerVerified && ReferenceEquals(plan, effectivePlan) &&
                    firstHopPid == proxyPid && egressPid == proxyPid &&
                    firstHop.LastVerdict == "Match" && egress.LastVerdict == "Match";
                s["FirstHopCheck"] = TrackerStatus(firstHop);
                s["EgressCheck"] = TrackerStatus(egress);
            }

            if (plan != null)
            {
                try
                {
                    SelectedSocketAudit a = SocketClassifier.AuditSelected(sockets.Snapshot(), selectedImages, p.ProtectedProxy.Port, sockets.ImageOf);
                    var audit = new Dictionary<string, object>();
                    audit["SelectedProcesses"] = a.SelectedProcesses;
                    audit["ProtectedPathSockets"] = a.ProtectedPathSockets;
                    audit["OtherLoopbackSockets"] = a.OtherLoopbackSockets;
                    audit["NonLoopbackSockets"] = a.NonLoopbackSockets;
                    audit["UnattributedProcesses"] = a.UnattributedProcesses;
                    s["SocketAudit"] = audit;
                }
                catch (Exception ex) { s["SocketAudit"] = "Unavailable: " + ex.Message; }
            }

            s["Dns"] = "NOT_PROTECTED: name lookups through the Windows DNS Client run in svchost.exe, a separate identity. " +
                       "Selected apps' own UDP/TCP 53 is blocked, which does not establish DNS leak protection.";
            s["NotCovered"] = new object[] {
                "Delegated requests made by other processes (DNS Client, BITS, WinHTTP auto-proxy, WebView2 hosts unless selected).",
                "Packaged (MSIX) app identities.",
                "Enforcement before BFE loads persistent filters at boot, and during BFE interruption: unverified.",
                "Flows authorized before rules were committed rely on ALE reauthorization: verify per guest matrix.",
                "ICMP and raw sockets from selected apps: unverified."
            };
            return s;
        }

        private static Dictionary<string, object> TrackerStatus(CheckTracker t)
        {
            var d = new Dictionary<string, object>();
            d["Verdict"] = t.LastVerdict;
            d["Detail"] = t.LastDetail;
            d["LastRunUtc"] = t.LastRunUtc.HasValue ? t.LastRunUtc.Value.ToString("u", CultureInfo.InvariantCulture) : "";
            d["LastMatchUtc"] = t.LastMatchUtc.HasValue ? t.LastMatchUtc.Value.ToString("u", CultureInfo.InvariantCulture) : "";
            d["ConsecutiveNonMatches"] = t.ConsecutiveNonMatches;
            d["LastEvent"] = t.LastEvent;
            if (t.LastTag != null) d["ObservedTag"] = t.LastTag;
            return d;
        }

        public Dictionary<string, object> Handle(string command, Dictionary<string, object> request, bool mayMutate, string caller)
        {
            var reply = new Dictionary<string, object>();
            switch (command)
            {
                case "status":
                    break;
                case "get-policy":
                {
                    AppPolicy p;
                    lock (stateGate) p = effective;
                    reply["Policy"] = PolicyJson.ParseValue(PolicyJson.Serialize(p));
                    break;
                }
                case "apply":
                {
                    PolicyJson.AllowKeys(request, "request", "Command", "Policy");
                    var policyObj = PolicyJson.ReadObject(PolicyJson.Require(request, "Policy"), "Policy");
                    PolicyParseResult parsed = PolicyJson.FromObject(policyObj);
                    try { Apply(parsed.Policy); }
                    catch (PolicyException ex)
                    {
                        SetError("Change rejected: " + ex.Message + " Inspect the current rule status before retrying.");
                        throw;
                    }
                    catch (Exception ex)
                    {
                        SetError("Apply failed: " + ex.Message + " Inspect the current rule status before retrying.");
                        Dictionary<string, object> e = PipeServer.Error("apply_failed", ex.Message);
                        e["Status"] = BuildStatus();
                        return e;
                    }
                    break;
                }
                case "disable":
                {
                    try { Disable(); }
                    catch (Exception ex)
                    {
                        SetError("Disable failed: " + ex.Message);
                        Dictionary<string, object> e = PipeServer.Error("disable_failed", ex.Message);
                        e["Status"] = BuildStatus();
                        return e;
                    }
                    break;
                }
                case "verify-now":
                    RunFirstHopCheck();
                    RunEgressCheck();
                    break;
                default:
                    return PipeServer.Error("unknown_command", "Unknown command.");
            }
            reply["Ok"] = true;
            reply["Status"] = BuildStatus();
            return reply;
        }

        public void Dispose()
        {
            if (timer != null) timer.Dispose();
            supervisor.Dispose();
        }
    }
}
