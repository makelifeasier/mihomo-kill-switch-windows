// Offline tests for MihomoAppGuard. They never open a WFP session, install anything, or leave loopback.
// Build and run with tests\Test-AppGuard.ps1.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using MihomoAppGuard;

namespace MihomoAppGuard.Tests
{
    internal static class TestProgram
    {
        private static int passed, failed, skipped;
        private static string tempRoot;

        public static int Main(string[] args)
        {
            tempRoot = Path.Combine(Path.GetTempPath(), "appguard-tests-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempRoot);
            try
            {
                Run("policy: opt-in defaults and legacy absence", PolicyDefaults);
                Run("policy: strict parsing and round trip", PolicyParsing);
                Run("policy: schema 0 migration", PolicyMigration);
                Run("identity: path normalization", IdentityNormalization);
                Run("identity: selection rules", IdentitySelection);
                Run("identity: package SID rule scope", PackageIdentityRules);
                Run("identity: package tag rule scope", PackageTagRules);
                Run("identity: protected package launch gate", PackageLaunchGate);
                Run("identity: proxy, hops, verification settings", ProxyAndVerificationValidation);
                Run("plan: invariants and ownership keys", PlanInvariants);
                Run("plan: arbitration simulation", PlanSimulation);
                Run("plan: invariant guard rejects unscoped rules", PlanGuard);
                Run("system DNS: explicit service scope and resolver reservation", SystemDnsPlan);
                Run("system DNS: fence and route rollback order", SystemDnsRollbackOrder);
                Run("ownership: cleanup classification", OwnershipClassification);
                Run("engine: missing policy leaves rules untouched", EngineMissingPolicy);
                Run("engine: failed transaction keeps last effective protection", EngineFailedTransaction);
                Run("engine: save failure rolls back rules", EngineSaveFailureRollback);
                Run("engine: tag deployment failure restores active policy", PackageTagRollback);
                Run("engine: duplicate identity by resolved image", EngineDuplicateIdentity);
                Run("engine: unreadable policy retains rules", EngineCorruptPolicy);
                Run("engine: restart does not churn complete rules", EngineRestartNoChurn);
                Run("engine: self-heal restores removed rules", EngineSelfHeal);
                Run("engine: disable is explicit and repeatable", EngineDisableRepeatable);
                Run("engine: hosting handover needs session rules first", EngineHostingHandover);
                Run("engine: verification failures never change rules", EngineVerificationNeverLoosens);
                Run("engine: protected proxy must be a dedicated product copy", EngineDedicatedProxy);
                Run("ipc: framing limits", IpcFraming);
                Run("ipc: pipe ACL is local-only and cannot add instances", IpcAcl);
                Run("ipc: commands, authorization, malformed input", IpcServer);
                Run("ipc: timeouts", IpcTimeouts);
                Run("ipc: concurrent operations are serialized", IpcConcurrency);
                Run("ipc: client verifies server image", IpcServerIdentity);
                Run("ipc: real authorizer denies non-elevated callers", IpcRealAuthorizer);
                Run("net: listener ownership", NetListener);
                Run("net: first-hop observation", NetFirstHop);
                Run("net: selected socket audit", NetAudit);
                Run("verify: egress observer outcomes", EgressOutcomes);
                Run("verify: no direct retry", EgressNoDirectRetry);
                Run("verify: reject an unattributed peer before writing", EgressRejectPeer);
                Run("verify: drift and recovery tracking", DriftTracking);
                Run("verify: protected config lint", ConfigLint);
            }
            finally
            {
                try { Directory.Delete(tempRoot, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
            Console.WriteLine();
            Console.WriteLine("RESULT passed=" + passed + " failed=" + failed + " skipped=" + skipped);
            return failed == 0 ? 0 : 1;
        }

        private static void Run(string name, Action test)
        {
            try { test(); passed++; Console.WriteLine("PASS " + name); }
            catch (SkipException ex) { skipped++; Console.WriteLine("SKIP " + name + ": " + ex.Message); }
            catch (Exception ex) { failed++; Console.WriteLine("FAIL " + name + ": " + ex); }
        }

        private sealed class SkipException : Exception { public SkipException(string m) : base(m) { } }

        private static void True(bool condition, string message) { if (!condition) throw new Exception("Assertion failed: " + message); }
        private static void Equal<T>(T expected, T actual, string message)
        {
            if (!EqualityComparer<T>.Default.Equals(expected, actual))
                throw new Exception("Assertion failed: " + message + " (expected " + expected + ", got " + actual + ")");
        }
        private static void Throws<TEx>(Action a, string message) where TEx : Exception
        {
            try { a(); }
            catch (TEx) { return; }
            catch (Exception ex) { throw new Exception("Assertion failed: " + message + " threw " + ex.GetType().Name + ": " + ex.Message); }
            throw new Exception("Assertion failed: " + message + " did not throw");
        }

        // ---------------------------------------------------------------- fixtures

        private sealed class FakeFacts : IPathFacts
        {
            public HashSet<string> Files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public HashSet<string> Removable = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public bool FileExists(string path) { return Files.Contains(path); }
            public bool IsFixedDrive(string path) { return !Removable.Contains(path.Substring(0, 3)); }
            public string SystemRoot { get { return @"C:\Windows"; } }
        }

        private const string AppA = @"C:\Program Files\AppA\appa.exe";
        private const string AppB = @"C:\Program Files\AppB\appb.exe";
        private const string Helper = @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\1.0\msedgewebview2.exe";
        private const string Install = @"C:\Program Files\Mihomo-Kill-Switch";
        private const string ProxyExe = @"C:\Program Files\Mihomo-Kill-Switch\protected\mihomo-protected.exe";
        private const string ProxyCfg = @"C:\ProgramData\MihomoKillSwitch\protected\config.yaml";

        private static FakeFacts Facts()
        {
            var f = new FakeFacts();
            foreach (string p in new[] { AppA, AppB, Helper, ProxyExe, ProxyCfg, @"C:\Windows\System32\svchost.exe", @"C:\Windows\System32\curl.exe" }) f.Files.Add(p);
            return f;
        }

        private static AppPolicy Policy(params string[] apps)
        {
            var proxy = new ProtectedProxySettings { Executable = ProxyExe, Config = ProxyCfg, Port = 17890 };
            proxy.FirstHops.Add(new HopEndpoint { Address = "203.0.113.10", Port = 443, Protocol = "tcp" });
            proxy.FirstHops.Add(new HopEndpoint { Address = "2001:db8::10", Port = 8443, Protocol = "udp" });
            var list = new List<SelectedIdentity>();
            foreach (string a in apps) list.Add(new SelectedIdentity { Path = a, Role = IdentityRole.Application });
            AppPolicy p = AppPolicy.CreateOptIn(list, proxy);
            p.Verification.ObserverUrl = "https://observer.example/ip";
            p.Verification.ExpectedExitIps.Add("198.51.100.7");
            return p;
        }

        private sealed class FakeExecutor : IRuleExecutor
        {
            private readonly Hosting hosting;
            private int active;
            public FakeExecutor(Hosting h) { hosting = h; }
            public Hosting Hosting { get { return hosting; } }
            public RulePlan Installed;
            public List<byte[]> InstalledIds;
            public HashSet<Guid> InstalledKeys = new HashSet<Guid>();
            public bool FailReplace, FailRemove;
            public int FailReplaceAfter = -1;
            public int ReplaceCount, RemoveCount;
            public volatile bool Overlap;
            public Func<string, byte[]> Resolve = delegate(string p) { return Encoding.Unicode.GetBytes(p.ToLowerInvariant()); };

            public byte[] ResolveAppId(string path) { return Resolve(path); }

            public void Replace(RulePlan plan, IList<byte[]> ids)
            {
                if (Interlocked.Increment(ref active) != 1) Overlap = true;
                try
                {
                    Thread.Sleep(5);
                    ReplaceCount++;
                    if (FailReplace || (FailReplaceAfter >= 0 && ReplaceCount > FailReplaceAfter))
                        throw new WfpException("Commit application policy (fake)", 0x80320017);
                    RulePlanner.AssertInvariants(plan);
                    Installed = plan;
                    InstalledIds = new List<byte[]>(ids);
                    InstalledKeys = new HashSet<Guid>(plan.Filters.Select(f => f.Key));
                }
                finally { Interlocked.Decrement(ref active); }
            }

            public void RemoveAll()
            {
                RemoveCount++;
                if (FailRemove) throw new WfpException("Commit application policy removal (fake)", 0x80320017);
                Installed = null; InstalledIds = null; InstalledKeys.Clear();
            }

            public InstalledState Inspect(RulePlan expected)
            {
                var s = new InstalledState { SublayerPresent = InstalledKeys.Count > 0, ProviderPresent = InstalledKeys.Count > 0 };
                var exp = new HashSet<Guid>();
                if (expected != null)
                {
                    foreach (PlanFilter f in expected.Filters)
                    {
                        exp.Add(f.Key);
                        if (InstalledKeys.Contains(f.Key))
                        {
                            s.PresentKeys.Add(f.Key);
                            foreach (PlanCondition c in f.Conditions)
                                if ((c.Field == PlanField.AppId || c.Field == PlanField.PackageSid) &&
                                    InstalledIds != null && !s.InstalledAppIds.ContainsKey(c.IdentitySlot))
                                    s.InstalledAppIds[c.IdentitySlot] = InstalledIds[c.IdentitySlot];
                        }
                        else s.MissingKeys.Add(f.Key);
                    }
                }
                foreach (Guid k in InstalledKeys) if (!exp.Contains(k)) s.UnexpectedKeys.Add(k);
                return s;
            }

            public List<Guid> ListProductFilters() { return InstalledKeys.ToList(); }
            public void Dispose() { }
        }

        private sealed class MemoryStore : IPolicyStore
        {
            public string Json;
            public bool FailSave;
            public int Saves;
            public string Load() { return Json; }
            public void Save(string json) { if (FailSave) throw new IOException("disk full (fake)"); Json = json; Saves++; }
        }

        private sealed class FakeSockets : ISocketTable
        {
            public List<SocketRow> Rows = new List<SocketRow>();
            public Dictionary<int, string> Images = new Dictionary<int, string>();
            public List<SocketRow> Snapshot() { return new List<SocketRow>(Rows); }
            public string ImageOf(int pid) { string s; return Images.TryGetValue(pid, out s) ? s : null; }
        }

        private static AppGuardEngine Engine(Hosting h, FakeExecutor ex, MemoryStore store, FakeSockets sockets, int foreignCount)
        {
            var options = new EngineOptions {
                InstallRoot = Install,
                PathFacts = Facts(),
                UntrustedWriter = delegate(string p) { return null; },
                UntrustedExecutor = delegate(string p) { return null; },
                HandoverPlanInstalled = delegate(RulePlan plan, IList<byte[]> ids) {
                    return foreignCount > 0 && plan.Hosting == Hosting.Session && plan.Identities[0].Path == AppA;
                },
                // Never the policy port: a real local proxy might listen there. A closed port keeps tests on loopback fixtures.
                ObserverFactory = delegate(int port, int timeout, Uri uri) { return new EgressObserver(ClosedPort(), uri, 5000, delegate(Stream s, string host) { return s; }); }
            };
            var sup = new ProxySupervisor(sockets, Path.Combine(tempRoot, "run"));
            return new AppGuardEngine(h, ex, store, sockets, sup, options);
        }

        private static int ClosedPort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }

        // ---------------------------------------------------------------- policy

        private static void PolicyDefaults()
        {
            AppPolicy d = AppPolicy.CreateDisabledDefault();
            True(!d.Enabled, "no policy file means application mode is off");
            AppPolicy o = Policy(AppA);
            True(o.Enabled && o.ServiceHosting, "opt-in enables protection with service hosting on");
            var parsed = PolicyJson.Parse("{\"SchemaVersion\":1,\"Enabled\":false}").Policy;
            True(parsed.ServiceHosting, "ServiceHosting defaults to on when absent");
            True(!parsed.Enabled && parsed.Applications.Count == 0, "minimal disabled document");
            Equal(0, PolicyValidator.Validate(parsed, Facts()).Count, "disabled policy needs no further validation");
        }

        private static void PolicyParsing()
        {
            AppPolicy p = Policy(AppA, AppB);
            p.ServiceHosting = false;
            string json = PolicyJson.Serialize(p);
            AppPolicy back = PolicyJson.Parse(json).Policy;
            Equal(json, PolicyJson.Serialize(back), "round trip is stable");
            Equal(p.Fingerprint(), back.Fingerprint(), "fingerprint is stable");
            True(!back.ServiceHosting, "explicit hosting off survives");
            Throws<PolicyException>(() => PolicyJson.Parse("{\"SchemaVersion\":2,\"Enabled\":true}"), "future schema");
            Throws<PolicyException>(() => PolicyJson.Parse("{\"SchemaVersion\":1,\"Enabled\":true,\"Extra\":1}"), "unknown key");
            Throws<PolicyException>(() => PolicyJson.Parse("{\"SchemaVersion\":1,\"Enabled\":\"yes\"}"), "wrong type");
            Throws<PolicyException>(() => PolicyJson.Parse("{\"SchemaVersion\":1.5,\"Enabled\":true}"), "fractional integer");
            Throws<PolicyException>(() => PolicyJson.Parse("[1,2]"), "non-object");
            Throws<PolicyException>(() => PolicyJson.Parse("{\"SchemaVersion\":1,"), "truncated JSON");
            Throws<PolicyException>(() => PolicyJson.Parse("{\"Enabled\":true}"), "missing schema");
            Throws<PolicyException>(() => PolicyJson.Parse(new string(' ', PolicyJson.MaxDocumentBytes + 1)), "oversized document");
            Throws<PolicyException>(() => PolicyJson.Parse("{\"SchemaVersion\":1,\"Enabled\":true,\"Applications\":[{\"Path\":\"C:\\\\a.exe\",\"Role\":\"Root\"}]}"), "unknown role");
        }

        private static void PolicyMigration()
        {
            PolicyParseResult r = PolicyJson.Parse("{\"Paths\":[\"C:\\\\Program Files\\\\AppA\\\\appa.exe\"],\"ProxyPort\":17890}");
            True(r.Migrated, "schema 0 is migrated");
            True(!r.Policy.Enabled, "migration requires a fresh opt-in");
            Equal(1, r.Policy.Applications.Count, "selected paths are kept");
            True(r.Policy.ProtectedProxy == null, "the unpinned prototype port is not trusted as a protected path");
            True(r.MigrationNote.Contains("disabled"), "migration explains the disabled state");
        }

        private static void IdentityNormalization()
        {
            Equal(@"C:\Program Files\AppA\appa.exe", PolicyValidator.NormalizeExecutablePath(@"c:\Program Files\AppA\appa.exe", "t"), "drive letter normalized");
            foreach (string bad in new[] {
                "appa.exe", @"\Program Files\appa.exe", @"\\server\share\appa.exe", @"\\?\C:\appa.exe", @"C:appa.exe",
                @"C:\Program Files\AppA\appa.exe:stream", @"C:\PROGRA~1\AppA\appa.exe", @"C:\Program Files\..\AppA\appa.exe",
                @"C:\Program Files\.\appa.exe", @"C:\Program Files\AppA\appa.exe.", @"C:\Program Files\AppA \appa.exe",
                @"C:\Program Files\AppA\appa.dll", @"C:/Program Files/AppA/appa.exe", @"C:\Program Files\\AppA\appa.exe", "" })
            {
                string b = bad;
                Throws<PolicyException>(() => PolicyValidator.NormalizeExecutablePath(b, "t"), "rejects " + b);
            }
        }

        private static void IdentitySelection()
        {
            FakeFacts f = Facts();
            Equal(0, Warn(Policy(AppA, AppB), f).Count(w => w.Contains("shared helper")), "plain apps carry no helper warning");
            Throws<PolicyException>(() => Warn(Policy(AppA, AppA.ToUpperInvariant()), f), "case-insensitive duplicate");
            Throws<PolicyException>(() => Warn(Policy(@"C:\Windows\System32\svchost.exe"), f), "svchost denied");
            Throws<PolicyException>(() => Warn(Policy(@"C:\Program Files\WindowsApps\Pkg_1.0\app.exe"), f), "packaged apps rejected");
            Throws<PolicyException>(() => Warn(Policy(Helper), f), "shared helper must be a helper");
            Throws<PolicyException>(() => Warn(Policy(@"C:\Windows\System32\curl.exe"), f), "SystemRoot images must be helpers");
            Throws<PolicyException>(() => Warn(Policy(@"C:\Program Files\Missing\missing.exe"), f), "missing executable");
            AppPolicy noAck = Policy(AppA);
            noAck.Applications.Add(new SelectedIdentity { Path = Helper, Role = IdentityRole.Helper });
            Throws<PolicyException>(() => Warn(noAck, f), "helper without acknowledgement");
            AppPolicy ack = Policy(AppA);
            ack.Applications.Add(new SelectedIdentity { Path = Helper, Role = IdentityRole.Helper, SharedScopeAcknowledged = true });
            True(Warn(ack, f).Any(w => w.Contains("shared helper")), "acknowledged helper is accepted with a scope warning");
            f.Removable.Add(@"E:\");
            f.Files.Add(@"E:\Portable\app.exe");
            Throws<PolicyException>(() => Warn(Policy(@"E:\Portable\app.exe"), f), "removable drive");
            var many = new List<string>();
            for (int i = 0; i < 33; i++) { string p = @"C:\Apps\a" + i + ".exe"; f.Files.Add(p); many.Add(p); }
            Throws<PolicyException>(() => Warn(Policy(many.ToArray()), f), "more than 32 identities");
            Throws<PolicyException>(() => Warn(Policy(), f), "no identities");
        }

        private static List<string> Warn(AppPolicy p, IPathFacts f) { return PolicyValidator.Validate(p, f); }

        private static void PackageIdentityRules()
        {
            const string chat = "OpenAI.Codex_2p2nqsd0c76g0", claude = "Claude_pzs8sxrjxfjjc";
            AppPolicy p = Policy(AppA);
            p.Applications.Add(new SelectedIdentity { PackageFamily = chat.ToLowerInvariant() });
            p.Applications.Add(new SelectedIdentity { PackageFamily = claude });
            Warn(p, Facts());
            AppPolicy parsed = PolicyJson.Parse(PolicyJson.Serialize(p)).Policy;
            Equal(chat, parsed.Applications[1].PackageFamily, "canonical and version-independent");
            Equal(null, parsed.Applications[1].Path, "no executable path on a package entry");
            Throws<PolicyException>(() => PolicyJson.Parse(PolicyJson.Serialize(p).Replace(chat, "OpenAI.Codex_1234567890123")),
                "look-alike publisher rejected");
            Throws<PolicyException>(() => PolicyJson.Parse(PolicyJson.Serialize(p).Replace("\"PackageFamily\":", "\"Path\":\"C:/Apps/a.exe\",\"PackageFamily\":")),
                "ambiguous identity rejected");
            p.Applications.Add(new SelectedIdentity { PackageFamily = chat });
            Throws<PolicyException>(() => Warn(p, Facts()), "duplicate family rejected");
            RulePlan r = RulePlanner.Build(parsed, Hosting.Persistent);
            Equal(14, r.Filters.Count(f => f.Conditions.Any(c => c.Field == PlanField.PackageSid)), "seven scoped filters per package");
            Equal(SimVerdict.Block, Sim(r, PlanLayer.ConnectV4, 1, "192.0.2.4", 3478, 17, false, 0), "package direct STUN");
            Equal(SimVerdict.Block, Sim(r, PlanLayer.ConnectV6, 2, "2001:db8::4", 443, 6, false, 0), "package direct IPv6 TCP");
            Equal(SimVerdict.NoMatch, Sim(r, PlanLayer.ConnectV4, -1, "192.0.2.4", 3478, 17, false, 0), "unselected control");
            Equal(SimVerdict.Permit, Sim(r, PlanLayer.ConnectV4, 2, "127.0.0.1", 17890, 6, true, 0), "package protected TCP");
            byte[] chatSid = WfpRuleExecutor.ResolvePackageSid(chat);
            byte[] claudeSid = WfpRuleExecutor.ResolvePackageSid(claude);
            True(!chatSid.SequenceEqual(claudeSid), "different package families have distinct SIDs");
            True(new SecurityIdentifier(chatSid, 0).Value.StartsWith("S-1-15-2-", StringComparison.Ordinal), "valid package SID");
        }

        private static void PackageTagRules()
        {
            var policy = Policy();
            policy.Applications.Add(new SelectedIdentity { PackageFamily = "OpenAI.Codex_2p2nqsd0c76g0" });
            policy.Applications.Add(new SelectedIdentity { PackageFamily = "Claude_pzs8sxrjxfjjc" });
            foreach (Hosting hosting in new[] { Hosting.Persistent, Hosting.Session })
            {
                RulePlan legacy = RulePlanner.Build(policy, hosting);
                True(!legacy.Filters.Any(f => f.Conditions.Any(c => c.Field == PlanField.PackageTag)), "legacy plans do not assume installed tags");
                RulePlan tagged = RulePlanner.Build(policy, hosting, true);
                RulePlanner.AssertInvariants(tagged);
                Equal(14, tagged.Filters.Count(f => f.Conditions.Any(c => c.Field == PlanField.PackageTag)), "seven tagged filters per selected package");

                foreach (SelectedIdentity app in policy.Applications)
                {
                    var request = new SimRequest {
                        IdentitySlot = -1, PackageTag = RulePlanner.PackageTagForFamily(app.PackageFamily),
                        Layer = PlanLayer.ConnectV4, Remote = IPAddress.Parse("192.0.2.4"), RemotePort = 3478, Protocol = 17
                    };
                    Equal(SimVerdict.Block, PlanSimulator.Classify(tagged, request), "tag alone blocks IPv4 UDP");
                    request.Layer = PlanLayer.ConnectV6;
                    request.Remote = IPAddress.Parse("2001:db8::4");
                    request.Protocol = 6;
                    Equal(SimVerdict.Block, PlanSimulator.Classify(tagged, request), "tag alone blocks IPv6 TCP");
                    request.Layer = PlanLayer.ConnectV4;
                    request.Remote = IPAddress.Loopback;
                    request.Loopback = true;
                    request.RemotePort = policy.ProtectedProxy.Port;
                    Equal(SimVerdict.Permit, PlanSimulator.Classify(tagged, request), "tag alone permits protected TCP endpoint");
                    request.RemotePort++;
                    Equal(SimVerdict.Block, PlanSimulator.Classify(tagged, request), "tag blocks other loopback ports");
                    foreach (PlanLayer layer in new[] { PlanLayer.RecvAcceptV4, PlanLayer.RecvAcceptV6 })
                    {
                        request.Layer = layer;
                        request.Loopback = false;
                        Equal(SimVerdict.Block, PlanSimulator.Classify(tagged, request), "tag blocks non-loopback receive/accept");
                        request.Loopback = true;
                        Equal(SimVerdict.Permit, PlanSimulator.Classify(tagged, request), "tag permits loopback receive/accept");
                    }
                    request.PackageTag = "UnrelatedTag";
                    Equal(SimVerdict.NoMatch, PlanSimulator.Classify(tagged, request), "unselected app unaffected");
                }
            }
        }

        private static void PackageLaunchGate()
        {
            const string family = "Claude_pzs8sxrjxfjjc";
            const string status = "{\"Ok\":true,\"Status\":{\"RulesActive\":true,\"ProxyListenerVerified\":true," +
                "\"Identities\":[{\"PackageFamily\":\"" + family + "\",\"Verified\":true}],\"Proxy\":{\"Port\":17890}}}";
            var reply = (Dictionary<string, object>)PolicyJson.ParseValue(status);
            Equal(17890, Program.ProtectedPackageLaunchPort(reply, family), "read trusted protected listener port");
            Throws<InvalidOperationException>(() => Program.ProtectedPackageLaunchPort(reply, "OpenAI.Codex_2p2nqsd0c76g0"),
                "unselected package refused");
            foreach (string gate in new[] { "\"Ok\":true", "\"RulesActive\":true", "\"ProxyListenerVerified\":true", "\"Verified\":true" })
            {
                var off = (Dictionary<string, object>)PolicyJson.ParseValue(status.Replace(gate, gate.Replace("true", "false")));
                Throws<InvalidOperationException>(() => Program.ProtectedPackageLaunchPort(off, family), "launch denied when " + gate + " is false");
            }
        }

        private static void ProxyAndVerificationValidation()
        {
            FakeFacts f = Facts();
            AppPolicy same = Policy(AppA); same.ProtectedProxy.Executable = AppA;
            Throws<PolicyException>(() => Warn(same, f), "proxy cannot be a selected app");
            AppPolicy noProxy = Policy(AppA); noProxy.ProtectedProxy = null;
            Throws<PolicyException>(() => Warn(noProxy, f), "application mode requires a protected proxy");
            foreach (int port in new[] { 0, 1023, 65536 })
            {
                AppPolicy bad = Policy(AppA); bad.ProtectedProxy.Port = port;
                Throws<PolicyException>(() => Warn(bad, f), "proxy port " + port);
            }
            foreach (string addr in new[] { "127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "169.254.1.1", "fe80::1", "fe80::1%3", "ff02::1", "::ffff:203.0.113.1", "example.com", "" })
            {
                AppPolicy bad = Policy(AppA); bad.ProtectedProxy.FirstHops[0].Address = addr;
                Throws<PolicyException>(() => Warn(bad, f), "first hop " + addr);
            }
            AppPolicy dup = Policy(AppA); dup.ProtectedProxy.FirstHops.Add(new HopEndpoint { Address = "203.0.113.10", Port = 443, Protocol = "tcp" });
            Throws<PolicyException>(() => Warn(dup, f), "duplicate hop");
            AppPolicy proto = Policy(AppA); proto.ProtectedProxy.FirstHops[0].Protocol = "icmp";
            Throws<PolicyException>(() => Warn(proto, f), "hop protocol");
            True(Warn(Policy(AppA), f).Any(w => w.Contains("NOT_OBSERVABLE")), "UDP hop warns that it cannot be observed");
            foreach (string url in new[] { "http://observer.example/ip", "https://user:pw@observer.example/", "https://203.0.113.5/ip", "https://localhost/ip", "not a url" })
            {
                AppPolicy bad = Policy(AppA); bad.Verification.ObserverUrl = url;
                Throws<PolicyException>(() => Warn(bad, f), "observer " + url);
            }
            foreach (int interval in new[] { 59, 3601 })
            {
                AppPolicy bad = Policy(AppA); bad.Verification.IntervalSeconds = interval;
                Throws<PolicyException>(() => Warn(bad, f), "interval " + interval);
            }
            AppPolicy noExpect = Policy(AppA); noExpect.Verification.ExpectedExitIps.Clear();
            True(Warn(noExpect, f).Any(w => w.Contains("MISSING_EXPECTATION")), "missing expectation is reported");
            AppPolicy noObserver = Policy(AppA); noObserver.Verification.ObserverUrl = null;
            True(Warn(noObserver, f).Any(w => w.Contains("unverified")), "missing observer is reported");
        }

        // ---------------------------------------------------------------- plan

        private static RulePlan ValidPlan(Hosting h, params string[] apps)
        {
            AppPolicy p = Policy(apps);
            PolicyValidator.Validate(p, Facts());
            return RulePlanner.Build(p, h);
        }

        private static void PlanInvariants()
        {
            RulePlan a = ValidPlan(Hosting.Persistent, AppA, AppB);
            RulePlanner.AssertInvariants(a);
            RulePlan again = ValidPlan(Hosting.Persistent, AppA, AppB);
            True(a.Filters.Select(f => f.Key).SequenceEqual(again.Filters.Select(f => f.Key)), "keys are deterministic");
            RulePlan s = ValidPlan(Hosting.Session, AppA, AppB);
            True(!a.Filters.Select(f => f.Key).Intersect(s.Filters.Select(f => f.Key)).Any(), "session and persistent keys never collide");
            var all = new HashSet<Guid>(ProductKeys.AllPossibleFilterKeys(Hosting.Persistent));
            True(a.Filters.All(f => all.Contains(f.Key)), "cleanup-by-key covers every installed key");
            True(ProductKeys.PrototypeFilterKeys().All(k => !ProductKeys.IsProductFilterKey(k)), "prototype keys are tracked separately");
            True(!ProductKeys.IsProductFilterKey(new Guid("f0b8df84-27ae-4c4d-8e27-6666217ecdca")), "global switch slot is not product-application owned");
            for (int i = 0; i < 200; i++) True(!ProductKeys.IsProductFilterKey(Guid.NewGuid()), "random keys are not owned");
            True(a.Filters.All(f => f.Name.StartsWith("Mihomo app protection - ")), "display names identify the product");
            Equal(3, a.Identities.Count, "two apps plus the protected proxy");
            True(a.Filters.Where(f => f.Action == PlanAction.Permit).All(f => f.Conditions.Any(c => c.Field == PlanField.AppId)), "every permit is scoped to an identity");
            Throws<PolicyException>(() => RulePlanner.Build(AppPolicy.CreateDisabledDefault(), Hosting.Persistent), "disabled policy has no plan");
        }

        private static SimVerdict Sim(RulePlan p, PlanLayer layer, int slot, string remote, int remotePort, int proto, bool loop, int localPort)
        {
            return PlanSimulator.Classify(p, new SimRequest { Layer = layer, IdentitySlot = slot, Remote = remote == null ? null : IPAddress.Parse(remote),
                RemotePort = remotePort, Protocol = proto, Loopback = loop, LocalPort = localPort });
        }

        private static void SystemDnsPlan()
        {
            AppPolicy p = Policy(AppA);
            True(!p.ProtectSystemDns && !p.Clone().ProtectSystemDns, "existing policy remains off");
            p.ProtectSystemDns = true;
            True(p.Clone().ProtectSystemDns, "explicit opt-in survives round trip");
            p.ServiceHosting = false;
            Throws<PolicyException>(() => Warn(p, Facts()), "shared DNS cannot use tray hosting");
            p.ServiceHosting = true;
            Warn(p, Facts());
            RulePlan r = RulePlanner.Build(p, Hosting.Persistent);
            Throws<PolicyException>(() => RulePlanner.Build(p, Hosting.Session), "strict rules cannot be built in a dynamic session");
            var req = new SimRequest { Layer = PlanLayer.ConnectV4, DnsClient = true, RemotePort = 53, Protocol = 17,
                Remote = IPAddress.Loopback, Loopback = true };
            Equal(SimVerdict.Permit, PlanSimulator.Classify(r, req), "shared resolver can reach local DNS");
            req.Remote = IPAddress.Parse("192.0.2.53"); req.Loopback = false;
            Equal(SimVerdict.Block, PlanSimulator.Classify(r, req), "shared resolver cannot reach an external DNS");
            req.RemotePort = 443; req.Protocol = 6;
            Equal(SimVerdict.Block, PlanSimulator.Classify(r, req), "shared resolver cannot fall back to external HTTPS");
            req.DnsClient = false;
            Equal(SimVerdict.NoMatch, PlanSimulator.Classify(r, req), "ordinary unselected connection unaffected");
            Equal(SimVerdict.Block, Sim(r, PlanLayer.BindV4, -1, null, 0, 17, false, 53), "foreign UDP bind blocked");
            Equal(SimVerdict.Block, Sim(r, PlanLayer.RecvAcceptV4, -1, "127.0.0.1", 0, 17, true, 53), "foreign existing UDP listener blocked");
            Equal(SimVerdict.Permit, Sim(r, PlanLayer.RecvAcceptV4, 1, "127.0.0.1", 0, 17, true, 53), "dedicated DNS owner permitted");
            True(ProtectedConfigLint.HasSystemDnsListener("dns:\r\n  enable: true\r\n  listen: 127.0.0.1:53\r\n"), "requires explicit loopback DNS");
            True(!ProtectedConfigLint.HasSystemDnsListener("dns:\n  enable: true\n  listen: 0.0.0.0:53\n"), "wildcard DNS refused");
        }

        private static void SystemDnsRollbackOrder()
        {
            var executor = new FakeExecutor(Hosting.Persistent);
            var store = new MemoryStore();
            var sockets = new FakeSockets();
            var calls = new List<bool>();
            var settings = new EngineOptions {
                PathFacts = Facts(),
                ConfigureSystemDns = delegate(bool enabled) {
                    True(executor.Installed != null && executor.Installed.ProtectSystemDns,
                        "route changes occur while the DNS fence is active");
                    calls.Add(enabled);
                }
            };
            using (var supervisor = new ProxySupervisor(sockets, Path.Combine(tempRoot, "dns-policy-run")))
            using (var engine = new AppGuardEngine(Hosting.Persistent, executor, store, sockets, supervisor, settings))
            {
                AppPolicy app = Policy(AppA);
                engine.Apply(app);
                app.ProtectSystemDns = true;
                sockets.Rows.Add(new SocketRow { Protocol = SocketProtocol.Udp, Pid = 8, LocalAddress = IPAddress.Loopback, LocalPort = 53 });
                Throws<PolicyException>(() => engine.Apply(app), "existing DNS endpoint must be preserved");
                Equal(0, calls.Count, "DNS policy untouched on port collision");
                sockets.Rows.Clear();
                store.FailSave = true;
                Throws<PolicyException>(() => engine.Apply(app), "persistence failure rolls back both controls");
                True(calls.SequenceEqual(new[] { true, false }), "DNS route cleaned up before restoring previous rules");
                True(!executor.Installed.ProtectSystemDns, "original plan restored");
                store.FailSave = false;
                calls.Clear();
                engine.Apply(app);
                engine.Disable();
                True(calls.SequenceEqual(new[] { true, false }), "explicit disable restores Windows DNS before removing the fence");
                True(executor.Installed == null, "disabled policy leaves no filters");
            }
        }

        private static void PlanSimulation()
        {
            RulePlan p = ValidPlan(Hosting.Persistent, AppA, AppB);
            const int Tcp = 6, Udp = 17, Port = 17890, Proxy = 2, Unselected = -1;
            // Selected applications.
            Equal(SimVerdict.Permit, Sim(p, PlanLayer.ConnectV4, 0, "127.0.0.1", Port, Tcp, true, 0), "selected -> protected proxy");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, 0, "127.0.0.1", Port, Udp, true, 0), "selected UDP to proxy port");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, 0, "127.0.0.1", 7890, Tcp, true, 0), "selected -> shared mixed port");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, 1, "203.0.113.20", 443, Tcp, false, 0), "selected direct IPv4");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, 1, "192.168.1.10", 445, Tcp, false, 0), "selected LAN");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, 0, "192.168.1.1", 53, Udp, false, 0), "selected raw DNS UDP");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, 0, "192.168.1.1", 53, Tcp, false, 0), "selected raw DNS TCP");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV6, 0, "::1", Port, Tcp, true, 0), "selected IPv6 loopback proxy");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV6, 0, "2001:db8::20", 443, Tcp, false, 0), "selected direct IPv6");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, 0, "203.0.113.10", 443, Tcp, false, 0), "selected cannot reach first hop directly");
            Equal(SimVerdict.Permit, Sim(p, PlanLayer.RecvAcceptV4, 0, "127.0.0.1", 50000, Tcp, true, 0), "selected accepts loopback");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.RecvAcceptV4, 0, "192.168.1.10", 50000, Tcp, false, 0), "selected LAN inbound");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.RecvAcceptV6, 0, "2001:db8::30", 50000, Udp, false, 0), "selected IPv6 inbound");
            // Unselected programs keep ordinary domestic and LAN access.
            Equal(SimVerdict.NoMatch, Sim(p, PlanLayer.ConnectV4, Unselected, "203.0.113.20", 443, Tcp, false, 0), "unselected internet");
            Equal(SimVerdict.NoMatch, Sim(p, PlanLayer.ConnectV4, Unselected, "192.168.1.10", 445, Tcp, false, 0), "unselected LAN");
            Equal(SimVerdict.NoMatch, Sim(p, PlanLayer.ConnectV6, Unselected, "2001:db8::20", 443, Tcp, false, 0), "unselected IPv6");
            Equal(SimVerdict.NoMatch, Sim(p, PlanLayer.ConnectV4, Unselected, "192.168.1.1", 53, Udp, false, 0), "unselected DNS");
            Equal(SimVerdict.NoMatch, Sim(p, PlanLayer.RecvAcceptV4, Unselected, "192.168.1.10", 445, Tcp, false, 0), "unselected inbound");
            Equal(SimVerdict.NoMatch, Sim(p, PlanLayer.ConnectV4, Unselected, "127.0.0.1", Port, Tcp, true, 0), "unselected may use the protected path");
            // Protected proxy egress is pinned to its first hops.
            Equal(SimVerdict.Permit, Sim(p, PlanLayer.ConnectV4, Proxy, "203.0.113.10", 443, Tcp, false, 0), "proxy -> first hop");
            Equal(SimVerdict.Permit, Sim(p, PlanLayer.ConnectV6, Proxy, "2001:db8::10", 8443, Udp, false, 0), "proxy -> IPv6 UDP first hop");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, Proxy, "203.0.113.10", 80, Tcp, false, 0), "proxy -> first hop wrong port");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, Proxy, "203.0.113.10", 443, Udp, false, 0), "proxy -> first hop wrong protocol");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, Proxy, "198.51.100.50", 443, Tcp, false, 0), "proxy DIRECT is blocked");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV4, Proxy, "192.168.1.1", 53, Udp, false, 0), "proxy DNS is blocked");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ConnectV6, Proxy, "2001:db8::10", 8443, Tcp, false, 0), "proxy -> IPv6 hop wrong protocol");
            Equal(SimVerdict.Permit, Sim(p, PlanLayer.RecvAcceptV4, Proxy, "127.0.0.1", 50001, Tcp, true, 0), "proxy accepts loopback clients");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.RecvAcceptV4, Proxy, "192.168.1.10", 50001, Tcp, false, 0), "proxy refuses LAN clients");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.RecvAcceptV4, Unselected, "127.0.0.1", 50000, Tcp, true, Port), "pre-existing foreign loopback listener is blocked at accept");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.RecvAcceptV6, 0, "::1", 50000, Tcp, true, Port), "selected image cannot serve the proxy port either");
            Equal(SimVerdict.Permit, Sim(p, PlanLayer.RecvAcceptV4, Proxy, "127.0.0.1", 50000, Tcp, true, Port), "trusted proxy accepts on the reserved port");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.RecvAcceptV4, Proxy, "192.168.1.10", 50000, Tcp, false, Port), "reserved port cannot accept external traffic");
            // Listener ownership.
            Equal(SimVerdict.Permit, Sim(p, PlanLayer.ListenV4, Proxy, null, 0, Tcp, false, Port), "proxy may listen");
            Equal(SimVerdict.Permit, Sim(p, PlanLayer.ListenV6, Proxy, null, 0, Tcp, false, Port), "proxy may listen IPv6");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ListenV4, Unselected, null, 0, Tcp, false, Port), "other programs cannot take the port");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ListenV6, Unselected, null, 0, Tcp, false, Port), "other programs cannot take the IPv6 port");
            Equal(SimVerdict.Block, Sim(p, PlanLayer.ListenV4, 0, null, 0, Tcp, false, Port), "selected apps cannot take the port");
            Equal(SimVerdict.NoMatch, Sim(p, PlanLayer.ListenV4, Unselected, null, 0, Tcp, false, 8080), "other ports are untouched");
        }

        private static void PlanGuard()
        {
            RulePlan p = ValidPlan(Hosting.Persistent, AppA);
            p.Filters.Add(new PlanFilter { Key = ProductKeys.FilterKey(Hosting.Persistent, PlanIdentityKind.Selected, 40, 0), Layer = PlanLayer.ConnectV4,
                Action = PlanAction.Block, Weight = 0, Name = "unscoped" });
            Throws<InvalidOperationException>(() => RulePlanner.AssertInvariants(p), "unscoped block");
            RulePlan q = ValidPlan(Hosting.Persistent, AppA);
            q.Filters[1].Key = q.Filters[0].Key;
            Throws<InvalidOperationException>(() => RulePlanner.AssertInvariants(q), "duplicate key");
            RulePlan r = ValidPlan(Hosting.Persistent, AppA);
            r.Filters[0].Key = Guid.NewGuid();
            Throws<InvalidOperationException>(() => RulePlanner.AssertInvariants(r), "foreign key");
            RulePlan v = ValidPlan(Hosting.Persistent, AppA);
            v.Filters[0].Layer = PlanLayer.ConnectV6;
            Throws<InvalidOperationException>(() => RulePlanner.AssertInvariants(v), "IPv4 address on IPv6 layer");
        }

        private static void OwnershipClassification()
        {
            Guid foreignSub = new Guid("f0b8df84-27ae-4c4d-8e27-6666217ecdca");
            Equal(WfpRuleExecutor.Ownership.NotOwned, WfpRuleExecutor.Classify(Guid.NewGuid(), foreignSub, Guid.Empty), "global switch filter");
            Equal(WfpRuleExecutor.Ownership.NotOwned, WfpRuleExecutor.Classify(Guid.NewGuid(), new Guid("65f4797f-1373-4600-96ba-ab8d4c053896"), Guid.Empty), "Native-Claude-Guard filter");
            Equal(WfpRuleExecutor.Ownership.NotOwned, WfpRuleExecutor.Classify(Guid.NewGuid(), Guid.Empty, Guid.NewGuid()), "other provider");
            Equal(WfpRuleExecutor.Ownership.Persistent, WfpRuleExecutor.Classify(Guid.NewGuid(), ProductKeys.PersistentSublayer, Guid.Empty), "product sublayer");
            Equal(WfpRuleExecutor.Ownership.Persistent, WfpRuleExecutor.Classify(Guid.NewGuid(), Guid.Empty, ProductKeys.PersistentProvider), "product provider");
            Equal(WfpRuleExecutor.Ownership.Session, WfpRuleExecutor.Classify(Guid.NewGuid(), ProductKeys.SessionSublayer, Guid.Empty), "session sublayer");
            Equal(WfpRuleExecutor.Ownership.Prototype, WfpRuleExecutor.Classify(Guid.NewGuid(), ProductKeys.PrototypeSublayer, Guid.Empty), "prototype sublayer");
            Guid sessionKey = ProductKeys.FilterKey(Hosting.Session, PlanIdentityKind.Selected, 0, 0);
            Equal(WfpRuleExecutor.Ownership.Session, WfpRuleExecutor.Classify(sessionKey, foreignSub, Guid.Empty), "orphaned session key");
            Guid persistentKey = ProductKeys.FilterKey(Hosting.Persistent, PlanIdentityKind.ProtectedProxy, 1, 3);
            Equal(WfpRuleExecutor.Ownership.Persistent, WfpRuleExecutor.Classify(persistentKey, Guid.Empty, Guid.Empty), "orphaned persistent key");
        }

        // ---------------------------------------------------------------- engine

        private static void EngineMissingPolicy()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var e = Engine(Hosting.Persistent, ex, new MemoryStore(), new FakeSockets(), 0);
            e.Start(false);
            Equal(0, ex.ReplaceCount + ex.RemoveCount, "no policy, no rule writes");
            var s = e.BuildStatus();
            Equal("Off", (string)s["RulesState"], "rules off");
            True(!(bool)s["PolicyEnabled"], "legacy machines stay global-only");
        }

        private static void EngineFailedTransaction()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var store = new MemoryStore();
            var e = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 0);
            e.Start(false);
            e.Apply(Policy(AppA));
            RulePlan before = ex.Installed;
            string savedBefore = store.Json;
            ex.FailReplace = true;
            Throws<WfpException>(() => e.Apply(Policy(AppA, AppB)), "commit failure surfaces");
            True(ReferenceEquals(before, ex.Installed), "previous rules stay installed");
            Equal(savedBefore, store.Json, "stored policy unchanged");
            var reply = e.Handle("apply", ApplyRequest(Policy(AppA, AppB)), true, "test");
            True(!(bool)reply["Ok"], "IPC apply reports failure");
            var status = (Dictionary<string, object>)reply["Status"];
            True(((string)status["LastError"]).Contains("Apply failed:"), "failure is visible in status");
            Equal("Active", (string)status["RulesState"], "status reports the last effective rules as active");
            Equal(1, ((object[])status["Identities"]).Length - 1, "effective policy still has one selected app");
        }

        private static Dictionary<string, object> ApplyRequest(AppPolicy p)
        {
            var d = new Dictionary<string, object>();
            d["Command"] = "apply";
            d["Policy"] = PolicyJson.ParseValue(PolicyJson.Serialize(p));
            return d;
        }

        private static void PackageTagRollback()
        {
            const string Family = "OpenAI.Codex_2p2nqsd0c76g0";
            Equal(WfpRuleExecutor.FieldKey(PlanField.DnsClient), WfpRuleExecutor.FieldKey(PlanField.PackageTag), "tag uses ALE user ID field");
            var executor = new FakeExecutor(Hosting.Persistent);
            var store = new MemoryStore();
            var sockets = new FakeSockets();
            bool fail = true;
            bool rulePrecededTag = false;
            bool tagInstalled = false;
            var settings = new EngineOptions {
                PathFacts = Facts(),
                ConfigurePackageTag = delegate(string family, bool enabled) {
                    Equal(Family, family, "deploy only the selected family");
                    tagInstalled = enabled;
                    if (!enabled) return;
                    rulePrecededTag = executor.Installed.Filters.Any(f =>
                        f.Conditions.Any(c => c.Field == PlanField.PackageTag));
                    if (fail) throw new InvalidOperationException("test deployment error");
                },
                VerifyPackageTag = delegate {
                    if (!tagInstalled) throw new InvalidOperationException("test missing App Control policy");
                }
            };
            using (var supervisor = new ProxySupervisor(sockets, Path.Combine(tempRoot, "tag-policy-run")))
            using (var engine = new AppGuardEngine(Hosting.Persistent, executor, store, sockets, supervisor, settings))
            {
                AppPolicy original = Policy(AppA);
                engine.Apply(original);
                string fingerprint = executor.Installed.PolicyFingerprint;
                AppPolicy selected = Policy();
                selected.Applications.Add(new SelectedIdentity { PackageFamily = Family });
                Throws<PolicyException>(() => engine.Apply(selected), "tag deployment failure");
                True(rulePrecededTag, "tag-aware WFP filter precedes the policy install");
                True(!tagInstalled, "a partially installed tag is removed on rollback");
                Equal(fingerprint, executor.Installed.PolicyFingerprint, "previous rules restored");
                True(!executor.Installed.Filters.Any(f => f.Conditions.Any(c => c.Field == PlanField.PackageTag)),
                    "failed policy leaves no new network rules");
                fail = false;
                engine.Apply(selected);
                True(executor.Installed.Filters.Any(f => f.Conditions.Any(c => c.Field == PlanField.PackageTag)),
                    "retry commits the tag-aware plan");
                True((bool)engine.BuildStatus()["RulesActive"], "verified package policy is active");
                tagInstalled = false;
                var status = engine.BuildStatus();
                Equal("PackageIdentityUnverified", (string)status["RulesState"], "missing tag is visible");
                True(!(bool)status["RulesActive"] && !(bool)status["IdentityVerified"], "missing tag cannot report coverage");
                engine.SelfHeal();
                True(tagInstalled && (bool)engine.BuildStatus()["RulesActive"], "self-heal restores missing App Control policy");
                string selectedFingerprint = executor.Installed.PolicyFingerprint;
                store.FailSave = true;
                fail = true;
                Throws<PolicyException>(() => engine.Apply(original), "save and tag restoration failures surface");
                Equal(selectedFingerprint, executor.Installed.PolicyFingerprint, "previous WFP rules survive tag restoration failure");
                True((bool)engine.BuildStatus()["Inconsistent"], "failed tag restoration is visible");
                store.FailSave = false;
                fail = false;
                engine.Apply(original);
                True(!tagInstalled, "removing a package from an enabled policy removes its tag");
            }
        }

        private static void EngineSaveFailureRollback()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var store = new MemoryStore();
            var e = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 0);
            e.Start(false);
            e.Apply(Policy(AppA));
            RulePlan first = ex.Installed;
            store.FailSave = true;
            Throws<PolicyException>(() => e.Apply(Policy(AppA, AppB)), "save failure surfaces");
            True(ex.Installed.Filters.Select(f => f.Key).SequenceEqual(first.Filters.Select(f => f.Key)), "previous rules restored after save failure");
            ex.FailReplaceAfter = ex.ReplaceCount + 1; // next apply commits, rollback fails
            Throws<PolicyException>(() => e.Apply(Policy(AppA, AppB)), "save and rollback failure surfaces");
            True((bool)e.BuildStatus()["Inconsistent"], "inconsistent state is reported");
        }

        private static void EngineDuplicateIdentity()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            ex.Resolve = delegate(string p) { return p == ProxyExe ? new byte[] { 9 } : new byte[] { 1, 2, 3 }; }; // e.g. hard link or alias
            var e = Engine(Hosting.Persistent, ex, new MemoryStore(), new FakeSockets(), 0);
            e.Start(false);
            Throws<PolicyException>(() => e.Apply(Policy(AppA, AppB)), "two paths resolving to one identity");
            Equal(0, ex.ReplaceCount, "nothing was written");
        }

        private static void EngineCorruptPolicy()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var store = new MemoryStore();
            var e1 = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 0);
            e1.Start(false);
            e1.Apply(Policy(AppA));
            int removes = ex.RemoveCount;
            store.Json = "{ corrupt";
            var e2 = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 0);
            e2.Start(false);
            Equal(removes, ex.RemoveCount, "corrupt policy never removes rules");
            True(ex.InstalledKeys.Count > 0, "rules retained");
            var s = e2.BuildStatus();
            True(((string)s["LastError"]).Contains("retained"), "status explains retention");
            True((bool)s["Inconsistent"], "flagged for the user");
        }

        private static void EngineRestartNoChurn()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var store = new MemoryStore();
            var e1 = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 0);
            e1.Start(false);
            e1.Apply(Policy(AppA));
            int replaces = ex.ReplaceCount;
            var e2 = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 0); // service restart or upgrade
            e2.Start(false);
            Equal(replaces, ex.ReplaceCount, "complete rules are not rewritten on restart");
            Equal("Active", (string)e2.BuildStatus()["RulesState"], "restart reports active rules");
            ex.InstalledKeys.Clear();
            var e3 = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 0); // rules lost while stopped
            e3.Start(false);
            Equal(replaces + 1, ex.ReplaceCount, "missing rules are reinstalled at start");
        }

        private static void EngineSelfHeal()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var e = Engine(Hosting.Persistent, ex, new MemoryStore(), new FakeSockets(), 0);
            e.Start(false);
            e.Apply(Policy(AppA));
            ex.InstalledKeys.Remove(ex.InstalledKeys.First());
            Equal("Incomplete", (string)e.BuildStatus()["RulesState"], "missing filter is visible");
            e.SelfHeal();
            Equal("Active", (string)e.BuildStatus()["RulesState"], "self-heal restored the rules");
            True(((string)e.BuildStatus()["LastEvent"]).Contains("re-applied"), "event recorded");
        }

        private static void EngineDisableRepeatable()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var store = new MemoryStore();
            var e = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 0);
            e.Start(false);
            e.Apply(Policy(AppA));
            ex.FailRemove = true;
            Throws<WfpException>(() => e.Disable(), "removal failure surfaces");
            True(ex.InstalledKeys.Count > 0, "rules kept when removal fails");
            True(PolicyJson.Parse(store.Json).Policy.Enabled, "policy still enabled after failed disable");
            ex.FailRemove = false;
            e.Disable();
            e.Disable();
            Equal(0, ex.InstalledKeys.Count, "rules removed");
            True(!PolicyJson.Parse(store.Json).Policy.Enabled, "disabled policy recorded");
            var e2 = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 0);
            e2.Start(false);
            Equal(0, ex.InstalledKeys.Count, "a disabled policy is not reinstalled at start");
        }

        private static void EngineHostingHandover()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var store = new MemoryStore();
            var e = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 0);
            e.Start(false);
            e.Apply(Policy(AppA));
            AppPolicy off = Policy(AppA); off.ServiceHosting = false;
            Throws<PolicyException>(() => e.Apply(off), "hosting off without session rules is refused");
            True(ex.InstalledKeys.Count > 0, "persistent rules kept");
            var e2 = Engine(Hosting.Persistent, ex, store, new FakeSockets(), 28);
            e2.Start(false);
            var other = Policy(AppB); other.ServiceHosting = false;
            Throws<PolicyException>(() => e2.Apply(other), "a different session policy cannot replace persistent rules");
            True(ex.InstalledKeys.Count > 0, "persistent rules kept for mismatched handover");
            e2.Apply(off);
            Equal(0, ex.InstalledKeys.Count, "persistent rules removed after session rules exist");
            var s = e2.BuildStatus();
            True(!(bool)s["ServiceHostingSetting"], "status shows hosting off");
            True(((string)s["LastEvent"]).Contains("only while the session host"), "lifetime change is explained");
            // A session host always hosts the stored policy with dynamic rules.
            var sx = new FakeExecutor(Hosting.Session);
            var se = Engine(Hosting.Session, sx, store, new FakeSockets(), 0);
            se.Start(false);
            True(sx.InstalledKeys.Count > 0, "session host installed rules");
            True(sx.InstalledKeys.All(k => k.ToByteArray()[12] == 2), "session rules use the session namespace");
            True(((string)se.BuildStatus()["Lifetime"]).Contains("end when the session host"), "session lifetime is stated");
        }

        private static void EngineVerificationNeverLoosens()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var sockets = new FakeSockets();
            var e = Engine(Hosting.Persistent, ex, new MemoryStore(), sockets, 0);
            e.Start(false);
            e.Apply(Policy(AppA));
            int replaces = ex.ReplaceCount, removes = ex.RemoveCount;
            var keys = new HashSet<Guid>(ex.InstalledKeys);
            e.RunEgressCheck();       // no listener on the port in this fixture: ProxyUnavailable
            e.RunFirstHopCheck();     // proxy not running
            var s = e.BuildStatus();
            Equal("ProxyUnavailable", (string)((Dictionary<string, object>)s["EgressCheck"])["Verdict"], "egress failure recorded");
            Equal("ProxyNotRunning", (string)((Dictionary<string, object>)s["FirstHopCheck"])["Verdict"], "first-hop failure recorded");
            Equal(replaces, ex.ReplaceCount, "no rule replacement after verification failure");
            Equal(removes, ex.RemoveCount, "no rule removal after verification failure");
            True(keys.SetEquals(ex.InstalledKeys), "rules unchanged");
            True(!(bool)s["ProxyPathVerified"], "path not verified");
            True(((string)s["Dns"]).StartsWith("NOT_PROTECTED"), "DNS is never claimed as protected");
        }

        private static void EngineDedicatedProxy()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var e = Engine(Hosting.Persistent, ex, new MemoryStore(), new FakeSockets(), 0);
            e.Start(false);
            AppPolicy shared = Policy(AppA);
            shared.ProtectedProxy.Executable = @"C:\Program Files\Clash Verge\verge-mihomo.exe";
            var opts = new EngineOptions { InstallRoot = Install, PathFacts = Facts(), UntrustedWriter = delegate(string p) { return null; } };
            ((FakeFacts)opts.PathFacts).Files.Add(shared.ProtectedProxy.Executable);
            var e2 = new AppGuardEngine(Hosting.Persistent, ex, new MemoryStore(), new FakeSockets(), new ProxySupervisor(new FakeSockets(), tempRoot), opts);
            e2.Start(false);
            Throws<PolicyException>(() => e2.Apply(shared), "a shared Mihomo core cannot be the protected path");
            var opts3 = new EngineOptions { InstallRoot = Install, PathFacts = Facts(), UntrustedWriter = delegate(string p) { return "S-1-5-32-545 can modify " + p; } };
            var e3 = new AppGuardEngine(Hosting.Persistent, ex, new MemoryStore(), new FakeSockets(), new ProxySupervisor(new FakeSockets(), tempRoot), opts3);
            e3.Start(false);
            Throws<PolicyException>(() => e3.Apply(Policy(AppA)), "user-writable proxy files are refused");
            var opts4 = new EngineOptions { InstallRoot = Install, PathFacts = Facts(),
                UntrustedWriter = delegate(string path) { return null; },
                UntrustedExecutor = delegate(string path) { return "local users can run the dedicated core"; } };
            var e4 = new AppGuardEngine(Hosting.Persistent, ex, new MemoryStore(), new FakeSockets(), new ProxySupervisor(new FakeSockets(), tempRoot), opts4);
            Throws<PolicyException>(() => e4.Apply(Policy(AppA)), "a standard user must not be able to start the allowed image");
            Equal(0, ex.ReplaceCount, "no rules written for refused proxies");
        }

        // ---------------------------------------------------------------- ipc

        private static void IpcFraming()
        {
            var ms = new MemoryStream();
            Framing.WriteFrame(ms, "{\"Command\":\"status\"}");
            ms.Position = 0;
            Equal("{\"Command\":\"status\"}", Framing.ReadFrame(ms, 1000), "frame round trip");
            Throws<IpcException>(() => Framing.WriteFrame(new MemoryStream(), new string('x', AppGuardConstants.MaxFrameBytes + 1)), "oversized write");
            foreach (int len in new[] { 0, -1, AppGuardConstants.MaxFrameBytes + 1, int.MaxValue })
            {
                var bad = new MemoryStream(BitConverter.GetBytes(len));
                Throws<IpcException>(() => Framing.ReadFrame(bad, 1000), "length " + len);
            }
            var trunc = new MemoryStream();
            trunc.Write(BitConverter.GetBytes(10), 0, 4);
            trunc.Write(new byte[] { 1, 2 }, 0, 2);
            trunc.Position = 0;
            Throws<IpcException>(() => Framing.ReadFrame(trunc, 1000), "truncated body");
            var invalid = new MemoryStream();
            invalid.Write(BitConverter.GetBytes(2), 0, 4);
            invalid.Write(new byte[] { 0xC3, 0x28 }, 0, 2);
            invalid.Position = 0;
            Throws<IpcException>(() => Framing.ReadFrame(invalid, 1000), "invalid UTF-8");
        }

        private static void IpcAcl()
        {
            PipeSecurity sec = PipeServer.BuildSecurity();
            bool networkDenied = false, usersCanCreate = false, usersCanRead = false;
            foreach (PipeAccessRule r in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                var sid = (SecurityIdentifier)r.IdentityReference;
                if (sid.IsWellKnown(WellKnownSidType.NetworkSid) && r.AccessControlType == AccessControlType.Deny) networkDenied = true;
                if (sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                {
                    if ((r.PipeAccessRights & PipeAccessRights.CreateNewInstance) != 0) usersCanCreate = true;
                    if ((r.PipeAccessRights & PipeAccessRights.ReadData) != 0) usersCanRead = true;
                }
            }
            True(networkDenied, "remote callers are denied");
            True(!usersCanCreate, "users and admins cannot create competing instances");
            True(usersCanRead, "local users can request status");
        }

        private sealed class FixedAuthorizer : ICallerAuthorizer
        {
            public bool Allow;
            public int Calls;
            public bool MayMutate(NamedPipeServerStream pipe, out string caller) { Interlocked.Increment(ref Calls); caller = Allow ? "admin" : "user"; return Allow; }
        }

        private static string PipeNameFor(string tag) { return "MihomoAppGuard.test." + tag + "." + Guid.NewGuid().ToString("N"); }

        private static Dictionary<string, object> Call(string pipe, string json)
        {
            return (Dictionary<string, object>)PolicyJson.ParseValue(AppGuardClient.Send(pipe, json, null, 3000));
        }

        private static string RawCall(string pipe, byte[] payload, int readTimeoutMs)
        {
            using (var c = new NamedPipeClientStream(".", pipe, AppGuardClient.ClientRights, PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification, HandleInheritability.None))
            {
                c.Connect(3000);
                if (payload.Length > 0) { c.Write(payload, 0, payload.Length); c.Flush(); }
                return Framing.ReadFrame(c, readTimeoutMs);
            }
        }

        private static byte[] Frame(byte[] body)
        {
            var b = new byte[4 + body.Length];
            Array.Copy(BitConverter.GetBytes(body.Length), b, 4);
            Array.Copy(body, 0, b, 4, body.Length);
            return b;
        }

        private static void IpcServer()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var e = Engine(Hosting.Persistent, ex, new MemoryStore(), new FakeSockets(), 0);
            e.Start(false);
            var auth = new FixedAuthorizer { Allow = false };
            string pipe = PipeNameFor("server");
            using (var server = new PipeServer(pipe, e, auth, 1500))
            {
                server.Start();
                var status = Call(pipe, "{\"Command\":\"status\"}");
                True((bool)status["Ok"], "status needs no authorization");
                Equal(0, auth.Calls, "status does not consult the authorizer");
                var deniedJson = new JavaScriptSerializer().Serialize(ApplyRequest(Policy(AppA)));
                var denied = Call(pipe, deniedJson);
                Equal("access_denied", (string)denied["Code"], "apply denied for non-admin");
                Equal(0, ex.ReplaceCount, "denied apply wrote nothing");
                Equal("access_denied", (string)Call(pipe, "{\"Command\":\"disable\"}")["Code"], "disable denied for non-admin");
                Equal("access_denied", (string)Call(pipe, "{\"Command\":\"get-policy\"}")["Code"], "policy details denied for non-admin");
                Equal("unknown_command", (string)Call(pipe, "{\"Command\":\"format-disk\"}")["Code"], "unknown command");
                Equal("malformed", (string)Call(pipe, "{\"Cmd\":\"status\"}")["Code"], "missing command");
                Equal("malformed", (string)Call(pipe, "[\"status\"]")["Code"], "non-object");
                Equal("malformed", (string)Call(pipe, "{\"Command\":\"status\"")["Code"], "truncated JSON");
                string oversized = RawCall(pipe, BitConverter.GetBytes(AppGuardConstants.MaxFrameBytes + 1), 3000);
                True(oversized.Contains("bad_frame"), "oversized length rejected before reading the body");
                string badUtf8 = RawCall(pipe, Frame(new byte[] { 0x7B, 0xC3, 0x28, 0x7D }), 3000);
                True(badUtf8.Contains("bad_frame"), "invalid UTF-8 rejected");
                auth.Allow = true;
                var applied = Call(pipe, deniedJson);
                True((bool)applied["Ok"], "admin apply succeeds");
                Equal(1, ex.ReplaceCount, "one rule write");
                var invalid = Policy(AppA); invalid.ProtectedProxy.Port = 80;
                Equal("invalid_policy", (string)Call(pipe, new JavaScriptSerializer().Serialize(ApplyRequest(invalid)))["Code"], "invalid policy rejected");
                var extraKey = ApplyRequest(Policy(AppA)); extraKey["Sneaky"] = true;
                Equal("invalid_policy", (string)Call(pipe, new JavaScriptSerializer().Serialize(extraKey))["Code"], "unknown request key rejected");
                Equal(1, ex.ReplaceCount, "invalid requests wrote nothing");
                var policyReply = Call(pipe, "{\"Command\":\"get-policy\"}");
                True(policyReply.ContainsKey("Policy"), "admins can read the policy");
                string statusText = AppGuardClient.Send(pipe, "{\"Command\":\"status\"}", null, 3000);
                True(!statusText.Contains("203.0.113.10") && !statusText.Contains("198.51.100.7"), "status omits hop and exit addresses");
            }
        }

        private static void IpcTimeouts()
        {
            var e = Engine(Hosting.Persistent, new FakeExecutor(Hosting.Persistent), new MemoryStore(), new FakeSockets(), 0);
            e.Start(false);
            string pipe = PipeNameFor("timeout");
            using (var server = new PipeServer(pipe, e, new FixedAuthorizer(), 500))
            {
                server.Start();
                var sw = Stopwatch.StartNew();
                string silent = RawCall(pipe, new byte[0], 5000);
                True(silent.Contains("timeout"), "silent client gets a timeout reply");
                True(sw.ElapsedMilliseconds < 4000, "timeout is bounded");
                string partial = RawCall(pipe, new byte[] { 20, 0, 0, 0, (byte)'{' }, 5000);
                True(partial.Contains("timeout"), "stalled body times out");
                True((bool)Call(pipe, "{\"Command\":\"status\"}")["Ok"], "server still serves after timeouts");
            }
        }

        private static void IpcConcurrency()
        {
            var ex = new FakeExecutor(Hosting.Persistent);
            var e = Engine(Hosting.Persistent, ex, new MemoryStore(), new FakeSockets(), 0);
            e.Start(false);
            string pipe = PipeNameFor("concurrency");
            int errors = 0, ok = 0;
            using (var server = new PipeServer(pipe, e, new FixedAuthorizer { Allow = true }, 5000))
            {
                server.Start();
                var threads = new List<Thread>();
                for (int i = 0; i < 16; i++)
                {
                    int n = i;
                    var t = new Thread(delegate()
                    {
                        for (int k = 0; k < 3; k++)
                        {
                            try
                            {
                                string json = n % 2 == 0
                                    ? new JavaScriptSerializer().Serialize(ApplyRequest(n % 4 == 0 ? Policy(AppA) : Policy(AppA, AppB)))
                                    : "{\"Command\":\"status\"}";
                                var reply = (Dictionary<string, object>)PolicyJson.ParseValue(AppGuardClient.Send(pipe, json, null, 20000));
                                if ((bool)reply["Ok"]) Interlocked.Increment(ref ok); else Interlocked.Increment(ref errors);
                            }
                            catch (Exception) { Interlocked.Increment(ref errors); }
                        }
                    });
                    threads.Add(t);
                    t.Start();
                }
                foreach (Thread t in threads) t.Join(60000);
            }
            Equal(0, errors, "every concurrent request was answered successfully");
            Equal(48, ok, "all requests completed");
            True(!ex.Overlap, "rule writes never overlapped");
            Equal(24, ex.ReplaceCount, "every apply wrote exactly once");
        }

        private static void IpcServerIdentity()
        {
            var e = Engine(Hosting.Persistent, new FakeExecutor(Hosting.Persistent), new MemoryStore(), new FakeSockets(), 0);
            e.Start(false);
            string pipe = PipeNameFor("identity");
            using (var server = new PipeServer(pipe, e, new FixedAuthorizer(), 1500))
            {
                server.Start();
                string self = Process.GetCurrentProcess().MainModule.FileName;
                True(AppGuardClient.Send(pipe, "{\"Command\":\"status\"}", self, 3000).Contains("\"Ok\":true"), "expected server image accepted");
                Throws<IpcException>(() => AppGuardClient.Send(pipe, "{\"Command\":\"status\"}", @"C:\Program Files\Mihomo-Kill-Switch\MihomoAppGuard.exe", 3000),
                    "an impostor server image is refused");
            }
            Throws<IpcException>(() => AppGuardClient.Send(PipeNameFor("absent"), "{\"Command\":\"status\"}", null, 300), "absent server is reported");
        }

        private static void IpcRealAuthorizer()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                if (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new SkipException("test process is elevated; run once from a non-elevated prompt to exercise the real denial path");
            var ex = new FakeExecutor(Hosting.Persistent);
            var e = Engine(Hosting.Persistent, ex, new MemoryStore(), new FakeSockets(), 0);
            e.Start(false);
            string pipe = PipeNameFor("realauth");
            using (var server = new PipeServer(pipe, e, new ElevatedAdminAuthorizer(), 1500))
            {
                server.Start();
                var reply = Call(pipe, new JavaScriptSerializer().Serialize(ApplyRequest(Policy(AppA))));
                Equal("access_denied", (string)reply["Code"], "non-elevated caller denied by impersonation check");
                Equal(0, ex.ReplaceCount, "nothing written");
            }
        }

        // ---------------------------------------------------------------- net

        private static SocketRow Row(SocketProtocol proto, int state, string local, int lport, string remote, int rport, int pid)
        {
            return new SocketRow { Protocol = proto, State = state, LocalAddress = IPAddress.Parse(local), LocalPort = lport,
                RemoteAddress = remote == null ? null : IPAddress.Parse(remote), RemotePort = rport, Pid = pid };
        }

        private static void NetListener()
        {
            var images = new Dictionary<int, string> { { 10, ProxyExe }, { 11, @"C:\Users\x\evil.exe" } };
            Func<int, string> img = delegate(int pid) { string s; return images.TryGetValue(pid, out s) ? s : null; };
            var rows = new List<SocketRow> { Row(SocketProtocol.Tcp, SocketRow.StateListen, "127.0.0.1", 17890, "0.0.0.0", 0, 10) };
            Equal(ListenerVerdict.Owned, SocketClassifier.CheckListener(rows, 17890, ProxyExe, img).Verdict, "owned");
            Equal(ListenerVerdict.Foreign, SocketClassifier.CheckListener(rows, 17890, ProxyExe, img, 99999).Verdict, "same image with different PID is not supervised");
            rows.Add(Row(SocketProtocol.Tcp, SocketRow.StateListen, "::", 17890, "::", 0, 11));
            Equal(ListenerVerdict.Foreign, SocketClassifier.CheckListener(rows, 17890, ProxyExe, img).Verdict, "foreign IPv6 wildcard listener");
            var exited = new List<SocketRow> { Row(SocketProtocol.Tcp, SocketRow.StateListen, "127.0.0.1", 17890, "0.0.0.0", 0, 99) };
            Equal(ListenerVerdict.Foreign, SocketClassifier.CheckListener(exited, 17890, ProxyExe, img).Verdict, "unattributable listener is foreign");
            Equal(ListenerVerdict.NotListening, SocketClassifier.CheckListener(new List<SocketRow>(), 17890, ProxyExe, img).Verdict, "nothing listening");
        }

        private static void NetFirstHop()
        {
            var hops = new List<HopEndpoint> { new HopEndpoint { Address = "203.0.113.10", Port = 443, Protocol = "tcp" } };
            var rows = new List<SocketRow> {
                Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "192.0.2.5", 50000, "203.0.113.10", 443, 10),
                Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "127.0.0.1", 17890, "127.0.0.1", 50001, 10),
                Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "192.0.2.5", 50002, "198.51.100.99", 443, 20)
            };
            rows.Add(Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "::ffff:127.0.0.1", 17890, "::ffff:127.0.0.1", 50009, 10));
            FirstHopResult m = SocketClassifier.CheckFirstHop(rows, 10, hops);
            Equal(FirstHopVerdict.Match, m.Verdict, "match ignores loopback clients and other processes");
            rows.Add(Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "192.0.2.5", 50003, "198.51.100.99", 443, 10));
            FirstHopResult mm = SocketClassifier.CheckFirstHop(rows, 10, hops);
            Equal(FirstHopVerdict.Mismatch, mm.Verdict, "unexpected peer");
            True(!mm.Detail.Contains("198.51.100.99") && !mm.Detail.Contains("203.0.113.10"), "details never contain addresses");
            var mapped = new List<SocketRow> { Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "::ffff:192.0.2.5", 50000, "::ffff:203.0.113.10", 443, 10) };
            Equal(FirstHopVerdict.Match, SocketClassifier.CheckFirstHop(mapped, 10, hops).Verdict, "IPv4-mapped peer");
            Equal(FirstHopVerdict.NoActiveUpstream, SocketClassifier.CheckFirstHop(new List<SocketRow>(), 10, hops).Verdict, "idle proxy");
            Equal(FirstHopVerdict.ProxyNotRunning, SocketClassifier.CheckFirstHop(rows, 0, hops).Verdict, "proxy down");
            var udp = new List<HopEndpoint> { new HopEndpoint { Address = "203.0.113.10", Port = 443, Protocol = "udp" } };
            Equal(FirstHopVerdict.NotObservable, SocketClassifier.CheckFirstHop(new List<SocketRow>(), 10, udp).Verdict, "UDP hop");
        }

        private static void NetAudit()
        {
            var images = new Dictionary<int, string> { { 30, AppA }, { 31, AppB } };
            Func<int, string> img = delegate(int pid) { string s; return images.TryGetValue(pid, out s) ? s : null; };
            var rows = new List<SocketRow> {
                Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "127.0.0.1", 50000, "127.0.0.1", 17890, 30),
                Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "127.0.0.1", 50001, "127.0.0.1", 9222, 30),
                Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "::ffff:127.0.0.1", 50005, "::ffff:127.0.0.1", 17890, 30),
                Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "192.0.2.5", 50002, "198.51.100.1", 443, 30),
                Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "192.0.2.5", 50003, "198.51.100.1", 443, 31),
                Row(SocketProtocol.Udp, 0, "0.0.0.0", 5353, null, 0, 30),
                Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "192.0.2.5", 50004, "198.51.100.1", 443, 777)
            };
            SelectedSocketAudit a = SocketClassifier.AuditSelected(rows, new List<string> { AppA.ToLowerInvariant() }, 17890, img);
            Equal(1, a.SelectedProcesses, "one selected process");
            Equal(2, a.ProtectedPathSockets, "protected path sockets, including a dual-stack IPv4-mapped one");
            Equal(1, a.OtherLoopbackSockets, "other loopback socket");
            Equal(1, a.NonLoopbackSockets, "non-loopback socket of a selected app is counted");
            Equal(1, a.UnattributedProcesses, "unattributed owner counted");
        }

        // ---------------------------------------------------------------- verify

        /// <summary>Loopback CONNECT proxy fixture. After a 200 it serves an HTTP observer response itself.</summary>
        private sealed class FixtureProxy : IDisposable
        {
            private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            private readonly Thread thread;
            public string ConnectReply = "HTTP/1.1 200 Connection established\r\n\r\n";
            public string ObserverReply = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n198.51.100.7\n";
            public bool Silent;
            public int Connections;
            public string LastConnectLine;
            public int Port { get { return ((IPEndPoint)listener.LocalEndpoint).Port; } }

            public FixtureProxy()
            {
                listener.Start();
                thread = new Thread(Loop) { IsBackground = true };
                thread.Start();
            }

            private void Loop()
            {
                while (true)
                {
                    TcpClient c;
                    try { c = listener.AcceptTcpClient(); } catch (SocketException) { return; } catch (ObjectDisposedException) { return; }
                    Interlocked.Increment(ref Connections);
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        using (c)
                        {
                            try
                            {
                                NetworkStream s = c.GetStream();
                                string head = ReadHead(s);
                                LastConnectLine = head.Split('\r')[0];
                                if (Silent) { Thread.Sleep(3000); return; }
                                Send(s, ConnectReply);
                                if (!ConnectReply.Contains(" 200 ")) return;
                                ReadHead(s);
                                Send(s, ObserverReply);
                            }
                            catch (IOException) { }
                        }
                    });
                }
            }

            private static string ReadHead(Stream s)
            {
                var sb = new StringBuilder();
                var one = new byte[1];
                while (!sb.ToString().EndsWith("\r\n\r\n") && sb.Length < 8192)
                {
                    if (s.Read(one, 0, 1) <= 0) break;
                    sb.Append((char)one[0]);
                }
                return sb.ToString();
            }

            private static void Send(Stream s, string text) { byte[] b = Encoding.ASCII.GetBytes(text); s.Write(b, 0, b.Length); s.Flush(); }
            public void Dispose() { listener.Stop(); }
        }

        private static EgressResult Observe(FixtureProxy fx, IList<string> expected, int timeout)
        {
            var obs = new EgressObserver(fx.Port, new Uri("https://observer.invalid/ip"), timeout, delegate(Stream s, string host) { return s; });
            return obs.Check(expected);
        }

        private static void EgressOutcomes()
        {
            var expected = new List<string> { "198.51.100.7" };
            using (var fx = new FixtureProxy())
            {
                EgressResult r = Observe(fx, expected, 3000);
                Equal(EgressVerdict.Match, r.Verdict, "match");
                True(r.Detail.Contains("address match only"), "match is not presented as route or address-type proof");
                fx.ObserverReply = "HTTP/1.1 200 OK\r\n\r\n203.0.113.200";
                EgressResult mm = Observe(fx, expected, 3000);
                Equal(EgressVerdict.Mismatch, mm.Verdict, "mismatch");
                True(!mm.Detail.Contains("203.0.113.200"), "observed address withheld");
                True(mm.ObservedTag != null && mm.ObservedTag.Length == 8, "tag recorded instead");
                Equal(EgressVerdict.MissingExpectation, Observe(fx, new List<string>(), 3000).Verdict, "missing expectation");
                fx.ObserverReply = "HTTP/1.1 200 OK\r\n\r\n{\"ip\":\"198.51.100.7\",\"country\":\"ZZ\"}";
                Equal(EgressVerdict.Match, Observe(fx, expected, 3000).Verdict, "JSON body");
                fx.ObserverReply = "HTTP/1.1 200 OK\r\n\r\nfl=1\nip=198.51.100.7\nts=1\n";
                Equal(EgressVerdict.Match, Observe(fx, expected, 3000).Verdict, "trace body");
                fx.ObserverReply = "HTTP/1.1 200 OK\r\n\r\n198.51.100.7 198.51.100.8";
                Equal(EgressVerdict.Malformed, Observe(fx, expected, 3000).Verdict, "two addresses");
                fx.ObserverReply = "HTTP/1.1 200 OK\r\n\r\n<html>blocked</html>";
                Equal(EgressVerdict.Malformed, Observe(fx, expected, 3000).Verdict, "HTML body");
                fx.ObserverReply = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nc\r\n198.51.100.7\r\n0\r\n\r\n";
                Equal(EgressVerdict.Malformed, Observe(fx, expected, 3000).Verdict, "chunked rejected");
                fx.ObserverReply = "HTTP/1.1 200 OK\r\n\r\n" + new string('9', EgressObserver.MaxResponseBytes + 10);
                Equal(EgressVerdict.Malformed, Observe(fx, expected, 3000).Verdict, "oversized body");
                fx.ObserverReply = "HTTP/1.1 503 Service Unavailable\r\n\r\n";
                Equal(EgressVerdict.HttpError, Observe(fx, expected, 3000).Verdict, "observer error");
                fx.ObserverReply = "garbage";
                Equal(EgressVerdict.Malformed, Observe(fx, expected, 3000).Verdict, "garbage response");
                fx.ConnectReply = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
                Equal(EgressVerdict.ProxyRefused, Observe(fx, expected, 3000).Verdict, "either hop failing surfaces as a refused tunnel");
                fx.Silent = true;
                var sw = Stopwatch.StartNew();
                Equal(EgressVerdict.Timeout, Observe(fx, expected, 800).Verdict, "silent proxy times out");
                True(sw.ElapsedMilliseconds < 2500, "timeout honored");
            }
            // Windows takes about two seconds to refuse a loopback connect, so allow more than that.
            int closedPort = ClosedPort();
            var closed = new EgressObserver(closedPort, new Uri("https://observer.invalid/ip"), 5000, delegate(Stream s, string h) { return s; });
            Equal(EgressVerdict.ProxyUnavailable, closed.Check(expected).Verdict, "proxy exited or port free");
            Equal(EgressVerdict.NotConfigured, new EgressObserver(closedPort, null, 1000, null).Check(expected).Verdict, "no observer");
        }

        private static void EgressRejectPeer()
        {
            using (var fx = new FixtureProxy())
            {
                var observer = new EgressObserver(fx.Port, new Uri("https://observer.invalid/ip"), 3000, (stream, host) => stream);
                bool checkedPeer = false;
                EgressResult result = observer.Check(new List<string>(), client =>
                {
                    checkedPeer = true;
                    var rows = new List<SocketRow> {
                        Row(SocketProtocol.Tcp, SocketRow.StateEstablished, "127.0.0.1", fx.Port, "127.0.0.1", client.Port, 88)
                    };
                    True(SocketClassifier.HasProxyConnection(rows, 88, fx.Port, client), "matching PID and socket tuple");
                    True(!SocketClassifier.HasProxyConnection(rows, 89, fx.Port, client), "same tuple with wrong PID is rejected");
                    return false;
                });
                Equal(EgressVerdict.ProxyUnavailable, result.Verdict, "untrusted listener outcome");
                True(checkedPeer, "checked the connected peer");
                True(SpinWait.SpinUntil(() => fx.LastConnectLine != null, 3000), "fixture sees closed connection");
                Equal("", fx.LastConnectLine, "no CONNECT bytes reached the rejected peer");
            }
        }

        private static void EgressNoDirectRetry()
        {
            using (var fx = new FixtureProxy())
            {
                fx.ConnectReply = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
                int before = fx.Connections;
                Observe(fx, new List<string> { "198.51.100.7" }, 2000);
                Equal(before + 1, fx.Connections, "exactly one attempt, through the protected proxy");
                Equal("CONNECT observer.invalid:443 HTTP/1.1", fx.LastConnectLine, "the observer name is resolved by the proxy, not locally");
            }
            // observer.invalid cannot resolve; any direct attempt would surface as a DNS error rather than ProxyUnavailable.
            var obs = new EgressObserver(ClosedPort(), new Uri("https://observer.invalid/ip"), 5000, null);
            Equal(EgressVerdict.ProxyUnavailable, obs.Check(new List<string> { "198.51.100.7" }).Verdict, "no fallback when the proxy is down");
        }

        private static void DriftTracking()
        {
            var t = new CheckTracker { Name = "Egress" };
            Equal("", t.Record("Timeout", false, "x", null), "first failure is not drift");
            Equal("RECOVERED", t.Record("Match", true, "x", "aaaa0000"), "recovery after failure");
            Equal("", t.Record("Match", true, "x", "aaaa0000"), "steady match");
            Equal("CHANGED_WITHIN_EXPECTED_SET", t.Record("Match", true, "x", "bbbb1111"), "exit changed but still expected");
            Equal("DRIFT", t.Record("Mismatch", false, "x", "cccc2222"), "drift");
            Equal(1, t.ConsecutiveNonMatches, "non-match counted");
            Equal("", t.Record("Malformed", false, "x", null), "continued failure");
            Equal(2, t.ConsecutiveNonMatches, "non-matches accumulate");
            Equal("RECOVERED", t.Record("Match", true, "x", "aaaa0000"), "recovered again");
            True(t.LastMatchUtc.HasValue, "last match time kept");
        }

        private static void ConfigLint()
        {
            string good = "mixed-port: 17890\nbind-address: 127.0.0.1\nallow-lan: false\ninterface-name: Ethernet\nproxies:\n  - name: hop1\n    server: 203.0.113.10\n  - name: hop2\n    server: 198.51.100.20\n    dialer-proxy: hop1\nrules:\n  - MATCH,hop2\n";
            LintResult ok = ProtectedConfigLint.Check(good, 17890);
            Equal(0, ok.Errors.Count, "clean config");
            Equal(0, ok.Warnings.Count, "no warnings for a pinned double hop");
            True(ProtectedConfigLint.Check(good.Replace("allow-lan: false", "allow-lan: true"), 17890).Errors.Count == 1, "allow-lan");
            True(ProtectedConfigLint.Check(good + "external-controller: 0.0.0.0:9090\n", 17890).Errors.Count == 1, "exposed controller");
            Equal(0, ProtectedConfigLint.Check(good + "external-controller: 127.0.0.1:9090\n", 17890).Errors.Count, "loopback controller");
            True(ProtectedConfigLint.Check(good + "tun:\n  stack: system\n  enable: true\n", 17890).Errors.Count == 1, "TUN enabled");
            True(ProtectedConfigLint.Check(good.Replace("bind-address: 127.0.0.1", "bind-address: '*'"), 17890).Errors.Count == 1, "wildcard bind");
            LintResult w = ProtectedConfigLint.Check(good.Replace("203.0.113.10", "hop1.example.net").Replace("    dialer-proxy: hop1\n", "").Replace("MATCH,hop2", "MATCH,DIRECT"), 17890);
            True(w.Warnings.Any(x => x.Contains("host name")), "hostname warning");
            True(w.Warnings.Any(x => x.Contains("dialer-proxy")), "single hop warning");
            True(w.Warnings.Any(x => x.Contains("MATCH,DIRECT")), "DIRECT warning");
            True(ProtectedConfigLint.Check(good, 17891).Warnings.Any(x => x.Contains("protected port")), "port mismatch warning");
            True(!string.Join(" ", w.Warnings.ToArray()).Contains("hop1.example.net"), "lint never echoes config values");
        }
    }
}
