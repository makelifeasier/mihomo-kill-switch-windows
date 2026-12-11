// Pure rule-plan generation for Application Protection. No WFP calls here, so every
// rule can be inspected and simulated offline before the executor turns it into filters.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace MihomoAppGuard
{
    public enum PlanLayer { ConnectV4, ConnectV6, RecvAcceptV4, RecvAcceptV6, ListenV4, ListenV6, BindV4, BindV6 }
    public enum PlanAction { Permit, Block }
    public enum PlanField { AppId, RemoteAddressV4, RemoteAddressV6, RemotePort, LocalPort, Protocol, LoopbackFlag, PackageSid, DnsClient, PackageTag }
    public enum Hosting { Persistent, Session }

    public sealed class PlanCondition
    {
        public PlanField Field;
        public int IdentitySlot = -1;    // AppId or PackageSid: index into RulePlan.Identities
        public byte[] Address;           // network-order bytes; full-length match (/32 or /128)
        public string Tag;
        public int Number;               // port or protocol
    }

    public sealed class PlanFilter
    {
        public Guid Key;
        public PlanLayer Layer;
        public PlanAction Action;
        public byte Weight;              // 0-15 inside the product sublayer
        public string Name;
        public List<PlanCondition> Conditions = new List<PlanCondition>();
    }

    public enum PlanIdentityKind { Selected = 1, ProtectedProxy = 2 }

    public sealed class PlanIdentity
    {
        public PlanIdentityKind Kind;
        public string Path;              // normalized Win32 path, for display and verification
        public string PackageFamily;
        public IdentityRole Role;
    }

    public sealed class RulePlan
    {
        public Hosting Hosting;
        public Guid ProviderKey;
        public Guid SublayerKey;
        public int ProxyPort;
        public bool ProtectSystemDns;
        public List<PlanIdentity> Identities = new List<PlanIdentity>();
        public List<PlanFilter> Filters = new List<PlanFilter>();
        public string PolicyFingerprint;
    }

    public static class ProductKeys
    {
        // Product-owned WFP objects. Cleanup is restricted to these keys and to objects that reference
        // these providers; nothing else on the machine is enumerated for deletion.
        public static readonly Guid PersistentProvider = new Guid("e9a95a75-8a7f-4e77-8292-ab2e24cf0346");
        public static readonly Guid PersistentSublayer = new Guid("0eab61bb-6874-4726-a348-8c3f7db5b8a7");
        public static readonly Guid SessionProvider = new Guid("981d1355-43f8-4569-be85-6e814639be7b");
        public static readonly Guid SessionSublayer = new Guid("c51d616a-dcc3-44e0-ae0b-bcf2fe470f54");
        private static readonly Guid FilterNamespace = new Guid("a69cea08-fa47-4011-83bf-6e471016080e");

        // Experimental prototype (19dad00) keys, removed by emergency cleanup only.
        public static readonly Guid PrototypeSublayer = new Guid("cb19999a-d0fb-4f5f-be64-481db47f5800");

        // Sits just above the global switch slots (0xF000/0xF001) and below Native-Claude-Guard (0xF100).
        // Blocks win across sublayers regardless of weight; weight only orders us against hard permits.
        public const ushort SublayerWeight = 0xF002;

        public const int MaxRulesPerSlot = 16;
        public const int MaxSlots = 64;

        public static Guid FilterKey(Hosting hosting, PlanIdentityKind kind, int slot, int rule)
        {
            if (slot < 0 || slot >= MaxSlots || rule < 0 || rule >= MaxRulesPerSlot) throw new ArgumentOutOfRangeException("slot");
            byte[] b = FilterNamespace.ToByteArray();
            b[12] = hosting == Hosting.Persistent ? (byte)0x01 : (byte)0x02;
            b[13] = (byte)kind;
            b[14] = (byte)slot;
            b[15] = (byte)rule;
            return new Guid(b);
        }

        /// <summary>Every key this product could have installed, for idempotent cleanup by key.</summary>
        public static IEnumerable<Guid> AllPossibleFilterKeys(Hosting hosting)
        {
            foreach (PlanIdentityKind kind in new[] { PlanIdentityKind.Selected, PlanIdentityKind.ProtectedProxy })
                for (int slot = 0; slot < MaxSlots; slot++)
                    for (int rule = 0; rule < MaxRulesPerSlot; rule++)
                        yield return FilterKey(hosting, kind, slot, rule);
        }

        public static IEnumerable<Guid> PrototypeFilterKeys()
        {
            for (int slot = 0; slot < 16; slot++)
                for (int rule = 0; rule < 3; rule++)
                {
                    byte[] bytes = PrototypeSublayer.ToByteArray();
                    bytes[14] = (byte)(slot + 1);
                    bytes[15] = (byte)rule;
                    yield return new Guid(bytes);
                }
        }

        public static bool IsProductFilterKey(Guid key)
        {
            byte[] a = key.ToByteArray();
            byte[] n = FilterNamespace.ToByteArray();
            for (int i = 0; i < 12; i++) if (a[i] != n[i]) return false;
            return (a[12] == 1 || a[12] == 2) && (a[13] == 1 || a[13] == 2) && a[14] < MaxSlots && a[15] < MaxRulesPerSlot;
        }
    }

    public static class RulePlanner
    {
        public const int TcpProtocol = 6;
        public const int UdpProtocol = 17;

        /// <summary>
        /// Selected identities may only open TCP to 127.0.0.1:proxyPort and accept loopback connections.
        /// The protected proxy may only reach its configured first hops and accept loopback connections.
        /// Only the protected proxy image may listen on proxyPort. Nothing else on the machine matches.
        /// </summary>
        internal const string ChatGptPackageTag = "MihomoAppGuardOpenAI";
        internal const string ClaudePackageTag = "MihomoAppGuardClaude";

        internal static string PackageTagForFamily(string family)
        {
            switch (family)
            {
                case "OpenAI.Codex_2p2nqsd0c76g0": return ChatGptPackageTag;
                case "Claude_pzs8sxrjxfjjc": return ClaudePackageTag;
                default: throw new InvalidOperationException("Unsupported package tag family.");
            }
        }

        public static RulePlan Build(AppPolicy policy, Hosting hosting)
        {
            return Build(policy, hosting, false);
        }

        internal static RulePlan Build(AppPolicy policy, Hosting hosting, bool usePackageTags)
        {
            if (policy == null || !policy.Enabled) throw new PolicyException("Cannot plan rules for a disabled policy.");
            var plan = new RulePlan {
                Hosting = hosting,
                ProviderKey = hosting == Hosting.Persistent ? ProductKeys.PersistentProvider : ProductKeys.SessionProvider,
                SublayerKey = hosting == Hosting.Persistent ? ProductKeys.PersistentSublayer : ProductKeys.SessionSublayer,
                ProxyPort = policy.ProtectedProxy.Port,
                ProtectSystemDns = policy.ProtectSystemDns,
                PolicyFingerprint = policy.Fingerprint()
            };
            int port = policy.ProtectedProxy.Port;
            byte[] loopback4 = IPAddress.Loopback.GetAddressBytes();

            for (int i = 0; i < policy.Applications.Count; i++)
            {
                SelectedIdentity app = policy.Applications[i];
                int id = plan.Identities.Count;
                plan.Identities.Add(new PlanIdentity { Kind = PlanIdentityKind.Selected, Path = app.Path, PackageFamily = app.PackageFamily, Role = app.Role });
                var identity = new PlanCondition { Field = app.PackageFamily == null ? PlanField.AppId : PlanField.PackageSid, IdentitySlot = id };
                int rule = 0;
                string tag = "app " + i.ToString(CultureInfo.InvariantCulture);
                Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.ConnectV4, PlanAction.Permit, 15, tag + " protected proxy endpoint",
                    identity, Loop(), Addr(PlanField.RemoteAddressV4, loopback4), Num(PlanField.Protocol, TcpProtocol), Num(PlanField.RemotePort, port));
                Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.ConnectV4, PlanAction.Block, 1, tag + " block IPv4 connect", identity);
                Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.ConnectV6, PlanAction.Block, 1, tag + " block IPv6 connect", identity);
                Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.RecvAcceptV4, PlanAction.Permit, 13, tag + " accept loopback IPv4", identity, Loop());
                Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.RecvAcceptV4, PlanAction.Block, 1, tag + " block IPv4 accept", identity);
                Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.RecvAcceptV6, PlanAction.Permit, 13, tag + " accept loopback IPv6", identity, Loop());
                Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.RecvAcceptV6, PlanAction.Block, 1, tag + " block IPv6 accept", identity);
                if (usePackageTags && app.PackageFamily != null)
                {
                    var tagged = new PlanCondition { Field = PlanField.PackageTag, Tag = PackageTagForFamily(app.PackageFamily), IdentitySlot = id };
                    Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.ConnectV4, PlanAction.Permit, 15,
                        tag + " tagged protected proxy endpoint", tagged, Loop(), Addr(PlanField.RemoteAddressV4, loopback4),
                        Num(PlanField.Protocol, TcpProtocol), Num(PlanField.RemotePort, port));
                    Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.ConnectV4, PlanAction.Block, 1, tag + " tagged IPv4 block", tagged);
                    Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.ConnectV6, PlanAction.Block, 1, tag + " tagged IPv6 block", tagged);
                    Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.RecvAcceptV4, PlanAction.Permit, 13, tag + " tagged IPv4 loopback accept", tagged, Loop());
                    Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.RecvAcceptV4, PlanAction.Block, 1, tag + " tagged IPv4 accept block", tagged);
                    Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.RecvAcceptV6, PlanAction.Permit, 13, tag + " tagged IPv6 loopback accept", tagged, Loop());
                    Add(plan, hosting, PlanIdentityKind.Selected, i, rule++, PlanLayer.RecvAcceptV6, PlanAction.Block, 1, tag + " tagged IPv6 accept block", tagged);
                }
            }

            ProtectedProxySettings pp = policy.ProtectedProxy;
            int proxyId = plan.Identities.Count;
            plan.Identities.Add(new PlanIdentity { Kind = PlanIdentityKind.ProtectedProxy, Path = pp.Executable, Role = IdentityRole.Application });
            int r = 0;
            for (int h = 0; h < pp.FirstHops.Count; h++)
            {
                HopEndpoint hop = pp.FirstHops[h];
                IPAddress ip = hop.ParsedAddress;
                bool v4 = ip.AddressFamily == AddressFamily.InterNetwork;
                Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 0, r++, v4 ? PlanLayer.ConnectV4 : PlanLayer.ConnectV6, PlanAction.Permit, 15,
                    "protected proxy first hop " + h.ToString(CultureInfo.InvariantCulture),
                    App(proxyId), Addr(v4 ? PlanField.RemoteAddressV4 : PlanField.RemoteAddressV6, ip.GetAddressBytes()),
                    Num(PlanField.Protocol, hop.Protocol == "udp" ? UdpProtocol : TcpProtocol), Num(PlanField.RemotePort, hop.Port));
            }
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 0, r++, PlanLayer.ConnectV4, PlanAction.Block, 1, "protected proxy block other IPv4", App(proxyId));
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 0, r++, PlanLayer.ConnectV6, PlanAction.Block, 1, "protected proxy block other IPv6", App(proxyId));
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 0, r++, PlanLayer.RecvAcceptV4, PlanAction.Permit, 15, "protected proxy accept loopback IPv4", App(proxyId), Loop());
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 0, r++, PlanLayer.RecvAcceptV4, PlanAction.Block, 1, "protected proxy block IPv4 accept", App(proxyId));
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 0, r++, PlanLayer.RecvAcceptV6, PlanAction.Permit, 15, "protected proxy accept loopback IPv6", App(proxyId), Loop());
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 0, r++, PlanLayer.RecvAcceptV6, PlanAction.Block, 1, "protected proxy block IPv6 accept", App(proxyId));
            // Listener ownership: a loopback port does not authenticate its listener, so reserve it.
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 1, 0, PlanLayer.ListenV4, PlanAction.Permit, 15, "protected port listener (owner)", App(proxyId), Num(PlanField.LocalPort, port));
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 1, 1, PlanLayer.ListenV4, PlanAction.Block, 14, "protected port listener (others)", Num(PlanField.LocalPort, port));
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 1, 2, PlanLayer.ListenV6, PlanAction.Permit, 15, "protected port listener IPv6 (owner)", App(proxyId), Num(PlanField.LocalPort, port));
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 1, 3, PlanLayer.ListenV6, PlanAction.Block, 14, "protected port listener IPv6 (others)", Num(PlanField.LocalPort, port));
            // A listen filter does not cover a socket that started listening before this plan.
            // At the receive-accept layer, the proxy's loopback permit (15) is the only exception.
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 1, 4, PlanLayer.RecvAcceptV4, PlanAction.Block, 14,
                "protected port accept IPv4 (others)", Num(PlanField.LocalPort, port), Num(PlanField.Protocol, TcpProtocol));
            Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 1, 5, PlanLayer.RecvAcceptV6, PlanAction.Block, 14,
                "protected port accept IPv6 (others)", Num(PlanField.LocalPort, port), Num(PlanField.Protocol, TcpProtocol));
            if (policy.ProtectSystemDns)
            {
                if (hosting != Hosting.Persistent) throw new PolicyException("System DNS protection requires a persistent rules owner.");
                var resolver = new PlanCondition { Field = PlanField.DnsClient };
                var dnsPort = Num(PlanField.LocalPort, 53);
                Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 2, 0, PlanLayer.ConnectV4, PlanAction.Permit, 15,
                    "system DNS to dedicated loopback resolver", resolver, Loop(), Addr(PlanField.RemoteAddressV4, loopback4), Num(PlanField.RemotePort, 53));
                Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 2, 1, PlanLayer.ConnectV4, PlanAction.Block, 1, "system DNS external IPv4", resolver);
                Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 2, 2, PlanLayer.ConnectV6, PlanAction.Block, 1, "system DNS external IPv6", resolver);
                Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 2, 3, PlanLayer.BindV4, PlanAction.Permit, 15, "dedicated DNS IPv4 bind owner", App(proxyId), dnsPort);
                Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 2, 4, PlanLayer.BindV4, PlanAction.Block, 14, "dedicated DNS IPv4 bind reservation", dnsPort);
                Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 2, 5, PlanLayer.BindV6, PlanAction.Block, 14, "dedicated DNS IPv6 bind reservation", dnsPort);
                Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 2, 6, PlanLayer.RecvAcceptV4, PlanAction.Block, 14, "dedicated DNS IPv4 receive reservation", dnsPort);
                Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 2, 7, PlanLayer.RecvAcceptV6, PlanAction.Block, 14, "dedicated DNS IPv6 receive reservation", dnsPort);
                Add(plan, hosting, PlanIdentityKind.ProtectedProxy, 2, 8, PlanLayer.RecvAcceptV4, PlanAction.Permit, 15, "dedicated DNS loopback receive owner",
                    App(proxyId), Loop(), dnsPort);
            }
            return plan;
        }

        private static void Add(RulePlan plan, Hosting hosting, PlanIdentityKind kind, int slot, int rule, PlanLayer layer,
            PlanAction action, byte weight, string name, params PlanCondition[] conditions)
        {
            var f = new PlanFilter {
                Key = ProductKeys.FilterKey(hosting, kind, slot, rule),
                Layer = layer, Action = action, Weight = weight,
                Name = "Mihomo app protection - " + name
            };
            f.Conditions.AddRange(conditions);
            plan.Filters.Add(f);
        }

        private static PlanCondition App(int identity) { return new PlanCondition { Field = PlanField.AppId, IdentitySlot = identity }; }
        private static PlanCondition Loop() { return new PlanCondition { Field = PlanField.LoopbackFlag }; }
        private static PlanCondition Num(PlanField field, int value) { return new PlanCondition { Field = field, Number = value }; }
        private static PlanCondition Addr(PlanField field, byte[] address) { return new PlanCondition { Field = field, Address = address }; }

        public static bool IsV6Layer(PlanLayer layer)
        {
            return layer == PlanLayer.ConnectV6 || layer == PlanLayer.RecvAcceptV6 || layer == PlanLayer.ListenV6 || layer == PlanLayer.BindV6;
        }

        /// <summary>Structural invariants checked before any WFP call and by the offline tests.</summary>
        public static void AssertInvariants(RulePlan plan)
        {
            var keys = new HashSet<Guid>();
            foreach (PlanFilter f in plan.Filters)
            {
                if (!keys.Add(f.Key)) throw new InvalidOperationException("Duplicate filter key " + f.Key);
                if (!ProductKeys.IsProductFilterKey(f.Key)) throw new InvalidOperationException("Filter key outside product namespace: " + f.Name);
                if (f.Weight > 15) throw new InvalidOperationException("Weight out of range: " + f.Name);
                bool hasApp = false, hasProtectedPort = false, hasTcp = false, hasDnsPort = false;
                foreach (PlanCondition c in f.Conditions)
                {
                    if (c.Field == PlanField.AppId || c.Field == PlanField.PackageSid)
                    {
                        if (c.IdentitySlot < 0 || c.IdentitySlot >= plan.Identities.Count) throw new InvalidOperationException("Bad identity slot: " + f.Name);
                        if ((c.Field == PlanField.PackageSid) != (plan.Identities[c.IdentitySlot].PackageFamily != null))
                            throw new InvalidOperationException("Identity condition type does not match its slot: " + f.Name);
                        hasApp = true;
                    }
                    if (c.Field == PlanField.PackageTag)
                    {
                        bool taggedAccept = f.Layer == PlanLayer.RecvAcceptV4 || f.Layer == PlanLayer.RecvAcceptV6;
                        if (c.IdentitySlot < 0 || c.IdentitySlot >= plan.Identities.Count ||
                            c.Tag != PackageTagForFamily(plan.Identities[c.IdentitySlot].PackageFamily) ||
                            (!taggedAccept && f.Layer != PlanLayer.ConnectV4 && f.Layer != PlanLayer.ConnectV6))
                            throw new InvalidOperationException("Unexpected package tag condition: " + f.Name);
                        if (taggedAccept && f.Action == PlanAction.Permit &&
                            (f.Conditions.Count != 2 || !f.Conditions.Exists(x => x.Field == PlanField.LoopbackFlag)))
                            throw new InvalidOperationException("Unsafe package tag accept: " + f.Name);
                        if (!taggedAccept && f.Action == PlanAction.Permit &&
                            (f.Layer != PlanLayer.ConnectV4 || f.Conditions.Count != 5 ||
                             !f.Conditions.Exists(x => x.Field == PlanField.LoopbackFlag) ||
                             !f.Conditions.Exists(x => x.Field == PlanField.RemoteAddressV4 && x.Address != null &&
                                  new IPAddress(x.Address).Equals(IPAddress.Loopback)) ||
                             !f.Conditions.Exists(x => x.Field == PlanField.Protocol && x.Number == TcpProtocol) ||
                             !f.Conditions.Exists(x => x.Field == PlanField.RemotePort && x.Number == plan.ProxyPort)))
                            throw new InvalidOperationException("Unsafe package tag permit: " + f.Name);
                        hasApp = true;
                    }
                    if (c.Field == PlanField.DnsClient)
                    {
                        if (!plan.ProtectSystemDns || (f.Layer != PlanLayer.ConnectV4 && f.Layer != PlanLayer.ConnectV6))
                            throw new InvalidOperationException("Unexpected system DNS condition: " + f.Name);
                        hasApp = true;
                    }
                    if (c.Field == PlanField.LocalPort && c.Number == plan.ProxyPort) hasProtectedPort = true;
                    if (c.Field == PlanField.LocalPort && c.Number == 53) hasDnsPort = true;
                    if (c.Field == PlanField.Protocol && c.Number == TcpProtocol) hasTcp = true;
                    if (c.Field == PlanField.RemoteAddressV4 && (IsV6Layer(f.Layer) || c.Address == null || c.Address.Length != 4))
                        throw new InvalidOperationException("IPv4 address on wrong layer: " + f.Name);
                    if (c.Field == PlanField.RemoteAddressV6 && (!IsV6Layer(f.Layer) || c.Address == null || c.Address.Length != 16))
                        throw new InvalidOperationException("IPv6 address on wrong layer: " + f.Name);
                }
                bool listen = f.Layer == PlanLayer.ListenV4 || f.Layer == PlanLayer.ListenV6;
                bool accept = f.Layer == PlanLayer.RecvAcceptV4 || f.Layer == PlanLayer.RecvAcceptV6;
                bool bind = f.Layer == PlanLayer.BindV4 || f.Layer == PlanLayer.BindV6;
                if (!hasApp && !(hasProtectedPort && (listen || (accept && hasTcp))) &&
                    !(plan.ProtectSystemDns && hasDnsPort && (bind || accept) && f.Action == PlanAction.Block))
                    throw new InvalidOperationException("Unscoped filter: " + f.Name);
                if (f.Action == PlanAction.Permit && !hasApp) throw new InvalidOperationException("Permit without identity: " + f.Name);
            }
        }
    }

    /// <summary>Request facts fed to the offline arbitration simulator.</summary>
    public sealed class SimRequest
    {
        public PlanLayer Layer;
        public int IdentitySlot = -1;   // -1 = an unselected program
        public IPAddress Remote;
        public int RemotePort;
        public int LocalPort;
        public int Protocol;
        public bool Loopback;
        public bool DnsClient;
        public string PackageTag;
    }

    public enum SimVerdict { NoMatch, Permit, Block }

    /// <summary>
    /// Evaluates a plan the way WFP arbitrates inside one sublayer: the highest-weight matching filter
    /// decides. NoMatch means this product's sublayer has no opinion and other policy applies.
    /// </summary>
    public static class PlanSimulator
    {
        public static SimVerdict Classify(RulePlan plan, SimRequest req)
        {
            PlanFilter winner = null;
            foreach (PlanFilter f in plan.Filters)
            {
                if (f.Layer != req.Layer || !Matches(f, req)) continue;
                if (winner == null || f.Weight > winner.Weight) winner = f;
            }
            if (winner == null) return SimVerdict.NoMatch;
            return winner.Action == PlanAction.Permit ? SimVerdict.Permit : SimVerdict.Block;
        }

        private static bool Matches(PlanFilter f, SimRequest req)
        {
            foreach (PlanCondition c in f.Conditions)
            {
                switch (c.Field)
                {
                    case PlanField.AppId:
                    case PlanField.PackageSid: if (req.IdentitySlot != c.IdentitySlot) return false; break;
                    case PlanField.PackageTag: if (req.PackageTag != c.Tag) return false; break;
                    case PlanField.DnsClient: if (!req.DnsClient) return false; break;
                    case PlanField.LoopbackFlag: if (!req.Loopback) return false; break;
                    case PlanField.Protocol: if (req.Protocol != c.Number) return false; break;
                    case PlanField.RemotePort: if (req.RemotePort != c.Number) return false; break;
                    case PlanField.LocalPort: if (req.LocalPort != c.Number) return false; break;
                    case PlanField.RemoteAddressV4:
                    case PlanField.RemoteAddressV6:
                        if (req.Remote == null) return false;
                        byte[] a = req.Remote.GetAddressBytes();
                        if (a.Length != c.Address.Length) return false;
                        for (int i = 0; i < a.Length; i++) if (a[i] != c.Address[i]) return false;
                        break;
                    default: return false;
                }
            }
            return true;
        }
    }
}
