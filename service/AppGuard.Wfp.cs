// WFP executor for Application Protection. This is the only code that writes application rules.
// Global protection (KillSwitch.cs) owns separate sublayers and is never modified here.
using System;
using System.Collections.Generic;
using System.Text;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace MihomoAppGuard
{
    public sealed class InstalledState
    {
        public bool ProviderPresent;
        public bool SublayerPresent;
        public List<Guid> PresentKeys = new List<Guid>();
        public List<Guid> MissingKeys = new List<Guid>();
        public List<Guid> UnexpectedKeys = new List<Guid>();
        // AppId blobs read back from installed filters, by identity slot.
        public Dictionary<int, byte[]> InstalledAppIds = new Dictionary<int, byte[]>();

        public bool Complete { get { return ProviderPresent && SublayerPresent && MissingKeys.Count == 0 && UnexpectedKeys.Count == 0; } }
        public bool Empty { get { return !SublayerPresent && !ProviderPresent && PresentKeys.Count == 0 && UnexpectedKeys.Count == 0; } }
    }

    public interface IRuleExecutor : IDisposable
    {
        Hosting Hosting { get; }
        byte[] ResolveAppId(string win32Path);
        /// <summary>Atomically replaces this hosting's product rules. On any failure the previous rules stay.</summary>
        void Replace(RulePlan plan, IList<byte[]> identityAppIds);
        /// <summary>Removes this hosting's product rules. Safe to repeat.</summary>
        void RemoveAll();
        InstalledState Inspect(RulePlan expected);
        /// <summary>Product filter keys of this hosting currently present, without a reference plan.</summary>
        List<Guid> ListProductFilters();
    }

    public sealed class WfpException : Exception
    {
        public uint Code;
        public WfpException(string operation, uint code)
            : base(operation + " failed (0x" + code.ToString("X8") + ")") { Code = code; }
    }

    public sealed class WfpRuleExecutor : IRuleExecutor
    {
        private const uint FilterNotFound = 0x80320003;
        private const uint ProviderNotFound = 0x80320005;
        private const uint SublayerNotFound = 0x80320007;
        private const uint AlreadyExists = 0x80320009;
        private const uint PersistentFlag = 1;    // FWPM_PROVIDER/SUBLAYER/FILTER_FLAG_PERSISTENT
        private const uint ClearActionRight = 0x8;
        private const uint SessionDynamic = 1;    // FWPM_SESSION_FLAG_DYNAMIC
        private const uint ActionBlock = 0x1001;
        private const uint ActionPermit = 0x1002;
        private const uint MatchEqual = 0;
        private const uint MatchFlagsAllSet = 6;
        private const uint TypeUint8 = 1, TypeUint16 = 2, TypeUint32 = 3, TypeByteBlob = 12, TypeSid = 13, TypeSecurityDescriptor = 14;
        private const uint TypeV4AddrMask = 0x100, TypeV6AddrMask = 0x101;
        private const uint ConditionFlagIsLoopback = 1;

        internal static readonly Guid LayerConnectV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        internal static readonly Guid LayerConnectV6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
        internal static readonly Guid LayerRecvAcceptV4 = new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
        internal static readonly Guid LayerRecvAcceptV6 = new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f");
        // Listen layer keys are confirmed at runtime by FwpmLayerGetByKey0 before any filter is added.
        internal static readonly Guid LayerListenV4 = new Guid("88bb5dad-76d7-4227-9c71-df0a3ed7be7e");
        internal static readonly Guid LayerListenV6 = new Guid("7ac9de24-17dd-4814-b4bd-a9fbc95a321b");
        internal static readonly Guid LayerBindV4 = new Guid("1247d66d-0b60-4a15-8d44-7155d0f53a0c");
        internal static readonly Guid LayerBindV6 = new Guid("55a650e1-5f0a-4eca-a653-88f53b26aa8c");

        internal static readonly Guid FieldAppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
        internal static readonly Guid FieldPackageId = new Guid("71bc78fa-f17c-4997-a602-6abb261f351c");
        internal static readonly Guid FieldUserId = new Guid("af043a0a-b34d-4f86-979c-c90371af6e66");
        internal static readonly Guid FieldFlags = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
        internal static readonly Guid FieldLocalPort = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");
        internal static readonly Guid FieldRemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
        internal static readonly Guid FieldProtocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
        internal static readonly Guid FieldRemoteAddress = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");

        #region native
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DisplayData { public string Name; public string Description; }
        [StructLayout(LayoutKind.Sequential)]
        private struct ByteBlob { public uint Size; public IntPtr Data; }
        [StructLayout(LayoutKind.Sequential)]
        private struct Value { public uint Type; public IntPtr Data; }
        [StructLayout(LayoutKind.Sequential)]
        private struct Condition { public Guid Field; public uint Match; public Value Value; }
        [StructLayout(LayoutKind.Sequential)]
        private struct ActionData { public uint Type; public Guid Key; }
        [StructLayout(LayoutKind.Explicit, Size = 16)]
        private struct ContextUnion { [FieldOffset(0)] public ulong Raw; }
        [StructLayout(LayoutKind.Sequential)]
        private struct V4AddrMask { public uint Addr; public uint Mask; }
        [StructLayout(LayoutKind.Sequential)]
        private struct V6AddrMask
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] Addr;
            public byte PrefixLength;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Session
        {
            public Guid Key; public DisplayData Display; public uint Flags; public uint TransactionTimeout;
            public uint ProcessId; public IntPtr Sid; public string Username; public int KernelMode;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Provider
        {
            public Guid Key; public DisplayData Display; public uint Flags; public ByteBlob ProviderData; public string ServiceName;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Sublayer
        {
            public Guid Key; public DisplayData Display; public uint Flags; public IntPtr ProviderKey;
            public ByteBlob ProviderData; public ushort Weight;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Filter
        {
            public Guid Key; public DisplayData Display; public uint Flags; public IntPtr ProviderKey;
            public ByteBlob ProviderData; public Guid Layer; public Guid Sublayer; public Value Weight;
            public uint ConditionCount; public IntPtr Conditions; public ActionData Action; public ContextUnion Context;
            public IntPtr Reserved; public ulong Id; public Value EffectiveWeight;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Layer
        {
            public Guid Key; public DisplayData Display; public uint Flags; public uint FieldCount;
            public IntPtr Fields; public Guid DefaultSublayer; public ushort LayerId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Field { public IntPtr FieldKey; public int Type; public int DataType; }

        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
        private static extern uint FwpmEngineOpen0(string server, uint authn, IntPtr identity, IntPtr session, out IntPtr engine);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmEngineClose0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionCommit0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionAbort0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmProviderAdd0(IntPtr engine, ref Provider provider, IntPtr sd);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmProviderGetByKey0(IntPtr engine, ref Guid key, out IntPtr provider);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Sublayer sublayer, IntPtr sd);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr sublayer);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr sd, IntPtr id);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr filter);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterCreateEnumHandle0(IntPtr engine, IntPtr template, out IntPtr handle);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterEnum0(IntPtr engine, IntPtr handle, uint requested, out IntPtr entries, out uint returned);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engine, IntPtr handle);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr layer);
        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
        private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);
        [DllImport("fwpuclnt.dll")] private static extern void FwpmFreeMemory0(ref IntPtr memory);
        #endregion

        private readonly Hosting hosting;
        private IntPtr sessionEngine;   // held for the life of a session host; filters vanish when it closes
        private readonly object gate = new object();

        public WfpRuleExecutor(Hosting hosting)
        {
            this.hosting = hosting;
            if (hosting == Hosting.Session) sessionEngine = OpenEngine(true);
        }

        public Hosting Hosting { get { return hosting; } }
        private Guid ProviderKey { get { return hosting == Hosting.Persistent ? ProductKeys.PersistentProvider : ProductKeys.SessionProvider; } }
        private Guid SublayerKey { get { return hosting == Hosting.Persistent ? ProductKeys.PersistentSublayer : ProductKeys.SessionSublayer; } }

        private static IntPtr OpenEngine(bool dynamic)
        {
            IntPtr engine;
            if (!dynamic)
            {
                Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Open WFP engine");
                return engine;
            }
            var session = new Session { Key = Guid.NewGuid(), Flags = SessionDynamic, TransactionTimeout = 5000,
                Display = new DisplayData { Name = "Mihomo app protection session host" } };
            IntPtr mem = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Session)));
            try
            {
                Marshal.StructureToPtr(session, mem, false);
                Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, mem, out engine), "Open dynamic WFP session");
                return engine;
            }
            finally
            {
                Marshal.DestroyStructure(mem, typeof(Session));
                Marshal.FreeHGlobal(mem);
            }
        }

        private delegate T EngineWork<T>(IntPtr engine);

        private T WithEngine<T>(EngineWork<T> work)
        {
            lock (gate)
            {
                if (hosting == Hosting.Session)
                {
                    if (sessionEngine == IntPtr.Zero) throw new ObjectDisposedException("WfpRuleExecutor");
                    return work(sessionEngine);
                }
                IntPtr engine = OpenEngine(false);
                try { return work(engine); }
                finally { FwpmEngineClose0(engine); }
            }
        }

        public byte[] ResolveAppId(string win32Path)
        {
            IntPtr blob;
            Check(FwpmGetAppIdFromFileName0(win32Path, out blob), "Resolve application identity");
            try { return ReadBlob(blob); }
            finally { FwpmFreeMemory0(ref blob); }
        }

        [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
        private static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
        [DllImport("advapi32.dll")]
        private static extern IntPtr FreeSid(IntPtr sid);

        internal static byte[] ResolvePackageSid(string family)
        {
            IntPtr sid;
            Check(unchecked((uint)DeriveAppContainerSidFromAppContainerName(
                PolicyJson.NormalizeSupportedPackageFamily(family), out sid)), "Resolve package SID");
            try { return ReadSid(sid); }
            finally { FreeSid(sid); }
        }

        private static byte[] ReadSid(IntPtr sid)
        {
            var value = new SecurityIdentifier(sid);
            var bytes = new byte[value.BinaryLength];
            value.GetBinaryForm(bytes, 0);
            return bytes;
        }

        private static byte[] ReadBlob(IntPtr blobPtr)
        {
            var blob = (ByteBlob)Marshal.PtrToStructure(blobPtr, typeof(ByteBlob));
            if (blob.Size > 4096) throw new InvalidOperationException("Unexpected application identity size.");
            var bytes = new byte[blob.Size];
            if (blob.Size > 0) Marshal.Copy(blob.Data, bytes, 0, (int)blob.Size);
            return bytes;
        }

        private static readonly RawSecurityDescriptor SystemDnsIdentity = new RawSecurityDescriptor(
            "D:(A;;0x1;;;S-1-5-80-859482183-879914841-863379149-1145462774-2388618682)"); // NT SERVICE\Dnscache

        private static byte[] DnsClientDescriptor()
        {
            byte[] bytes = new byte[SystemDnsIdentity.BinaryLength];
            SystemDnsIdentity.GetBinaryForm(bytes, 0);
            return bytes;
        }

        private static IntPtr AllocBlob(byte[] bytes, List<IntPtr> native)
        {
            IntPtr data = Marshal.AllocHGlobal(Math.Max(1, bytes.Length));
            native.Add(data);
            Marshal.Copy(bytes, 0, data, bytes.Length);
            IntPtr blob = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(ByteBlob)));
            native.Add(blob);
            Marshal.StructureToPtr(new ByteBlob { Size = (uint)bytes.Length, Data = data }, blob, false);
            return blob;
        }

        /// <summary>Confirms that each layer used by the plan exists and exposes each condition field.</summary>
        public static void AssertLayerSupport(IntPtr engine, RulePlan plan)
        {
            var checkedPairs = new HashSet<string>();
            foreach (PlanFilter f in plan.Filters)
            {
                Guid layer = LayerKey(f.Layer);
                foreach (PlanCondition c in f.Conditions)
                {
                    Guid field = FieldKey(c.Field);
                    string pair = layer.ToString() + "/" + field.ToString();
                    if (!checkedPairs.Add(pair)) continue;
                    if (!LayerHasField(engine, layer, field))
                        throw new NotSupportedException("WFP layer " + f.Layer + " does not expose condition " + c.Field + " on this system.");
                }
            }
        }

        private static bool LayerHasField(IntPtr engine, Guid layerKey, Guid fieldKey)
        {
            IntPtr layerPtr;
            uint result = FwpmLayerGetByKey0(engine, ref layerKey, out layerPtr);
            if (result != 0) throw new WfpException("Read WFP layer " + layerKey, result);
            try
            {
                var layer = (Layer)Marshal.PtrToStructure(layerPtr, typeof(Layer));
                if (layer.Key != layerKey) return false;
                int size = Marshal.SizeOf(typeof(Field));
                for (int i = 0; i < layer.FieldCount; i++)
                {
                    var field = (Field)Marshal.PtrToStructure(IntPtr.Add(layer.Fields, i * size), typeof(Field));
                    if (field.FieldKey == IntPtr.Zero) continue;
                    var key = (Guid)Marshal.PtrToStructure(field.FieldKey, typeof(Guid));
                    if (key == fieldKey) return true;
                }
                return false;
            }
            finally { FwpmFreeMemory0(ref layerPtr); }
        }

        public void Replace(RulePlan plan, IList<byte[]> identityAppIds)
        {
            if (plan.Hosting != hosting) throw new InvalidOperationException("Plan hosting does not match executor.");
            if (identityAppIds == null || identityAppIds.Count != plan.Identities.Count)
                throw new InvalidOperationException("Every plan identity needs a resolved application ID.");
            RulePlanner.AssertInvariants(plan);
            WithEngine<bool>(delegate(IntPtr engine)
            {
                AssertLayerSupport(engine, plan);
                var native = new List<IntPtr>();
                Check(FwpmTransactionBegin0(engine, 0), "Begin application policy transaction");
                bool committed = false;
                try
                {
                    IntPtr providerKeyPtr = AllocGuid(ProviderKey, native);
                    EnsureProvider(engine);
                    EnsureSublayer(engine, providerKeyPtr);
                    foreach (Guid key in EnumerateOwnedFilterKeys(engine)) DeleteFilter(engine, key);
                    // Stable keys alone cannot detect a previous policy with the same number of rules.
                    byte[] marker = PolicyMarker(plan);
                    IntPtr markerPtr = Marshal.AllocHGlobal(marker.Length);
                    native.Add(markerPtr);
                    Marshal.Copy(marker, 0, markerPtr, marker.Length);
                    var providerData = new ByteBlob { Size = (uint)marker.Length, Data = markerPtr };
                    foreach (PlanFilter f in plan.Filters) AddFilter(engine, plan, f, identityAppIds, providerKeyPtr, providerData, native);
                    AddApplicationRuleFirstHops(engine, hosting);
                    Check(FwpmTransactionCommit0(engine), "Commit application policy");
                    committed = true;
                }
                finally
                {
                    if (!committed) FwpmTransactionAbort0(engine);
                    foreach (IntPtr p in native) Marshal.FreeHGlobal(p);
                }
                return true;
            });
        }

        // Called inside the WFP transaction that installs either the application's original filters
        // or the Rule-mode boundary. The original and the restricted permit cannot drift on a failed commit.
        internal static void AddApplicationRuleFirstHops(IntPtr engine)
        {
            AddApplicationRuleFirstHops(engine, Hosting.Persistent);
        }

        private static void AddApplicationRuleFirstHops(IntPtr engine, Hosting owner)
        {
            if (!ClashKillSwitch.RuleBoundaryEnabled(engine)) return;
            bool session = owner == Hosting.Session;
            for (int slot = 0; slot < ClashKillSwitch.RuleAppGuardHopSlots; slot++)
            {
                Guid key = ProductKeys.FilterKey(owner, PlanIdentityKind.ProtectedProxy, 0, slot);
                IntPtr value;
                uint result = FwpmFilterGetByKey0(engine, ref key, out value);
                if (result == FilterNotFound) continue;
                Check(result, "Read application first hop for Rule mode");
                try
                {
                    var source = (Filter)Marshal.PtrToStructure(value, typeof(Filter));
                    if (!IsApplicationFirstHop(source, owner)) continue;
                    source.Key = ClashKillSwitch.RuleAppGuardHopKey(slot, session);
                    source.Sublayer = ClashKillSwitch.RuleBoundary;
                    source.Display = new DisplayData { Name = "Rule application first hop" };
                    source.Id = 0;
                    source.EffectiveWeight = new Value();
                    Check(FwpmFilterAdd0(engine, ref source, IntPtr.Zero, IntPtr.Zero), "Add application first hop in Rule mode");
                }
                finally { FwpmFreeMemory0(ref value); }
            }
        }

        private static bool IsApplicationFirstHop(Filter filter, Hosting owner)
        {
            bool session = owner == Hosting.Session;
            Guid sublayer = session ? ProductKeys.SessionSublayer : ProductKeys.PersistentSublayer;
            Guid provider = session ? ProductKeys.SessionProvider : ProductKeys.PersistentProvider;
            uint lifetime = session ? 0 : PersistentFlag;
            bool ipv4 = filter.Layer == LayerConnectV4;
            if (filter.Sublayer != sublayer || (!ipv4 && filter.Layer != LayerConnectV6) ||
                filter.Action.Type != ActionPermit || filter.ConditionCount != 4 || filter.Conditions == IntPtr.Zero ||
                (filter.Flags & (PersistentFlag | ClearActionRight | FilterFlagDisabled)) != lifetime ||
                filter.ProviderKey == IntPtr.Zero ||
                (Guid)Marshal.PtrToStructure(filter.ProviderKey, typeof(Guid)) != provider)
                return false;

            int size = Marshal.SizeOf(typeof(Condition));
            var expected = new[] { FieldAppId, FieldRemoteAddress, FieldProtocol, FieldRemotePort };
            var types = new[] { TypeByteBlob, ipv4 ? TypeV4AddrMask : TypeV6AddrMask, TypeUint8, TypeUint16 };
            for (int i = 0; i < expected.Length; i++)
            {
                var condition = (Condition)Marshal.PtrToStructure(IntPtr.Add(filter.Conditions, size * i), typeof(Condition));
                if (condition.Field != expected[i] || condition.Match != MatchEqual || condition.Value.Type != types[i] ||
                    condition.Value.Data == IntPtr.Zero)
                    return false;
                if (i == 1 && (ipv4 ? unchecked((uint)Marshal.ReadInt32(condition.Value.Data, 4)) != UInt32.MaxValue
                    : Marshal.ReadByte(condition.Value.Data, 16) != 128))
                    return false;
                if (i == 2 && condition.Value.Data.ToInt32() != RulePlanner.TcpProtocol && condition.Value.Data.ToInt32() != RulePlanner.UdpProtocol)
                    return false;
            }
            return true;
        }

        public void RemoveAll()
        {
            WithEngine<bool>(delegate(IntPtr engine)
            {
                Check(FwpmTransactionBegin0(engine, 0), "Begin application policy removal");
                bool committed = false;
                try
                {
                    RemoveOwnedObjects(engine, hosting);
                    Check(FwpmTransactionCommit0(engine), "Commit application policy removal");
                    committed = true;
                }
                finally { if (!committed) FwpmTransactionAbort0(engine); }
                return true;
            });
        }

        private void RemoveOwnedObjects(IntPtr engine, Hosting which)
        {
            foreach (Guid key in EnumerateOwnedFilterKeys(engine)) DeleteFilter(engine, key);
            Guid sublayer = which == Hosting.Persistent ? ProductKeys.PersistentSublayer : ProductKeys.SessionSublayer;
            Guid provider = which == Hosting.Persistent ? ProductKeys.PersistentProvider : ProductKeys.SessionProvider;
            uint r = FwpmSubLayerDeleteByKey0(engine, ref sublayer);
            if (r != 0 && r != SublayerNotFound) throw new WfpException("Delete application sublayer", r);
            r = FwpmProviderDeleteByKey0(engine, ref provider);
            if (r != 0 && r != ProviderNotFound) throw new WfpException("Delete application provider", r);
        }

        internal static bool SessionPlanExists()
        {
            IntPtr engine = OpenEngine(false);
            try { return SublayerExists(engine, ProductKeys.SessionSublayer); }
            finally { FwpmEngineClose0(engine); }
        }

        /// <summary>
        /// Emergency recovery: removes persistent product rules, any leftover prototype rules, and session
        /// rules visible to this caller. Touches only product keys, product sublayers and product providers.
        /// </summary>
        public static List<string> EmergencyRemove()
        {
            var log = new List<string>();
            IntPtr engine = OpenEngine(false);
            try
            {
                Check(FwpmTransactionBegin0(engine, 0), "Begin emergency removal");
                bool committed = false;
                try
                {
                    int removed = 0;
                    int sessionOwned = 0;
                    var keys = new HashSet<Guid>();
                    foreach (OwnedFilter f in EnumerateProductFilters(engine))
                    {
                        // Dynamic objects belong to a live session host and disappear when it exits.
                        if (IsSessionOwned(f)) { sessionOwned++; continue; }
                        keys.Add(f.Key);
                    }
                    foreach (Guid k in ProductKeys.PrototypeFilterKeys()) keys.Add(k);
                    foreach (Guid k in keys) if (DeleteFilter(engine, k)) removed++;
                    log.Add("filters removed: " + removed);
                    if (sessionOwned > 0) log.Add("session-hosted filters left to their host process: " + sessionOwned + " (stop the session host to remove them)");
                    foreach (Guid sub in new[] { ProductKeys.PersistentSublayer, ProductKeys.PrototypeSublayer })
                    {
                        Guid s = sub;
                        uint r = FwpmSubLayerDeleteByKey0(engine, ref s);
                        if (r == 0) log.Add("sublayer removed: " + s);
                        else if (r != SublayerNotFound) throw new WfpException("Delete sublayer " + s, r);
                    }
                    foreach (Guid prov in new[] { ProductKeys.PersistentProvider })
                    {
                        Guid p = prov;
                        uint r = FwpmProviderDeleteByKey0(engine, ref p);
                        if (r == 0) log.Add("provider removed: " + p);
                        else if (r != ProviderNotFound) throw new WfpException("Delete provider " + p, r);
                    }
                    Check(FwpmTransactionCommit0(engine), "Commit emergency removal");
                    committed = true;
                }
                finally { if (!committed) FwpmTransactionAbort0(engine); }
            }
            finally { FwpmEngineClose0(engine); }
            return log;
        }

        /// <summary>True when any product-owned application object exists (either hosting, or prototype).</summary>
        public static bool AnyProductObjectsPresent()
        {
            IntPtr engine = OpenEngine(false);
            try
            {
                foreach (Guid sub in new[] { ProductKeys.PersistentSublayer, ProductKeys.SessionSublayer, ProductKeys.PrototypeSublayer })
                    if (SublayerExists(engine, sub)) return true;
                if (EnumerateProductFilters(engine).Count > 0) return true;
                return false;
            }
            finally { FwpmEngineClose0(engine); }
        }

        internal static bool ProductFiltersUsePackageTag(string tag)
        {
            IntPtr engine = OpenEngine(false);
            try
            {
                var condition = new PlanCondition { Field = PlanField.PackageTag, Tag = tag };
                foreach (OwnedFilter filter in EnumerateProductFilters(engine))
                {
                    byte[] unused;
                    if (ReadInstalledFilter(engine, filter.Key, null, null, false, condition, out unused)) return true;
                }
                return false;
            }
            finally { FwpmEngineClose0(engine); }
        }

        public List<Guid> ListProductFilters()
        {
            return WithEngine<List<Guid>>(delegate(IntPtr engine) { return EnumerateOwnedFilterKeys(engine); });
        }

        public InstalledState Inspect(RulePlan expected)
        {
            return WithEngine<InstalledState>(delegate(IntPtr engine)
            {
                var state = new InstalledState();
                state.SublayerPresent = SublayerExists(engine, SublayerKey);
                state.ProviderPresent = ProviderExists(engine, ProviderKey);
                // A filter BFE reports as disabled is not enforcing anything; count it as missing so self-heal re-adds it.
                var present = new HashSet<Guid>(EnumerateOwnedFilterKeys(engine, true));
                bool ruleBoundary = ClashKillSwitch.RuleBoundaryEnabled(engine);
                bool session = hosting == Hosting.Session;
                var ruleHops = new HashSet<Guid>();
                for (int slot = 0; slot < ClashKillSwitch.RuleAppGuardHopSlots; slot++)
                {
                    Guid key = ClashKillSwitch.RuleAppGuardHopKey(slot, session);
                    if (present.Remove(key)) ruleHops.Add(key);
                }
                byte[] marker = expected != null ? PolicyMarker(expected) : null;
                var expectedKeys = new HashSet<Guid>();
                if (expected != null)
                {
                    var packageSids = new Dictionary<int, byte[]>();
                    for (int i = 0; i < expected.Identities.Count; i++)
                    {
                        string family = expected.Identities[i].PackageFamily;
                        if (family != null) packageSids.Add(i, ResolvePackageSid(family));
                    }
                    foreach (PlanFilter f in expected.Filters)
                    {
                        expectedKeys.Add(f.Key);
                        byte[] appId;
                        PlanCondition identity = f.Conditions.Find(c => c.Field == PlanField.AppId || c.Field == PlanField.PackageSid);
                        bool dnsClient = f.Conditions.Exists(c => c.Field == PlanField.DnsClient);
                        PlanCondition tag = f.Conditions.Find(c => c.Field == PlanField.PackageTag);
                        if (!present.Contains(f.Key) || !ReadInstalledFilter(engine, f.Key, marker, identity, dnsClient, tag, out appId))
                        {
                            state.MissingKeys.Add(f.Key);
                            continue;
                        }

                        if (ruleBoundary && f.Action == PlanAction.Permit && f.Conditions.Count == 4)
                        {
                            for (int slot = 0; slot < ClashKillSwitch.RuleAppGuardHopSlots; slot++)
                            {
                                if (f.Key != ProductKeys.FilterKey(hosting, PlanIdentityKind.ProtectedProxy, 0, slot)) continue;
                                Guid mirror = ClashKillSwitch.RuleAppGuardHopKey(slot, session);
                                byte[] mirrorId;
                                if (!ruleHops.Remove(mirror) || !ReadInstalledFilter(engine, mirror, marker, identity, false, null, out mirrorId) ||
                                    mirrorId == null || appId == null || !System.Linq.Enumerable.SequenceEqual(mirrorId, appId))
                                    state.MissingKeys.Add(f.Key);
                            }
                        }
                        state.PresentKeys.Add(f.Key);
                        if (identity != null)
                        {
                            byte[] known;
                            if (appId == null || ((packageSids.TryGetValue(identity.IdentitySlot, out known) ||
                                state.InstalledAppIds.TryGetValue(identity.IdentitySlot, out known)) &&
                                !System.Linq.Enumerable.SequenceEqual(known, appId)))
                                state.MissingKeys.Add(f.Key);
                            else state.InstalledAppIds[identity.IdentitySlot] = appId;
                        }
                    }
                }
                foreach (Guid k in present) if (!expectedKeys.Contains(k)) state.UnexpectedKeys.Add(k);
                // When Rule is off, a session can still own soft permits in the neutral container.
                // They must not make the independent application's original rules appear inactive.
                if (ruleBoundary || !session)
                    foreach (Guid k in ruleHops) state.UnexpectedKeys.Add(k);
                return state;
            });
        }

        private static byte[] PolicyMarker(RulePlan plan)
        {
            // Increment the rule format when the meaning of a plan changes without a policy schema change.
            return Encoding.ASCII.GetBytes("MihomoAppGuard/rules-2:" + plan.PolicyFingerprint);
        }

        private static bool ReadInstalledFilter(IntPtr engine, Guid key, byte[] marker, PlanCondition identity, bool dnsClient, PlanCondition tag, out byte[] appId)
        {
            appId = null;
            IntPtr filterPtr;
            uint r = FwpmFilterGetByKey0(engine, ref key, out filterPtr);
            if (r == FilterNotFound) return false;
            Check(r, "Read application filter");
            try
            {
                var filter = (Filter)Marshal.PtrToStructure(filterPtr, typeof(Filter));
                if (marker != null)
                {
                    if (filter.ProviderData.Size != marker.Length || filter.ProviderData.Data == IntPtr.Zero) return false;
                    for (int i = 0; i < marker.Length; i++)
                        if (Marshal.ReadByte(filter.ProviderData.Data, i) != marker[i]) return false;
                }
                if (identity == null && !dnsClient && tag == null) return true;
                Guid identityField = dnsClient || tag != null ? FieldUserId : FieldKey(identity.Field);
                int size = Marshal.SizeOf(typeof(Condition));
                for (int i = 0; i < filter.ConditionCount; i++)
                {
                    var c = (Condition)Marshal.PtrToStructure(IntPtr.Add(filter.Conditions, i * size), typeof(Condition));
                    if (c.Field != identityField || c.Match != MatchEqual || c.Value.Data == IntPtr.Zero) continue;
                    if (tag != null)
                        return c.Value.Type == TypeSecurityDescriptor &&
                            System.Linq.Enumerable.SequenceEqual(ReadBlob(c.Value.Data), PackageTagDescriptor(tag.Tag));
                    if (dnsClient)
                        return c.Value.Type == TypeSecurityDescriptor &&
                            new RawSecurityDescriptor(ReadBlob(c.Value.Data), 0).GetSddlForm(AccessControlSections.Access) ==
                            SystemDnsIdentity.GetSddlForm(AccessControlSections.Access);
                    if (identity.Field == PlanField.PackageSid && c.Value.Type == TypeSid) appId = ReadSid(c.Value.Data);
                    if (identity.Field == PlanField.AppId && c.Value.Type == TypeByteBlob) appId = ReadBlob(c.Value.Data);
                }
                return !dnsClient && tag == null;
            }
            finally { FwpmFreeMemory0(ref filterPtr); }
        }

        private List<Guid> EnumerateOwnedFilterKeys(IntPtr engine)
        {
            return EnumerateOwnedFilterKeys(engine, false);
        }

        private List<Guid> EnumerateOwnedFilterKeys(IntPtr engine, bool enforcingOnly)
        {
            bool wantSession = hosting == Hosting.Session;
            var result = new List<Guid>();
            foreach (OwnedFilter f in EnumerateProductFilters(engine))
            {
                Ownership o = Classify(f.Key, f.Sublayer, f.Provider);
                if (o == Ownership.Prototype) continue;
                if (enforcingOnly && (f.Flags & FilterFlagDisabled) != 0) continue;
                if ((o == Ownership.Session) == wantSession) result.Add(f.Key);
            }
            return result;
        }

        private struct OwnedFilter { public Guid Key; public Guid Sublayer; public Guid Provider; public uint Flags; }
        private const uint FilterFlagDisabled = 0x20; // FWPM_FILTER_FLAG_DISABLED: present but not enforced

        /// <summary>
        /// Enumerates all filters once and keeps those that this product owns: in a product sublayer,
        /// referencing a product provider, or carrying a product filter key.
        /// </summary>
        private static List<OwnedFilter> EnumerateProductFilters(IntPtr engine)
        {
            var owned = new List<OwnedFilter>();
            IntPtr handle;
            Check(FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out handle), "Create filter enumeration");
            try
            {
                while (true)
                {
                    IntPtr entries;
                    uint count;
                    Check(FwpmFilterEnum0(engine, handle, 256, out entries, out count), "Enumerate filters");
                    try
                    {
                        for (int i = 0; i < count; i++)
                        {
                            IntPtr item = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                            if (item == IntPtr.Zero) continue;
                            var f = (Filter)Marshal.PtrToStructure(item, typeof(Filter));
                            Guid provider = f.ProviderKey == IntPtr.Zero ? Guid.Empty : (Guid)Marshal.PtrToStructure(f.ProviderKey, typeof(Guid));
                            if (Classify(f.Key, f.Sublayer, provider) != Ownership.NotOwned)
                                owned.Add(new OwnedFilter { Key = f.Key, Sublayer = f.Sublayer, Provider = provider, Flags = f.Flags });
                        }
                    }
                    finally { if (entries != IntPtr.Zero) FwpmFreeMemory0(ref entries); }
                    if (count < 256) break;
                }
            }
            finally { FwpmFilterDestroyEnumHandle0(engine, handle); }
            return owned;
        }

        public enum Ownership { NotOwned, Persistent, Session, Prototype }

        /// <summary>
        /// Pure ownership decision used by every cleanup path. A filter is ours only if it sits in a product
        /// sublayer, references a product provider, or carries a product filter key.
        /// </summary>
        public static Ownership Classify(Guid key, Guid sublayer, Guid provider)
        {
            if (sublayer == ProductKeys.SessionSublayer || provider == ProductKeys.SessionProvider) return Ownership.Session;
            if (sublayer == ProductKeys.PersistentSublayer || provider == ProductKeys.PersistentProvider) return Ownership.Persistent;
            if (sublayer == ProductKeys.PrototypeSublayer) return Ownership.Prototype;
            if (ProductKeys.IsProductFilterKey(key)) return key.ToByteArray()[12] == 2 ? Ownership.Session : Ownership.Persistent;
            return Ownership.NotOwned;
        }

        private static bool IsSessionOwned(OwnedFilter f)
        {
            return Classify(f.Key, f.Sublayer, f.Provider) == Ownership.Session;
        }

        private void EnsureProvider(IntPtr engine)
        {
            var provider = new Provider {
                Key = ProviderKey,
                Display = new DisplayData { Name = "Mihomo Kill Switch application protection", Description = "Owned by the MihomoAppGuard service" },
                Flags = hosting == Hosting.Persistent ? PersistentFlag : 0,
                // No ServiceName on purpose: BFE can load a provider's filters disabled at boot when its named
                // service is not auto-start. The rules must not depend on the service start type.
                ServiceName = null
            };
            uint r = FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
            if (r != 0 && r != AlreadyExists) throw new WfpException("Add application provider", r);
        }

        private void EnsureSublayer(IntPtr engine, IntPtr providerKeyPtr)
        {
            if (SublayerExists(engine, SublayerKey)) return;
            var sublayer = new Sublayer {
                Key = SublayerKey,
                Display = new DisplayData { Name = "Mihomo application protection" },
                Flags = hosting == Hosting.Persistent ? PersistentFlag : 0,
                ProviderKey = providerKeyPtr,
                Weight = ProductKeys.SublayerWeight
            };
            Check(FwpmSubLayerAdd0(engine, ref sublayer, IntPtr.Zero), "Add application sublayer");
        }

        private void AddFilter(IntPtr engine, RulePlan plan, PlanFilter f, IList<byte[]> appIds, IntPtr providerKeyPtr, ByteBlob providerData, List<IntPtr> native)
        {
            var conditions = new Condition[f.Conditions.Count];
            for (int i = 0; i < conditions.Length; i++) conditions[i] = ToNative(f.Conditions[i], appIds, native);
            int size = Marshal.SizeOf(typeof(Condition));
            IntPtr array = conditions.Length == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(size * conditions.Length);
            if (array != IntPtr.Zero) native.Add(array);
            for (int i = 0; i < conditions.Length; i++) Marshal.StructureToPtr(conditions[i], IntPtr.Add(array, i * size), false);
            var filter = new Filter {
                Key = f.Key,
                Display = new DisplayData { Name = f.Name },
                Flags = (hosting == Hosting.Persistent ? PersistentFlag : 0) |
                    (f.Action == PlanAction.Block ? ClearActionRight : 0),
                ProviderKey = providerKeyPtr,
                ProviderData = providerData,
                Layer = LayerKey(f.Layer),
                Sublayer = plan.SublayerKey,
                Weight = new Value { Type = TypeUint8, Data = new IntPtr(f.Weight) },
                ConditionCount = (uint)conditions.Length,
                Conditions = array,
                Action = new ActionData { Type = f.Action == PlanAction.Permit ? ActionPermit : ActionBlock }
            };
            Check(FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, IntPtr.Zero), "Add " + f.Name);
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
            string sddl, uint revision, out IntPtr descriptor, out int size);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        private static byte[] PackageTagDescriptor(string tag)
        {
            if (tag != RulePlanner.ChatGptPackageTag && tag != RulePlanner.ClaudePackageTag)
                throw new InvalidOperationException("Invalid package tag.");
            IntPtr descriptor;
            int size;
            string sddl = "O:SYG:SYD:(XA;;CC;;;WD;(Exists POLICYAPPID://" + tag + "))";
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out descriptor, out size))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var bytes = new byte[size];
                Marshal.Copy(descriptor, bytes, 0, size);
                return bytes;
            }
            finally { LocalFree(descriptor); }
        }

        private static Condition ToNative(PlanCondition c, IList<byte[]> appIds, List<IntPtr> native)
        {
            switch (c.Field)
            {
                case PlanField.PackageTag:
                    return Cond(FieldUserId, MatchEqual, TypeSecurityDescriptor, AllocBlob(PackageTagDescriptor(c.Tag), native));
                case PlanField.DnsClient:
                    return Cond(FieldUserId, MatchEqual, TypeSecurityDescriptor, AllocBlob(DnsClientDescriptor(), native));
                case PlanField.PackageSid:
                {
                    byte[] id = appIds[c.IdentitySlot];
                    IntPtr sid = Marshal.AllocHGlobal(id.Length);
                    native.Add(sid);
                    Marshal.Copy(id, 0, sid, id.Length);
                    return Cond(FieldPackageId, MatchEqual, TypeSid, sid);
                }
                case PlanField.AppId:
                {
                    byte[] id = appIds[c.IdentitySlot];
                    return Cond(FieldAppId, MatchEqual, TypeByteBlob, AllocBlob(id, native));
                }
                case PlanField.LoopbackFlag:
                    return Cond(FieldFlags, MatchFlagsAllSet, TypeUint32, new IntPtr(ConditionFlagIsLoopback));
                case PlanField.Protocol:
                    return Cond(FieldProtocol, MatchEqual, TypeUint8, new IntPtr(c.Number));
                case PlanField.RemotePort:
                    return Cond(FieldRemotePort, MatchEqual, TypeUint16, new IntPtr(c.Number));
                case PlanField.LocalPort:
                    return Cond(FieldLocalPort, MatchEqual, TypeUint16, new IntPtr(c.Number));
                case PlanField.RemoteAddressV4:
                {
                    uint host = ((uint)c.Address[0] << 24) | ((uint)c.Address[1] << 16) | ((uint)c.Address[2] << 8) | c.Address[3];
                    IntPtr mem = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(V4AddrMask)));
                    native.Add(mem);
                    Marshal.StructureToPtr(new V4AddrMask { Addr = host, Mask = 0xFFFFFFFFu }, mem, false);
                    return Cond(FieldRemoteAddress, MatchEqual, TypeV4AddrMask, mem);
                }
                case PlanField.RemoteAddressV6:
                {
                    var addr = new byte[16];
                    Array.Copy(c.Address, addr, 16);
                    IntPtr mem = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(V6AddrMask)));
                    native.Add(mem);
                    Marshal.StructureToPtr(new V6AddrMask { Addr = addr, PrefixLength = 128 }, mem, false);
                    return Cond(FieldRemoteAddress, MatchEqual, TypeV6AddrMask, mem);
                }
                default:
                    throw new NotSupportedException("Unknown plan field " + c.Field);
            }
        }

        private static Condition Cond(Guid field, uint match, uint type, IntPtr data)
        {
            return new Condition { Field = field, Match = match, Value = new Value { Type = type, Data = data } };
        }

        internal static Guid LayerKey(PlanLayer layer)
        {
            switch (layer)
            {
                case PlanLayer.ConnectV4: return LayerConnectV4;
                case PlanLayer.ConnectV6: return LayerConnectV6;
                case PlanLayer.RecvAcceptV4: return LayerRecvAcceptV4;
                case PlanLayer.RecvAcceptV6: return LayerRecvAcceptV6;
                case PlanLayer.ListenV4: return LayerListenV4;
                case PlanLayer.ListenV6: return LayerListenV6;
                case PlanLayer.BindV4: return LayerBindV4;
                case PlanLayer.BindV6: return LayerBindV6;
                default: throw new NotSupportedException(layer.ToString());
            }
        }

        internal static Guid FieldKey(PlanField field)
        {
            switch (field)
            {
                case PlanField.AppId: return FieldAppId;
                case PlanField.PackageSid: return FieldPackageId;
                case PlanField.PackageTag:
                case PlanField.DnsClient: return FieldUserId;
                case PlanField.LoopbackFlag: return FieldFlags;
                case PlanField.Protocol: return FieldProtocol;
                case PlanField.RemotePort: return FieldRemotePort;
                case PlanField.LocalPort: return FieldLocalPort;
                case PlanField.RemoteAddressV4:
                case PlanField.RemoteAddressV6: return FieldRemoteAddress;
                default: throw new NotSupportedException(field.ToString());
            }
        }

        private static bool DeleteFilter(IntPtr engine, Guid key)
        {
            uint r = FwpmFilterDeleteByKey0(engine, ref key);
            if (r == FilterNotFound) return false;
            Check(r, "Delete application filter");
            return true;
        }

        private static bool SublayerExists(IntPtr engine, Guid key)
        {
            IntPtr p;
            uint r = FwpmSubLayerGetByKey0(engine, ref key, out p);
            if (r == SublayerNotFound) return false;
            Check(r, "Read application sublayer");
            FwpmFreeMemory0(ref p);
            return true;
        }

        private static bool ProviderExists(IntPtr engine, Guid key)
        {
            IntPtr p;
            uint r = FwpmProviderGetByKey0(engine, ref key, out p);
            if (r == ProviderNotFound) return false;
            Check(r, "Read application provider");
            FwpmFreeMemory0(ref p);
            return true;
        }

        private static IntPtr AllocGuid(Guid g, List<IntPtr> native)
        {
            IntPtr mem = Marshal.AllocHGlobal(16);
            native.Add(mem);
            Marshal.StructureToPtr(g, mem, false);
            return mem;
        }

        private static void Check(uint result, string operation)
        {
            if (result != 0) throw new WfpException(operation, result);
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (sessionEngine == IntPtr.Zero) return;
                IntPtr h = sessionEngine;
                sessionEngine = IntPtr.Zero;
                // Closing a dynamic session removes every object it added.
                FwpmEngineClose0(h);
            }
        }
    }
}
