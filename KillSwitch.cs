using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

public sealed class KillSwitchOptions
{
    public bool PinUpstreamIps { get; set; }
    public bool PacketLayerLock { get; set; }
    public bool BlockPhysicalIpv6 { get; set; }
    public bool AllowLan { get; set; }
    public bool BlockLanDns53 { get; set; }
    public string[] UpstreamIps { get; set; }
    public string[] DhcpServerIps { get; set; }

    public KillSwitchOptions()
    {
        PinUpstreamIps = false;
        PacketLayerLock = false;
        BlockPhysicalIpv6 = false;
        AllowLan = false;
        BlockLanDns53 = true;
        UpstreamIps = new string[0];
        DhcpServerIps = new string[0];
    }

    public static KillSwitchOptions CreateStrongest(string[] upstreamIps, string[] dhcpServerIps)
    {
        return new KillSwitchOptions {
            PinUpstreamIps = true,
            PacketLayerLock = true,
            BlockPhysicalIpv6 = true,
            AllowLan = false,
            BlockLanDns53 = true,
            UpstreamIps = upstreamIps ?? new string[0],
            DhcpServerIps = dhcpServerIps ?? new string[0]
        };
    }
}

public sealed class SublayerAuditItem
{
    public Guid Key { get; set; }
    public string Name { get; set; }
    public ushort Weight { get; set; }
    public int HardPermitCount { get; set; }
    public int SoftPermitCount { get; set; }
    public int BlockCount { get; set; }
    public bool IsKnownGuard { get; set; }
}

public sealed partial class ClashKillSwitch : IDisposable
{
    // Two alternating sublayer slots allow zero-gap atomic replacement when applying new settings live.
    public static readonly Guid SublayerKeyA = new Guid("f0b8df84-27ae-4c4d-8e27-6666217ecdca");
    public static readonly Guid SublayerKeyB = new Guid("f0b8df84-27ae-4c4d-8e27-6666217ecdcb");
    // Coexists below Native-Claude-Guard (0xF100) while staying above default Windows Firewall sublayers.
    public const ushort SwitchSublayerWeight = 0xF000;
    private static readonly Guid ClaudeGuardSublayerKey = new Guid("65f4797f-1373-4600-96ba-ab8d4c053896");

    private static readonly Guid ConnectV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid ConnectV6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid TransportV4 = new Guid("09e61aea-d214-46e2-9b21-b26b0b2f28c8");
    private static readonly Guid TransportV6 = new Guid("e1735bde-013f-4655-b351-a49e15762df0");
    private static readonly Guid IpPacketV4 = new Guid("1e5c9fae-8a84-4135-a331-950b54229ecd");
    private static readonly Guid IpPacketV6 = new Guid("a3b3ab6b-3564-488c-9117-f34e82142763");

    private static readonly Guid AppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid LocalInterface = new Guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    private static readonly Guid FlagsCondition = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Guid LocalPort = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");
    private static readonly Guid RemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid Protocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid RemoteAddress = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");

    private const uint Permit = 0x1002;
    private const uint Block = 0x1001;
    // FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT. 0x2 is FWPM_FILTER_FLAG_BOOTTIME and must not be used here.
    private const uint ClearActionRightFlag = 0x00000008;
    private const uint BootTimeFilterFlag = 0x00000002;
    private const uint MatchEqual = 0;
    private const uint MatchFlagsAllSet = 6;
    private const uint TypeUint8 = 1;
    private const uint TypeUint16 = 2;
    private const uint TypeUint32 = 3;
    private const uint TypeUint64 = 4;
    private const uint TypeByteBlob = 12;
    private const uint TypeV4AddrMask = 0x100;
    private const uint TypeV6AddrMask = 0x101;
    private const uint NotFoundError = 0x80320007;

    private static readonly CidrV4[] LanCidrsV4 = new[] {
        new CidrV4(0x0A000000u, 0xFF000000u), // 10.0.0.0/8
        new CidrV4(0xAC100000u, 0xFFF00000u), // 172.16.0.0/12
        new CidrV4(0xC0A80000u, 0xFFFF0000u), // 192.168.0.0/16
        new CidrV4(0xA9FE0000u, 0xFFFF0000u)  // 169.254.0.0/16
    };

    private IntPtr engine;
    public Guid ActiveSublayerKey { get; private set; }
    public int ActiveSlot { get; private set; }

    private struct CidrV4
    {
        public uint Addr;
        public uint Mask;
        public CidrV4(uint addr, uint mask) { Addr = addr; Mask = mask; }
    }

    private struct CidrV6
    {
        public byte[] Addr;
        public byte PrefixLength;
        public CidrV6(byte[] addr, byte prefixLength) { Addr = addr; PrefixLength = prefixLength; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct V4AddrAndMask
    {
        public uint Addr;
        public uint Mask;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct V6AddrAndMask
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] Addr;
        public byte PrefixLength;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Session
    {
        public Guid Key;
        public Display Display;
        public uint Flags;
        public uint TransactionTimeout;
        public uint ProcessId;
        public IntPtr Sid;
        public string Username;
        public int KernelMode;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint ConvertInterfaceIndexToLuid(uint index, out ulong luid);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Display
    {
        public string Name;
        public string Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob
    {
        public uint Size;
        public IntPtr Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Value
    {
        public uint Type;
        public IntPtr Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Condition
    {
        public Guid Key;
        public uint Match;
        public Value Value;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Sublayer
    {
        public Guid Key;
        public Display Display;
        public uint Flags;
        public IntPtr Provider;
        public Blob ProviderData;
        public ushort Weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Action
    {
        public uint Type;
        public Guid Key;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct Context
    {
        [FieldOffset(0)] public ulong RawContext;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Filter
    {
        public Guid Key;
        public Display Display;
        public uint Flags;
        public IntPtr Provider;
        public Blob ProviderData;
        public Guid Layer;
        public Guid Sublayer;
        public Value Weight;
        public uint ConditionCount;
        public IntPtr Conditions;
        public Action Action;
        public Context Context;
        public IntPtr Reserved;
        public ulong Id;
        public Value EffectiveWeight;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(string server, uint authentication, IntPtr identity, IntPtr session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Sublayer value, IntPtr security);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(string filename, out IntPtr appId);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter value, IntPtr security, IntPtr id);
    [DllImport("fwpuclnt.dll")] private static extern void FwpmFreeMemory0(ref IntPtr memory);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr sublayer);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr filter);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerCreateEnumHandle0(IntPtr engine, IntPtr template, out IntPtr enumHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerEnum0(IntPtr engine, IntPtr enumHandle, uint numRequested, out IntPtr entries, out uint numReturned);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDestroyEnumHandle0(IntPtr engine, IntPtr enumHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterCreateEnumHandle0(IntPtr engine, IntPtr template, out IntPtr enumHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterEnum0(IntPtr engine, IntPtr enumHandle, uint numRequested, out IntPtr entries, out uint numReturned);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engine, IntPtr enumHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint pid);

    public static uint NamedPipeServerProcessId(System.IO.Pipes.NamedPipeClientStream pipe)
    {
        uint pid;
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out pid) || pid == 0)
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Could not identify the Mihomo pipe server.");
        return pid;
    }

    public static bool IsActive()
    {
        return GetActiveSlot() >= 0;
    }

    public static int GetActiveSlot()
    {
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Open WFP engine");
        try
        {
            if (SublayerExists(engine, SublayerKeyA)) return 0;
            if (SublayerExists(engine, SublayerKeyB)) return 1;
            return -1;
        }
        finally { FwpmEngineClose0(engine); }
    }

    public static bool HasGlobalPacketPolicy()
    {
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Open WFP engine for Global protection");
        try
        {
            IntPtr cursor;
            Check(FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out cursor), "Enumerate Global protection filters");
            try
            {
                var first = new HashSet<Guid>();
                var second = new HashSet<Guid>();
                while (true)
                {
                    IntPtr entries = IntPtr.Zero;
                    uint count;
                    Check(FwpmFilterEnum0(engine, cursor, 256, out entries, out count), "Read Global protection filters");
                    try
                    {
                        for (int i = 0; i < (int)count; i++)
                        {
                            IntPtr item = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                            if (item == IntPtr.Zero) continue;
                            var filter = (Filter)Marshal.PtrToStructure(item, typeof(Filter));
                            if (filter.Action.Type != Block || filter.ConditionCount != 0) continue;
                            if (filter.Sublayer == SublayerKeyA) first.Add(filter.Layer);
                            if (filter.Sublayer == SublayerKeyB) second.Add(filter.Layer);
                        }
                        foreach (var slot in new[] { first, second })
                        {
                            if (slot.IsSupersetOf(ModeHoldLayers)) return true;
                        }
                    }
                    finally { if (entries != IntPtr.Zero) FwpmFreeMemory0(ref entries); }

                    if (count < 256) return false;
                }
            }
            finally { FwpmFilterDestroyEnumHandle0(engine, cursor); }
        }
        finally { FwpmEngineClose0(engine); }
    }

    public static int GetNextFreeSlot()
    {
        return GetActiveSlot() == 0 ? 1 : 0;
    }

    public static SublayerAuditItem[] AuditHighWeightSublayers(ushort minWeight)
    {
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Open WFP engine for audit");
        try
        {
            var map = new Dictionary<Guid, SublayerAuditItem>();
            IntPtr subEnum = IntPtr.Zero;
            Check(FwpmSubLayerCreateEnumHandle0(engine, IntPtr.Zero, out subEnum), "Create sublayer enum handle");
            try
            {
                while (true)
                {
                    IntPtr entries = IntPtr.Zero;
                    uint count = 0;
                    Check(FwpmSubLayerEnum0(engine, subEnum, 128, out entries, out count), "Enumerate sublayers");
                    try
                    {
                        if (count == 0) break;
                        for (int i = 0; i < (int)count; i++)
                        {
                            IntPtr itemPtr = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                            if (itemPtr == IntPtr.Zero) continue;
                            Sublayer sub = (Sublayer)Marshal.PtrToStructure(itemPtr, typeof(Sublayer));
                            if (sub.Key == SublayerKeyA || sub.Key == SublayerKeyB) continue;
                            if (sub.Weight < minWeight) continue;
                            map[sub.Key] = new SublayerAuditItem {
                                Key = sub.Key,
                                Name = sub.Display.Name ?? string.Empty,
                                Weight = sub.Weight,
                                IsKnownGuard = (sub.Key == ClaudeGuardSublayerKey)
                            };
                        }
                        if (count < 128) break;
                    }
                    finally { if (entries != IntPtr.Zero) FwpmFreeMemory0(ref entries); }
                }
            }
            finally { FwpmSubLayerDestroyEnumHandle0(engine, subEnum); }

            IntPtr fltEnum = IntPtr.Zero;
            Check(FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out fltEnum), "Create filter enum handle");
            try
            {
                while (true)
                {
                    IntPtr entries = IntPtr.Zero;
                    uint count = 0;
                    Check(FwpmFilterEnum0(engine, fltEnum, 256, out entries, out count), "Enumerate filters");
                    try
                    {
                        if (count == 0) break;
                        for (int i = 0; i < (int)count; i++)
                        {
                            IntPtr itemPtr = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                            if (itemPtr == IntPtr.Zero) continue;
                            Filter f = (Filter)Marshal.PtrToStructure(itemPtr, typeof(Filter));
                            SublayerAuditItem item;
                            if (!map.TryGetValue(f.Sublayer, out item)) continue;
                            if (f.Layer != ConnectV4 && f.Layer != ConnectV6 &&
                                f.Layer != TransportV4 && f.Layer != TransportV6 &&
                                f.Layer != IpPacketV4 && f.Layer != IpPacketV6) continue;
                            if (f.Action.Type == Permit)
                            {
                                if ((f.Flags & ClearActionRightFlag) != 0) item.HardPermitCount++;
                                else item.SoftPermitCount++;
                            }
                            else if (f.Action.Type == Block)
                            {
                                item.BlockCount++;
                            }
                        }
                        if (count < 256) break;
                    }
                    finally { if (entries != IntPtr.Zero) FwpmFreeMemory0(ref entries); }
                }
            }
            finally { FwpmFilterDestroyEnumHandle0(engine, fltEnum); }

            var list = new List<SublayerAuditItem>(map.Values);
            list.Sort(delegate(SublayerAuditItem a, SublayerAuditItem b) { return b.Weight.CompareTo(a.Weight); });
            return list.ToArray();
        }
        finally { FwpmEngineClose0(engine); }
    }

    private static readonly Guid PersistentModeHold = new Guid("73801f58-7eef-4aba-8a1a-be9645f02780");
    private static readonly Guid[] ModeHoldLayers = { ConnectV4, ConnectV6, TransportV4, TransportV6, IpPacketV4, IpPacketV6 };

    private static Guid PersistentModeFilterKey(int index)
    {
        byte[] bytes = PersistentModeHold.ToByteArray();
        bytes[15] = (byte)(bytes[15] + 1 + index);
        return new Guid(bytes);
    }

    public static bool ModeInterlockHasObjects()
    {
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Open mode interlock engine");
        try { return SublayerExists(engine, PersistentModeHold); }
        finally { FwpmEngineClose0(engine); }
    }

    public static bool PersistentModeHoldVerified()
    {
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Read mode interlock engine");
        try
        {
            if (!SublayerExists(engine, PersistentModeHold)) return false;
            for (int i = 0; i < ModeHoldLayers.Length * 2; i++)
            {
                Guid key = PersistentModeFilterKey(i);
                IntPtr pointer;
                uint result = FwpmFilterGetByKey0(engine, ref key, out pointer);
                if (result == 0x80320003) return false;
                Check(result, "Read mode interlock filter");
                try
                {
                    var filter = (Filter)Marshal.PtrToStructure(pointer, typeof(Filter));
                    bool block = (i % 2) != 0;
                    if (filter.Layer != ModeHoldLayers[i / 2] || filter.Sublayer != PersistentModeHold ||
                        (filter.Flags & 1) == 0 || filter.Action.Type != (block ? Block : Permit) ||
                        (block && (filter.ConditionCount != 0 || (filter.Flags & ClearActionRightFlag) == 0)))
                        return false;
                }
                finally { FwpmFreeMemory0(ref pointer); }
            }
            return true;
        }
        finally { FwpmEngineClose0(engine); }
    }

    // The fixed objects survive a stopped service. Only an explicit release removes them.
    public static void SetPersistentModeHold(bool enabled)
    {
        const uint persistent = 1;
        const uint filterNotFound = 0x80320003;
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Open mode interlock engine");
        try
        {
            Check(FwpmTransactionBegin0(engine, 0), "Begin mode interlock transaction");
            bool committed = false;
            try
            {
                Guid key = PersistentModeHold;
                if (SublayerExists(engine, key))
                {
                    for (int index = 0; index < ModeHoldLayers.Length * 2; index++)
                    {
                        Guid filterKey = PersistentModeFilterKey(index);
                        uint result = FwpmFilterDeleteByKey0(engine, ref filterKey);
                        if (result != filterNotFound) Check(result, "Remove mode interlock filter");
                    }
                    Check(FwpmSubLayerDeleteByKey0(engine, ref key), "Remove mode interlock sublayer");
                }
                if (enabled)
                {
                    var layer = new Sublayer {
                        Key = key, Flags = persistent, Weight = UInt16.MaxValue,
                        Display = new Display { Name = "Clash Kill Switch persistent mode interlock" }
                    };
                    Check(FwpmSubLayerAdd0(engine, ref layer, IntPtr.Zero), "Add mode interlock sublayer");
                    AddModeHoldFilters(engine, key, persistent, PersistentModeFilterKey);
                }
                Check(FwpmTransactionCommit0(engine), "Commit mode interlock transaction");
                committed = true;
            }
            finally { if (!committed) FwpmTransactionAbort0(engine); }
        }
        finally { FwpmEngineClose0(engine); }
    }

    internal static readonly Guid RuleBoundary = new Guid("a5f91ee7-942d-48c3-967f-304ceffbab02");
    private static readonly Guid NextHopInterface = new Guid("93ae8f5b-7f6f-4719-98c8-14e97429ef04");
    private static readonly Guid ArrivalInterface = new Guid("618a9b6d-386b-4136-ad6e-b51587cfb1cd");
    private static readonly Guid[] RuleBoundaryLayers = { ConnectV4, ConnectV6 };
    private const uint FilterDisabledFlag = 0x00000020;
    private const int RuleFiltersPerLayer = 6;

    private static Guid RuleBoundaryFilter(int number)
    {
        byte[] bytes = RuleBoundary.ToByteArray();
        bytes[15] = (byte)(bytes[15] + 1 + number);
        return new Guid(bytes);
    }

    internal const int RuleAppGuardHopSlots = 4;

    internal static Guid RuleAppGuardHopKey(int slot, bool dynamic = false)
    {
        if (slot < 0 || slot >= RuleAppGuardHopSlots) throw new ArgumentOutOfRangeException("slot");
        return RuleBoundaryFilter(32 + slot + (dynamic ? RuleAppGuardHopSlots : 0));
    }

    private static bool RuleFilterExists(IntPtr engine, Guid key)
    {
        IntPtr filter;
        uint result = FwpmFilterGetByKey0(engine, ref key, out filter);
        if (result == 0x80320003) return false;
        Check(result, "Read Rule boundary filter key");
        FwpmFreeMemory0(ref filter);
        return true;
    }

    internal static bool RuleBoundaryEnabled(IntPtr engine)
    {
        return RuleFilterExists(engine, RuleBoundaryFilter(RuleFiltersPerLayer - 1));
    }

    private static bool SessionRuleHopsPresent(IntPtr engine)
    {
        for (int i = 0; i < RuleAppGuardHopSlots; i++)
            if (RuleFilterExists(engine, RuleAppGuardHopKey(i, true))) return true;
        return false;
    }

    private static bool RuleBoundaryHasObjects(IntPtr engine)
    {
        if (!SublayerExists(engine, RuleBoundary)) return false;
        for (int i = 0; i < RuleBoundaryLayers.Length * (RuleFiltersPerLayer + 1); i++)
            if (RuleFilterExists(engine, RuleBoundaryFilter(i))) return true;
        for (int i = 0; i < RuleAppGuardHopSlots; i++)
            if (RuleFilterExists(engine, RuleAppGuardHopKey(i))) return true;
        return false;
    }

    public static bool RuleBoundaryHasObjects()
    {
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Read Rule protection sublayer");
        try { return RuleBoundaryHasObjects(engine); }
        finally { FwpmEngineClose0(engine); }
    }

    internal static void PruneInactiveRuleBoundary()
    {
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Open inactive Rule boundary");
        try
        {
            if (!SublayerExists(engine, RuleBoundary) || RuleBoundaryHasObjects(engine) || SessionRuleHopsPresent(engine)) return;
            Check(FwpmTransactionBegin0(engine, 0), "Begin inactive Rule boundary cleanup");
            bool committed = false;
            try
            {
                if (SublayerExists(engine, RuleBoundary) && !RuleBoundaryHasObjects(engine) && !SessionRuleHopsPresent(engine))
                {
                    Guid key = RuleBoundary;
                    Check(FwpmSubLayerDeleteByKey0(engine, ref key), "Remove inactive Rule sublayer");
                }
                Check(FwpmTransactionCommit0(engine), "Commit inactive Rule boundary cleanup");
                committed = true;
            }
            finally { if (!committed) FwpmTransactionAbort0(engine); }
        }
        finally { FwpmEngineClose0(engine); }
    }

    public static bool RuleBoundaryVerified()
    {
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Read Rule protection filters");
        try
        {
            if (!SublayerExists(engine, RuleBoundary)) return false;
            for (int i = 0; i < RuleBoundaryLayers.Length * RuleFiltersPerLayer; i++)
            {
                Guid key = RuleBoundaryFilter(i);
                IntPtr pointer;
                uint result = FwpmFilterGetByKey0(engine, ref key, out pointer);
                if (result == 0x80320003) return false;
                Check(result, "Read Rule boundary filter");
                try
                {
                    var filter = (Filter)Marshal.PtrToStructure(pointer, typeof(Filter));
                    int slot = i % RuleFiltersPerLayer;
                    uint count = slot == 5 ? 0u : slot == 4 ? 4u : 1u;
                    uint action = slot == 5 ? Block : Permit;
                    if (filter.Sublayer != RuleBoundary || filter.Layer != RuleBoundaryLayers[i / RuleFiltersPerLayer] ||
                        filter.Action.Type != action || filter.ConditionCount != count || (filter.Flags & 1) == 0 ||
                        (filter.Flags & FilterDisabledFlag) != 0)
                        return false;
                    if (slot == 1 || slot == 2)
                    {
                        var condition = (Condition)Marshal.PtrToStructure(filter.Conditions, typeof(Condition));
                        if (condition.Key != (slot == 1 ? NextHopInterface : ArrivalInterface) ||
                            condition.Match != MatchEqual || condition.Value.Type != TypeUint64)
                            return false;
                    }
                }
                finally { FwpmFreeMemory0(ref pointer); }
            }
            return true;
        }
        finally { FwpmEngineClose0(engine); }
    }

    public static void SetRuleBoundary(bool enabled, uint index, string coreImage, string relayImage = null,
        IPAddress relayAddress = null, ushort relayPort = 0, byte relayProtocol = 0, Action<IntPtr> addApplicationHops = null)
    {
        const uint persistent = 1;
        IntPtr engine = IntPtr.Zero, luidMemory = IntPtr.Zero, coreId = IntPtr.Zero, dhcpId = IntPtr.Zero, relayId = IntPtr.Zero;
        var relayAddressMemory = new List<IntPtr>();
        try
        {
            if (enabled)
            {
                ulong luid;
                Check(ConvertInterfaceIndexToLuid(index, out luid), "Identify Rule TUN interface");
                luidMemory = Marshal.AllocHGlobal(sizeof(ulong));
                Marshal.WriteInt64(luidMemory, unchecked((long)luid));
                Check(FwpmGetAppIdFromFileName0(coreImage, out coreId), "Identify approved Rule core");
                Check(FwpmGetAppIdFromFileName0(System.IO.Path.Combine(Environment.SystemDirectory, "svchost.exe"), out dhcpId),
                    "Identify Windows DHCP service host");
                if (relayAddress != null)
                    Check(FwpmGetAppIdFromFileName0(relayImage, out relayId), "Identify pinned Rule relay");
            }

            Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "Open Rule protection engine");
            Check(FwpmTransactionBegin0(engine, 0), "Begin Rule protection transaction");
            bool committed = false;
            try
            {
                Guid key = RuleBoundary;
                bool sublayerPresent = SublayerExists(engine, key);
                if (sublayerPresent)
                {
                    for (int i = 0; i < RuleBoundaryLayers.Length * (RuleFiltersPerLayer + 1); i++)
                    {
                        Guid filter = RuleBoundaryFilter(i);
                        uint result = FwpmFilterDeleteByKey0(engine, ref filter);
                        if (result != 0x80320003) Check(result, "Remove Rule boundary filter");
                    }
                    for (int i = 0; i < RuleAppGuardHopSlots; i++)
                    {
                        Guid filter = RuleAppGuardHopKey(i);
                        uint result = FwpmFilterDeleteByKey0(engine, ref filter);
                        if (result != 0x80320003) Check(result, "Remove application first-hop permit from Rule boundary");
                    }
                    // Session-owned permits can only be deleted by their own WFP connection.
                    if (!enabled && !SessionRuleHopsPresent(engine))
                        Check(FwpmSubLayerDeleteByKey0(engine, ref key), "Remove Rule boundary sublayer");
                }
                if (enabled)
                {
                    if (!sublayerPresent)
                    {
                        var sublayer = new Sublayer {
                            Key = key, Flags = persistent, Weight = SwitchSublayerWeight,
                            Display = new Display { Name = "Clash Kill Switch Rule egress boundary" }
                        };
                        Check(FwpmSubLayerAdd0(engine, ref sublayer, IntPtr.Zero), "Add Rule boundary sublayer");
                    }
                    for (int i = 0; i < RuleBoundaryLayers.Length; i++)
                    {
                        Guid layer = RuleBoundaryLayers[i];
                        int start = i * RuleFiltersPerLayer;
                        AddFilter(engine, layer, key, Permit, 15, "Rule loopback", RuleBoundaryFilter(start), persistent,
                            Match(FlagsCondition, MatchFlagsAllSet, TypeUint32, new IntPtr(1)));
                        // Match the actual route. The arrival check covers replies reauthorized at ALE_AUTH_CONNECT.
                        AddFilter(engine, layer, key, Permit, 15, "Rule TUN next hop", RuleBoundaryFilter(start + 1), persistent,
                            Match(NextHopInterface, MatchEqual, TypeUint64, luidMemory));
                        AddFilter(engine, layer, key, Permit, 15, "Rule TUN arrival", RuleBoundaryFilter(start + 2), persistent,
                            Match(ArrivalInterface, MatchEqual, TypeUint64, luidMemory));
                        AddFilter(engine, layer, key, Permit, 15, "Rule approved core", RuleBoundaryFilter(start + 3), persistent,
                            Match(AppId, MatchEqual, TypeByteBlob, coreId));
                        AddFilter(engine, layer, key, Permit, 15, "Rule DHCP client", RuleBoundaryFilter(start + 4), persistent,
                            Match(AppId, MatchEqual, TypeByteBlob, dhcpId), Match(Protocol, MatchEqual, TypeUint8, new IntPtr(17)),
                            Match(LocalPort, MatchEqual, TypeUint16, new IntPtr(i == 0 ? 68 : 546)),
                            Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(i == 0 ? 67 : 547)));
                        AddFilter(engine, layer, key, Block, 0, "Rule block physical bypass", RuleBoundaryFilter(start + 5), persistent);
                    }
                    if (relayAddress != null)
                    {
                        bool v4 = relayAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
                        bool v6 = relayAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
                        if ((!v4 && !v6) || relayPort == 0 || (relayProtocol != 6 && relayProtocol != 17))
                            throw new InvalidOperationException("Invalid pinned Rule relay endpoint.");
                        var v4Addresses = new List<CidrV4>();
                        var v6Addresses = new List<CidrV6>();
                        ParseIpList(new[] { relayAddress.ToString() }, v4Addresses, v6Addresses);
                        IntPtr remote = v4
                            ? AllocV4List(v4Addresses, relayAddressMemory)[0]
                            : AllocV6List(v6Addresses, relayAddressMemory)[0];
                        int family = v4 ? 0 : 1;
                        AddFilter(engine, RuleBoundaryLayers[family], key, Permit, 15, "Rule pinned relay",
                            RuleBoundaryFilter(RuleBoundaryLayers.Length * RuleFiltersPerLayer + family), persistent,
                            Match(AppId, MatchEqual, TypeByteBlob, relayId),
                            Match(RemoteAddress, MatchEqual, v4 ? TypeV4AddrMask : TypeV6AddrMask, remote),
                            Match(Protocol, MatchEqual, TypeUint8, new IntPtr(relayProtocol)),
                            Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(relayPort)));
                    }
                    if (addApplicationHops != null) addApplicationHops(engine);
                }
                Check(FwpmTransactionCommit0(engine), "Commit Rule protection transaction");
                committed = true;
            }
            finally { if (!committed) FwpmTransactionAbort0(engine); }
        }
        finally
        {
            if (engine != IntPtr.Zero) FwpmEngineClose0(engine);
            if (coreId != IntPtr.Zero) FwpmFreeMemory0(ref coreId);
            if (dhcpId != IntPtr.Zero) FwpmFreeMemory0(ref dhcpId);
            if (relayId != IntPtr.Zero) FwpmFreeMemory0(ref relayId);
            foreach (IntPtr address in relayAddressMemory) Marshal.FreeHGlobal(address);
            if (luidMemory != IntPtr.Zero) Marshal.FreeHGlobal(luidMemory);
        }
    }

    private static void AddModeHoldFilters(IntPtr engine, Guid key, uint flags, Func<int, Guid> filterKey)
    {
        // Preserve the local controller. Close both new connections and established egress.
        var loopback = Match(FlagsCondition, MatchFlagsAllSet, TypeUint32, new IntPtr(1));
        for (int i = 0; i < ModeHoldLayers.Length; i++)
        {
            Guid layer = ModeHoldLayers[i];
            AddFilter(engine, layer, key, Permit, 15, "Clash switch - Mode transition loopback",
                filterKey(i * 2), flags, loopback);
            AddFilter(engine, layer, key, Block, 0, "Clash switch - Mode transition block",
                filterKey(i * 2 + 1), flags | ClearActionRightFlag);
        }
    }

    // Own a separate session so the active policy can be replaced while egress remains closed.
    public static ClashKillSwitch HoldForModeTransition(bool validate)
    {
        var hold = new ClashKillSwitch();
        var session = new Session { Key = Guid.NewGuid(), Flags = 1, TransactionTimeout = 5000 };
        IntPtr memory = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Session)));
        try
        {
            Marshal.StructureToPtr(session, memory, false);
            Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, memory, out hold.engine), "Open mode transition session");
            IntPtr engine = hold.engine;
            Guid key = Guid.NewGuid();
            var sublayer = new Sublayer {
                Key = key,
                Display = new Display { Name = "Clash Kill Switch mode transition" },
                Weight = UInt16.MaxValue
            };

            Check(FwpmTransactionBegin0(engine, 0), "Begin mode transition hold");
            Check(FwpmSubLayerAdd0(engine, ref sublayer, IntPtr.Zero), "Add mode transition sublayer");

            AddModeHoldFilters(engine, key, 0, index => Guid.NewGuid());

            if (validate) Check(FwpmTransactionAbort0(engine), "Roll back mode transition validation");
            else
            {
                Check(FwpmTransactionCommit0(engine), "Close network for mode transition");
                hold.ActiveSublayerKey = key;
            }
            return hold;
        }
        catch
        {
            hold.Dispose();
            throw;
        }
        finally { Marshal.FreeHGlobal(memory); }
    }

    public static ClashKillSwitch Start(uint index, string[] executables, string serviceHost, bool validate)
    {
        return Start(index, executables, serviceHost, validate, new KillSwitchOptions(), -1);
    }

    public static ClashKillSwitch Start(uint index, string[] executables, string serviceHost, bool validate,
        KillSwitchOptions options, int preferredSlot)
    {
        if (options == null) options = new KillSwitchOptions();
        ulong luid;
        Check(ConvertInterfaceIndexToLuid(index, out luid), "Identify TUN interface");

        var v4Upstreams = new List<CidrV4>();
        var v6Upstreams = new List<CidrV6>();
        ParseIpList(options.UpstreamIps, v4Upstreams, v6Upstreams);
        if (options.PinUpstreamIps && v4Upstreams.Count == 0 && v6Upstreams.Count == 0)
            throw new InvalidOperationException("Upstream IP pinning is enabled, but no upstream IP addresses were resolved.");

        var dhcpV4 = new List<CidrV4>();
        var dhcpV6 = new List<CidrV6>();
        ParseIpList(options.DhcpServerIps, dhcpV4, dhcpV6);

        var guard = new ClashKillSwitch();
        var session = new Session { Key = Guid.NewGuid(), Flags = 1, TransactionTimeout = 5000 };
        IntPtr sessionMemory = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Session)));
        IntPtr luidMemory = IntPtr.Zero;
        var applicationIds = new List<IntPtr>();
        var nativeBlocks = new List<IntPtr>();
        IntPtr dhcpApp = IntPtr.Zero;
        try
        {
            Marshal.StructureToPtr(session, sessionMemory, false);
            Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, sessionMemory, out guard.engine), "Open dynamic WFP session");
            luidMemory = Marshal.AllocHGlobal(sizeof(ulong));
            Marshal.WriteInt64(luidMemory, unchecked((long)luid));
            foreach (string executable in executables)
            {
                IntPtr app;
                Check(FwpmGetAppIdFromFileName0(executable, out app), "Identify proxy executable");
                applicationIds.Add(app);
            }
            Check(FwpmGetAppIdFromFileName0(serviceHost, out dhcpApp), "Identify Windows service host");

            IntPtr engine = guard.engine;
            Guid targetSublayer;
            int resolvedSlot;
            if (validate)
            {
                targetSublayer = Guid.NewGuid();
                resolvedSlot = -1;
            }
            else if (preferredSlot == 1)
            {
                targetSublayer = SublayerKeyB;
                resolvedSlot = 1;
            }
            else if (preferredSlot == 0)
            {
                targetSublayer = SublayerKeyA;
                resolvedSlot = 0;
            }
            else
            {
                resolvedSlot = SublayerExists(engine, SublayerKeyA) ? 1 : 0;
                targetSublayer = resolvedSlot == 1 ? SublayerKeyB : SublayerKeyA;
            }

            if (!validate && SublayerExists(engine, targetSublayer))
                throw new InvalidOperationException("Selected switch sublayer slot is already active.");

            guard.ActiveSublayerKey = targetSublayer;
            guard.ActiveSlot = resolvedSlot;

            var v4UpstreamPtrs = AllocV4List(v4Upstreams, nativeBlocks);
            var v6UpstreamPtrs = AllocV6List(v6Upstreams, nativeBlocks);
            var dhcpV4Ptrs = AllocV4List(dhcpV4, nativeBlocks);
            var lanV4Ptrs = AllocV4List(LanCidrsV4, nativeBlocks);
            IntPtr v4BroadcastPtr = AllocV4(new CidrV4(0xFFFFFFFFu, 0xFFFFFFFFu), nativeBlocks);
            IntPtr v6LinkLocalPtr = AllocV6(new CidrV6(PrefixBytes(0xFE, 0x80), 10), nativeBlocks);
            IntPtr v6UlaPtr = AllocV6(new CidrV6(PrefixBytes(0xFC, 0x00), 7), nativeBlocks);
            IntPtr v6DhcpMcastPtr = AllocV6(new CidrV6(IPAddress.Parse("ff02::1:2").GetAddressBytes(), 128), nativeBlocks);
            IntPtr v6RsMcastPtr = AllocV6(new CidrV6(IPAddress.Parse("ff02::2").GetAddressBytes(), 128), nativeBlocks);
            IntPtr v6SolicitedNdpPtr = AllocV6(new CidrV6(IPAddress.Parse("ff02::1:ff00:0").GetAddressBytes(), 104), nativeBlocks);

            Check(FwpmTransactionBegin0(engine, 0), "Begin transaction");
            ushort weight = resolvedSlot == 1 ? (ushort)(SwitchSublayerWeight + 1) : SwitchSublayerWeight;
            var sublayer = new Sublayer {
                Key = targetSublayer,
                Display = new Display { Name = "Clash manual kill switch" },
                Weight = weight
            };
            Check(FwpmSubLayerAdd0(engine, ref sublayer, IntPtr.Zero), "Add switch sublayer");

            InstallConnectV4(engine, targetSublayer, luidMemory, applicationIds, dhcpApp, options, v4UpstreamPtrs, lanV4Ptrs);
            InstallConnectV6(engine, targetSublayer, luidMemory, applicationIds, dhcpApp, options, v6UpstreamPtrs, v6LinkLocalPtr, v6UlaPtr);

            bool enforcePacketLock = options.PacketLayerLock && options.PinUpstreamIps;
            if (enforcePacketLock)
            {
                InstallTransportV4(engine, targetSublayer, luidMemory, options, v4UpstreamPtrs, lanV4Ptrs);
                InstallIpPacketV4(engine, targetSublayer, luidMemory, options, v4UpstreamPtrs, v4BroadcastPtr, dhcpV4Ptrs, lanV4Ptrs);
            }

            if (enforcePacketLock || options.BlockPhysicalIpv6)
            {
                InstallTransportV6(engine, targetSublayer, luidMemory, options, v6UpstreamPtrs, v6LinkLocalPtr, v6UlaPtr);
                InstallIpPacketV6(engine, targetSublayer, luidMemory, options, v6UpstreamPtrs, v6LinkLocalPtr, v6UlaPtr,
                    v6DhcpMcastPtr, v6RsMcastPtr, v6SolicitedNdpPtr);
            }

            if (validate) Check(FwpmTransactionAbort0(engine), "Roll back validation transaction");
            else Check(FwpmTransactionCommit0(engine), "Activate switch");
            return guard;
        }
        catch
        {
            guard.Dispose();
            throw;
        }
        finally
        {
            foreach (IntPtr blk in nativeBlocks) Marshal.FreeHGlobal(blk);
            foreach (IntPtr id in applicationIds) { IntPtr app = id; FwpmFreeMemory0(ref app); }
            if (dhcpApp != IntPtr.Zero) FwpmFreeMemory0(ref dhcpApp);
            if (luidMemory != IntPtr.Zero) Marshal.FreeHGlobal(luidMemory);
            Marshal.DestroyStructure(sessionMemory, typeof(Session));
            Marshal.FreeHGlobal(sessionMemory);
        }
    }

    private static void InstallConnectV4(IntPtr engine, Guid sublayerKey, IntPtr luid, List<IntPtr> apps, IntPtr dhcpApp,
        KillSwitchOptions options, List<IntPtr> upstreamV4Ptrs, List<IntPtr> lanV4Ptrs)
    {
        Add(engine, ConnectV4, sublayerKey, Permit, 15, "Loopback", Match(FlagsCondition, MatchFlagsAllSet, TypeUint32, new IntPtr(1)));
        Add(engine, ConnectV4, sublayerKey, Permit, 15, "TUN interface", Match(LocalInterface, MatchEqual, TypeUint64, luid));
        Add(engine, ConnectV4, sublayerKey, Permit, 15, "DHCP",
            Match(AppId, MatchEqual, TypeByteBlob, dhcpApp),
            Match(Protocol, MatchEqual, TypeUint8, new IntPtr(17)),
            Match(LocalPort, MatchEqual, TypeUint16, new IntPtr(68)),
            Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(67)));

        foreach (IntPtr app in apps)
        {
            if (options.PinUpstreamIps)
            {
                foreach (IntPtr addrPtr in upstreamV4Ptrs)
                    Add(engine, ConnectV4, sublayerKey, Permit, 15, "Proxy core (pinned)",
                        Match(AppId, MatchEqual, TypeByteBlob, app),
                        Match(RemoteAddress, MatchEqual, TypeV4AddrMask, addrPtr));
            }
            else
            {
                Add(engine, ConnectV4, sublayerKey, Permit, 15, "Proxy core",
                    Match(AppId, MatchEqual, TypeByteBlob, app));
            }
        }

        if (options.AllowLan)
        {
            if (options.BlockLanDns53)
            {
                Add(engine, ConnectV4, sublayerKey, Block, 12, "Block LAN DNS UDP/53",
                    Match(Protocol, MatchEqual, TypeUint8, new IntPtr(17)),
                    Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(53)));
                Add(engine, ConnectV4, sublayerKey, Block, 12, "Block LAN DNS TCP/53",
                    Match(Protocol, MatchEqual, TypeUint8, new IntPtr(6)),
                    Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(53)));
            }
            foreach (IntPtr cidr in lanV4Ptrs)
                Add(engine, ConnectV4, sublayerKey, Permit, 10, "LAN private",
                    Match(RemoteAddress, MatchEqual, TypeV4AddrMask, cidr));
        }

        Add(engine, ConnectV4, sublayerKey, Block, 0, "Block other outbound connections");
    }

    private static void InstallConnectV6(IntPtr engine, Guid sublayerKey, IntPtr luid, List<IntPtr> apps, IntPtr dhcpApp,
        KillSwitchOptions options, List<IntPtr> upstreamV6Ptrs, IntPtr v6LinkLocal, IntPtr v6Ula)
    {
        Add(engine, ConnectV6, sublayerKey, Permit, 15, "Loopback", Match(FlagsCondition, MatchFlagsAllSet, TypeUint32, new IntPtr(1)));
        Add(engine, ConnectV6, sublayerKey, Permit, 15, "TUN interface", Match(LocalInterface, MatchEqual, TypeUint64, luid));

        if (!options.BlockPhysicalIpv6)
        {
            Add(engine, ConnectV6, sublayerKey, Permit, 15, "DHCPv6",
                Match(AppId, MatchEqual, TypeByteBlob, dhcpApp),
                Match(Protocol, MatchEqual, TypeUint8, new IntPtr(17)),
                Match(LocalPort, MatchEqual, TypeUint16, new IntPtr(546)),
                Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(547)));

            foreach (IntPtr app in apps)
            {
                if (options.PinUpstreamIps)
                {
                    foreach (IntPtr addrPtr in upstreamV6Ptrs)
                        Add(engine, ConnectV6, sublayerKey, Permit, 15, "Proxy core (pinned)",
                            Match(AppId, MatchEqual, TypeByteBlob, app),
                            Match(RemoteAddress, MatchEqual, TypeV6AddrMask, addrPtr));
                }
                else
                {
                    Add(engine, ConnectV6, sublayerKey, Permit, 15, "Proxy core",
                        Match(AppId, MatchEqual, TypeByteBlob, app));
                }
            }

            if (options.AllowLan)
            {
                if (options.BlockLanDns53)
                {
                    Add(engine, ConnectV6, sublayerKey, Block, 12, "Block LAN DNS6 UDP/53",
                        Match(Protocol, MatchEqual, TypeUint8, new IntPtr(17)),
                        Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(53)));
                    Add(engine, ConnectV6, sublayerKey, Block, 12, "Block LAN DNS6 TCP/53",
                        Match(Protocol, MatchEqual, TypeUint8, new IntPtr(6)),
                        Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(53)));
                }
                Add(engine, ConnectV6, sublayerKey, Permit, 10, "LAN IPv6 link-local",
                    Match(RemoteAddress, MatchEqual, TypeV6AddrMask, v6LinkLocal));
                Add(engine, ConnectV6, sublayerKey, Permit, 10, "LAN IPv6 ULA",
                    Match(RemoteAddress, MatchEqual, TypeV6AddrMask, v6Ula));
            }
        }

        Add(engine, ConnectV6, sublayerKey, Block, 0, "Block other outbound connections");
    }

    private static void InstallTransportV4(IntPtr engine, Guid sublayerKey, IntPtr luid, KillSwitchOptions options,
        List<IntPtr> upstreamV4Ptrs, List<IntPtr> lanV4Ptrs)
    {
        Add(engine, TransportV4, sublayerKey, Permit, 15, "Transport Loopback", Match(FlagsCondition, MatchFlagsAllSet, TypeUint32, new IntPtr(1)));
        Add(engine, TransportV4, sublayerKey, Permit, 15, "Transport TUN", Match(LocalInterface, MatchEqual, TypeUint64, luid));
        Add(engine, TransportV4, sublayerKey, Permit, 15, "Transport DHCP",
            Match(Protocol, MatchEqual, TypeUint8, new IntPtr(17)),
            Match(LocalPort, MatchEqual, TypeUint16, new IntPtr(68)),
            Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(67)));

        foreach (IntPtr addrPtr in upstreamV4Ptrs)
            Add(engine, TransportV4, sublayerKey, Permit, 15, "Transport pinned node",
                Match(RemoteAddress, MatchEqual, TypeV4AddrMask, addrPtr));

        if (options.AllowLan)
        {
            if (options.BlockLanDns53)
            {
                Add(engine, TransportV4, sublayerKey, Block, 12, "Transport block DNS UDP/53",
                    Match(Protocol, MatchEqual, TypeUint8, new IntPtr(17)),
                    Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(53)));
                Add(engine, TransportV4, sublayerKey, Block, 12, "Transport block DNS TCP/53",
                    Match(Protocol, MatchEqual, TypeUint8, new IntPtr(6)),
                    Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(53)));
            }
            foreach (IntPtr cidr in lanV4Ptrs)
                Add(engine, TransportV4, sublayerKey, Permit, 10, "Transport LAN private",
                    Match(RemoteAddress, MatchEqual, TypeV4AddrMask, cidr));
        }

        Add(engine, TransportV4, sublayerKey, Block, 0, "Transport block other");
    }

    private static void InstallIpPacketV4(IntPtr engine, Guid sublayerKey, IntPtr luid, KillSwitchOptions options,
        List<IntPtr> upstreamV4Ptrs, IntPtr v4BroadcastPtr, List<IntPtr> dhcpV4Ptrs, List<IntPtr> lanV4Ptrs)
    {
        Add(engine, IpPacketV4, sublayerKey, Permit, 15, "IP Loopback", Match(FlagsCondition, MatchFlagsAllSet, TypeUint32, new IntPtr(1)));
        Add(engine, IpPacketV4, sublayerKey, Permit, 15, "IP TUN", Match(LocalInterface, MatchEqual, TypeUint64, luid));
        Add(engine, IpPacketV4, sublayerKey, Permit, 15, "IP DHCP broadcast",
            Match(RemoteAddress, MatchEqual, TypeV4AddrMask, v4BroadcastPtr));
        foreach (IntPtr gwPtr in dhcpV4Ptrs)
            Add(engine, IpPacketV4, sublayerKey, Permit, 15, "IP DHCP server",
                Match(RemoteAddress, MatchEqual, TypeV4AddrMask, gwPtr));
        foreach (IntPtr addrPtr in upstreamV4Ptrs)
            Add(engine, IpPacketV4, sublayerKey, Permit, 15, "IP pinned node",
                Match(RemoteAddress, MatchEqual, TypeV4AddrMask, addrPtr));

        if (options.AllowLan)
        {
            foreach (IntPtr cidr in lanV4Ptrs)
                Add(engine, IpPacketV4, sublayerKey, Permit, 10, "IP LAN private",
                    Match(RemoteAddress, MatchEqual, TypeV4AddrMask, cidr));
        }

        Add(engine, IpPacketV4, sublayerKey, Block, 0, "IP block other");
    }

    private static void InstallTransportV6(IntPtr engine, Guid sublayerKey, IntPtr luid, KillSwitchOptions options,
        List<IntPtr> upstreamV6Ptrs, IntPtr v6LinkLocal, IntPtr v6Ula)
    {
        Add(engine, TransportV6, sublayerKey, Permit, 15, "Transport6 Loopback", Match(FlagsCondition, MatchFlagsAllSet, TypeUint32, new IntPtr(1)));
        Add(engine, TransportV6, sublayerKey, Permit, 15, "Transport6 TUN", Match(LocalInterface, MatchEqual, TypeUint64, luid));

        if (!options.BlockPhysicalIpv6)
        {
            Add(engine, TransportV6, sublayerKey, Permit, 15, "Transport6 DHCPv6",
                Match(Protocol, MatchEqual, TypeUint8, new IntPtr(17)),
                Match(LocalPort, MatchEqual, TypeUint16, new IntPtr(546)),
                Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(547)));
            foreach (IntPtr addrPtr in upstreamV6Ptrs)
                Add(engine, TransportV6, sublayerKey, Permit, 15, "Transport6 pinned node",
                    Match(RemoteAddress, MatchEqual, TypeV6AddrMask, addrPtr));

            if (options.AllowLan)
            {
                if (options.BlockLanDns53)
                {
                    Add(engine, TransportV6, sublayerKey, Block, 12, "Transport6 block DNS UDP/53",
                        Match(Protocol, MatchEqual, TypeUint8, new IntPtr(17)),
                        Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(53)));
                    Add(engine, TransportV6, sublayerKey, Block, 12, "Transport6 block DNS TCP/53",
                        Match(Protocol, MatchEqual, TypeUint8, new IntPtr(6)),
                        Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(53)));
                }
                Add(engine, TransportV6, sublayerKey, Permit, 10, "Transport6 LAN link-local",
                    Match(RemoteAddress, MatchEqual, TypeV6AddrMask, v6LinkLocal));
                Add(engine, TransportV6, sublayerKey, Permit, 10, "Transport6 LAN ULA",
                    Match(RemoteAddress, MatchEqual, TypeV6AddrMask, v6Ula));
            }
        }

        Add(engine, TransportV6, sublayerKey, Block, 0, "Transport6 block other");
    }

    private static void InstallIpPacketV6(IntPtr engine, Guid sublayerKey, IntPtr luid, KillSwitchOptions options,
        List<IntPtr> upstreamV6Ptrs, IntPtr v6LinkLocal, IntPtr v6Ula,
        IntPtr v6DhcpMcast, IntPtr v6RsMcast, IntPtr v6SolicitedNdp)
    {
        Add(engine, IpPacketV6, sublayerKey, Permit, 15, "IP6 Loopback", Match(FlagsCondition, MatchFlagsAllSet, TypeUint32, new IntPtr(1)));
        Add(engine, IpPacketV6, sublayerKey, Permit, 15, "IP6 TUN", Match(LocalInterface, MatchEqual, TypeUint64, luid));

        if (!options.BlockPhysicalIpv6)
        {
            // Required for IPv6 upstream gateways/DHCPv6/NDP only when user disables BlockPhysicalIpv6.
            Add(engine, IpPacketV6, sublayerKey, Permit, 15, "IP6 DHCPv6 multicast",
                Match(RemoteAddress, MatchEqual, TypeV6AddrMask, v6DhcpMcast));
            Add(engine, IpPacketV6, sublayerKey, Permit, 15, "IP6 RS multicast",
                Match(RemoteAddress, MatchEqual, TypeV6AddrMask, v6RsMcast));
            Add(engine, IpPacketV6, sublayerKey, Permit, 15, "IP6 NDP solicited-node",
                Match(RemoteAddress, MatchEqual, TypeV6AddrMask, v6SolicitedNdp));
            Add(engine, IpPacketV6, sublayerKey, Permit, 15, "IP6 link-local gateway",
                Match(RemoteAddress, MatchEqual, TypeV6AddrMask, v6LinkLocal));
            foreach (IntPtr addrPtr in upstreamV6Ptrs)
                Add(engine, IpPacketV6, sublayerKey, Permit, 15, "IP6 pinned node",
                    Match(RemoteAddress, MatchEqual, TypeV6AddrMask, addrPtr));
            if (options.AllowLan)
                Add(engine, IpPacketV6, sublayerKey, Permit, 10, "IP6 LAN ULA",
                    Match(RemoteAddress, MatchEqual, TypeV6AddrMask, v6Ula));
        }

        Add(engine, IpPacketV6, sublayerKey, Block, 0, "IP6 block other");
    }

    private static bool SublayerExists(IntPtr engine, Guid key)
    {
        IntPtr sublayer;
        uint result = FwpmSubLayerGetByKey0(engine, ref key, out sublayer);
        if (result == NotFoundError) return false;
        Check(result, "Read switch sublayer");
        FwpmFreeMemory0(ref sublayer);
        return true;
    }

    private static byte[] PrefixBytes(byte b0, byte b1)
    {
        byte[] bytes = new byte[16];
        bytes[0] = b0;
        bytes[1] = b1;
        return bytes;
    }

    private static void ParseIpList(string[] inputs, List<CidrV4> v4Out, List<CidrV6> v6Out)
    {
        if (inputs == null) return;
        foreach (string raw in inputs)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string trimmed = raw.Trim();
            string ipPart = trimmed;
            int prefix = -1;
            int slash = trimmed.IndexOf('/');
            if (slash >= 0)
            {
                ipPart = trimmed.Substring(0, slash).Trim();
                if (!int.TryParse(trimmed.Substring(slash + 1).Trim(), out prefix))
                    throw new FormatException("Invalid CIDR prefix in: " + raw);
            }
            IPAddress ip;
            if (!IPAddress.TryParse(ipPart, out ip))
                throw new FormatException("Invalid IP address in: " + raw);

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                int p = prefix < 0 ? 32 : prefix;
                if (p < 0 || p > 32) throw new FormatException("Invalid IPv4 prefix in: " + raw);
                byte[] b = ip.GetAddressBytes();
                uint addr = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                uint mask = p == 0 ? 0u : (0xFFFFFFFFu << (32 - p));
                v4Out.Add(new CidrV4(addr & mask, mask));
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                int p = prefix < 0 ? 128 : prefix;
                if (p < 0 || p > 128) throw new FormatException("Invalid IPv6 prefix in: " + raw);
                byte[] bytes = ip.GetAddressBytes();
                MaskV6InPlace(bytes, p);
                v6Out.Add(new CidrV6(bytes, (byte)p));
            }
        }
    }

    private static void MaskV6InPlace(byte[] bytes, int prefix)
    {
        int fullBytes = prefix / 8;
        int remBits = prefix % 8;
        for (int i = fullBytes + (remBits > 0 ? 1 : 0); i < 16; i++) bytes[i] = 0;
        if (remBits > 0 && fullBytes < 16)
        {
            byte m = (byte)(0xFF << (8 - remBits));
            bytes[fullBytes] &= m;
        }
    }

    private static List<IntPtr> AllocV4List(IEnumerable<CidrV4> items, List<IntPtr> tracker)
    {
        var list = new List<IntPtr>();
        foreach (CidrV4 item in items) list.Add(AllocV4(item, tracker));
        return list;
    }

    private static IntPtr AllocV4(CidrV4 cidr, List<IntPtr> tracker)
    {
        var st = new V4AddrAndMask { Addr = cidr.Addr, Mask = cidr.Mask };
        IntPtr ptr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(V4AddrAndMask)));
        Marshal.StructureToPtr(st, ptr, false);
        tracker.Add(ptr);
        return ptr;
    }

    private static List<IntPtr> AllocV6List(IEnumerable<CidrV6> items, List<IntPtr> tracker)
    {
        var list = new List<IntPtr>();
        foreach (CidrV6 item in items) list.Add(AllocV6(item, tracker));
        return list;
    }

    private static IntPtr AllocV6(CidrV6 cidr, List<IntPtr> tracker)
    {
        byte[] addr = new byte[16];
        Array.Copy(cidr.Addr, addr, Math.Min(16, cidr.Addr.Length));
        var st = new V6AddrAndMask { Addr = addr, PrefixLength = cidr.PrefixLength };
        IntPtr ptr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(V6AddrAndMask)));
        Marshal.StructureToPtr(st, ptr, false);
        tracker.Add(ptr);
        return ptr;
    }

    private static Condition Match(Guid key, uint match, uint type, IntPtr data)
    {
        return new Condition { Key = key, Match = match, Value = new Value { Type = type, Data = data } };
    }

    private static void Add(IntPtr engine, Guid layer, Guid sublayerKey, uint action, byte weight, string name, params Condition[] conditions)
    {
        AddFilter(engine, layer, sublayerKey, action, weight, "Clash switch - " + name, Guid.NewGuid(), 0, conditions);
    }

    private static void AddFilter(IntPtr engine, Guid layer, Guid sublayerKey, uint action, byte weight,
        string name, Guid key, uint flags, params Condition[] conditions)
    {
        int size = Marshal.SizeOf(typeof(Condition));
        IntPtr memory = conditions.Length == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(size * conditions.Length);
        try
        {
            for (int i = 0; i < conditions.Length; i++)
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(memory, i * size), false);
            var filter = new Filter {
                Key = key,
                Flags = flags,
                Layer = layer,
                Sublayer = sublayerKey,
                Display = new Display { Name = name },
                Weight = new Value { Type = TypeUint8, Data = new IntPtr(weight) },
                ConditionCount = (uint)conditions.Length,
                Conditions = memory,
                Action = new Action { Type = action }
            };
            Check(FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, IntPtr.Zero), "Add " + name);
        }
        finally { if (memory != IntPtr.Zero) Marshal.FreeHGlobal(memory); }
    }

    private static void Check(uint result, string operation)
    {
        if (result != 0) throw new InvalidOperationException(operation + " failed (0x" + result.ToString("X8") + ")");
    }

    public void Dispose()
    {
        if (engine == IntPtr.Zero) return;
        IntPtr handle = engine;
        engine = IntPtr.Zero;
        ActiveSublayerKey = Guid.Empty;
        ActiveSlot = -1;
        Check(FwpmEngineClose0(handle), "Close dynamic WFP session");
    }
}
