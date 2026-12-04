using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

public sealed partial class ClashKillSwitch
{
    private static readonly Guid ApplicationSublayer = new Guid("cb19999a-d0fb-4f5f-be64-481db47f5800");
    private const uint Persistent = 1;
    private const uint FilterNotFound = 0x80320003;
    private const int MaxApplicationPaths = 16;

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);

    public static string[] ValidateApplicationPolicy(string[] executablePaths, int proxyPort)
    {
        if (executablePaths == null || executablePaths.Length < 1 || executablePaths.Length > MaxApplicationPaths)
            throw new ArgumentException("Select 1 to 16 executable paths.");
        if (proxyPort < 1024 || proxyPort > 65535)
            throw new ArgumentOutOfRangeException("proxyPort");

        var paths = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string path in executablePaths)
        {
            if (String.IsNullOrWhiteSpace(path) || path.Length < 4 || path[1] != ':' || path[2] != '\\' ||
                !Char.IsLetter(path[0]) || path.IndexOf(':', 2) >= 0)
                throw new ArgumentException("Use an absolute drive-letter executable path.");
            string fullPath = Path.GetFullPath(path);
            if (!String.Equals(Path.GetExtension(fullPath), ".exe", StringComparison.OrdinalIgnoreCase) ||
                !File.Exists(fullPath) || new DriveInfo(Path.GetPathRoot(fullPath)).DriveType != DriveType.Fixed)
                throw new ArgumentException("Executable must exist on a fixed local drive: " + fullPath);
            if (!seen.Add(fullPath))
                throw new ArgumentException("Duplicate executable path: " + fullPath);
            paths.Add(fullPath);
        }
        return paths.ToArray();
    }

    // Stable keys let emergency cleanup operate without the original policy file or application binaries.
    private static Guid ApplicationFilterKey(int slot, int rule)
    {
        byte[] bytes = ApplicationSublayer.ToByteArray();
        bytes[14] = (byte)(slot + 1);
        bytes[15] = (byte)rule;
        return new Guid(bytes);
    }

    public static void ReplaceExperimentalApplicationPolicy(string[] executablePaths, int proxyPort, bool rollback)
    {
        UpdateApplicationPolicy(ValidateApplicationPolicy(executablePaths, proxyPort), proxyPort, rollback);
    }

    public static void RemoveExperimentalApplicationPolicy()
    {
        UpdateApplicationPolicy(new string[0], 0, false);
    }

    private static void UpdateApplicationPolicy(string[] paths, int proxyPort, bool rollback)
    {
        IntPtr handle;
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out handle), "Open application policy session");
        var nativeBlocks = new List<IntPtr>();
        try
        {
            Check(FwpmTransactionBegin0(handle, 0), "Begin application policy transaction");
            if (paths.Length != 0 && (SublayerExists(handle, SublayerKeyA) || SublayerExists(handle, SublayerKeyB)))
                throw new InvalidOperationException("Disable global protection in the isolated guest first.");

            Guid key = ApplicationSublayer;
            if (SublayerExists(handle, key))
            {
                for (int slot = 0; slot < MaxApplicationPaths; slot++)
                {
                    for (int rule = 0; rule < 3; rule++)
                    {
                        Guid filter = ApplicationFilterKey(slot, rule);
                        uint result = FwpmFilterDeleteByKey0(handle, ref filter);
                        if (result != FilterNotFound) Check(result, "Delete application filter");
                    }
                }
                Check(FwpmSubLayerDeleteByKey0(handle, ref key), "Delete application sublayer");
            }

            if (paths.Length != 0)
            {
                var sublayer = new Sublayer {
                    Key = key,
                    Flags = Persistent,
                    Display = new Display { Name = "Mihomo experimental application policy" },
                    Weight = SwitchSublayerWeight
                };
                Check(FwpmSubLayerAdd0(handle, ref sublayer, IntPtr.Zero), "Add application sublayer");
                IntPtr loopback = AllocV4(new CidrV4(0x7F000001u, 0xFFFFFFFFu), nativeBlocks);
                for (int slot = 0; slot < paths.Length; slot++)
                {
                    IntPtr appId;
                    Check(FwpmGetAppIdFromFileName0(paths[slot], out appId), "Resolve application identity");
                    try
                    {
                        Condition app = Match(AppId, MatchEqual, TypeByteBlob, appId);
                        AddFilter(handle, ConnectV4, key, Permit, 15, "Application proxy endpoint",
                            ApplicationFilterKey(slot, 0), Persistent, app,
                            Match(FlagsCondition, MatchFlagsAllSet, TypeUint32, new IntPtr(1)),
                            Match(RemoteAddress, MatchEqual, TypeV4AddrMask, loopback),
                            Match(Protocol, MatchEqual, TypeUint8, new IntPtr(6)),
                            Match(RemotePort, MatchEqual, TypeUint16, new IntPtr(proxyPort)));
                        AddFilter(handle, ConnectV4, key, Block, 1, "Application IPv4 block",
                            ApplicationFilterKey(slot, 1), Persistent | ClearActionRightFlag, app);
                        AddFilter(handle, ConnectV6, key, Block, 1, "Application IPv6 block",
                            ApplicationFilterKey(slot, 2), Persistent | ClearActionRightFlag, app);
                    }
                    finally { FwpmFreeMemory0(ref appId); }
                }
            }

            if (rollback) Check(FwpmTransactionAbort0(handle), "Roll back application policy");
            else Check(FwpmTransactionCommit0(handle), "Commit application policy");
        }
        finally
        {
            // Closing the session aborts an outstanding transaction on the failure path.
            FwpmEngineClose0(handle);
            foreach (IntPtr block in nativeBlocks) Marshal.FreeHGlobal(block);
        }
    }
}
