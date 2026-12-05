// Application Protection policy model, strict JSON parsing, validation, and migration.
// C# 5 only: this file is compiled by the .NET Framework 4.x csc.exe that ships with Windows.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace MihomoAppGuard
{
    public enum IdentityRole { Application, Helper }

    public sealed class SelectedIdentity
    {
        public string Path;
        public string PackageFamily;
        public IdentityRole Role;
        // Required for helpers: a helper image is shared by every caller that delegates to it.
        public bool SharedScopeAcknowledged;
    }

    public sealed class HopEndpoint
    {
        public string Address;
        public int Port;
        public string Protocol; // "tcp" or "udp"

        public IPAddress ParsedAddress { get { return IPAddress.Parse(Address); } }
        public override string ToString() { return Protocol + "/" + Port.ToString(CultureInfo.InvariantCulture); }
    }

    public sealed class ProtectedProxySettings
    {
        public string Executable;
        public string Config;
        public int Port;
        public List<HopEndpoint> FirstHops = new List<HopEndpoint>();
    }

    public sealed class VerificationSettings
    {
        public string ObserverUrl;              // optional, https only
        public List<string> ExpectedExitIps = new List<string>(); // optional
        public int IntervalSeconds = 300;
    }

    public sealed class AppPolicy
    {
        public const int CurrentSchema = 1;
        public const int MaxApplications = 32;
        public const int MaxFirstHops = 4;
        public const int MaxExitIps = 8;

        public int SchemaVersion = CurrentSchema;
        public bool Enabled;
        public bool ServiceHosting = true;
        public bool ProtectSystemDns;
        public List<SelectedIdentity> Applications = new List<SelectedIdentity>();
        public ProtectedProxySettings ProtectedProxy;
        public VerificationSettings Verification = new VerificationSettings();

        /// <summary>The state of a machine with no policy file: application mode off, global mode untouched.</summary>
        public static AppPolicy CreateDisabledDefault()
        {
            return new AppPolicy { Enabled = false, ServiceHosting = true };
        }

        /// <summary>Opt-in defaults. Service hosting is on unless the user turns it off explicitly.</summary>
        public static AppPolicy CreateOptIn(IEnumerable<SelectedIdentity> apps, ProtectedProxySettings proxy)
        {
            var p = new AppPolicy { Enabled = true, ServiceHosting = true, ProtectedProxy = proxy };
            if (apps != null) p.Applications.AddRange(apps);
            return p;
        }

        public AppPolicy Clone()
        {
            return PolicyJson.Parse(PolicyJson.Serialize(this)).Policy;
        }

        public string Fingerprint()
        {
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(PolicyJson.Serialize(this)));
                return BitConverter.ToString(hash, 0, 8).Replace("-", "").ToLowerInvariant();
            }
        }
    }

    public sealed class PolicyParseResult
    {
        public AppPolicy Policy;
        public bool Migrated;
        public string MigrationNote;
    }

    public sealed class PolicyException : Exception
    {
        public PolicyException(string message) : base(message) { }
    }

    /// <summary>Strict reader and writer. Unknown keys and wrong types are rejected rather than ignored.</summary>
    public static class PolicyJson
    {
        public const int MaxDocumentBytes = 64 * 1024;

        private static JavaScriptSerializer NewSerializer()
        {
            return new JavaScriptSerializer { MaxJsonLength = MaxDocumentBytes, RecursionLimit = 16 };
        }

        public static object ParseValue(string json)
        {
            if (json == null) throw new PolicyException("Policy document is empty.");
            if (Encoding.UTF8.GetByteCount(json) > MaxDocumentBytes) throw new PolicyException("Policy document is too large.");
            try { return NewSerializer().DeserializeObject(json); }
            catch (ArgumentException ex) { throw new PolicyException("Malformed JSON: " + ex.Message); }
            catch (InvalidOperationException ex) { throw new PolicyException("Malformed JSON: " + ex.Message); }
        }

        public static PolicyParseResult Parse(string json)
        {
            var root = ParseValue(json) as Dictionary<string, object>;
            if (root == null) throw new PolicyException("Policy must be a JSON object.");
            return FromObject(root);
        }

        public static PolicyParseResult FromObject(Dictionary<string, object> root)
        {
            object version;
            if (!root.TryGetValue("SchemaVersion", out version))
            {
                // Schema 0 is the experimental prototype's argument form: { "Paths": [...], "ProxyPort": n }.
                if (root.ContainsKey("Paths") || root.ContainsKey("ProxyPort")) return MigrateSchema0(root);
                throw new PolicyException("SchemaVersion is required.");
            }
            int schema = ReadInt(version, "SchemaVersion");
            if (schema != AppPolicy.CurrentSchema)
                throw new PolicyException("Unsupported policy SchemaVersion " + schema.ToString(CultureInfo.InvariantCulture) + ".");

            AllowKeys(root, "policy", "SchemaVersion", "Enabled", "ServiceHosting", "ProtectSystemDns", "Applications", "ProtectedProxy", "Verification");
            var p = new AppPolicy();
            p.Enabled = ReadBool(Require(root, "Enabled"), "Enabled");
            object hosting;
            p.ServiceHosting = root.TryGetValue("ServiceHosting", out hosting) ? ReadBool(hosting, "ServiceHosting") : true;
            object dns;
            p.ProtectSystemDns = root.TryGetValue("ProtectSystemDns", out dns) && ReadBool(dns, "ProtectSystemDns");

            object apps;
            if (root.TryGetValue("Applications", out apps) && apps != null)
            {
                foreach (object item in ReadArray(apps, "Applications"))
                {
                    var o = ReadObject(item, "Applications[]");
                    AllowKeys(o, "Applications[]", "Path", "PackageFamily", "Role", "SharedScopeAcknowledged");
                    var id = new SelectedIdentity();
                    object path, packageFamily;
                    bool hasPath = o.TryGetValue("Path", out path);
                    bool hasPackage = o.TryGetValue("PackageFamily", out packageFamily);
                    if (hasPath == hasPackage)
                        throw new PolicyException("Select exactly one Path or PackageFamily for each application.");
                    if (hasPath) id.Path = ReadString(path, "Path");
                    else id.PackageFamily = NormalizeSupportedPackageFamily(ReadString(packageFamily, "PackageFamily"));
                    object role;
                    string roleText = o.TryGetValue("Role", out role) ? ReadString(role, "Role") : "Application";
                    if (roleText == "Application") id.Role = IdentityRole.Application;
                    else if (roleText == "Helper") id.Role = IdentityRole.Helper;
                    else throw new PolicyException("Role must be Application or Helper.");
                    object ack;
                    id.SharedScopeAcknowledged = o.TryGetValue("SharedScopeAcknowledged", out ack) && ReadBool(ack, "SharedScopeAcknowledged");
                    p.Applications.Add(id);
                }
            }

            object proxy;
            if (root.TryGetValue("ProtectedProxy", out proxy) && proxy != null)
            {
                var o = ReadObject(proxy, "ProtectedProxy");
                AllowKeys(o, "ProtectedProxy", "Executable", "Config", "Port", "FirstHops");
                var pp = new ProtectedProxySettings();
                pp.Executable = ReadString(Require(o, "Executable"), "Executable");
                pp.Config = ReadString(Require(o, "Config"), "Config");
                pp.Port = ReadInt(Require(o, "Port"), "Port");
                foreach (object hop in ReadArray(Require(o, "FirstHops"), "FirstHops"))
                {
                    var h = ReadObject(hop, "FirstHops[]");
                    AllowKeys(h, "FirstHops[]", "Address", "Port", "Protocol");
                    pp.FirstHops.Add(new HopEndpoint {
                        Address = ReadString(Require(h, "Address"), "Address"),
                        Port = ReadInt(Require(h, "Port"), "Port"),
                        Protocol = ReadString(Require(h, "Protocol"), "Protocol")
                    });
                }
                p.ProtectedProxy = pp;
            }

            object verify;
            if (root.TryGetValue("Verification", out verify) && verify != null)
            {
                var o = ReadObject(verify, "Verification");
                AllowKeys(o, "Verification", "ObserverUrl", "ExpectedExitIps", "IntervalSeconds");
                object url;
                if (o.TryGetValue("ObserverUrl", out url) && url != null) p.Verification.ObserverUrl = ReadString(url, "ObserverUrl");
                object ips;
                if (o.TryGetValue("ExpectedExitIps", out ips) && ips != null)
                    foreach (object ip in ReadArray(ips, "ExpectedExitIps")) p.Verification.ExpectedExitIps.Add(ReadString(ip, "ExpectedExitIps[]"));
                object interval;
                if (o.TryGetValue("IntervalSeconds", out interval)) p.Verification.IntervalSeconds = ReadInt(interval, "IntervalSeconds");
            }
            return new PolicyParseResult { Policy = p };
        }

        internal static string NormalizeSupportedPackageFamily(string name)
        {
            foreach (string supported in new[] { "OpenAI.Codex_2p2nqsd0c76g0", "Claude_pzs8sxrjxfjjc" })
                if (String.Equals(name, supported, StringComparison.OrdinalIgnoreCase)) return supported;
            throw new PolicyException("PackageFamily must be a supported, exact signed desktop package family.");
        }

        private static PolicyParseResult MigrateSchema0(Dictionary<string, object> root)
        {
            AllowKeys(root, "schema 0 policy", "Paths", "ProxyPort");
            var p = AppPolicy.CreateDisabledDefault();
            object paths;
            if (root.TryGetValue("Paths", out paths) && paths != null)
                foreach (object item in ReadArray(paths, "Paths"))
                    p.Applications.Add(new SelectedIdentity { Path = ReadString(item, "Paths[]"), Role = IdentityRole.Application });
            // The prototype had no pinned proxy process, so its port cannot be trusted as a protected path.
            // Keep the application list for convenience, but require a fresh opt-in.
            return new PolicyParseResult {
                Policy = p,
                Migrated = true,
                MigrationNote = "Migrated experimental schema 0. Application protection is disabled until a protected proxy is configured and the user opts in again."
            };
        }

        public static string Serialize(AppPolicy p)
        {
            var root = new Dictionary<string, object>();
            root["SchemaVersion"] = AppPolicy.CurrentSchema;
            root["Enabled"] = p.Enabled;
            root["ServiceHosting"] = p.ServiceHosting;
            if (p.ProtectSystemDns) root["ProtectSystemDns"] = true;
            var apps = new List<object>();
            foreach (SelectedIdentity id in p.Applications)
            {
                var o = new Dictionary<string, object>();
                if (id.PackageFamily != null) o["PackageFamily"] = NormalizeSupportedPackageFamily(id.PackageFamily);
                else o["Path"] = id.Path;
                o["Role"] = id.Role == IdentityRole.Helper ? "Helper" : "Application";
                if (id.SharedScopeAcknowledged) o["SharedScopeAcknowledged"] = true;
                apps.Add(o);
            }
            root["Applications"] = apps;
            if (p.ProtectedProxy != null)
            {
                var pp = new Dictionary<string, object>();
                pp["Executable"] = p.ProtectedProxy.Executable;
                pp["Config"] = p.ProtectedProxy.Config;
                pp["Port"] = p.ProtectedProxy.Port;
                var hops = new List<object>();
                foreach (HopEndpoint h in p.ProtectedProxy.FirstHops)
                {
                    var ho = new Dictionary<string, object>();
                    ho["Address"] = h.Address;
                    ho["Port"] = h.Port;
                    ho["Protocol"] = h.Protocol;
                    hops.Add(ho);
                }
                pp["FirstHops"] = hops;
                root["ProtectedProxy"] = pp;
            }
            var v = new Dictionary<string, object>();
            if (p.Verification.ObserverUrl != null) v["ObserverUrl"] = p.Verification.ObserverUrl;
            v["ExpectedExitIps"] = new List<object>(p.Verification.ExpectedExitIps.ToArray());
            v["IntervalSeconds"] = p.Verification.IntervalSeconds;
            root["Verification"] = v;
            return NewSerializer().Serialize(root);
        }

        // ---- strict typed readers -------------------------------------------------------------

        public static object Require(Dictionary<string, object> o, string key)
        {
            object value;
            if (!o.TryGetValue(key, out value) || value == null) throw new PolicyException(key + " is required.");
            return value;
        }

        public static void AllowKeys(Dictionary<string, object> o, string context, params string[] allowed)
        {
            foreach (string key in o.Keys)
                if (Array.IndexOf(allowed, key) < 0) throw new PolicyException("Unknown key '" + key + "' in " + context + ".");
        }

        public static bool ReadBool(object v, string name)
        {
            if (!(v is bool)) throw new PolicyException(name + " must be true or false.");
            return (bool)v;
        }

        public static int ReadInt(object v, string name)
        {
            if (v is int) return (int)v;
            if (v is long && (long)v >= int.MinValue && (long)v <= int.MaxValue) return (int)(long)v;
            if (v is decimal)
            {
                decimal d = (decimal)v;
                if (d == Math.Truncate(d) && d >= int.MinValue && d <= int.MaxValue) return (int)d;
            }
            throw new PolicyException(name + " must be an integer.");
        }

        public static string ReadString(object v, string name)
        {
            var s = v as string;
            if (s == null) throw new PolicyException(name + " must be a string.");
            if (s.Length > 1024) throw new PolicyException(name + " is too long.");
            return s;
        }

        public static object[] ReadArray(object v, string name)
        {
            var a = v as object[];
            if (a == null)
            {
                var list = v as System.Collections.ArrayList;
                if (list != null) return list.ToArray();
                throw new PolicyException(name + " must be an array.");
            }
            if (a.Length > 64) throw new PolicyException(name + " has too many entries.");
            return a;
        }

        public static Dictionary<string, object> ReadObject(object v, string name)
        {
            var o = v as Dictionary<string, object>;
            if (o == null) throw new PolicyException(name + " must be an object.");
            return o;
        }
    }

    /// <summary>Environment facts the validator needs. Production uses the real file system; tests substitute fixtures.</summary>
    public interface IPathFacts
    {
        bool FileExists(string path);
        bool IsFixedDrive(string path);
        string SystemRoot { get; }
    }

    public sealed class RealPathFacts : IPathFacts
    {
        public bool FileExists(string path) { return File.Exists(path); }
        public bool IsFixedDrive(string path)
        {
            try { return new DriveInfo(Path.GetPathRoot(path)).DriveType == DriveType.Fixed; }
            catch (ArgumentException) { return false; }
        }
        public string SystemRoot { get { return Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows"; } }
    }

    public static class PolicyValidator
    {
        // Images that host unrelated services or the desktop. Selecting them would cut system traffic
        // (including the Windows DNS Client) without protecting any particular application.
        private static readonly string[] DeniedImageNames = {
            "svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe",
            "dllhost.exe", "rundll32.exe", "conhost.exe", "explorer.exe", "taskhostw.exe", "sihost.exe",
            "powershell.exe", "pwsh.exe", "cmd.exe"
        };

        // Images known to carry network requests on behalf of several unrelated applications.
        private static readonly string[] SharedHelperImageNames = {
            "msedgewebview2.exe", "runtimebroker.exe", "backgroundtaskhost.exe", "bits.exe", "curl.exe"
        };

        public static bool IsSharedHelperName(string fileName)
        {
            return Array.IndexOf(SharedHelperImageNames, fileName.ToLowerInvariant()) >= 0;
        }

        /// <summary>
        /// Canonical Win32 form used for identity comparison: absolute drive-letter path, no device or
        /// stream syntax, no relative segments, no 8.3 aliases. Throws PolicyException when rejected.
        /// </summary>
        public static string NormalizeExecutablePath(string path, string label)
        {
            if (string.IsNullOrWhiteSpace(path)) throw new PolicyException(label + ": path is empty.");
            if (path.Length > 259) throw new PolicyException(label + ": path is longer than MAX_PATH.");
            if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
                throw new PolicyException(label + ": UNC and device paths are not supported.");
            if (path.Length < 4 || !char.IsLetter(path[0]) || path[1] != ':' || path[2] != '\\')
                throw new PolicyException(label + ": use an absolute drive-letter path.");
            if (path.IndexOf(':', 2) >= 0) throw new PolicyException(label + ": alternate data streams are not allowed.");
            if (path.IndexOf('/') >= 0) throw new PolicyException(label + ": use backslashes.");
            foreach (string segment in path.Substring(3).Split('\\'))
            {
                if (segment.Length == 0 || segment == "." || segment == "..")
                    throw new PolicyException(label + ": relative or empty path segments are not allowed.");
                if (segment.EndsWith(".", StringComparison.Ordinal) || segment.EndsWith(" ", StringComparison.Ordinal))
                    throw new PolicyException(label + ": trailing dots or spaces are not allowed.");
                int tilde = segment.IndexOf('~');
                if (tilde >= 0 && tilde + 1 < segment.Length && char.IsDigit(segment[tilde + 1]))
                    throw new PolicyException(label + ": 8.3 short names are not allowed; use the long path.");
                if (segment.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                    throw new PolicyException(label + ": path contains invalid characters.");
            }
            string full = Path.GetFullPath(path);
            if (!string.Equals(full, path, StringComparison.OrdinalIgnoreCase))
                throw new PolicyException(label + ": path is not in canonical form.");
            if (!full.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                throw new PolicyException(label + ": only .exe images can be selected.");
            return char.ToUpperInvariant(full[0]) + full.Substring(1);
        }

        public static List<string> Validate(AppPolicy p, IPathFacts facts)
        {
            if (p == null) throw new PolicyException("Policy is missing.");
            if (p.SchemaVersion != AppPolicy.CurrentSchema) throw new PolicyException("Unsupported schema.");
            var warnings = new List<string>();
            if (!p.Enabled) return warnings;
            if (p.ProtectSystemDns && !p.ServiceHosting)
                throw new PolicyException("System DNS protection requires service hosting.");

            if (p.Applications.Count < 1 || p.Applications.Count > AppPolicy.MaxApplications)
                throw new PolicyException("Select 1 to " + AppPolicy.MaxApplications.ToString(CultureInfo.InvariantCulture) + " applications.");
            if (p.ProtectedProxy == null)
                throw new PolicyException("Application protection requires a dedicated protected proxy.");

            string winDir = facts.SystemRoot.TrimEnd('\\') + "\\";
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < p.Applications.Count; i++)
            {
                SelectedIdentity id = p.Applications[i];
                string label = "Application " + (i + 1).ToString(CultureInfo.InvariantCulture);
                if (id.PackageFamily != null)
                {
                    if (id.Path != null || id.Role != IdentityRole.Application || id.SharedScopeAcknowledged)
                        throw new PolicyException(label + ": package families must be selected as applications without a path or helper scope.");
                    id.PackageFamily = PolicyJson.NormalizeSupportedPackageFamily(id.PackageFamily);
                    if (!seen.Add(id.PackageFamily)) throw new PolicyException(label + ": duplicate package family " + id.PackageFamily + ".");
                    continue;
                }
                id.Path = NormalizeExecutablePath(id.Path, label);
                string name = Path.GetFileName(id.Path).ToLowerInvariant();
                if (Array.IndexOf(DeniedImageNames, name) >= 0)
                    throw new PolicyException(label + ": " + name + " hosts unrelated system work and cannot be selected.");
                if (id.Path.IndexOf(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) >= 0)
                    throw new PolicyException(label + ": select a supported MSIX application by package family instead of an executable path.");
                bool shared = IsSharedHelperName(name) || id.Path.StartsWith(winDir, StringComparison.OrdinalIgnoreCase);
                if (shared && id.Role != IdentityRole.Helper)
                    throw new PolicyException(label + ": " + name + " is shared by other programs. Add it as a helper and acknowledge the shared scope.");
                if (id.Role == IdentityRole.Helper && !id.SharedScopeAcknowledged)
                    throw new PolicyException(label + ": helpers restrict every program that delegates to them; acknowledge the shared scope.");
                if (!seen.Add(id.Path)) throw new PolicyException(label + ": duplicate executable " + id.Path + ".");
                if (!facts.FileExists(id.Path)) throw new PolicyException(label + ": executable not found: " + id.Path);
                if (!facts.IsFixedDrive(id.Path)) throw new PolicyException(label + ": executable must be on a fixed local drive.");
                if (id.Role == IdentityRole.Helper)
                    warnings.Add(name + " is a shared helper. Every program that delegates network requests to it is restricted, and requests it does not carry are not covered.");
            }

            ProtectedProxySettings pp = p.ProtectedProxy;
            if (p.ProtectSystemDns && pp.Port == 53)
                throw new PolicyException("Port 53 is reserved for the dedicated DNS listener.");
            pp.Executable = NormalizeExecutablePath(pp.Executable, "Protected proxy");
            if (seen.Contains(pp.Executable))
                throw new PolicyException("The protected proxy cannot also be a selected application.");
            if (!facts.FileExists(pp.Executable)) throw new PolicyException("Protected proxy executable not found.");
            if (string.IsNullOrWhiteSpace(pp.Config) || !Path.IsPathRooted(pp.Config) || pp.Config.StartsWith(@"\\", StringComparison.Ordinal))
                throw new PolicyException("Protected proxy config must be an absolute local path.");
            if (!facts.FileExists(pp.Config)) throw new PolicyException("Protected proxy config not found.");
            if (pp.Port < 1024 || pp.Port > 65535) throw new PolicyException("Protected proxy port must be 1024-65535.");
            if (pp.FirstHops.Count < 1 || pp.FirstHops.Count > AppPolicy.MaxFirstHops)
                throw new PolicyException("Configure 1 to 4 first-hop endpoints.");
            var hopSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (HopEndpoint h in pp.FirstHops)
            {
                IPAddress ip = ParseRoutableAddress(h.Address, "First hop");
                h.Address = ip.ToString();
                if (h.Port < 1 || h.Port > 65535) throw new PolicyException("First-hop port must be 1-65535.");
                if (h.Protocol != "tcp" && h.Protocol != "udp") throw new PolicyException("First-hop protocol must be tcp or udp.");
                if (!hopSeen.Add(h.Protocol + "|" + h.Address + "|" + h.Port.ToString(CultureInfo.InvariantCulture)))
                    throw new PolicyException("Duplicate first-hop endpoint.");
                if (h.Protocol == "udp")
                    warnings.Add("UDP first-hop peers cannot be observed from the socket table; the first-hop check reports NOT_OBSERVABLE for them.");
            }

            VerificationSettings v = p.Verification;
            if (v.IntervalSeconds < 60 || v.IntervalSeconds > 3600) throw new PolicyException("Verification interval must be 60-3600 seconds.");
            if (v.ExpectedExitIps.Count > AppPolicy.MaxExitIps) throw new PolicyException("At most 8 expected exit IPs.");
            for (int i = 0; i < v.ExpectedExitIps.Count; i++)
                v.ExpectedExitIps[i] = ParseRoutableAddress(v.ExpectedExitIps[i], "Expected exit IP").ToString();
            if (v.ObserverUrl != null) ValidateObserverUrl(v.ObserverUrl);
            if (v.ObserverUrl == null) warnings.Add("No egress observer is configured; final egress is unverified.");
            else if (v.ExpectedExitIps.Count == 0) warnings.Add("No expected exit IP is configured; the egress check reports MISSING_EXPECTATION.");
            return warnings;
        }

        public static IPAddress ParseRoutableAddress(string text, string label)
        {
            IPAddress ip;
            if (text == null || !IPAddress.TryParse(text, out ip) || text.IndexOf('%') >= 0)
                throw new PolicyException(label + " must be an IP literal without a scope.");
            if (ip.AddressFamily != AddressFamily.InterNetwork && ip.AddressFamily != AddressFamily.InterNetworkV6)
                throw new PolicyException(label + " must be IPv4 or IPv6.");
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
                ip.Equals(IPAddress.Broadcast) || ip.IsIPv6Multicast || ip.IsIPv6LinkLocal)
                throw new PolicyException(label + " must be a routable unicast address.");
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                if (b[0] >= 224 || b[0] == 0 || (b[0] == 169 && b[1] == 254))
                    throw new PolicyException(label + " must be a routable unicast address.");
            }
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.IsIPv4MappedToIPv6Compat())
                throw new PolicyException(label + ": use the plain IPv4 form instead of an IPv4-mapped IPv6 address.");
            return ip;
        }

        public static Uri ValidateObserverUrl(string url)
        {
            Uri uri;
            if (url.Length > 512 || !Uri.TryCreate(url, UriKind.Absolute, out uri))
                throw new PolicyException("Observer URL is invalid.");
            if (uri.Scheme != Uri.UriSchemeHttps) throw new PolicyException("Observer URL must use https.");
            if (!string.IsNullOrEmpty(uri.UserInfo)) throw new PolicyException("Observer URL must not contain credentials.");
            if (uri.HostNameType != UriHostNameType.Dns) throw new PolicyException("Observer URL must use a DNS host name so TLS can authenticate it.");
            if (uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase)) throw new PolicyException("Observer URL must not be local.");
            return uri;
        }
    }

    internal static class IPAddressCompat
    {
        // .NET Framework 4.5 has IsIPv4MappedToIPv6; wrap it so the call site reads clearly.
        public static bool IsIPv4MappedToIPv6Compat(this IPAddress ip) { return ip.IsIPv4MappedToIPv6; }
    }
}
