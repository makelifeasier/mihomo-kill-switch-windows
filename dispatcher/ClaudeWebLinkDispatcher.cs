using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyFileVersion("1.2.0.0")]
[assembly: AssemblyInformationalVersion("1.2.0")]

internal static class ClaudeWebLinkDispatcher
{
    private enum Browser { GuardedFirefox, Edge }

    private sealed class Destination
    {
        public Browser Browser;
        public string Url;
    }

    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            if (args.Length != 1)
                throw new ArgumentException("Expected one web address.");

            Destination destination = Resolve(args[0]);
            if (destination.Browser == Browser.GuardedFirefox && !IsReadyRuleState(ReadGuardStatus("--mode-interlock-status", 10000)))
            {
                MessageBox.Show("Claude link blocked. Open Mihomo Kill Switch and enable Claude filtering in active Rule protection.",
                    "Claude web link", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 2;
            }
            Launch(destination);
            return 0;
        }
        catch (Exception)
        {
            MessageBox.Show("Windows could not open this link through its configured browser.",
                "Web link", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    private static Destination Resolve(string input)
    {
        if (String.IsNullOrEmpty(input) || input.Length > 20000)
            throw new ArgumentException("Invalid web address.");

        foreach (char value in input)
        {
            if (Char.IsControl(value) || Char.IsWhiteSpace(value) || value == '"' || value == '\\')
                throw new ArgumentException("Invalid web address.");
        }

        Uri url;
        if (!Uri.TryCreate(input, UriKind.Absolute, out url) ||
            (url.Scheme != Uri.UriSchemeHttp && url.Scheme != Uri.UriSchemeHttps) ||
            String.IsNullOrEmpty(url.Host) || url.UserInfo.Length != 0)
            throw new ArgumentException("Invalid web address.");

        string host = url.IdnHost.TrimEnd('.');
        var domains = GuardedDomains();
        bool guarded = false;
        foreach (string domain in domains)
        {
            if (String.Equals(host, domain, StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase))
            {
                guarded = true;
                break;
            }
        }

        if (!guarded)
            return new Destination { Browser = Browser.Edge, Url = input };

        if (url.Scheme == Uri.UriSchemeHttp && !url.IsDefaultPort)
            throw new ArgumentException("Protected links require HTTPS.");

        string safeUrl = new UriBuilder(url)
        {
            Scheme = Uri.UriSchemeHttps,
            Host = host,
            Port = url.Scheme == Uri.UriSchemeHttp ? -1 : url.Port
        }.Uri.AbsoluteUri;
        return new Destination { Browser = Browser.GuardedFirefox, Url = safeUrl };
    }

    private static IEnumerable<string> GuardedDomains()
    {
        using (var stream = typeof(ClaudeWebLinkDispatcher).Assembly.GetManifestResourceStream("GuardedDomains"))
        using (var reader = new StreamReader(stream))
        {
            string line;
            while ((line = reader.ReadLine()) != null)
                if (line.Length != 0) yield return line;
        }
    }

    private static string ReadGuardStatus(string arguments, int timeoutMs)
    {
        string service = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "MihomoAppGuard.exe");
        if (!File.Exists(service))
            return null;

        var start = new ProcessStartInfo(service, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true
        };
        using (Process process = Process.Start(start))
        {
            if (process == null)
                return null;
            var status = process.StandardOutput.ReadToEndAsync();
            if (!process.WaitForExit(timeoutMs))
            {
                process.Kill();
                return null;
            }
            return process.ExitCode == 0 && status.Wait(1000) ? status.Result : null;
        }
    }

    private static bool IsReadyRuleState(string json)
    {
        if (String.IsNullOrWhiteSpace(json) || json.Length > 4096)
            return false;
        Dictionary<string, object> state;
        try { state = new JavaScriptSerializer().DeserializeObject(json) as Dictionary<string, object>; }
        catch (ArgumentException) { return false; }
        catch (InvalidOperationException) { return false; }
        object ok, mode, held, boundary, claude;
        return state != null &&
            state.TryGetValue("Ok", out ok) && Object.Equals(ok, true) &&
            state.TryGetValue("Mode", out mode) && Object.Equals(mode, "rule") &&
            state.TryGetValue("Held", out held) && Object.Equals(held, false) &&
            state.TryGetValue("RuleBoundary", out boundary) && Object.Equals(boundary, true) &&
            state.TryGetValue("Claude", out claude) && Object.Equals(claude, true);
    }

    private static bool IsReadyFirefoxState(string json, string firefox)
    {
        if (String.IsNullOrWhiteSpace(json) || json.Length > 65536)
            return false;
        Dictionary<string, object> reply;
        try { reply = new JavaScriptSerializer().DeserializeObject(json) as Dictionary<string, object>; }
        catch (ArgumentException) { return false; }
        catch (InvalidOperationException) { return false; }

        object raw;
        if (reply == null || !reply.TryGetValue("Ok", out raw) || !Object.Equals(raw, true) ||
            !reply.TryGetValue("Status", out raw))
            return false;
        var status = raw as Dictionary<string, object>;
        if (status == null || !status.TryGetValue("PolicyEnabled", out raw) || !Object.Equals(raw, true) ||
            !status.TryGetValue("RulesActive", out raw) || !Object.Equals(raw, true) ||
            !status.TryGetValue("ProxyListenerVerified", out raw) || !Object.Equals(raw, true) ||
            !status.TryGetValue("Proxy", out raw))
            return false;
        var proxy = raw as Dictionary<string, object>;
        if (proxy == null || !proxy.TryGetValue("Port", out raw) || !Object.Equals(raw, 17890) ||
            !status.TryGetValue("Identities", out raw))
            return false;
        var identities = raw as System.Collections.IEnumerable;
        if (identities == null)
            return false;

        foreach (var value in identities)
        {
            var identity = value as Dictionary<string, object>;
            if (identity != null &&
                identity.TryGetValue("Path", out raw) &&
                String.Equals(raw as string, firefox, StringComparison.OrdinalIgnoreCase) &&
                identity.TryGetValue("Kind", out raw) && Object.Equals(raw, "Application") &&
                identity.TryGetValue("Verified", out raw) && Object.Equals(raw, true))
                return true;
        }
        return false;
    }

    private static ProcessStartInfo ManagedFirefoxStartInfo(Destination destination, string firefox)
    {
        if (!IsReadyFirefoxState(ReadGuardStatus("--status", 80000), firefox))
            throw new InvalidOperationException("The dedicated Firefox and its proxy are not verified.");
        string policies = Path.Combine(Path.GetDirectoryName(firefox), "distribution", "policies.json");
        if (!File.Exists(policies) || new FileInfo(policies).Length > 4096)
            throw new InvalidOperationException("The dedicated Firefox policies are missing.");
        using (Stream bundled = typeof(ClaudeWebLinkDispatcher).Assembly.GetManifestResourceStream("FirefoxPolicies"))
        using (var expected = new MemoryStream())
        {
            bundled.CopyTo(expected);
            if (!File.ReadAllBytes(policies).SequenceEqual(expected.ToArray()))
                throw new InvalidOperationException("The dedicated Firefox policies have changed.");
        }
        string profile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "MihomoKillSwitch", "ClaudeFirefoxProfile");
        Directory.CreateDirectory(profile);
        return new ProcessStartInfo(firefox, "-profile \"" + profile + "\" -new-tab \"" + destination.Url + "\"")
        {
            UseShellExecute = false
        };
    }

    private static void Launch(Destination destination)
    {
        string launcher = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NativeClaudeGuard", "Launcher", "Open.ps1");
        string powershell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        string edge = destination.Browser == Browser.Edge
            ? (string)Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe", "", null)
            : null;

        string firefox = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "protected", "ClaudeFirefox", "firefox.exe");
        var start = destination.Browser == Browser.GuardedFirefox && File.Exists(firefox)
            ? ManagedFirefoxStartInfo(destination, firefox)
            : CreateStartInfo(destination, launcher, powershell, edge);
        using (Process process = Process.Start(start))
        {
            if (process == null)
                throw new InvalidOperationException("The browser could not be started.");
        }
    }

    private static ProcessStartInfo CreateStartInfo(Destination destination, string launcher,
        string powershell, string edge)
    {
        string browser, arguments;
        if (destination.Browser == Browser.GuardedFirefox)
        {
            if (!File.Exists(launcher) || !File.Exists(powershell))
                throw new FileNotFoundException("The protected launcher is unavailable.");

            browser = powershell;
            arguments = "-NoProfile -NonInteractive -File \"" + launcher + "\" -App Browser -Url \"" +
                destination.Url + "\"";
        }
        else
        {
            if (!File.Exists(edge))
                throw new FileNotFoundException("The existing Edge installation is unavailable.");
            browser = edge;
            arguments = "--single-argument " + destination.Url;
        }

        return new ProcessStartInfo(browser, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true
        };
    }
}
