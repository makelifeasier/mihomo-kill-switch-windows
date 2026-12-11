using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading.Tasks;

namespace MihomoAppGuard
{
    public static class SystemDnsPolicy
    {
        private const int TimeoutMilliseconds = 12000;
        private const string Success = "MIHOMO_APP_GUARD_NRPT_OK";

        // Keep both ownership strings stable so upgrades can remove only this product's rules.
        private const string Script = @"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$displayName = 'Mihomo App Guard loopback DNS'
$comment = 'MihomoAppGuard SystemDnsPolicy 65ef8eca-b338-43c1-834d-c4a2224c4028'
$loopback = '127.0.0.1'

function Test-OwnedRule($entry) {
    return ($entry.DisplayName -ceq $displayName -and $entry.Comment -ceq $comment)
}

function Test-LoopbackRoute($entry) {
    $namespaces = @($entry.Namespace)
    $servers = @($entry.NameServers)
    return ($namespaces.Count -eq 1 -and $namespaces[0] -ceq '.' -and
        $servers.Count -eq 1 -and [string]$servers[0] -ceq $loopback -and
        -not $entry.DirectAccessEnabled)
}

function Get-LocalOwnedRules($rules) {
    $rules | Where-Object { Test-OwnedRule $_ }
}

function Assert-NoForeignLocalRoot($rules) {
    foreach ($entry in $rules) {
        if (@($entry.Namespace) -ccontains '.' -and -not (Test-OwnedRule $entry)) {
            throw 'Another local Windows DNS policy already owns the root namespace.'
        }
    }
}

function Get-EffectiveRoot {
    DnsClient\Get-DnsClientNrptPolicy -Effective | Where-Object { @($_.Namespace) -ccontains '.' }
}

$step = 'load inbox DnsClient module'
try {
    $module = [IO.Path]::Combine($PSHOME, 'Modules', 'DnsClient', 'DnsClient.psd1')
    Import-Module -Name $module
    $step = 'read local DNS policies'
    $rules = @(DnsClient\Get-DnsClientNrptRule)
    $owned = @(Get-LocalOwnedRules $rules)

    if ($verifyAbsent) {
        if ($owned.Count -ne 0) { throw 'An owned local DNS policy remains installed.' }
    } elseif ($enableLoopback) {
        $step = 'check for a conflicting root DNS policy'
        Assert-NoForeignLocalRoot $rules
        if ($owned.Count -eq 0) {
            if (@(Get-EffectiveRoot).Count -ne 0) {
                throw 'Another effective Windows DNS policy already owns the root namespace.'
            }
            $step = 'add the local loopback DNS route'
            DnsClient\Add-DnsClientNrptRule -Namespace '.' -NameServers $loopback `
                -DisplayName $displayName -Comment $comment -Confirm:$false
        }

        $step = 'verify the local loopback DNS route'
        $rules = @(DnsClient\Get-DnsClientNrptRule)
        Assert-NoForeignLocalRoot $rules
        $owned = @(Get-LocalOwnedRules $rules)
        if ($owned.Count -ne 1 -or -not (Test-LoopbackRoute $owned[0])) {
            throw 'The owned DNS policy is missing, duplicated, or changed. Disable system DNS routing before retrying.'
        }

        $step = 'verify the effective loopback DNS route'
        $effective = @(Get-EffectiveRoot)
        if ($effective.Count -ne 1 -or -not (Test-LoopbackRoute $effective[0])) {
            throw 'Windows did not apply the root route to 127.0.0.1. Check Group Policy and other VPN DNS policies.'
        }
    } else {
        $step = 'remove owned local DNS policies'
        foreach ($entry in $owned) {
            $ruleId = [Guid]::Empty
            if (-not [Guid]::TryParseExact([string]$entry.Name, 'B', [ref]$ruleId)) {
                throw 'An owned DNS policy has an unexpected rule identifier.'
            }
            DnsClient\Remove-DnsClientNrptRule -Name $entry.Name -Force -Confirm:$false
        }

        $step = 'verify removal of owned local DNS policies'
        $rules = @(DnsClient\Get-DnsClientNrptRule)
        if (@(Get-LocalOwnedRules $rules).Count -ne 0) {
            throw 'Windows still lists an owned local DNS policy.'
        }
    }
    [Console]::Out.WriteLine('" + Success + @"')
    exit 0
} catch {
    [Console]::Error.WriteLine(('{0}: {1} [{2}]' -f $step, $_.Exception.Message, $_.FullyQualifiedErrorId))
    exit 1
}
";

        public static void SetLoopbackRoute(bool enabled)
        {
            string script = "$verifyAbsent = $false\r\n" +
                (enabled ? "$enableLoopback = $true\r\n" : "$enableLoopback = $false\r\n") + Script;
            RunProtectedPowerShell(script, Success, "Windows DNS policy update", TimeoutMilliseconds);
        }

        internal static void RequireNoOwnedRoute()
        {
            RunProtectedPowerShell("$verifyAbsent = $true\r\n" + Script, Success,
                "Windows DNS policy removal verification", TimeoutMilliseconds);
        }

        internal static void RunProtectedPowerShell(string script, string success, string operation, int timeoutMilliseconds)
        {
            string powerShellDirectory = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0");
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            var start = new ProcessStartInfo
            {
                FileName = Path.Combine(powerShellDirectory, "powershell.exe"),
                Arguments = "-NoLogo -NoProfile -NonInteractive -EncodedCommand " + encoded,
                WorkingDirectory = powerShellDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            start.EnvironmentVariables["PSModulePath"] = Path.Combine(powerShellDirectory, "Modules");

            var elapsed = Stopwatch.StartNew();
            using (var controlled = new KillOnCloseJob())
            using (Process process = Process.Start(start))
            {
                try { controlled.Assign(process); }
                catch
                {
                    if (!process.HasExited) process.Kill();
                    throw;
                }
                Task<string> output = process.StandardOutput.ReadToEndAsync();
                Task<string> errors = process.StandardError.ReadToEndAsync();
                if (!process.WaitForExit(TimeRemaining(elapsed, timeoutMilliseconds)))
                {
                    try { process.Kill(); process.WaitForExit(1000); }
                    catch (InvalidOperationException) { } // The process already exited.
                    catch (System.ComponentModel.Win32Exception ex)
                    {
                        throw new TimeoutException(operation + " timed out and PowerShell could not be stopped.", ex);
                    }
                    throw new TimeoutException(operation + " timed out.");
                }
                if (!Task.WaitAll(new Task[] { output, errors }, TimeRemaining(elapsed, timeoutMilliseconds)))
                    throw new TimeoutException(operation + " output did not close.");

                if (process.ExitCode != 0 || !String.Equals(output.Result.Trim(), success, StringComparison.Ordinal))
                {
                    string detail = (errors.Result + " " + output.Result).Replace('\r', ' ').Replace('\n', ' ').Trim();
                    if (detail.Length > 500) detail = detail.Substring(0, 500) + "...";
                    throw new InvalidOperationException(operation + " failed (PowerShell exit " + process.ExitCode + "). " + detail);
                }
            }
        }

        private static int TimeRemaining(Stopwatch elapsed, int timeoutMilliseconds)
        {
            return (int)Math.Max(0, timeoutMilliseconds - elapsed.ElapsedMilliseconds);
        }
    }
}
