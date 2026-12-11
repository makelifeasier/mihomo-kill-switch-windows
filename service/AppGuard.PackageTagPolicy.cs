using System;
using System.IO;
using System.Text;

namespace MihomoAppGuard
{
    internal sealed class PackageTagPolicy
    {
        private const string Template = @"<?xml version=""1.0"" encoding=""utf-8""?>
<SiPolicy xmlns=""urn:schemas-microsoft-com:sipolicy"" PolicyType=""AppID Tagging Policy"">
  <VersionEx>1.0.0.0</VersionEx>
  <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>
  <Rules>
    <Rule><Option>Enabled:Unsigned System Integrity Policy</Option></Rule>
    <Rule><Option>Enabled:Update Policy No Reboot</Option></Rule>
  </Rules>
  <EKUs />
  <FileRules>
    <FileRule Type=""Match"" ID=""ID_FILE_MIHOMO_PACKAGE"" FriendlyName=""Mihomo App Guard package""
              MinimumFileVersion=""0.0.0.0"" PackageFamilyName=""$FAMILY"" />
  </FileRules>
  <Signers />
  <SigningScenarios>
    <SigningScenario Value=""12"" ID=""ID_SIGNINGSCENARIO_WINDOWS"" FriendlyName=""Mihomo App Guard"">
      <ProductSigners><FileRulesRef><FileRuleRef RuleID=""ID_FILE_MIHOMO_PACKAGE"" /></FileRulesRef></ProductSigners>
      <AppIDTags><AppIDTag Key=""$TAG"" Value=""$TAG"" /></AppIDTags>
    </SigningScenario>
  </SigningScenarios>
  <UpdatePolicySigners />
  <Settings>
    <Setting Provider=""PolicyInfo"" Key=""Information"" ValueName=""Name""><Value><String>$NAME</String></Value></Setting>
    <Setting Provider=""PolicyInfo"" Key=""Information"" ValueName=""Id""><Value><String>$ID</String></Value></Setting>
  </Settings>
  <BasePolicyID>$ID</BasePolicyID>
  <PolicyID>$ID</PolicyID>
</SiPolicy>";

        public readonly string Family;
        public readonly string Tag;
        public readonly Guid Id;

        internal PackageTagPolicy(string family)
        {
            Family = PolicyJson.NormalizeSupportedPackageFamily(family);
            Tag = RulePlanner.PackageTagForFamily(Family);
            Id = Tag == RulePlanner.ChatGptPackageTag
                ? new Guid("76ef638d-a057-422c-9862-e39e61ec137e")
                : new Guid("515668c3-1ea5-4d72-bce9-6744ef03b3f1");
        }

        public string Name { get { return "Mihomo App Guard " + Tag; } }

        private const string PolicyCommand = @"
$ErrorActionPreference = 'Stop'
$ci = Join-Path ([Environment]::SystemDirectory) 'CiTool.exe'
function Invoke-Ci([string[]]$arguments) {
    $reply = & $ci @arguments | Out-String
    if ($LASTEXITCODE -ne 0) { throw ('CiTool failed: ' + $LASTEXITCODE) }
    $reply | ConvertFrom-Json
}
function Get-Owned {
    $matches = @((Invoke-Ci @('-lp','-json')).Policies | Where-Object { [guid]$_.PolicyID -eq [guid]$policyId })
    if ($matches.Count -gt 1) { throw 'Duplicate package tag policy ID.' }
    if (!$matches.Count) { return }
    $entry = $matches[0]
    if ($entry.FriendlyName -cne $policyName -or $entry.IsSystemPolicy -or $entry.IsSignedPolicy -or
        [guid]$entry.BasePolicyID -ne [guid]$policyId) { throw 'Package tag policy identity collision.' }
    $entry
}
$entry = Get-Owned
if ($requireAbsent -and $entry) { throw 'Product package tag policy remains installed.' }
if ($verify -and (!$entry.IsAuthorized -or !$entry.IsEnforced -or !$entry.IsOnDisk)) { throw 'Package tag policy inactive.' }
if ($install) {
    if (!$entry.IsAuthorized -or !$entry.IsEnforced -or !$entry.IsOnDisk) {
        $cip = [IO.Path]::ChangeExtension($xmlPath, 'cip')
        ConfigCI\ConvertFrom-CIPolicy -XmlFilePath $xmlPath -BinaryFilePath $cip | Out-Null
        if ((Invoke-Ci @('-up',$cip,'-json')).OperationResult -ne 0) { throw 'Package tag policy deployment failed.' }
        $entry = Get-Owned
    }
    if (!$entry.IsAuthorized -or !$entry.IsEnforced -or !$entry.IsOnDisk) { throw 'Package tag policy inactive.' }
} elseif (!$verify -and !$requireAbsent -and $entry) {
    if ((Invoke-Ci @('-rp',$policyId,'-json')).OperationResult -ne 0 -or (Get-Owned)) { throw 'Package tag policy removal failed.' }
}
[Console]::WriteLine('MIHOMO_APP_GUARD_TAG_OK')
";

        internal static void CleanupAll(bool verifyOnly)
        {
            ForEachPolicy(policy => policy.RunPolicyCommand(false, false, verifyOnly));
        }

        internal static void CleanupUnused()
        {
            ForEachPolicy(policy => policy.RemoveIfUnused());
        }

        internal void RemoveIfUnused()
        {
            if (!WfpRuleExecutor.ProductFiltersUsePackageTag(Tag)) SetInstalled(false);
        }

        private static void ForEachPolicy(Action<PackageTagPolicy> action)
        {
            // Older Windows versions without CiTool cannot have policies deployed by this product.
            if (!File.Exists(Path.Combine(Environment.SystemDirectory, "CiTool.exe"))) return;
            var failures = new System.Collections.Generic.List<Exception>();
            foreach (string family in new[] { "OpenAI.Codex_2p2nqsd0c76g0", "Claude_pzs8sxrjxfjjc" })
            {
                try { action(new PackageTagPolicy(family)); }
                catch (Exception ex) { failures.Add(ex); }
            }
            if (failures.Count != 0)
                throw new InvalidOperationException("Package tag policy cleanup incomplete: " +
                    string.Join("; ", failures.ConvertAll(ex => ex.Message).ToArray()));
        }

        internal void VerifyInstalled()
        {
            RunPolicyCommand(false, true, false);
        }

        internal void SetInstalled(bool install)
        {
            RunPolicyCommand(install, false, false);
        }

        private void RunPolicyCommand(bool install, bool verify, bool requireAbsent)
        {
            string xmlPath = null;
            try
            {
                if (install)
                {
                    string root = FilePolicyStore.DefaultDirectory;
                    FilePolicyStore.EnsureProtectedDirectory(root);
                    xmlPath = Path.Combine(root, "tag-" + Guid.NewGuid().ToString("N") + ".xml");
                    using (var stream = new FileStream(xmlPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
                        writer.Write(CreateXml());
                }
                string literalPath = (xmlPath ?? "").Replace("'", "''");
                string inputs = "$policyId = '" + Id.ToString("B") + "'\r\n$policyName = '" + Name +
                    "'\r\n$xmlPath = '" + literalPath + "'\r\n$install = " + (install ? "$true" : "$false") +
                    "\r\n$verify = " + (verify ? "$true" : "$false") +
                    "\r\n$requireAbsent = " + (requireAbsent ? "$true" : "$false") + "\r\n";
                SystemDnsPolicy.RunProtectedPowerShell(inputs + PolicyCommand, "MIHOMO_APP_GUARD_TAG_OK",
                    verify ? "Windows package tag policy verification" : "Windows package tag policy update",
                    verify ? 10000 : 90000);
            }
            finally
            {
                if (xmlPath != null)
                {
                    File.Delete(xmlPath);
                    File.Delete(Path.ChangeExtension(xmlPath, "cip"));
                }
            }
        }

        public string CreateXml()
        {
            // Every substituted string comes from the two supported product identities.
            return Template.Replace("$FAMILY", Family).Replace("$TAG", Tag)
                .Replace("$NAME", Name).Replace("$ID", Id.ToString("B"));
        }
    }
}
