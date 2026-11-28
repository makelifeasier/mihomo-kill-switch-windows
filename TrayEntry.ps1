param(
    [switch]$AutoEnable
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
try {
    & (Join-Path $PSScriptRoot 'Clash-Kill-Switch.ps1') -Tray -AutoEnable:$AutoEnable
} catch {
    [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Clash Kill Switch', 'OK', 'Error')
}
