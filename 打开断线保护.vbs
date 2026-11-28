Option Explicit
Dim shell, folder, script
Set shell = CreateObject("Shell.Application")
folder = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
script = Chr(34) & folder & "\TrayEntry.ps1" & Chr(34)
shell.ShellExecute "powershell.exe", "-NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File " & script, folder, "runas", 0
