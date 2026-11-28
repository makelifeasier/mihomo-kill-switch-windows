@echo off
set "CLASH_KILL_SWITCH_SCRIPT=%~dp0Clash-Kill-Switch.ps1"
powershell.exe -NoProfile -Command "Start-Process -Verb RunAs -FilePath powershell.exe -ArgumentList ('-NoProfile -NoExit -ExecutionPolicy Bypass -File ' + [char]34 + $env:CLASH_KILL_SWITCH_SCRIPT + [char]34 + ' -Probe')"
