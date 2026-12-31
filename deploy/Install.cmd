@echo off
rem Installs the Sentrix agent on this computer, or updates it. Windows first asks for the
rem rights of an administrator. Then install-agent.ps1 asks for a token, which an admin
rem creates on the page "Agents". The server that made this package filled in its address.
rem "Install with more logging.cmd" is the same with one option more, -MoreLogging, and
rem "Install with Sysmon.cmd" with two: -MoreLogging and -Sysmon.
if not exist "%~dp0install-agent.ps1" (
  echo Unpack the whole ZIP file first: right-click it and choose "Extract All".
  echo Then start the same file in the new folder.
  pause
  exit /b 1
)
rem As a variable, because the folder's name can have any character in it.
set "SENTRIX_FOLDER=%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File ' + [char]34 + $env:SENTRIX_FOLDER + 'install-agent.ps1' + [char]34 + ' -Server {{server}} -CaFingerprint {{fingerprint}} -Pause{{options}}')"
if errorlevel 1 (
  echo Nothing was installed, because the script didn't get the rights of an administrator.
  pause
  exit /b 1
)
