<#
.SYNOPSIS
Runs deploy/install-agent.ps1 and the command in deploy/Install.cmd in PowerShell 7 on
Linux, with stand-ins for what only Windows has. So this tests the order of the steps,
what is asked and kept, and the quoting. It doesn't test Windows.
Usage: pwsh -NoProfile -File test/install/windows.ps1
#>
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path $PSScriptRoot)
$root = Join-Path ([IO.Path]::GetTempPath()) "sentrix-$([guid]::NewGuid())"
$failed = 0

function global:Note([string] $What) { $global:calls.Add($What) }
function global:Get-Service { param($Name, $ErrorAction) if ($global:service) { [pscustomobject]@{ Name = $Name; Status = $global:service } } }
function global:New-Service { param($Name, $DisplayName, $StartupType, $Description, $BinaryPathName) Note "create service: $BinaryPathName"; $global:service = 'Stopped' }
function global:Stop-Service { param($Name) Note 'stop'; $global:service = 'Stopped' }
function global:Start-Service { param($Name) Note 'start'; $global:service = $global:startsAs }
function global:Start-Sleep { param($Seconds) Note "sleep $Seconds" }
function global:sc.exe { Note "sc $args"; $global:LASTEXITCODE = 0 }
function global:icacls.exe { Note "icacls $args"; $global:LASTEXITCODE = 0 }
function global:Add-LocalGroupMember { param($SID, $Member) Note "group $SID $Member" }
function global:New-ItemProperty { param($Path, $Name, $PropertyType, $Value, [switch] $Force) Note "registry $Name" }
function global:New-Item {
    param($Path, $ItemType, [switch] $Force)
    if ($Path -like 'HKLM:*') { Note 'registry'; return }
    Note "new directory $(Split-Path $Path -Leaf)"
    Microsoft.PowerShell.Management\New-Item -Path $Path -ItemType $ItemType -Force:$Force
}
function global:Copy-Item {
    param($LiteralPath, $Destination)
    if ($global:busy -gt 0) { $global:busy--; throw 'the file is in use' }
    Note "copy $(Split-Path $LiteralPath -Leaf)"
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath $LiteralPath -Destination $Destination
}
function global:Get-Acl {
    param($LiteralPath)
    $acl = [pscustomobject]@{}
    $acl | Add-Member -MemberType ScriptMethod -Name GetOwner -Value { param($As) [pscustomobject]@{ Value = $global:owner } } -PassThru
}

# A new computer with an unpacked package. The program notes how it is called.
function New-Computer([string] $Url = 'https://siem.example:8443') {
    $dir = Join-Path $root ([guid]::NewGuid())
    $global:calls = [Collections.Generic.List[string]]::new()
    $global:service = ''; $global:startsAs = 'Running'; $global:busy = 0; $global:owner = 'S-1-5-32-544'
    $env:ProgramFiles = Join-Path $dir 'Program Files'; $env:ProgramData = Join-Path $dir 'ProgramData'
    $script:package = Join-Path $dir "O'Brien & Co"
    $script:state = Join-Path $env:ProgramData 'siem-agent'
    $script:installed = Join-Path (Join-Path $env:ProgramFiles 'siem-agent') 'agent.json'
    foreach ($d in $env:ProgramFiles, $env:ProgramData, $package) { [void] [IO.Directory]::CreateDirectory($d) }
    [IO.File]::Copy("$repo/deploy/install-agent.ps1", "$package/install-agent.ps1")
    [IO.File]::WriteAllText("$package/agent.json", "{`n  `"server_url`": `"$Url`",`n  `"state_dir`": `"$state`",`n  `"inputs`": []`n}`n")
    [IO.File]::WriteAllText("$package/siem-agent.exe", @"
#!/bin/sh
echo "`$@" >>'$dir/program'
case "`$1" in
  version) echo 'siem-agent v9' ;;
  check-config) [ ! -e '$dir/bad' ] || exit 1 ;;
  enroll) [ ! -e '$dir/no-token' ] || exit 1; echo key >'$state/identity.pem'; echo 'enrolled as agent-7' ;;
esac
"@)
    chmod +x "$package/siem-agent.exe"
    $script:computer = $dir
}
function Install([string] $Folder = $package) {
    $global:calls.Clear()
    [IO.File]::WriteAllText("$computer/program", '')
    $script:output = & "$Folder/install-agent.ps1" -Server https://siem.example:8444 -CaFingerprint sha256:ab *>&1 | Out-String
    $script:code = $LASTEXITCODE
    $script:program = [IO.File]::ReadAllText("$computer/program")
}
function Assert([string] $What, [bool] $IsTrue) {
    if ($IsTrue) { return }
    $script:failed++
    Write-Host "FAILED: ${What}: exit code $code`n$output`ncalls:`n  $($calls -join "`n  ")`nprogram:`n$program"
}
function At([string] $Call) { for ($i = 0; $i -lt $calls.Count; $i++) { if ($calls[$i] -like $Call) { return $i } }; -1 }

try {
    New-Computer
    Install
    Assert 'a new installation' ($code -eq 0 -and $output -like '*enrolled as agent-7*Done: siem-agent v9 is running*' -and $service -eq 'Running')
    Assert 'the service gets both paths in quotes' ((At "create service: `"$env:ProgramFiles/siem-agent/siem-agent.exe`" run --config `"$installed`"") -ge 0)
    Assert 'the directory for the key is protected before the key is in it' (
        (At 'new directory siem-agent') -ge 0 -and (At 'icacls */setowner *S-1-5-32-544') -gt (At 'create service*') -and
        (At 'icacls */inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F NT SERVICE\siem-agent:(OI)(CI)M') -gt (At 'icacls */setowner*') -and
        (At 'start') -gt (At 'icacls */inheritance*') -and (At 'sc config siem-agent obj= NT SERVICE\siem-agent') -ge 0 -and (At 'group S-1-5-32-573 NT SERVICE\siem-agent') -ge 0)
    Assert 'enrolment with the installed settings' ($program -like "*enroll --config $installed --server https://siem.example:8444 --ca-fingerprint sha256:ab*")

    # Again, with a newer program and changed settings
    $settings = [IO.File]::ReadAllText($installed).Replace('[]', '["mine"]')
    [IO.File]::WriteAllText($installed, $settings)
    [IO.File]::AppendAllText("$package/siem-agent.exe", "`n# newer`n")
    $global:busy = 2 # Windows still holds the program
    Install
    Assert 'an update' ($code -eq 0 -and $output -like '*Updated: siem-agent v9 is running*' -and $output -notlike '*NOTE*' -and $service -eq 'Running')
    Assert 'an update stops the agent first' ((At 'stop') -ge 0 -and (At 'stop') -lt (At 'copy siem-agent.exe') -and (At 'start') -gt (At 'copy siem-agent.exe'))
    Assert 'an update asks nothing and keeps the settings' ($program -notlike '*enroll*' -and [IO.File]::ReadAllText($installed) -ceq $settings -and (At 'create service*') -lt 0)
    Assert 'an update brings the new program' ([IO.File]::ReadAllText("$env:ProgramFiles/siem-agent/siem-agent.exe").EndsWith("# newer`n"))
    [IO.File]::WriteAllText("$package/agent.json", [IO.File]::ReadAllText("$package/agent.json").Replace('siem.example', 'other.example'))
    Install
    Assert 'an agent that works keeps its server' ($code -eq 0 -and $output -like '*NOTE: *https://siem.example:8443*https://other.example:8443*' -and [IO.File]::ReadAllText($installed) -ceq $settings)

    # The enrolment fails, and the next package has another address
    New-Computer 'https://old.example:8443'
    [void] [IO.File]::Create("$computer/no-token").Close()
    Install
    Assert 'no token' ($code -eq 1 -and $output -like "*isn't finished*goes on where it stopped*" -and (At 'start') -lt 0)
    [IO.File]::Delete("$computer/no-token")
    [IO.File]::WriteAllText($installed, [IO.File]::ReadAllText($installed).Replace('[]', '["mine"]'))
    $wanted = [IO.File]::ReadAllText($installed).Replace('old.example', 'siem.example')
    [IO.File]::WriteAllText("$package/agent.json", [IO.File]::ReadAllText("$package/agent.json").Replace('old.example', 'siem.example'))
    Install
    Assert 'it goes on' ($code -eq 0 -and $output -like '*Done:*' -and $program -like '*enroll*' -and (At 'create service*') -lt 0)
    $bytes = [IO.File]::ReadAllBytes($installed)
    Assert 'only the address is new, without a byte order mark' ([IO.File]::ReadAllText($installed) -ceq $wanted -and $bytes[0] -eq [byte][char]'{')

    # Someone else was there before
    foreach ($case in 'owner', 'link') {
        New-Computer
        if ($case -eq 'owner') { [void] [IO.Directory]::CreateDirectory($state); $global:owner = 'S-1-5-21-1-2-3-1001' }
        else { [void] [IO.Directory]::CreateDirectory("$computer/elsewhere"); [void] [IO.Directory]::CreateSymbolicLink($state, "$computer/elsewhere") }
        Install
        Assert "a directory that isn't ours ($case)" ($code -eq 1 -and $output -like "*an administrator didn't create it*" -and $calls.Count -eq 0)
    }

    New-Computer
    [IO.File]::Delete("$package/agent.json")
    Install
    Assert 'an incomplete package' ($code -eq 1 -and $output -like '*agent.json is missing*' -and $calls.Count -eq 0)
    New-Computer
    [void] [IO.File]::Create("$computer/bad").Close()
    Install
    Assert 'wrong settings' ($code -eq 1 -and $calls.Count -eq 0)
    New-Computer
    $global:startsAs = 'Stopped'
    Install
    Assert "an agent that doesn't stay up" ($code -eq 1 -and $output -like "*doesn't stay up*")

    # What Install.cmd gives to PowerShell, for a folder with a difficult name
    $line = Select-String -LiteralPath "$repo/deploy/Install.cmd" -Pattern '^powershell\.exe -NoProfile -ExecutionPolicy Bypass -Command "([^"]*)"$'
    function global:Start-Process { param($FilePath, $Verb, $ArgumentList) $global:started = "$FilePath $Verb $ArgumentList" }
    $env:SENTRIX_FOLDER = "C:\Users\O'Brien & Co\100% new (1)\"
    Invoke-Expression $line.Matches[0].Groups[1].Value
    $output = $started; $code = 0; $program = ''
    Assert 'Install.cmd' ($started -ceq "powershell.exe RunAs -NoProfile -ExecutionPolicy Bypass -File `"C:\Users\O'Brien & Co\100% new (1)\install-agent.ps1`" -Server {{server}} -CaFingerprint {{fingerprint}} -Pause")
} finally {
    if (Test-Path -LiteralPath $root) { [IO.Directory]::Delete($root, $true) }
}
if ($failed) { Write-Host "FAILED: $failed"; exit 1 }
Write-Host 'PASSED: the script for Windows, with stand-ins'
