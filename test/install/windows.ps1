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
function global:Get-Service {
    param($Name, $ErrorAction)
    if ($Name -like 'Sysmon*') {
        # In case the part of Windows brings a service that is turned off until sysmon -i
        if ($global:sysmon) { [pscustomobject]@{ Name = 'Sysmon'; StartType = 'Automatic' } }
        elseif ($global:feature -in 'Enabled', 'DisablePending') { [pscustomobject]@{ Name = 'Sysmon'; StartType = 'Disabled' } }
        return
    }
    if ($global:service) { [pscustomobject]@{ Name = $Name; Status = $global:service } }
}
function global:New-Service { param($Name, $DisplayName, $StartupType, $Description, $BinaryPathName) Note "create service: $BinaryPathName"; $global:service = 'Stopped' }
function global:Stop-Service { param($Name) Note 'stop'; $global:service = 'Stopped' }
function global:Start-Service { param($Name) Note 'start'; $global:service = $global:startsAs }
function global:Start-Sleep { param($Seconds) Note "sleep $Seconds" }
function global:sc.exe { Note "sc $args"; $global:LASTEXITCODE = 0 }
function global:icacls.exe { Note "icacls $args"; $global:LASTEXITCODE = 0 }
function global:Add-LocalGroupMember { param($SID, $Member) Note "group $SID $Member" }
function global:New-ItemProperty { param($Path, $Name, $PropertyType, $Value, [switch] $Force) Note "registry $Name=$Value in $(Split-Path $Path -Leaf)" }
function global:New-Item {
    param($Path, $ItemType, [switch] $Force)
    if ($Path -like 'HKLM:*') { Note "registry key $(Split-Path $Path -Leaf)"; return }
    Note "new directory $(Split-Path $Path -Leaf)"
    Microsoft.PowerShell.Management\New-Item -Path $Path -ItemType $ItemType -Force:$Force
}
function global:Test-Path {
    param($LiteralPath)
    if ($LiteralPath -like 'HKLM:*') { return $global:keys -contains $LiteralPath }
    Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
# What Windows records: a program that starts, once that is turned on
function global:auditpol.exe { Note "auditpol $args"; $global:LASTEXITCODE = 0 }
function global:powershell.exe { Note 'try PowerShell'; $global:written = "$args"; $global:LASTEXITCODE = 0 }
function global:Get-WinEvent {
    param($ListLog, $FilterHashtable, $ErrorAction)
    if ($ListLog) {
        $log = [pscustomobject]@{ LogName = $ListLog; MaximumSizeInBytes = $global:logSize }
        return $log | Add-Member -MemberType ScriptMethod -Name SaveChanges -Value { Note "size of $($this.LogName): $($this.MaximumSizeInBytes)" } -PassThru
    }
    if ($FilterHashtable.LogName -eq $global:broken) { throw 'The instance name passed was not recognized as valid by a WMI data provider' }
    if ($FilterHashtable.LogName -eq $global:silent) { return }
    if ($global:late -gt 0) { $global:late--; return }
    foreach ($text in 'something else', $global:written) {
        [pscustomobject]@{ Text = $text } | Add-Member -MemberType ScriptMethod -Name ToXml -Value { "<Event>$($this.Text)</Event>" } -PassThru
    }
}
# Sysmon. $global:sysmon is the hash of the settings in use, and $global:feature what Windows says about its part
function global:Get-WindowsOptionalFeature {
    param([switch] $Online)
    [pscustomobject]@{ FeatureName = 'TelnetClient'; State = 'Disabled' }
    if ($global:feature) { [pscustomobject]@{ FeatureName = 'Sysmon'; State = $global:feature } }
}
function global:Enable-WindowsOptionalFeature {
    param([switch] $Online, $FeatureName, [switch] $NoRestart, $WarningAction)
    Note "turn on $FeatureName, no restart: $NoRestart"
    $global:feature = $global:featureThen
}
function global:sysmon.exe {
    Note "sysmon $args"
    $global:LASTEXITCODE = $global:sysmonFails
    if ($global:sysmonFails) { return }
    if ($args.Count -eq 2) { $global:sysmon = (Get-FileHash -LiteralPath $args[1]).Hash; return }
    foreach ($line in 'Current configuration:', " - Config hash: SHA256=$global:sysmon") {
        if ($global:wide) { ($line.ToCharArray() | ForEach-Object { "$_`0" }) -join '' } else { $line }
    }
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
    $global:keys = @(); $global:logSize = 20MB; $global:silent = ''; $global:late = 0; $global:written = ''
    $global:sysmon = ''; $global:feature = 'Disabled'; $global:featureThen = 'Enabled'; $global:sysmonFails = 0; $global:wide = $false; $global:broken = ''
    $env:ProgramFiles = Join-Path $dir 'Program Files'; $env:ProgramData = Join-Path $dir 'ProgramData'
    $script:package = Join-Path $dir "O'Brien & Co"
    $script:state = Join-Path $env:ProgramData 'siem-agent'
    $script:installed = Join-Path (Join-Path $env:ProgramFiles 'siem-agent') 'agent.json'
    foreach ($d in $env:ProgramFiles, $env:ProgramData, $package) { [void] [IO.Directory]::CreateDirectory($d) }
    foreach ($file in 'install-agent.ps1', 'sysmon.xml') { [IO.File]::Copy("$repo/deploy/$file", "$package/$file") }
    [IO.File]::WriteAllText("$package/agent.json", "{`n  `"server_url`": `"$Url`",`n  `"state_dir`": `"$state`",`n  `"inputs`": []`n}`n")
    [IO.File]::WriteAllText("$package/siem-agent.exe", @"
#!/bin/sh
echo "`$@" >>'$dir/program'
case "`$1" in
  version) sed -n 's/^# version /siem-agent /p' "`$0" | tail -n 1 ;;
  check-config) [ ! -e '$dir/bad' ] || exit 1; case "`$3" in *.new) [ ! -e '$dir/bad-new' ] || exit 1 ;; esac ;;
  enroll) [ ! -e '$dir/no-token' ] || exit 1; echo key >'$state/identity.pem'; echo 'enrolled as agent-7' ;;
esac
exit
# version v9
"@)
    chmod +x "$package/siem-agent.exe"
    $script:computer = $dir
}
function Install([string] $Folder = $package, [switch] $MoreLogging, [switch] $Sysmon) {
    $global:calls.Clear()
    [IO.File]::WriteAllText("$computer/program", '')
    $script:output = & "$Folder/install-agent.ps1" -Server https://siem.example:8444 -CaFingerprint sha256:ab -MoreLogging:$MoreLogging -Sysmon:$Sysmon *>&1 | Out-String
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

    # Before 1.5.0, no agent read the log of Defender. An update adds it once
    $defender = '{"type": "eventlog", "channel": "Microsoft-Windows-Windows Defender/Operational"}'
    $security = '{"type": "eventlog", "channel": "Security"}'
    $file = '{"type": "file", "path": "C:\\app.log", "source_type": "app"}'
    foreach ($case in @(
            @('the usual settings', 'v1.4.0 go1.27.5 windows/amd64', "[`r`n    $security`r`n  ]", "[`r`n    $security,`r`n    $defender`r`n  ]", '*also reads the log of Microsoft Defender*'),
            @('own settings', 'v1.2.0', "[$security, $file]", "[$security, $defender, $file]", '*also reads the log of Microsoft Defender*'),
            @('only files', 'v1.4.0', "[$file]", "[$file]", ''),
            @('it is there', 'v1.4.0', "[$defender]", "[$defender]", ''),
            @('removed on purpose', 'v1.5.0', "[$security]", "[$security]", ''),
            @('a much newer version', 'v1.40.0', "[$security]", "[$security]", ''),
            @('settings that would be wrong', 'v1.4.0', "[$security]", "[$security]", '*NOTE: *Add this input*Windows Defender/Operational*'))) {
        New-Computer
        $what, $version, $before, $after, $says = $case
        $new = [IO.File]::ReadAllText("$package/siem-agent.exe")
        [IO.File]::WriteAllText("$package/siem-agent.exe", $new.Replace('# version v9', "# version $version"))
        Install
        [IO.File]::WriteAllText("$package/siem-agent.exe", $new)
        $settings = [IO.File]::ReadAllText($installed)
        [IO.File]::WriteAllText($installed, $settings.Replace('[]', $before))
        if ($what -eq 'settings that would be wrong') { [void] [IO.File]::Create("$computer/bad-new").Close() }
        Install
        Assert "the log of Defender: $what" ($code -eq 0 -and [IO.File]::ReadAllText($installed) -ceq $settings.Replace('[]', $after) -and
            [IO.File]::ReadAllBytes($installed)[0] -eq [byte][char]'{' -and -not [IO.File]::Exists("$installed.new") -and
            $(if ($says) { $output -like $says } else { $output -notlike '*Defender*' }))
        $settings = [IO.File]::ReadAllText($installed)
        Install
        Assert "the log of Defender, once more: $what" ($code -eq 0 -and [IO.File]::ReadAllText($installed) -ceq $settings -and $output -notlike '*Defender*')
    }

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

    # Record more, on a new computer and on one that has the agent
    New-Computer
    Install
    Assert 'without the option, Windows records what it did' ((At 'auditpol*') -lt 0 -and (At 'registry*Logging*') -lt 0 -and (At 'size of*') -lt 0)
    $global:late = 3
    Install -MoreLogging
    Assert 'more logging' ($code -eq 0 -and $output -like '*Updated:*Windows now records*passwords*' -and
        (At 'auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable') -gt (At 'start') -and
        (At 'registry key Audit') -ge 0 -and (At 'registry ProcessCreationIncludeCmdLine_Enabled=1 in Audit') -gt (At 'registry key Audit') -and
        (At 'registry key ScriptBlockLogging') -ge 0 -and (At 'registry EnableScriptBlockLogging=1 in ScriptBlockLogging') -gt (At 'registry key ScriptBlockLogging') -and
        (At 'size of Security: 134217728') -ge 0 -and (At 'size of Microsoft-Windows-PowerShell/Operational: 134217728') -ge 0 -and
        (At 'try PowerShell') -gt (At 'registry EnableScriptBlockLogging*'))
    # New-Item would empty a key that is there
    $global:keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    $global:logSize = 1GB
    Install -MoreLogging
    Assert 'more logging again' ($code -eq 0 -and (At 'registry key Audit') -lt 0 -and (At 'registry key ScriptBlockLogging') -lt 0 -and (At 'registry EnableScriptBlockLogging=1*') -ge 0 -and (At 'size of*') -lt 0)
    foreach ($log in 'Security', 'Microsoft-Windows-PowerShell/Operational') {
        $global:silent = $log
        Install -MoreLogging
        Assert "Windows doesn't record it in $log" ($code -eq 1 -and $service -eq 'Running' -and $output -like "*The agent works*nothing new in the log $log*" -and $output -notlike '*Windows now records*')
    }

    # Sysmon, on a new computer. Then the same again, and with newer settings
    $sysmonLog = 'Microsoft-Windows-Sysmon/Operational'
    $works = '*Sysmon now records*websites*'
    New-Computer
    Install -MoreLogging
    Assert 'without the option, Sysmon stays off' ($code -eq 0 -and $feature -eq 'Disabled' -and (At 'sysmon*') -lt 0 -and $output -notlike '*Sysmon*')
    New-Computer
    $copy = Join-Path (Join-Path $env:ProgramFiles 'siem-agent') 'sysmon.xml'
    $global:late = 3
    Install -MoreLogging -Sysmon
    Assert 'Sysmon' ($code -eq 0 -and $output -like '*Done:*Windows now records*' -and $output -like $works -and
        (At 'turn on Sysmon, no restart: True') -gt (At 'start') -and (At "sysmon -i $package/sysmon.xml") -gt (At 'turn on Sysmon*') -and
        (At "size of ${sysmonLog}: 134217728") -gt (At 'sysmon -i*') -and (Get-FileHash $copy).Hash -eq (Get-FileHash "$repo/deploy/sysmon.xml").Hash)
    $global:logSize = 1GB
    foreach ($wide in $false, $true) {
        $global:wide = $wide
        Install -MoreLogging -Sysmon
        Assert "Sysmon again (two bytes for each character: $wide)" ($code -eq 0 -and $output -like $works -and (At 'turn on*') -lt 0 -and
            (At 'sysmon -c') -ge 0 -and (At 'sysmon -? *') -lt 0 -and (At 'size of*') -lt 0)
    }
    [IO.File]::AppendAllText("$package/sysmon.xml", "<!-- newer -->`n")
    $global:sysmonFails = 1
    Install -MoreLogging -Sysmon
    Assert 'Sysmon refuses' ($code -eq 1 -and $output -like '*sysmon.exe failed with exit code 1*' -and $service -eq 'Running')
    $global:sysmonFails = 0
    Install -MoreLogging -Sysmon
    Assert 'newer settings for Sysmon' ($code -eq 0 -and $output -like $works -and (At "sysmon -c $package/sysmon.xml") -ge 0 -and
        (Get-FileHash $copy).Hash -eq $sysmon -and $sysmon -eq (Get-FileHash "$package/sysmon.xml").Hash)
    New-Computer
    $global:feature = 'Enabled'; $global:sysmon = (Get-FileHash "$package/sysmon.xml").Hash
    Install -MoreLogging -Sysmon
    Assert 'an admin has loaded our settings by hand' ($code -eq 0 -and $output -like $works -and (At 'sysmon -? *') -lt 0)

    New-Computer
    $global:feature = 'DisablePending'; $global:sysmon = (Get-FileHash "$package/sysmon.xml").Hash
    Install -MoreLogging -Sysmon
    Assert 'turned off, but not restarted yet' ($code -eq 0 -and $output -like $works -and (At 'turn on Sysmon*') -ge 0 -and (At 'sysmon -? *') -lt 0)
    New-Computer
    $global:feature = 'Enabled'
    Install -MoreLogging -Sysmon
    Assert 'turned on, but never set up' ($code -eq 0 -and $output -like $works -and (At 'turn on*') -lt 0 -and (At "sysmon -i $package/sysmon.xml") -ge 0)

    # A Sysmon that someone else set up, and a Windows without it
    foreach ($case in @(
            @('other settings', 'Enabled', '00AB', '*NOTE: *other settings*keeps them*'),
            @('not the one of Windows', 'Disabled', '00AB', "*NOTE: *isn't the part of Windows*"),
            @('not the one of Windows, which has none', '', '00AB', "*NOTE: *isn't the part of Windows*"),
            @('a Windows without Sysmon', '', '', "*NOTE: *this Windows doesn't have Sysmon*"))) {
        New-Computer
        $what, $global:feature, $global:sysmon, $says = $case
        Install -MoreLogging -Sysmon
        Assert "Sysmon: $what" ($code -eq 0 -and $service -eq 'Running' -and $output -like '*Windows now records*' -and $output -like $says -and $output -notlike $works -and
            (At 'turn on*') -lt 0 -and (At 'sysmon -? *') -lt 0 -and (At "size of $sysmonLog*") -lt 0 -and $sysmon -eq $case[2])
    }

    # Windows wants a restart, before Sysmon starts or before its log opens
    New-Computer
    $global:featureThen = 'EnablePending'
    Install -MoreLogging -Sysmon
    Assert 'a restart before Sysmon starts' ($code -eq 1 -and $service -eq 'Running' -and $output -like '*The agent works*Restart the computer*' -and (At 'sysmon*') -lt 0)
    $global:feature = 'Enabled'
    foreach ($case in 'broken', 'silent') {
        Set-Variable -Scope Global -Name $case -Value $sysmonLog
        Install -MoreLogging -Sysmon
        Assert "a restart before the log opens ($case)" ($code -eq 1 -and $sysmon -and $output -like '*The agent works*Restart the computer*' -and $output -notlike $works)
        Set-Variable -Scope Global -Name $case -Value ''
    }
    Install -MoreLogging -Sysmon
    Assert 'after the restart' ($code -eq 0 -and $output -like $works -and (At 'sysmon -? *') -lt 0 -and (At "size of $sysmonLog*") -ge 0)

    New-Computer
    [IO.File]::Delete("$package/sysmon.xml")
    Install -MoreLogging -Sysmon
    Assert 'a package without the settings for Sysmon' ($code -eq 1 -and $output -like '*sysmon.xml is missing*' -and $calls.Count -eq 0)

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
    Assert 'Install.cmd' ($started -ceq "powershell.exe RunAs -NoProfile -ExecutionPolicy Bypass -File `"C:\Users\O'Brien & Co\100% new (1)\install-agent.ps1`" -Server {{server}} -CaFingerprint {{fingerprint}} -Pause{{options}}")
} finally {
    if (Test-Path -LiteralPath $root) { [IO.Directory]::Delete($root, $true) }
}
if ($failed) { Write-Host "FAILED: $failed"; exit 1 }
Write-Host 'PASSED: the script for Windows, with stand-ins'
