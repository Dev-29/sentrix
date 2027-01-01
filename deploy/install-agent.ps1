#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Installs the Sentrix SIEM agent as a Windows service, or updates it.
.DESCRIPTION
The package from the page "Agents" holds this script, and its Install.cmd starts it.
docs/GUIDE.md explains it. The service runs with an account of its own, which can read
the event log and write to its state directory, and has no other rights. The script asks
for the enrolment token. It is safe to run again: it keeps the settings, the identity and
the events that wait, and goes on where it stopped.

With -MoreLogging, which "Install with more logging.cmd" uses, Windows also records each
start of a program with its command line, and each PowerShell script. With -Sysmon, which
"Install with Sysmon.cmd" adds to that, the Sysmon of Windows records connections, DNS
queries, changes in the registry and more. Nothing turns these off again by itself.
README.md says how to.
#>
param(
    [Parameter(Mandatory)] [string] $Server,         # such as https://siem.example:8444
    [Parameter(Mandatory)] [string] $CaFingerprint,  # printed together with the token
    [string] $Agent,   # siem-agent.exe next to this script, unless given
    [string] $Config,  # agent.json next to this script, unless given
    [switch] $MoreLogging,
    [switch] $Sysmon,
    [switch] $Pause    # wait at the end, so that the messages in a new window can be read
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# Not as defaults above, where Windows PowerShell 5.1 doesn't know $PSScriptRoot yet.
if (-not $Agent) { $Agent = Join-Path $PSScriptRoot 'siem-agent.exe' }
if (-not $Config) { $Config = Join-Path $PSScriptRoot 'agent.json' }

$sysmonSettings = Join-Path $PSScriptRoot 'sysmon.xml'

$name = 'siem-agent'
$account = "NT SERVICE\$name"
$programDir = Join-Path $env:ProgramFiles $name
$stateDir = Join-Path $env:ProgramData $name
$exe = Join-Path $programDir 'siem-agent.exe'
$installedConfig = Join-Path $programDir 'agent.json'
$administrators = 'S-1-5-32-544'
$system = 'S-1-5-18'

# Runs a program and stops if it fails, which PowerShell doesn't do by itself.
function Invoke-Program([string] $Program, [string[]] $Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}

function Read-Setting([string] $Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }

# Any user may create a directory in ProgramData, or a link that leads elsewhere, and
# would then own what the agent keeps in it. Only administrators can make them the owner.
function Assert-OwnStateDir {
    $link = (Get-Item -LiteralPath $stateDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint
    $owner = (Get-Acl -LiteralPath $stateDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($link -or $owner -notin $administrators, $system) {
        throw "$stateDir exists already, and an administrator didn't create it. Look at what is in it and remove it first."
    }
}

# Before 1.5.0, the settings had no log of Defender. An update adds it, but only that
# one: whoever removes it later has a reason.
function Add-DefenderLog {
    $entry = '{"type": "eventlog", "channel": "Microsoft-Windows-Windows Defender/Operational"}'
    $new = "$installedConfig.new"
    try {
        if ((& $exe version) -notmatch ' v1\.[0-4]\.') { return }
        $text = [IO.File]::ReadAllText($installedConfig)
        $logs = [regex]::Matches($text, '(\s*)\{[^{}]*"eventlog"[^{}]*\}')
        if ($logs.Count -eq 0 -or $text -like '*Windows Defender/Operational*') { return }
        # It goes behind the last log of Windows, in the same way.
        $last = $logs[$logs.Count - 1]
        $space = $last.Groups[1].Value
        if (-not $space) { $space = ' ' }
        [IO.File]::WriteAllText($new, $text.Insert($last.Index + $last.Length, ",$space$entry")) # without a byte order mark
        Invoke-Program $Agent @('check-config', '--config', $new) | Out-Null
        Move-Item -LiteralPath $new -Destination $installedConfig -Force
        Write-Host "The agent now also reads the log of Microsoft Defender. $installedConfig has a new line for it."
    } catch {
        Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue
        Write-Host "NOTE: the agent doesn't read the log of Microsoft Defender yet ($($_.Exception.Message)). Add this input to ${installedConfig}: $entry"
    }
}

# A full log loses its oldest events. A larger one lasts longer while the agent is stopped.
function Set-LogSize([string] $LogName) {
    $log = Get-WinEvent -ListLog $LogName
    if ($log.MaximumSizeInBytes -lt 128MB) {
        $log.MaximumSizeInBytes = 128MB
        $log.SaveChanges()
    }
}

# Runs a small script, and returns the first of these logs that says nothing about it.
function Find-SilentLog([hashtable[]] $Logs) {
    $mark = "Sentrix $([guid]::NewGuid())"
    $since = (Get-Date).AddSeconds(-5)
    Invoke-Program 'powershell.exe' @('-NoProfile', '-Command', "'$mark'") | Out-Null
    foreach ($search in $Logs) {
        $search.StartTime = $since
        for ($try = 1; ; $try++) {
            # No event is an error that can be ignored, and a log that doesn't open one that must be caught.
            try {
                $found = @(Get-WinEvent -FilterHashtable $search -ErrorAction SilentlyContinue | Where-Object { $_.ToXml() -like "*$mark*" })
            } catch { $found = @() }
            if ($found.Count) { break }
            if ($try -ge 10) { return $search.LogName }
            Start-Sleep -Seconds 1
        }
    }
}

# Changes what Windows records, and tries it out.
function Enable-MoreLogging {
    # "Process Creation", whose name depends on the language
    Invoke-Program 'auditpol.exe' @('/set', '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}', '/success:enable') | Out-Null
    foreach ($setting in @(
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled'),
            @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging'))) {
        $key, $value = $setting
        # It would empty a key that is there already.
        if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
        New-ItemProperty -Path $key -Name $value -PropertyType DWord -Value 1 -Force | Out-Null
    }

    $programs, $scripts = 'Security', 'Microsoft-Windows-PowerShell/Operational'
    Set-LogSize $programs
    Set-LogSize $scripts
    $silent = Find-SilentLog @{ LogName = $programs; Id = 4688 }, @{ LogName = $scripts; Id = 4104 }
    if ($silent) {
        throw "The agent works, but there is nothing new in the log $silent. Start the computer again and repeat this. If it stays like that, a group policy decides what Windows records."
    }
    Write-Host 'Windows now records each start of a program with its command line, and each PowerShell script. The agent sends that too, with any passwords in it.'
}

function Get-SysmonFeature { Get-WindowsOptionalFeature -Online | Where-Object { $_.FeatureName -eq 'Sysmon' } }

# Turns on the Sysmon that is a part of newer versions of Windows, and tries it out. One
# that someone else has set up stays as it is.
function Enable-Sysmon {
    $log = 'Microsoft-Windows-Sysmon/Operational'
    $feature = Get-SysmonFeature
    $services = @(Get-Service -Name 'Sysmon*')
    if ($services.Count -and (-not $feature -or $feature.State -like 'Disabled*')) {
        Write-Host "NOTE: there is a Sysmon already that isn't the part of Windows. It stays as it is, and the agent reads its log."
        return
    }
    if (-not $feature) {
        Write-Host "NOTE: this Windows doesn't have Sysmon. Windows 11 and Windows Server 2025 do, with the latest updates. The agent works without it."
        return
    }
    if ($feature.State -ne 'Enabled') {
        Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart -WarningAction SilentlyContinue | Out-Null
        if ((Get-SysmonFeature).State -ne 'Enabled') {
            throw "The agent works, but Windows has to restart before Sysmon can. Restart the computer."
        }
    }

    # An update replaces settings that came from here, and no others. Sysmon says which it
    # uses, with their hash. The copy next to the agent tells the next update what came from here.
    $copy = Join-Path $programDir 'sysmon.xml'
    # The part of Windows brings a service, which is turned off until sysmon -i.
    if (-not @($services | Where-Object { $_.StartType -ne 'Disabled' }).Count) {
        Invoke-Program 'sysmon.exe' @('-i', $sysmonSettings) | Out-Null
    } else {
        # Some programs of Sysinternals write two bytes for each character, and the second one is zero.
        $used = ((Invoke-Program 'sysmon.exe' @('-c')) -join ' ') -replace "`0"
        if ($used -notlike "*$((Get-FileHash -LiteralPath $sysmonSettings).Hash)*") {
            if (-not (Test-Path -LiteralPath $copy) -or $used -notlike "*$((Get-FileHash -LiteralPath $copy).Hash)*") {
                Write-Host "NOTE: Sysmon has other settings than those in this package, and keeps them. The agent reads its log."
                return
            }
            Invoke-Program 'sysmon.exe' @('-c', $sysmonSettings) | Out-Null
        }
    }
    Copy-Item -LiteralPath $sysmonSettings -Destination $copy

    if (Find-SilentLog @{ LogName = $log; Id = 1 }) {
        throw "The agent works and Sysmon runs, but there is nothing in the log of Sysmon yet. Restart the computer."
    }
    Set-LogSize $log
    Write-Host 'Sysmon now records connections, DNS queries, changes in the registry and more. The agent sends that too, with the names of the websites that people visit.'
}

function Install-Agent {
    # Look at everything first, so that nothing is changed if something is missing.
    foreach ($file in @($Agent, $Config) + @(if ($Sysmon) { $sysmonSettings })) {
        if (-not (Test-Path -LiteralPath $file)) { throw "$file is missing. Unpack the whole package first." }
    }
    if (Test-Path -LiteralPath $stateDir) { Assert-OwnStateDir }
    $isEnrolled = Test-Path -LiteralPath (Join-Path $stateDir 'identity.pem')
    $isInstalled = Test-Path -LiteralPath $installedConfig
    $settings = if ($isInstalled) { $installedConfig } else { $Config }
    if ((Read-Setting $settings).state_dir -ne $stateDir) {
        throw "state_dir in $settings must be $stateDir, because only that directory is protected."
    }
    Invoke-Program $Agent @('check-config', '--config', $settings) | Out-Null

    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($service) { Stop-Service -Name $name }

    if ($isInstalled) { Add-DefenderLog }

    # Only administrators can change what is in Program Files.
    New-Item -ItemType Directory -Path $programDir -Force | Out-Null
    for ($try = 1; ; $try++) {
        try {
            Copy-Item -LiteralPath $Agent -Destination $exe
            break
        } catch {
            # Windows can hold the program for a moment after the service has stopped.
            if ($try -ge 10) { throw }
            Start-Sleep -Seconds 1
        }
    }
    $url = (Read-Setting $Config).server_url
    if (-not $isInstalled) {
        Copy-Item -LiteralPath $Config -Destination $installedConfig
    } elseif ((Read-Setting $installedConfig).server_url -ne $url) {
        if ($isEnrolled) {
            Write-Host "NOTE: the agent goes on sending to $((Read-Setting $installedConfig).server_url), as $installedConfig says. This package is for $url."
        } else {
            # An earlier try had another address. Everything else in the settings stays.
            $text = [IO.File]::ReadAllText($installedConfig) -replace '("server_url":\s*)"[^"]*"', "`$1`"$url`""
            [IO.File]::WriteAllText($installedConfig, $text) # without a byte order mark
        }
    }

    # The account NT SERVICE\siem-agent exists as soon as there is a service of that name.
    if (-not $service) {
        New-Service -Name $name -DisplayName 'Sentrix SIEM agent' -StartupType Automatic `
            -Description 'Collects logs and sends them to the SIEM.' `
            -BinaryPathName "`"$exe`" run --config `"$installedConfig`"" | Out-Null
    }
    Invoke-Program 'sc.exe' @('config', $name, 'obj=', $account) | Out-Null
    # Never give up: a host without its agent is blind.
    Invoke-Program 'sc.exe' @('failure', $name, 'reset=', '86400', 'actions=', 'restart/10000') | Out-Null
    Invoke-Program 'sc.exe' @('failureflag', $name, '1') | Out-Null

    # The state directory holds the agent's key: only the system, administrators and the agent may read it.
    if (-not (Test-Path -LiteralPath $stateDir)) {
        New-Item -ItemType Directory -Path $stateDir | Out-Null
        Invoke-Program 'icacls.exe' @($stateDir, '/setowner', "*$administrators") | Out-Null
    }
    Invoke-Program 'icacls.exe' @($stateDir, '/inheritance:r', '/grant:r',
        "*${system}:(OI)(CI)F", "*${administrators}:(OI)(CI)F", "${account}:(OI)(CI)M") | Out-Null

    # S-1-5-32-573 is the group Event Log Readers, whose name depends on the language.
    try {
        Add-LocalGroupMember -SID 'S-1-5-32-573' -Member $account
    } catch {
        # It can still be there from an earlier installation.
        if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw }
    }

    # The agent writes its own messages to the Application channel.
    $source = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$name"
    New-Item -Path $source -Force | Out-Null
    New-ItemProperty -Path $source -Name 'EventMessageFile' -PropertyType ExpandString -Value '%SystemRoot%\System32\EventCreate.exe' -Force | Out-Null
    New-ItemProperty -Path $source -Name 'TypesSupported' -PropertyType DWord -Value 7 -Force | Out-Null

    if (-not $isEnrolled) {
        Write-Host 'Paste the token from the page "Agents" and press Enter. In this window, a right click pastes.'
        Invoke-Program $exe @('enroll', '--config', $installedConfig, '--server', $Server, '--ca-fingerprint', $CaFingerprint)
    }
    Start-Service -Name $name
    Start-Sleep -Seconds 3 # a mistake that stops it does so at once
    if ((Get-Service -Name $name).Status -ne 'Running') {
        throw "The agent doesn't stay up. The Application log says why, with the source $name."
    }
    $version = Invoke-Program $exe @('version')
    if ($isEnrolled) {
        Write-Host "Updated: $version is running. Settings and identity were kept."
    } else {
        Write-Host "Done: $version is running. Look at the page `"Agents`": this computer reports there within seconds."
    }
}

$code = 0
try {
    Install-Agent
    if ($MoreLogging) { Enable-MoreLogging }
    if ($Sysmon) { Enable-Sysmon }
} catch {
    Write-Host "The installation isn't finished: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'When the cause is gone, start it again: it goes on where it stopped.'
    $code = 1
}
if ($Pause) { Read-Host 'Press Enter to close this window' | Out-Null }
exit $code
