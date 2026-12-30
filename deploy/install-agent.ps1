#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Installs the Sentrix SIEM agent as a Windows service. The README describes how to use it.
.DESCRIPTION
The service runs with an account of its own, which can read the event log and write to
its state directory, and has no other rights. The script asks for the enrolment token.
#>
param(
    [Parameter(Mandatory)] [string] $Server,         # such as https://siem.example:8444
    [Parameter(Mandatory)] [string] $CaFingerprint,  # printed together with the token
    [string] $Agent,   # siem-agent.exe next to this script, unless given
    [string] $Config   # agent.json next to this script, unless given
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# Not as defaults above, where Windows PowerShell 5.1 doesn't know $PSScriptRoot yet.
if (-not $Agent) { $Agent = Join-Path $PSScriptRoot 'siem-agent.exe' }
if (-not $Config) { $Config = Join-Path $PSScriptRoot 'agent.json' }

$name = 'siem-agent'
$account = "NT SERVICE\$name"
$programDir = Join-Path $env:ProgramFiles $name
$stateDir = Join-Path $env:ProgramData $name
$exe = Join-Path $programDir 'siem-agent.exe'
$installedConfig = Join-Path $programDir 'agent.json'

# Runs a program and stops if it fails, which PowerShell doesn't do by itself.
function Invoke-Program([string] $Program, [string[]] $Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}

if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
    throw "The service $name exists already. To update the agent, stop the service, replace $exe and start it again."
}
# Any user may create a directory there and would then own what the agent keeps in it.
if (Test-Path -LiteralPath $stateDir) {
    throw "$stateDir exists already. Look at what is in it and remove it first."
}
$wanted = (Get-Content -LiteralPath $Config -Raw | ConvertFrom-Json).state_dir
if ($wanted -ne $stateDir) {
    throw "state_dir in $Config must be $stateDir, because only that directory is protected."
}
Invoke-Program $Agent @('check-config', '--config', $Config)

# Only administrators can change what is in Program Files.
New-Item -ItemType Directory -Path $programDir -Force | Out-Null
Copy-Item -LiteralPath $Agent -Destination $exe
Copy-Item -LiteralPath $Config -Destination $installedConfig

# The account NT SERVICE\siem-agent exists as soon as there is a service of that name.
New-Service -Name $name -DisplayName 'Sentrix SIEM agent' -StartupType Automatic `
    -Description 'Collects logs and sends them to the SIEM.' `
    -BinaryPathName "`"$exe`" run --config `"$installedConfig`"" | Out-Null
Invoke-Program 'sc.exe' @('config', $name, 'obj=', $account)
# Never give up: a host without its agent is blind.
Invoke-Program 'sc.exe' @('failure', $name, 'reset=', '86400', 'actions=', 'restart/10000')
Invoke-Program 'sc.exe' @('failureflag', $name, '1')

# The state directory holds the agent's key: only the system, administrators and the agent may read it.
New-Item -ItemType Directory -Path $stateDir | Out-Null
Invoke-Program 'icacls.exe' @($stateDir, '/inheritance:r', '/grant:r',
    '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "${account}:(OI)(CI)M")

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

Invoke-Program $exe @('enroll', '--config', $installedConfig, '--server', $Server, '--ca-fingerprint', $CaFingerprint)
Start-Service -Name $name
Get-Service -Name $name
