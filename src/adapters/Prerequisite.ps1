# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The prerequisite check - ADR-0002 rules 2a, 3, 3a and 5a. Run once at startup, before any
# declaration is read or any directory call is made. Every check runs, and every unmet one is
# refused together, so one run shows the admin everything to fix.
#
# Measured on this PC, PowerShell 7.6.6, 2026-10-17:
#   - Get-Module -ListAvailable does not list GroupPolicy at all: its manifest names no
#     CompatiblePSEditions, so PowerShell 7 treats it as Windows PowerShell only. -SkipEditionCheck
#     lists it.
#   - Once the compatibility proxy has loaded (even by Get-Command New-GPO), a later
#     Import-Module -SkipEditionCheck does not replace it: New-GPO stays a Function, and with
#     -ErrorAction Stop the import throws "an alias with the name 'Get-GPPermissions' already
#     exists". So a GroupPolicy already loaded is not imported again, and the check is on what
#     New-GPO is, as rule 2a says; nothing else can see the proxy.
#   - A TCP connect to 9389 on DC01 answers in about 15 ms. A closed port or an unreachable
#     address never answers, so the probe has a timeout.

$script:PrerequisiteAdr = 'docs/adr/0002-runtime-and-stack.md'
$script:PrerequisiteYamlVersion = [version]'0.4.12'
$script:PrerequisiteWebServicesPort = 9389
$script:PrerequisiteTimeoutSeconds = 5


function Test-ActiveDirectoryWebServices {
    <#
        .SYNOPSIS
            Tells whether Active Directory Web Services accepts a TCP connection on a server.

        .DESCRIPTION
            Returns $true when a TCP connection to the port opens within 5 seconds, else $false: a
            closed or filtered port, an unreachable address or a name that does not resolve. It only
            opens the connection; it does not speak the protocol. Never throws for an unreachable
            server, so the prerequisite check can report it beside the others.

        .PARAMETER Server
            The domain controller: the PDC emulator, as every run uses (ADR-0005 rule 1).

        .PARAMETER Port
            9389, the Active Directory Web Services port. Another port only for the specs.

        .EXAMPLE
            Test-ActiveDirectoryWebServices -Server 'DC01.contoso.com'

            Returns $true when TCP 9389 answers.

        .LINK
            docs/adr/0002-runtime-and-stack.md
    #>

    # No SupportsShouldProcess: a probe changes nothing (ADR-0001 rule 8).
    # The plural is the product's name and the CONTEXT.md term; ADR-0001 rule 2 makes nouns glossary
    # terms. Decided with the user, 2026-10-17 (project decision 31).
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseSingularNouns', '',
        Justification = 'Active Directory Web Services is a product name and a glossary term'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        # The domain controller.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The port to probe.
        [Parameter()]
        [ValidateRange(1, 65535)]
        [int]$Port = $script:PrerequisiteWebServicesPort
    )

    process {
        # .NET because no cmdlet opens a TCP connection with a timeout; Test-NetConnection waits for
        # the operating system's own (about 21 seconds). WhenAny never throws, and a failed connect
        # is read from the task's state, so an unreachable server needs no catch.
        $client = [System.Net.Sockets.TcpClient]::new()
        $connect = $client.ConnectAsync($Server, $Port)
        $wait = [timespan]::FromSeconds($script:PrerequisiteTimeoutSeconds)
        $timeout = [System.Threading.Tasks.Task]::Delay($wait)
        $null = [System.Threading.Tasks.Task]::WhenAny($connect, $timeout).GetAwaiter().GetResult()
        $answered = $connect.IsCompletedSuccessfully
        $client.Dispose()

        $answered
    }
}


function Test-Prerequisite {
    <#
        .SYNOPSIS
            Checks and loads everything a run needs, and refuses with every unmet prerequisite.

        .DESCRIPTION
            Emits one GpoHammer.Prerequisite (Name, Detail) per prerequisite, in check order, when
            all are met:
              1. the ActiveDirectory module (rule 3), which it imports;
              2. the GroupPolicy module (rule 3), which it imports with -SkipEditionCheck, after
                 which New-GPO must be a Cmdlet, not the compatibility proxy's Function (rule 2a);
              3. powershell-yaml at exactly 0.4.12 (rule 5a), which it imports; another version
                 already loaded cannot be replaced in the session;
              4. Active Directory Web Services, TCP 9389, answering on -Server (rule 3a).
            Otherwise refuses with one GpoHammerException, Category Precondition, listing every unmet
            one. A module that is found but fails to load refuses at once, with the cause.

        .PARAMETER Server
            The domain controller every run reads and writes: the PDC emulator (ADR-0005 rule 1).

        .EXAMPLE
            $prerequisites = Test-Prerequisite -Server 'DC01.contoso.com'

            Returns the four met prerequisites with their versions, or refuses.

        .LINK
            docs/adr/0002-runtime-and-stack.md
    #>

    # No SupportsShouldProcess: loading modules into the session changes nothing outside it.
    [CmdletBinding()]
    [OutputType('GpoHammer.Prerequisite')]
    param (
        # The PDC emulator.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server
    )

    process {
        $unmet = [System.Collections.Generic.List[string]]::new()
        $met = [System.Collections.Generic.List[object]]::new()

        $rsat = [ordered]@{
            ActiveDirectory = "RSAT's Active Directory module"
            GroupPolicy     = "RSAT's Group Policy Management Tools"
        }

        foreach ($name in $rsat.Keys) {
            # -SkipEditionCheck, or GroupPolicy is not listed at all on PowerShell 7.
            $found = @(Get-Module -ListAvailable -SkipEditionCheck -Name $name |
                    Sort-Object -Property Version -Descending)

            if ($found.Count -eq 0) {
                $unmet.Add("Required module $name not found; install $($rsat[$name]) (rule 3)")
                continue
            }

            # A GroupPolicy already in the session is judged as it is: importing again over the
            # compatibility proxy fails on an alias clash, which would hide rule 2a's reason.
            $present = @(Get-Module -Name $name)

            try {
                if ($name -eq 'GroupPolicy' -and $present.Count -eq 0) {
                    Import-Module -Name 'GroupPolicy' -SkipEditionCheck -ErrorAction Stop
                } elseif ($name -ne 'GroupPolicy') {
                    Import-Module -Name $name -ErrorAction Stop
                }
            } catch {
                $text = "Cannot load module '$name': $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Precondition', $script:PrerequisiteAdr, $_.Exception)
            }

            if ($name -eq 'GroupPolicy') {
                $command = Get-Command -Name 'New-GPO' -ErrorAction Stop

                if ($command -isnot [System.Management.Automation.CmdletInfo]) {
                    $text = 'GroupPolicy was loaded through the Windows PowerShell compatibility session: '
                    $text += "New-GPO is a $($command.CommandType), not a Cmdlet. Start a new pwsh session and"
                    $text += ' run no GroupPolicy command before GPOHammer (rule 2a)'
                    $unmet.Add($text)
                    continue
                }
            }

            $met.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.Prerequisite'
                    Name       = $name
                    Detail     = [string]$found[0].Version
                })
        }

        $yaml = 'powershell-yaml'
        $loaded = @(Get-Module -Name $yaml)
        $installed = @(Get-Module -ListAvailable -SkipEditionCheck -Name $yaml)
        $pinned = @($installed | Where-Object -FilterScript { $_.Version -eq $script:PrerequisiteYamlVersion })
        $wrongLoaded = @($loaded | Where-Object -FilterScript { $_.Version -ne $script:PrerequisiteYamlVersion })

        if ($wrongLoaded.Count -gt 0) {
            $text = "$yaml $($wrongLoaded[0].Version) is already loaded and $script:PrerequisiteYamlVersion is"
            $text += ' required; start a new pwsh session (rule 5a)'
            $unmet.Add($text)
        } elseif ($pinned.Count -eq 0) {
            $versions = 'none'

            if ($installed.Count -gt 0) {
                $versions = @($installed | ForEach-Object -Process { [string]$_.Version }) -join ', '
            }

            $text = "Required module $yaml $script:PrerequisiteYamlVersion not found (installed: $versions); "
            $text += "Install-Module -Name $yaml -RequiredVersion $script:PrerequisiteYamlVersion (rule 5a)"
            $unmet.Add($text)
        } else {
            try {
                Import-Module -Name $yaml -RequiredVersion $script:PrerequisiteYamlVersion -ErrorAction Stop
            } catch {
                $text = "Cannot load module '$yaml': $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Precondition', $script:PrerequisiteAdr, $_.Exception)
            }

            $met.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.Prerequisite'
                    Name       = $yaml
                    Detail     = [string]$script:PrerequisiteYamlVersion
                })
        }

        $port = $script:PrerequisiteWebServicesPort

        if (Test-ActiveDirectoryWebServices -Server $Server) {
            $met.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.Prerequisite'
                    Name       = 'Active Directory Web Services'
                    Detail     = "${Server}:$port"
                })
        } else {
            $text = "Active Directory Web Services (TCP $port) on '$Server' did not answer within"
            $text += " $script:PrerequisiteTimeoutSeconds seconds; the ActiveDirectory cmdlets need it, and plain"
            $text += ' LDAP is not enough (rule 3a)'
            $unmet.Add($text)
        }

        if ($unmet.Count -gt 0) {
            $text = "Prerequisites are not met ($($unmet.Count)):"

            foreach ($line in $unmet) {
                $text += "`n  " + $line
            }

            throw [GpoHammerException]::new($text, 'Precondition', $script:PrerequisiteAdr)
        }

        foreach ($prerequisite in $met) {
            $prerequisite
        }
    }
}
