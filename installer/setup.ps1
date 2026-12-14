# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

# No #Requires line on purpose, as install.ps1: under an old pwsh the script must run far enough to
# refuse in words. Keep the syntax here to what 5.1 parses.

<#
.SYNOPSIS
    Sets GPOHammer up for this domain, or another of its forest: checks, then fills a working folder with
    the domain's policy.

.DESCRIPTION
    Run once after install.ps1, in PowerShell 7.4 or later, elevated if the working mode is folder or the
    role is Mirror.
    It checks, all before any change: powershell-yaml 0.4.12 and GPOHammer load; this computer is joined to a
    domain; Active Directory Web Services answers on the domain controller; the PDC emulator is
    found and answers; for a manage, the running account is in Domain Admins (an enabled membership,
    not deny-only; a mirror only reads the domain and needs no rights in it); in folder mode the session
    is elevated. It then asks for the working mode and the
    folder (default C:\GPOHammer\<domain DNS name>) unless they were given, and, in <folder>\policy:

      1. imports the whole domain (Import-DeclarationSet);
      2. sets the working mode in the settings file (Set-SettingsFile);
      3. syncs the scopes file (Import-ScopesFile);
      4. builds the ADMX catalog (Export-AdmxCatalog), from a folder of ADMX files it asks for (and sets
         as centralStore) when SYSVOL has no central store;
      5. writes the settings reports (Export-SettingsReport).

    Each step is skipped, with a line saying so, when it is already done, so an interrupted setup
    resumes. Then:

      6. the gMSA: a KDS root key (offered, interactive only), the account with
         this computer allowed to retrieve its password, installed and tested; then the rights it
         gets. Delegated (the default answer): setup prints the list, asks "Grant these rights?", makes
         the apply group, grants each right, reads each back, then takes the gMSA out of Domain
         Admins if an earlier setup put it there, and writes applyGroup to the settings file. "No"
         stops setup, exit 4, nothing granted. DomainAdmins: the gMSA joins -GmsaGroup, as before;
      7. the mode's own setup: folder registers the watcher's task; git-push and git-pr run git init,
         copy the workflows from Program Files\GPOHammer\patterns, commit, and print the GitHub steps;
      8. the first plan, shown as a table.

    Exit codes then also include 2: the first plan found drift.

    In a console that can draw a terminal UI, with GPOHammer loaded, a run with no -NonInteractive and no
    -Check shows the setup wizard after the checks instead of asking in text: it runs this
    script again as a child with -NonInteractive. Redirected output, a small window or -NonInteractive keep
    the text prompts.

    A folder under any AppData folder, Program Files, Program Files (x86) or the Windows folder is
    refused: Edge's folder picker will not open it.

    Exit codes: 0 done, 2 the first plan found drift, 4 a refused check (each failure is one error line),
    1 an unexpected error.
    Run it with pwsh -File: pwsh -Command reduces the exit code to 0 or 1.

.PARAMETER WorkingMode
    folder, git-push or git-pr. Left out, the mode the folder at -Path already declares (one the role may
    use) is kept; otherwise asked for, unless -NonInteractive.

.PARAMETER Path
    The working folder; its policy subfolder is where the module writes. Asked for when left out,
    unless -NonInteractive.

.PARAMETER Domain
    The DNS name of the domain to set up, which must be a domain of this computer's forest. Left out, this
    computer's domain. For another domain the folder default, the PDC emulator, the import, the gMSA, the
    apply group and the rights are that domain's; the gMSA is made there with this computer (read from its
    own domain) allowed to retrieve its password, and setup waits up to 5 minutes for its name to be known
    on this computer. The account running setup must be in Domain Admins of that domain or in Enterprise
    Admins. A folder belongs to one domain: one whose settings file names another domain is refused.

.PARAMETER Server
    The domain controller to read. Left out, the PDC emulator found from the domain.

.PARAMETER GmsaName
    The group managed service account the apply will run as. Made by the next step of setup.

.PARAMETER GmsaRights
    Delegated or DomainAdmins: the rights the gMSA gets. Delegated gives the apply group
    only the rights apply uses, and the gMSA joins it. DomainAdmins adds the gMSA to -GmsaGroup (Domain
    Admins unless named). Asked for when left out; with -NonInteractive, Delegated, and that is the
    agreement to the list, which is still printed.

.PARAMETER GmsaGroup
    The group the gMSA joins. With Delegated, the apply group, made unless it exists: GPOHammer-Apply
    unless named. With DomainAdmins, Domain Admins unless named: a group of your own must already hold
    the rights apply needs.

.PARAMETER CentralStore
    A folder of ADMX files (for example C:\Windows\PolicyDefinitions), for a domain with no central store
    in SYSVOL. Written to the settings file as centralStore, and the ADMX catalog is built from it. Left
    out, setup asks for it only when SYSVOL has no central store; with -NonInteractive that is refused.

.PARAMETER KdsRootKey
    Backdate or Wait: what to do when the forest has no KDS root key, which a gMSA needs. Backdate creates
    the key backdated 10 hours, so the gMSA works now instead of 10 hours from now (the wait lets every
    domain controller have the key first); fine in a lab or a single-DC domain, risky where replication is
    slow. Wait creates the key and stops: run setup.ps1 again in 10 hours. Left out, setup asks, and with
    -NonInteractive refuses. Ignored when the forest already has a key. The key is forest-wide and cannot
    be undone.

.PARAMETER Repository
    The GitHub repository for a git mode, as owner/name. After the commit setup creates it private with
    GitHub's gh tool when it does not exist, pushes main to it, then runs runner.ps1 for it as a child pwsh;
    exit 4 when runner.ps1 refuses (the push stands). A repository that already holds commits is refused
    for the push (to add this server as a runner, run runner.ps1 -Repository <owner/name> alone), and so is
    gh not signed in (gh auth login). Refused in folder mode. Without it, the next steps print the
    runner.ps1 command to run once the repository is pushed.
.PARAMETER Role
    Manage or Mirror. Manage is everything above. A Mirror only keeps a copy of the domain:
    it skips steps 6 and 8 (no gMSA, KDS root key, apply group or rights, no watcher task, no plan), works in
    folder or git-push mode (git-pr is refused), and writes role: mirror and the interval to the settings
    file. It needs an elevated session in both modes: it registers the scheduled task "GPOHammer mirror
    <domain>", run as SYSTEM at that interval, and starts it once (running setup again replaces it). In
    git-push mode it also makes an ed25519 deploy key under %ProgramData%\GPOHammer\mirror-key\<domain>, kept if
    one is there, and prints its public key to add to the GitHub repository with write access.
    Asked first when left out, unless -NonInteractive (then Manage) or a parameter only Manage uses
    is given (-GmsaName, -GmsaRights, -GmsaGroup, -KdsRootKey, -Repository, or -WorkingMode git-pr).

.PARAMETER MirrorInterval
    Hourly or Daily: how often a mirror imports the domain, written as PT1H or PT24H. Asked for with a
    Mirror when left out, unless -NonInteractive (then Hourly). Refused without a Mirror.

.PARAMETER ReplaceMirrorTask
    Moves the mirror's scheduled task from the folder it serves to this one; that mirror then stops. One PC
    keeps one mirror of a domain, so without this switch setup refuses (exit 4), or asks when it can. Refused
    without a Mirror.

.PARAMETER DoNotManageUnlinked
    Not recommended. The domain import then keeps every GPO that no OU, site or domain links, enabled or
    disabled, as a chosen reference GPO: plan tracks it, and apply never writes it. Without the switch an
    unlinked GPO is managed like any other. It does nothing when the domain is already imported.

.PARAMETER NonInteractive
    Never ask: a missing -WorkingMode or -Path is refused.

.PARAMETER Check
    Check only: ask nothing, change nothing, and print one JSON object on stdout (FormatVersion 1): the
    domain and its PDC emulator, every check with its result (Pass, Fail or Note), the failures a run would
    refuse with, the working mode and folder, the central store, the gMSA, each right it would grant and
    whether it is already held, and one line for each thing a run would do. A question left unanswered takes
    its default: git-pr, C:\GPOHammer\<domain DNS name>, Delegated. A missing central store or KDS root key
    is a note, not a failure: a run asks for them. Exit codes: 0 no failure, 4 failures (the JSON is still
    printed), 1 an unexpected error. It may run unelevated; folder mode then fails, as a run would.

.PARAMETER Seam
    For specs only, never for a setup. The OS, domain and module calls as scriptblocks keyed by name,
    to replace: ImportModule, DomainName, ForestDomains, PdcEmulator, TestPort, IsDomainAdmin, ProfilesRoot,
    IsElevated, Prompt, RefusalFile, ComputerSid, AccountSid, WaitSeconds,
    ImportDomain, ImportGpo, SysvolStore, SetSettings, ImportScopes, ExportCatalog, ExportReports, ComputerName,
    DomainNetbios, KdsRootKey, AddKdsRootKey, GetGmsa, NewGmsa, AllowGmsa, InstallGmsa, TestGmsa, IsGroupMember,
    AddGroupMember, GetTask, RegisterTask, GitReady, GitInit, GitCommit, GhStatus, GhRepo, NewGhRepo, GitPush,
    RunRunner, RunPlan, ShowTable, UseColour,
    GmsaRights, GpoCount, SetApplyGroup, GetApplyGroup, NewApplyGroup, DomainFacts, GpoEditLacking,
    TestCreators, GrantCreators, TestWmiFilter, GrantWmiFilter, TestLinks, GrantLinks, TestSiteLinks,
    GrantSiteLinks, TestGpoEdit, GrantGpoEdit, TestFolder, GrantFolder, InDomainAdmins, LeaveAdmins,
    LinkOrderOu, LinksBlocked, RecordClone, TerminalUi, View.

.EXAMPLE
    pwsh -File .\setup.ps1

    Checks, asks for the mode and the folder, and fills the folder.

.EXAMPLE
    pwsh -File .\setup.ps1 -NonInteractive -WorkingMode git-pr -Path D:\GPOHammer\corp

    The same, unprompted.

.EXAMPLE
    pwsh -File .\setup.ps1 -Check -WorkingMode folder -Path D:\GPOHammer\corp

    Checks what a folder-mode setup in D:\GPOHammer\corp would find and do, and prints it as JSON. Nothing
    is asked or changed.

.LINK
    https://github.com/authlabs-io/GPOHammer
#>
[CmdletBinding()]
[OutputType('None')]
param (
    # folder, git-push or git-pr.
    [Parameter()]
    [ValidateSet('folder', 'git-push', 'git-pr')]
    [string]$WorkingMode,

    # The working folder.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Path,

    # The domain of this computer's forest to set up; left out, this computer's domain.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Domain,

    # The domain controller to read.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Server,

    # The gMSA's name.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$GmsaName = 'gmsa-gpohammer',

    # A folder of ADMX files, when the domain has no central store.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$CentralStore,

    # The rights the gMSA gets.
    [Parameter()]
    [ValidateSet('Delegated', 'DomainAdmins')]
    [string]$GmsaRights,

    # The group the gMSA joins.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$GmsaGroup,

    # What to do when the forest has no KDS root key.
    [Parameter()]
    [ValidateSet('Backdate', 'Wait')]
    [string]$KdsRootKey,

    # The GitHub repository, owner/name, for a git mode.
    [Parameter()]
    [string]$Repository,
    # Manage (GPOHammer applies the YAML) or Mirror (GPOHammer only keeps a copy of the domain).
    [Parameter()]
    [ValidateSet('Manage', 'Mirror')]
    [string]$Role,

    # How often a mirror imports the domain.
    [Parameter()]
    [ValidateSet('Hourly', 'Daily')]
    [string]$MirrorInterval,

    # Move the mirror's task from another folder to this one.
    [Parameter()]
    [switch]$ReplaceMirrorTask,

    # Make every GPO that no OU, site or domain links a chosen reference GPO.
    [Parameter()]
    [switch]$DoNotManageUnlinked,

    # Never ask.
    [Parameter()]
    [switch]$NonInteractive,

    # Check only: print what a run would find and do as JSON, and change nothing.
    [Parameter()]
    [switch]$Check,

    # The calls, replaceable by a spec. Hidden: not for admins.
    [Parameter(DontShow)]
    [hashtable]$Seam = @{}
)

begin {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    # A script's information stream is silent by default; the admin should see what happened.
    $InformationPreference = 'Continue'

    # -Check prints one JSON object and nothing else: a child pwsh whose output is read writes warnings and
    # information to stdout, where a cmdlet's warning made the JSON unreadable (2026-11-18).
    if ($Check.IsPresent) {
        $InformationPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
    }

    # The GPOHammer module to call into: the newest loaded copy. A window that ran install.ps1 holds the zip's
    # copy, and setup imports the installed one beside it; & on both failed "The term 'GPOHammer GPOHammer'
    # is not recognized" (2026-11-18).
    $hammerModule = {
        @(Get-Module -Name 'GPOHammer') | Sort-Object -Stable -Property { [version]$_.Version } |
            Select-Object -Last 1
    }

    $yamlVersion = '0.4.12'
    $modes = @('folder', 'git-push', 'git-pr')

    # The calls. A spec passes -Seam to replace any of them.
    $ops = @{
        # Every installed copy of GPOHammer, on any PSModulePath folder: @{ Version; Path }, Path its manifest.
        ListModule     = {
            Get-Module -ListAvailable -Name 'GPOHammer' | ForEach-Object -Process {
                @{ Version = $_.Version; Path = $_.Path }
            }
        }
        # Emits the load error's text, or nothing. $Name may be a manifest path.
        ImportModule   = {
            param ([string]$Name, [string]$Version)

            $loadArgs = @{ Name = $Name; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'loadError' }

            if ($Version -ne '') {
                $loadArgs['RequiredVersion'] = $Version
            }

            $null = Import-Module @loadArgs

            if ($loadError.Count -gt 0) {
                $loadError[0].Exception.Message
            }
        }
        # The primary DNS suffix, empty on a workgroup computer. Not WMI in the module's sense: this
        # script is not the module (ADR-0002 bans WMI there).
        # The computer's primary DNS domain, empty in a workgroup. Not WMI (ADR-0002). A workgroup
        # computer given a DNS suffix gets past this; the PDC emulator lookup then stops it.
        DomainName     = {
            $domainDns = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName

            if (-not [string]::IsNullOrEmpty($domainDns)) {
                $domainDns
            }
        }
        PdcEmulator    = {
            param ([string]$Domain)

            $context = [System.DirectoryServices.ActiveDirectory.DirectoryContext]::new(
                [System.DirectoryServices.ActiveDirectory.DirectoryContextType]::Domain, $Domain)
            [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($context).PdcRoleOwner.Name
        }
        TestPort       = {
            param ([string]$Server, [int]$Port)

            $client = [System.Net.Sockets.TcpClient]::new()

            try {
                $client.ConnectAsync($Server, $Port).Wait(5000) -and $client.Connected
            } finally {
                $client.Dispose()
            }
        }
        # With no -Domain, Domain Admins of the account's own domain. With a -Domain (another domain of the
        # forest), Domain Admins of that domain or Enterprise Admins of the forest root, read on -Server.
        IsDomainAdmin  = {
            param ([string]$Domain, [string]$Server)

            $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            $holder = [System.Security.Principal.WindowsPrincipal]::new($identity)

            if ($Domain) {
                $targetSid = (Get-ADDomain -Identity $Domain -Server $Server).DomainSID
                $rootName = (Get-ADForest -Identity $Domain -Server $Server).RootDomain
                $rootSid = (Get-ADDomain -Identity $rootName -Server $rootName).DomainSID
                $wanted = @(
                    [System.Security.Principal.SecurityIdentifier]::new("$targetSid-512")
                    [System.Security.Principal.SecurityIdentifier]::new("$rootSid-519")
                )
                # IsInRole is false for a deny-only membership, which is what an unelevated token holds.
                @($wanted | Where-Object -FilterScript { $holder.IsInRole($_) }).Count -gt 0
            } else {
                $domainSid = $identity.User.AccountDomainSid

                if ($null -eq $domainSid) {
                    $false
                } else {
                    $adminsSid = [System.Security.Principal.SecurityIdentifier]::new(
                        [System.Security.Principal.WellKnownSidType]::AccountDomainAdminsSid, $domainSid)
                    # IsInRole is false for a deny-only membership, which is what an unelevated token holds.
                    $holder.IsInRole($adminsSid)
                }
            }
        }
        # The DNS names of the domains of this computer's forest.
        ForestDomains  = { @((Get-ADForest -Current LocalComputer).Domains) }
        # This computer's SID, read from its own domain.
        ComputerSid    = {
            param ([string]$Computer, [string]$Domain)

            [string](Get-ADComputer -Identity $Computer -Server $Domain).SID
        }
        # The SID a DOMAIN\name translates to on this computer, or nothing while the name is not known here (a
        # gMSA of another domain is not, for about 90 seconds after it is made).
        AccountSid     = {
            param ([string]$Account)

            try {
                [string]([System.Security.Principal.NTAccount]::new($Account)).Translate(
                    [System.Security.Principal.SecurityIdentifier])
            } catch {
                $notMapped = $_.Exception.GetBaseException() -is (
                    [System.Security.Principal.IdentityNotMappedException])

                if (-not $notMapped) {
                    throw
                }
            }
        }
        WaitSeconds    = {
            param ([int]$Seconds)

            Start-Sleep -Seconds $Seconds
        }
        # The folder that holds every profile (C:\Users), whose AppData folders are refused.
        ProfilesRoot   = { Split-Path -Path ([System.Environment]::GetFolderPath('UserProfile')) -Parent }
        IsElevated     = {
            $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            ([System.Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
                [System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        # True when a person sees the console: its output not redirected, NO_COLOR unset.
        UseColour      = {
            (-not [System.Console]::IsOutputRedirected) -and [string]::IsNullOrEmpty($env:NO_COLOR) -and
            $PSStyle.OutputRendering -ne 'PlainText'
        }
        Prompt         = {
            param ([string]$Question, [string]$Default)

            # A blank line first, so each question stands apart from the lines before it.
            $suffix = if ($Default -ne '') { " [$Default]" } else { '' }
            Read-Host -Prompt ("`n" + $Question + $suffix)
        }
        # Writes a refused import's rows to a new CSV file under the temp folder, and gives its path.
        RefusalFile    = {
            param ([object[]]$Row)

            $refusalFolder = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'GPOHammer')
            $null = New-Item -ItemType Directory -Force -Path $refusalFolder
            $refusalName = 'setup-refusals-{0}.csv' -f (Get-Date -Format 'yyyyMMdd-HHmmss')
            $refusalPath = [System.IO.Path]::Combine($refusalFolder, $refusalName)
            $Row | Export-Csv -LiteralPath $refusalPath -NoTypeInformation -Encoding utf8BOM
            $refusalPath
        }
        ImportDomain   = {
            param ([string]$Path, [string]$Server, [string]$Domain, [switch]$DoNotManageUnlinked)

            # Quiet: the module's "-OverridePdcEmulator: reading and writing ..." line repeats what setup
            # already said under "Working in" (decision 468).
            $importArgs = @{
                Path = $Path; Domain = $Domain; OverridePdcEmulator = $Server; InformationAction = 'Ignore'
            }

            if ($DoNotManageUnlinked) {
                $importArgs['DoNotManageUnlinked'] = $true
            }

            Import-DeclarationSet @importArgs
        }
        # Imports one GPO again into the existing policy folder, replacing its definition (decision 522).
        ImportGpo      = {
            param ([string]$Path, [string]$Server, [string]$Domain, [string]$Gpo)

            $importArgs = @{
                Path = $Path; Gpo = $Gpo; Domain = $Domain; OverridePdcEmulator = $Server
                InformationAction = 'Ignore'
            }
            Import-DeclarationSet @importArgs
        }
        # True when the domain's central store in SYSVOL holds an .admx file (decision 465).
        SysvolStore    = {
            param ([string]$Server, [string]$Domain)

            $storeFolder = "\\$Server\SYSVOL\$Domain\Policies\PolicyDefinitions"
            (Test-Path -LiteralPath $storeFolder -PathType Container) -and
            @(Get-ChildItem -LiteralPath $storeFolder -Filter '*.admx' -File).Count -gt 0
        }
        SetSettings    = {
            param (
                [string]$Path, [string]$WorkingMode, [string]$CentralStore, [string]$Role, [string]$MirrorInterval,
                [string]$Domain
            )

            $settingsArgs = @{ Path = $Path; WorkingMode = $WorkingMode; Confirm = $false }

            # The domain the folder belongs to: required in the settings file, written by the first setup.
            if ($Domain) {
                $settingsArgs['Domain'] = $Domain
            }

            if ($CentralStore) {
                $settingsArgs['CentralStore'] = $CentralStore
            }

            if ($Role) {
                $settingsArgs['Role'] = $Role
            }

            if ($MirrorInterval) {
                $settingsArgs['MirrorInterval'] = $MirrorInterval
            }

            Set-SettingsFile @settingsArgs
        }
        ImportScopes   = {
            param ([string]$Path, [string]$Server, [string]$Domain)

            $scopesArgs = @{
                Path = $Path; Domain = $Domain; OverridePdcEmulator = $Server; Confirm = $false
                InformationAction = 'Ignore'
            }
            Import-ScopesFile @scopesArgs
        }
        ExportCatalog  = {
            param ([string]$Path, [string]$Server, [string]$Domain)

            $catalogArgs = @{
                Path = $Path; Domain = $Domain; OverridePdcEmulator = $Server; Confirm = $false
                InformationAction = 'Ignore'
            }
            Export-AdmxCatalog @catalogArgs
        }
        ExportReports  = {
            param ([string]$Path)

            Export-SettingsReport -Path $Path -Confirm:$false
        }
        ComputerName   = { [System.Environment]::MachineName }
        DomainNetbios  = {
            param ([string]$Domain, [string]$Server)

            (Get-ADDomain -Identity $Domain -Server $Server).NetBIOSName
        }
        # Emits the KDS root key, or nothing.
        KdsRootKey     = { Get-KdsRootKey | Select-Object -First 1 }
        AddKdsRootKey  = {
            param ([bool]$Lab)

            if ($Lab) {
                $null = Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10))
            } else {
                $null = Add-KdsRootKey -EffectiveImmediately
            }
        }
        # Emits Name, Sid, Allowed (the sAMAccountNames of its own domain allowed to retrieve the password) and
        # AllowedSid (the SIDs allowed, of any domain, read from msDS-GroupMSAMembership), or nothing.
        GetGmsa        = {
            param ([string]$Name, [string]$Server)

            $getArgs = @{
                Filter     = "Name -eq '$Name'"
                Server     = $Server
                Properties = 'PrincipalsAllowedToRetrieveManagedPassword', 'msDS-GroupMSAMembership'
            }
            $found = Get-ADServiceAccount @getArgs

            if ($null -ne $found) {
                # A principal of another domain (this computer, for a gMSA of another domain) cannot be read on
                # $Server: only names in the gMSA's own domain are looked up.
                $ownDn = $found.DistinguishedName.Substring($found.DistinguishedName.IndexOf('DC=',
                        [System.StringComparison]::OrdinalIgnoreCase))
                $allowedName = foreach ($principal in @($found.PrincipalsAllowedToRetrieveManagedPassword)) {
                    if ($principal.EndsWith(",$ownDn", [System.StringComparison]::OrdinalIgnoreCase)) {
                        $principalObject = Get-ADObject -Identity $principal -Server $Server -Properties (
                            'sAMAccountName')
                        $principalObject.sAMAccountName
                    }
                }
                $membership = $found.'msDS-GroupMSAMembership'
                $allowedSid = @(if ($null -ne $membership) {
                        $descriptorBytes = if ($membership -is [byte[]]) {
                            $membership
                        } else {
                            $membership.GetSecurityDescriptorBinaryForm()
                        }
                        $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new(
                            $descriptorBytes, 0)
                        $allowedKind = [System.Security.AccessControl.AceQualifier]::AccessAllowed

                        foreach ($ace in @($descriptor.DiscretionaryAcl)) {
                            if ($ace.AceQualifier -eq $allowedKind) {
                                [string]$ace.SecurityIdentifier
                            }
                        }
                    })
                [pscustomobject]@{
                    Name       = $found.Name
                    Sid        = [string]$found.SID
                    Allowed    = [string[]]@($allowedName)
                    AllowedSid = [string[]]$allowedSid
                }
            }
        }
        # $ComputerDomain, when given, is the computer's own domain, where it is read; otherwise $Server's.
        NewGmsa        = {
            param ([string]$Name, [string]$Computer, [string]$Domain, [string]$Server, [string]$ComputerDomain)

            $computerServer = if ($ComputerDomain) { $ComputerDomain } else { $Server }
            $computerObject = Get-ADComputer -Identity $Computer -Server $computerServer
            $newArgs = @{
                Name                                       = $Name
                DNSHostName                                = "$Name.$Domain"
                Server                                     = $Server
                PrincipalsAllowedToRetrieveManagedPassword = $computerObject
            }
            New-ADServiceAccount @newArgs
        }
        # $ComputerDomain, when given, is the computer's own domain: the computer is read there and passed as
        # its object, which the target's domain controller cannot look up by name.
        AllowGmsa      = {
            param ([string]$Name, [string]$Computer, [string]$Server, [string]$ComputerDomain)

            $getArgs = @{
                Identity   = $Name
                Server     = $Server
                Properties = 'PrincipalsAllowedToRetrieveManagedPassword'
            }
            $found = Get-ADServiceAccount @getArgs

            if ($ComputerDomain) {
                $computerObject = Get-ADComputer -Identity $Computer -Server $ComputerDomain
                $principalList = @($found.PrincipalsAllowedToRetrieveManagedPassword) + @($computerObject)
            } else {
                $computerObject = Get-ADComputer -Identity $Computer -Server $Server
                $principalList = @($found.PrincipalsAllowedToRetrieveManagedPassword) +
                @($computerObject.DistinguishedName)
            }
            $setArgs = @{
                Identity                                   = $Name
                Server                                     = $Server
                PrincipalsAllowedToRetrieveManagedPassword = $principalList
            }
            Set-ADServiceAccount @setArgs
        }
        InstallGmsa    = {
            param ([string]$Name)

            Install-ADServiceAccount -Identity $Name
        }
        TestGmsa       = {
            param ([string]$Name)

            [bool](Test-ADServiceAccount -Identity $Name -WarningAction SilentlyContinue)
        }
        IsGroupMember  = {
            param ([string]$Group, [string]$Name, [string]$Server)

            # A loop, not .SamAccountName: on a group with no members that throws under strict mode.
            $memberName = @(foreach ($member in @(Get-ADGroupMember -Identity $Group -Server $Server)) {
                    $member.SamAccountName
                })
            $memberName -contains ($Name + '$')
        }
        AddGroupMember = {
            param ([string]$Group, [string]$Name, [string]$Server)

            $account = Get-ADServiceAccount -Identity $Name -Server $Server
            Add-ADGroupMember -Identity $Group -Members $account -Server $Server
        }
        # Emits Execute and Argument of the task, or nothing.
        GetTask        = {
            param ([string]$Name)

            $found = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
            if ($null -ne $found) {
                [pscustomobject]@{
                    Execute  = $found.Actions[0].Execute
                    Argument = $found.Actions[0].Arguments
                }
            }
        }
        # Registers the watcher's task as docs/patterns/watcher-task.ps1 does, and starts its first tick.
        RegisterTask   = {
            param ([string]$Name, [string]$Execute, [string]$Argument, [string]$PolicyFolder, [string]$Account)

            $actionArgs = @{ Execute = $Execute; Argument = $Argument; WorkingDirectory = $PolicyFolder }
            $action = New-ScheduledTaskAction @actionArgs
            $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)
            $settingsArgs = @{
                MultipleInstances  = 'IgnoreNew'
                ExecutionTimeLimit = (New-TimeSpan -Hours 1)
                StartWhenAvailable = $true
            }
            $taskSettings = New-ScheduledTaskSettingsSet @settingsArgs
            $principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType Password -RunLevel Highest
            $task = @{
                TaskName    = $Name
                Action      = $action
                Trigger     = $trigger
                Settings    = $taskSettings
                Principal   = $principal
                Description = "Applies $PolicyFolder when it changes, and re-applies it on its reapplyInterval."
            }
            $null = Register-ScheduledTask @task -Force
            Start-ScheduledTask -TaskName $Name
        }
        # Emits Execute, Argument, WorkingDirectory, Interval (as PT1H, PT24H) and UserId of the mirror's task,
        # or nothing.
        GetMirrorTask  = {
            param ([string]$Name)

            $found = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
            if ($null -ne $found) {
                $every = ''
                $repeating = @($found.Triggers | Where-Object -FilterScript {
                        $null -ne $_.Repetition -and -not [string]::IsNullOrEmpty($_.Repetition.Interval)
                    })
                if ($repeating.Count -gt 0) {
                    $every = [string]$repeating[0].Repetition.Interval
                }

                [pscustomobject]@{
                    Execute          = $found.Actions[0].Execute
                    Argument         = $found.Actions[0].Arguments
                    WorkingDirectory = [string]$found.Actions[0].WorkingDirectory
                    Interval         = $every
                    UserId           = [string]$found.Principal.UserId
                }
            }
        }
        # Registers the mirror's task as docs/patterns/mirror-task.ps1 does: as -Account (SYSTEM), every
        # -Interval from now, and starts its first run. Registering again replaces the task.
        AddMirrorTask  = {
            param (
                [string]$Name, [string]$Execute, [string]$Argument, [string]$PolicyFolder, [string]$Account,
                [string]$Interval
            )

            $actionArgs = @{ Execute = $Execute; Argument = $Argument; WorkingDirectory = $PolicyFolder }
            $action = New-ScheduledTaskAction @actionArgs
            $span = [System.Xml.XmlConvert]::ToTimeSpan($Interval)
            $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval $span
            $settingsArgs = @{
                MultipleInstances  = 'IgnoreNew'
                ExecutionTimeLimit = (New-TimeSpan -Hours 1)
                StartWhenAvailable = $true
            }
            $taskSettings = New-ScheduledTaskSettingsSet @settingsArgs
            $principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType ServiceAccount -RunLevel Highest
            $task = @{
                TaskName    = $Name
                Action      = $action
                Trigger     = $trigger
                Settings    = $taskSettings
                Principal   = $principal
                Description = "Keeps a copy of the domain in $PolicyFolder every $Interval (GPOHammer mirror)."
            }
            $null = Register-ScheduledTask @task -Force
            Start-ScheduledTask -TaskName $Name
        }
        # Emits Path and PublicKey of the deploy key at -KeyFile, or nothing when no private key is there.
        GetDeployKey   = {
            param ([string]$KeyFile)

            if (Test-Path -LiteralPath $KeyFile -PathType Leaf) {
                $publicFile = "$KeyFile.pub"
                $publicText = $null

                if (Test-Path -LiteralPath $publicFile -PathType Leaf) {
                    $publicText = (Get-Content -LiteralPath $publicFile -Raw).Trim()
                }

                [pscustomobject]@{ Path = $KeyFile; PublicKey = $publicText }
            }
        }
        # Makes an ed25519 key with no passphrase at -KeyFile, in a folder only SYSTEM and Administrators may
        # use (inheritance removed, set before the key exists). Never called when a key is held.
        NewDeployKey   = {
            param ([string]$KeyFile, [string]$Comment)

            $keyFolder = Split-Path -Path $KeyFile -Parent
            $null = New-Item -ItemType Directory -Force -Path $keyFolder
            $keyAcl = [System.Security.AccessControl.DirectorySecurity]::new()
            $keyAcl.SetAccessRuleProtection($true, $false)

            foreach ($sidType in 'LocalSystemSid', 'BuiltinAdministratorsSid') {
                $keySid = [System.Security.Principal.SecurityIdentifier]::new(
                    [System.Security.Principal.WellKnownSidType]$sidType, $null)
                $keyRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                    $keySid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
                $keyAcl.AddAccessRule($keyRule)
            }

            Set-Acl -LiteralPath $keyFolder -AclObject $keyAcl

            $keygen = Get-Command -Name 'ssh-keygen' -CommandType Application -ErrorAction SilentlyContinue
            $keygenPath = $null

            if ($null -ne $keygen) {
                $keygenPath = @($keygen)[0].Source
            } else {
                $openSsh = Join-Path -Path $env:windir -ChildPath 'System32\OpenSSH\ssh-keygen.exe'
                if (Test-Path -LiteralPath $openSsh -PathType Leaf) {
                    $keygenPath = $openSsh
                }
            }

            if ($null -eq $keygenPath) {
                throw 'ssh-keygen is not on the PATH. Install the Windows OpenSSH client or Git for Windows, ' +
                'then run setup.ps1 again.'
            }

            $null = & $keygenPath -q -t ed25519 -N '' -C $Comment -f $KeyFile
            if ($LASTEXITCODE -ne 0) {
                throw "ssh-keygen failed for $KeyFile (exit $LASTEXITCODE)."
            }
        }
        # Emits a refusal line when git is missing or has no identity to commit as, or nothing.
        GitReady       = {
            if ($null -eq (Get-Command -Name 'git' -CommandType Application -ErrorAction SilentlyContinue)) {
                'The git modes need git, which is not on the PATH. Install Git for Windows and run ' +
                'setup.ps1 again.'
            } else {
                $unset = @(foreach ($gitKey in 'user.name', 'user.email') {
                        if ([string]::IsNullOrWhiteSpace((& git config --get $gitKey))) {
                            $gitKey
                        }
                    })

                if ($unset.Count -gt 0) {
                    "Git has no $($unset -join ' or ') for the commit setup makes. Run git config " +
                    "--global user.name '<your name>' and git config --global user.email '<your email>', " +
                    'then setup.ps1 again.'
                }
            }
        }
        # main by name: the GitHub steps and the workflows say main, and git's default may be master.
        GitInit        = {
            param ([string]$Path)

            $null = & git -C $Path init --quiet --initial-branch=main
            if ($LASTEXITCODE -ne 0) {
                throw "git init failed in $Path (exit $LASTEXITCODE)."
            }
        }
        # Adds the paths that exist and commits as the running user; emits true when it committed.
        GitCommit      = {
            param ([string]$Path, [string[]]$Item, [string]$Message)

            $present = @($Item | Where-Object -FilterScript {
                    Test-Path -LiteralPath (Join-Path -Path $Path -ChildPath $_)
                })
            # core.safecrlf off: .gitattributes keeps LF, and git's "CRLF will be replaced by LF" line for each
            # imported script told the admin nothing to do (2026-11-18).
            $null = & git -C $Path -c core.safecrlf=false add -- @present
            if ($LASTEXITCODE -ne 0) {
                throw "git add failed in $Path (exit $LASTEXITCODE)."
            }

            $null = & git -C $Path diff --cached --quiet
            if ($LASTEXITCODE -eq 0) {
                $false
            } else {
                $null = & git -C $Path commit --quiet -m $Message
                if ($LASTEXITCODE -ne 0) {
                    throw "git commit failed in $Path (exit $LASTEXITCODE)."
                }

                $true
            }
        }
        # Whether gh is on the PATH and who it is signed in as: Gh and Account (empty when signed out).
        GhStatus       = {
            $account = ''
            $onPath = $null -ne (Get-Command -Name 'gh' -CommandType Application -ErrorAction SilentlyContinue)

            if ($onPath) {
                $login = & gh api user --jq .login 2>$null
                if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($login)) {
                    $account = ([string]$login).Trim()
                }
            }

            [pscustomobject]@{ Gh = $onPath; Account = $account }
        }
        # Emits Missing (no such repository), Empty (no commits) or Commits.
        GhRepo         = {
            param ([string]$Repository)

            $viewed = & gh repo view $Repository --json isEmpty 2>$null
            if ($LASTEXITCODE -ne 0) {
                'Missing'
            } elseif ((ConvertFrom-Json -InputObject ([string]($viewed -join ''))).isEmpty) {
                'Empty'
            } else {
                'Commits'
            }
        }
        # Makes the private repository. Emits what failed, or nothing.
        NewGhRepo      = {
            param ([string]$Repository)

            $null = & gh repo create $Repository --private
            if ($LASTEXITCODE -ne 0) {
                "gh repo create $Repository failed (exit $LASTEXITCODE)."
            }
        }
        # Pushes main with gh as the credential helper, so no stored credential is needed. Emits what failed,
        # or nothing.
        GitPush        = {
            param ([string]$Folder, [string]$Repository)

            $null = & git -C $Folder remote add origin "https://github.com/$Repository.git"
            if ($LASTEXITCODE -ne 0) {
                "git remote add origin failed in $Folder (exit $LASTEXITCODE)."
            } else {
                $helper = 'credential.helper=!gh auth git-credential'
                $null = & git -C $Folder -c credential.helper= -c $helper push -u origin main
                if ($LASTEXITCODE -ne 0) {
                    "git push failed in $Folder (exit $LASTEXITCODE)."
                }
            }
        }
        # Runs runner.ps1 in a child pwsh, its lines passed through as they come; emits its exit code.
        RunRunner      = {
            param ([string]$Script, [string]$Repository, [string]$GmsaName, [bool]$Quiet)

            $childArgument = @('-NoProfile', '-File', $Script, '-Repository', $Repository, '-GmsaName', $GmsaName)
            if ($Quiet) {
                $childArgument += '-NonInteractive'
            }

            & pwsh @childArgument *>&1 | ForEach-Object -Process { Write-Information -MessageData "$_" }
            $LASTEXITCODE
        }
        # Lists the clone in %ProgramData%\GPOHammer\clones.json so Invoke-Proposal finds it from any
        # prompt (decision 496 item 6). Emits Added, Present, or a refusal text for a file it cannot read.
        RecordClone    = {
            param ([string]$Folder)

            $storeFolder = Join-Path -Path $env:ProgramData -ChildPath 'GPOHammer'
            $storeFile = Join-Path -Path $storeFolder -ChildPath 'clones.json'
            $clone = @()
            $problem = $null

            if (Test-Path -LiteralPath $storeFile) {
                $storedText = [System.IO.File]::ReadAllText($storeFile)
                $stored = $null
                if (Test-Json -Json $storedText -ErrorAction Ignore) {
                    $stored = ConvertFrom-Json -InputObject $storedText
                }

                if ($null -eq $stored) {
                    $problem = 'it is not valid JSON'
                } elseif ($stored.FormatVersion -ne 1 -or $null -eq $stored.Clones) {
                    $problem = 'it is not a version 1 clone list'
                } else {
                    $clone = @($stored.Clones | ForEach-Object -Process { [string]$_ })
                }
            }

            if ($null -ne $problem) {
                "The clone list $storeFile is unreadable ($problem); fix or remove it, then run setup.ps1 again."
            } else {
                $known = @($clone | Where-Object -FilterScript { $_ -ieq $Folder })
                if ($known.Count -gt 0) {
                    'Present'
                } else {
                    $null = New-Item -ItemType Directory -Force -Path $storeFolder
                    $body = [ordered]@{ FormatVersion = 1; Clones = @(@($clone) + $Folder) }
                    $json = (ConvertTo-Json -InputObject $body -Depth 3) + "`n"
                    $partFile = "$storeFile.part"
                    [System.IO.File]::WriteAllText($partFile, $json, [System.Text.UTF8Encoding]::new($false))
                    Move-Item -LiteralPath $partFile -Destination $storeFile -Force
                    'Added'
                }
            }
        }
        RunPlan        = {
            param ([string]$Path, [string]$Server, [string]$Domain, [bool]$AllowUnbound)

            $planArgs = @{
                Mode = 'Plan'; Path = $Path; Domain = $Domain; OverridePdcEmulator = $Server
                InformationAction = 'Ignore'
            }
            if ($AllowUnbound) {
                $planArgs['AllowUnboundGpo'] = $true
            }

            Invoke-GpoHammer @planArgs
        }
        ShowTable      = {
            param ([object]$Result)

            (ConvertTo-ResultTable -RunResult $Result | Out-String).TrimEnd()
        }
        # The apply group and its delegated rights (decision 489 item 3). Each right is a pair: Test<Right>,
        # true when held (an allow entry, explicit or inherited, or a membership), and Grant<Right>. -Group
        # is the apply group's account name. Specs: tests/installer/setuprights.Tests.ps1.
        # Emits Sid and Name of the group with that account name, or nothing.
        GetApplyGroup  = {
            param ([string]$Name, [string]$Server)

            $quotedName = $Name.Replace("'", "''")
            $foundGroup = @(Get-ADGroup -Filter "sAMAccountName -eq '$quotedName'" -Server $Server)

            if ($foundGroup.Count -gt 0) {
                [pscustomobject]@{ Sid = [string]$foundGroup[0].SID; Name = [string]$foundGroup[0].SamAccountName }
            }
        }
        # A global security group in the domain's Users container; emits its Sid and Name.
        NewApplyGroup  = {
            param ([string]$Name, [string]$Server)

            $facts = & $ops['DomainFacts'] -Server $Server
            $newArgs = @{
                Name           = $Name
                SamAccountName = $Name
                GroupScope     = 'Global'
                GroupCategory  = 'Security'
                Path           = $facts.UsersDn
                Description    = 'Holds the gMSA GPOHammer applies as; setup granted it the rights it listed.'
                Server         = $Server
                PassThru       = $true
            }
            $madeGroup = New-ADGroup @newArgs
            [pscustomobject]@{ Sid = [string]$madeGroup.SID; Name = [string]$madeGroup.SamAccountName }
        }
        # The domain's DN, SID and Users container, and the forest's configuration and schema DNs.
        DomainFacts    = {
            param ([string]$Server)

            $domainFound = Get-ADDomain -Server $Server
            $rootDse = Get-ADRootDSE -Server $Server
            [pscustomobject]@{
                Dn       = [string]$domainFound.DistinguishedName
                Sid      = [string]$domainFound.DomainSID
                UsersDn  = [string]$domainFound.UsersContainer
                DnsRoot  = [string]$domainFound.DNSRoot
                ConfigDn = [string]$rootDse.configurationNamingContext
                SchemaDn = [string]$rootDse.schemaNamingContext
            }
        }
        # A class's or attribute's schemaIDGUID, read from the schema: never a literal.
        SchemaGuid     = {
            param ([string]$Name, [string]$SchemaDn, [string]$Server)

            $schemaArgs = @{
                SearchBase = $SchemaDn
                LDAPFilter = "(lDAPDisplayName=$Name)"
                Properties = 'schemaIDGUID'
                Server     = $Server
            }
            $schemaFound = @(Get-ADObject @schemaArgs)

            if ($schemaFound.Count -ne 1) {
                throw [System.InvalidOperationException]::new(
                    "The schema at $Server has no class or attribute $Name.")
            }

            [guid]::new([byte[]]$schemaFound[0].schemaIDGUID)
        }
        # An object's access list, read through a drive bound to the server: the AD: drive binds to a DC of
        # its own choosing. With -Rule, adds each entry and writes the list back. Emits the list.
        ObjectAccess   = {
            param ([string]$DistinguishedName, [string]$Server, [object[]]$Rule = @())

            $accessDrive = 'GpoHammerSetup' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            $driveArgs = @{
                Name = $accessDrive; PSProvider = 'ActiveDirectory'; Root = '//RootDSE/'; Server = $Server
            }
            $null = New-PSDrive @driveArgs

            try {
                # -Path, not -LiteralPath: Set-Acl -LiteralPath loses the drive's server. A DN holds no
                # wildcard.
                $accessPath = "${accessDrive}:\$DistinguishedName"
                $accessList = Get-Acl -Path $accessPath

                if ($Rule.Count -gt 0) {
                    foreach ($accessRule in $Rule) {
                        $accessList.AddAccessRule($accessRule)
                    }

                    Set-Acl -Path $accessPath -AclObject $accessList
                }

                $accessList
            } finally {
                Remove-PSDrive -Name $accessDrive -Force
            }
        }
        # True when an access list holds each wanted entry for its trustee: an allow entry, explicit or
        # inherited, with at least its rights, its object type or none (every one), its inherited object
        # type or none, and its inheritance or All.
        AccessHeld     = {
            param ([object]$Access, [object[]]$Rule)

            $sidType = [System.Security.Principal.SecurityIdentifier]
            $presentRule = @($Access.GetAccessRules($true, $true, $sidType))
            $allowType = [System.Security.AccessControl.AccessControlType]::Allow
            $everyReach = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All
            $missingRule = @(foreach ($wantedRule in $Rule) {
                    $wantedMask = [int]$wantedRule.ActiveDirectoryRights
                    $coveringRule = @(foreach ($candidate in $presentRule) {
                            if ($candidate.AccessControlType -eq $allowType -and
                                $candidate.IdentityReference.Value -eq $wantedRule.IdentityReference.Value -and
                                ([int]$candidate.ActiveDirectoryRights -band $wantedMask) -eq $wantedMask -and
                                ($candidate.ObjectType -eq [guid]::Empty -or
                                $candidate.ObjectType -eq $wantedRule.ObjectType) -and
                                ($candidate.InheritedObjectType -eq [guid]::Empty -or
                                $candidate.InheritedObjectType -eq $wantedRule.InheritedObjectType) -and
                                ($candidate.InheritanceType -eq $wantedRule.InheritanceType -or
                                $candidate.InheritanceType -eq $everyReach)) {
                                $candidate
                            }
                        })

                    if ($coveringRule.Count -eq 0) {
                        $wantedRule
                    }
                })
            $missingRule.Count -eq 0
        }
        # The object and the entries of an access-list right: WmiFilters (create and delete msWMI-Som
        # objects under CN=SOM, full control of each), Links (write gPLink and gPOptions on the domain head
        # and every object below it) or SiteLinks (the same on CN=Sites). Emits Dn and Rule.
        RightAccess    = {
            param ([string]$Right, [string]$Group, [string]$Server)

            $facts = & $ops['DomainFacts'] -Server $Server
            $trustee = [System.Security.Principal.SecurityIdentifier]::new(
                [string](Get-ADGroup -Identity $Group -Server $Server).SID)
            $allowType = [System.Security.AccessControl.AccessControlType]::Allow
            $adRight = [System.DirectoryServices.ActiveDirectoryRights]
            $reach = [System.DirectoryServices.ActiveDirectorySecurityInheritance]
            $ruleType = [System.DirectoryServices.ActiveDirectoryAccessRule]

            if ($Right -eq 'WmiFilters') {
                $somGuid = & $ops['SchemaGuid'] -Name 'msWMI-Som' -SchemaDn $facts.SchemaDn -Server $Server
                $childRight = [System.DirectoryServices.ActiveDirectoryRights]($adRight::CreateChild -bor
                    $adRight::DeleteChild)
                [pscustomobject]@{
                    Dn   = "CN=SOM,CN=WMIPolicy,CN=System,$($facts.Dn)"
                    Rule = @(
                        $ruleType::new($trustee, $childRight, $allowType, $somGuid, $reach::None)
                        $ruleType::new($trustee, $adRight::GenericAll, $allowType, $reach::Descendents, $somGuid)
                    )
                }
            } else {
                $linkDn = if ($Right -eq 'Links') { $facts.Dn } else { "CN=Sites,$($facts.ConfigDn)" }
                $linkRule = foreach ($attributeName in 'gPLink', 'gPOptions') {
                    $schemaArgs = @{ Name = $attributeName; SchemaDn = $facts.SchemaDn; Server = $Server }
                    $attributeGuid = & $ops['SchemaGuid'] @schemaArgs
                    $ruleType::new($trustee, $adRight::WriteProperty, $allowType, $attributeGuid, $reach::All)
                }
                [pscustomobject]@{ Dn = $linkDn; Rule = @($linkRule) }
            }
        }
        TestCreators   = {
            param ([string]$Group, [string]$Server)

            # Group Policy Creator Owners by SID (-520), never by its name, which is localised.
            $facts = & $ops['DomainFacts'] -Server $Server
            $creatorsSid = [System.Security.Principal.SecurityIdentifier]::new($facts.Sid + '-520')
            $creators = Get-ADGroup -Identity $creatorsSid -Properties 'member' -Server $Server
            $applyFound = Get-ADGroup -Identity $Group -Server $Server
            @($creators.member) -contains $applyFound.DistinguishedName
        }
        GrantCreators  = {
            param ([string]$Group, [string]$Server)

            $facts = & $ops['DomainFacts'] -Server $Server
            $creatorsSid = [System.Security.Principal.SecurityIdentifier]::new($facts.Sid + '-520')
            $applyFound = Get-ADGroup -Identity $Group -Server $Server
            Add-ADGroupMember -Identity $creatorsSid -Members $applyFound -Server $Server
        }
        TestWmiFilter  = {
            param ([string]$Group, [string]$Server)

            $target = & $ops['RightAccess'] -Right 'WmiFilters' -Group $Group -Server $Server
            $present = & $ops['ObjectAccess'] -DistinguishedName $target.Dn -Server $Server
            & $ops['AccessHeld'] -Access $present -Rule $target.Rule
        }
        GrantWmiFilter = {
            param ([string]$Group, [string]$Server)

            $target = & $ops['RightAccess'] -Right 'WmiFilters' -Group $Group -Server $Server
            $null = & $ops['ObjectAccess'] -DistinguishedName $target.Dn -Server $Server -Rule $target.Rule
        }
        TestLinks      = {
            param ([string]$Group, [string]$Server)

            $target = & $ops['RightAccess'] -Right 'Links' -Group $Group -Server $Server
            $present = & $ops['ObjectAccess'] -DistinguishedName $target.Dn -Server $Server
            & $ops['AccessHeld'] -Access $present -Rule $target.Rule
        }
        GrantLinks     = {
            param ([string]$Group, [string]$Server)

            $target = & $ops['RightAccess'] -Right 'Links' -Group $Group -Server $Server
            $null = & $ops['ObjectAccess'] -DistinguishedName $target.Dn -Server $Server -Rule $target.Rule
        }
        # The distinguished names of the OUs that hold a link order file in the policy folder: each scope
        # in scopes.yaml, named as import names its link order (decision 303), kept when that file is in
        # links and the scope is an OU (not the domain head, not a site).
        LinkOrderOu    = {
            param ([string]$Path)

            $scopesFile = Join-Path -Path $Path -ChildPath 'scopes.yaml'
            $linkFolder = Join-Path -Path $Path -ChildPath 'links'

            if ((Test-Path -LiteralPath $scopesFile -PathType Leaf) -and
                (Test-Path -LiteralPath $linkFolder -PathType Container)) {
                # Get-ScopesFile and New-LinkOrderFileName are the module's own, not exported.
                $inModule = {
                    param ([string]$ScopesPath)

                    foreach ($recorded in (Get-ScopesFile -Path $ScopesPath).Scope) {
                        if ($recorded.DistinguishedName -match '^OU=') {
                            [pscustomobject]@{
                                Dn   = $recorded.DistinguishedName
                                Name = New-LinkOrderFileName -DistinguishedName $recorded.DistinguishedName
                            }
                        }
                    }
                }
                $scopeName = @(& (& $hammerModule) $inModule $scopesFile)

                foreach ($scopeFound in $scopeName) {
                    $orderFile = Join-Path -Path $linkFolder -ChildPath "$($scopeFound.Name).yaml"

                    if (Test-Path -LiteralPath $orderFile -PathType Leaf) {
                        $scopeFound.Dn
                    }
                }
            }
        }
        # Of the given OUs, those whose access list blocks inherited permissions (protected) and holds no
        # write of gPLink and gPOptions for the group on the OU itself or inherited (decision 489 item
        # 3.7). An OU that inherits holds the right from the domain head, so it is never listed.
        LinksBlocked   = {
            param ([string]$Group, [string]$Server, [string[]]$DistinguishedName)

            $target = & $ops['RightAccess'] -Right 'Links' -Group $Group -Server $Server
            $ruleType = [System.DirectoryServices.ActiveDirectoryAccessRule]
            $thisObject = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None
            # The right on the OU alone is enough (what dsacls grants without /I), so ask for that reach.
            $ouRule = @(foreach ($domainRule in $target.Rule) {
                    $ruleType::new($domainRule.IdentityReference, $domainRule.ActiveDirectoryRights,
                        $domainRule.AccessControlType, $domainRule.ObjectType, $thisObject)
                })

            foreach ($ouDn in $DistinguishedName) {
                $present = & $ops['ObjectAccess'] -DistinguishedName $ouDn -Server $Server

                $heldHere = & $ops['AccessHeld'] -Access $present -Rule $ouRule

                if ($present.AreAccessRulesProtected -and -not $heldHere) {
                    $ouDn
                }
            }
        }
        TestSiteLinks  = {
            param ([string]$Group, [string]$Server)

            $target = & $ops['RightAccess'] -Right 'SiteLinks' -Group $Group -Server $Server
            $present = & $ops['ObjectAccess'] -DistinguishedName $target.Dn -Server $Server
            & $ops['AccessHeld'] -Access $present -Rule $target.Rule
        }
        # Throws UnauthorizedAccessException, writing nothing, when this account may not write the access
        # list of CN=Sites (Enterprise Admins may), so setup can say what to run instead.
        GrantSiteLinks = {
            param ([string]$Group, [string]$Server)

            $target = & $ops['RightAccess'] -Right 'SiteLinks' -Group $Group -Server $Server
            # sDRightsEffective (MS-ADTS 3.1.1.4.5.4) holds DACL_SECURITY_INFORMATION (4) when this account
            # may write the access list. A constructed attribute: read it with a base search.
            $effectiveArgs = @{
                SearchBase  = $target.Dn
                SearchScope = 'Base'
                Filter      = '*'
                Properties  = 'sDRightsEffective'
                Server      = $Server
            }
            $effective = Get-ADObject @effectiveArgs

            if (([int]$effective.sDRightsEffective -band 4) -eq 0) {
                throw [System.UnauthorizedAccessException]::new(
                    "This account may not change the access list of $($target.Dn); Enterprise Admins may.")
            }

            $null = & $ops['ObjectAccess'] -DistinguishedName $target.Dn -Server $Server -Rule $target.Rule
        }
        # The number of GPOs on which the group lacks Edit settings, delete, modify security: GPMC's
        # Delegation tab form or more, on the AD object. A GPO this account cannot read counts as lacking.
        # A folder's access list, the access entries alone, so only the DACL is written back and never the
        # owner (as apply writes a GPT folder's). With -Rule, adds each entry and writes the list. Emits it.
        FolderAccess   = {
            param ([string]$Path, [object[]]$Rule = @())

            $folderInfo = [System.IO.DirectoryInfo]::new($Path)
            $accessOnly = [System.Security.AccessControl.AccessControlSections]::Access
            $folderList = [System.IO.FileSystemAclExtensions]::GetAccessControl($folderInfo, $accessOnly)

            if ($Rule.Count -gt 0) {
                foreach ($folderRule in $Rule) {
                    $folderList.AddAccessRule($folderRule)
                }

                [System.IO.FileSystemAclExtensions]::SetAccessControl($folderInfo, $folderList)
            }

            $folderList
        }
        # Each GPO with GPMC's Delegation-tab entry for Edit settings, delete, modify security on its AD
        # object and on its GPT folder on the server: the entries, and whether each side holds its own.
        # Never Set-GPPermission, which rebuilds the whole folder list from AD (decision 489 item 3).
        GpoEditTarget  = {
            param ([string]$Group, [string]$Server)

            $facts = & $ops['DomainFacts'] -Server $Server
            $trustee = [System.Security.Principal.SecurityIdentifier]::new(
                [string](Get-ADGroup -Identity $Group -Server $Server).SID)
            $allowType = [System.Security.AccessControl.AccessControlType]::Allow
            $editRight = [System.DirectoryServices.ActiveDirectoryRights](
                'CreateChild, DeleteChild, ListChildren, ReadProperty, WriteProperty, Delete, ReadControl, ' +
                'WriteDacl, WriteOwner')
            $editRule = [System.DirectoryServices.ActiveDirectoryAccessRule]::new($trustee, $editRight,
                $allowType, [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All)
            $fullControl = [System.Security.AccessControl.FileSystemRights]::FullControl
            $bothInherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
            $noPropagation = [System.Security.AccessControl.PropagationFlags]::None
            $folderRule = [System.Security.AccessControl.FileSystemAccessRule]::new($trustee, $fullControl,
                $bothInherit, $noPropagation, $allowType)
            $policiesFolder = "\\$Server\SYSVOL\$($facts.DnsRoot)\Policies"
            # Every object below CN=Policies, not a filter on objectClass: an object this account cannot read
            # comes back as its DN alone, and such a filter drops it.
            $containerArgs = @{
                SearchBase  = "CN=Policies,CN=System,$($facts.Dn)"
                SearchScope = 'OneLevel'
                Filter      = '*'
                Properties  = 'nTSecurityDescriptor'
                Server      = $Server
            }

            foreach ($container in @(Get-ADObject @containerArgs)) {
                $descriptor = $container.PSObject.Properties['nTSecurityDescriptor']
                $directoryHeld = $null -ne $descriptor -and $null -ne $descriptor.Value -and
                (& $ops['AccessHeld'] -Access $descriptor.Value -Rule @($editRule))
                $containerName = ([string]$container.DistinguishedName -split ',', 2)[0] -replace '^CN=', ''
                $gptPath = "$policiesFolder\$containerName"
                $folderHeld = $false

                foreach ($present in @((& $ops['FolderAccess'] -Path $gptPath).GetAccessRules($true, $true,
                            [System.Security.Principal.SecurityIdentifier]))) {
                    if ($present.AccessControlType -eq $allowType -and
                        $present.IdentityReference.Value -eq $trustee.Value -and
                        ($present.FileSystemRights -band $fullControl) -eq $fullControl -and
                        ($present.InheritanceFlags -band $bothInherit) -eq $bothInherit -and
                        $present.PropagationFlags -eq $noPropagation) {
                        $folderHeld = $true
                    }
                }

                [pscustomobject]@{
                    Dn            = [string]$container.DistinguishedName
                    Folder        = $gptPath
                    DirectoryRule = $editRule
                    FolderRule    = $folderRule
                    DirectoryHeld = [bool]$directoryHeld
                    FolderHeld    = $folderHeld
                }
            }
        }
        # The number of GPOs lacking the entry on either side.
        GpoEditLacking = {
            param ([string]$Group, [string]$Server)

            @(& $ops['GpoEditTarget'] -Group $Group -Server $Server | Where-Object -FilterScript {
                    -not ($_.DirectoryHeld -and $_.FolderHeld)
                }).Count
        }
        TestGpoEdit    = {
            param ([string]$Group, [string]$Server)

            (& $ops['GpoEditLacking'] -Group $Group -Server $Server) -eq 0
        }
        # Adds the entry where a side lacks it, and changes no other entry. Emits the GUID of each GPO whose
        # directory list it wrote: AD may store that list in another form than the import read (decision 522).
        GrantGpoEdit   = {
            param ([string]$Group, [string]$Server)

            foreach ($target in @(& $ops['GpoEditTarget'] -Group $Group -Server $Server)) {
                if (-not $target.DirectoryHeld) {
                    $directoryArgs = @{
                        DistinguishedName = $target.Dn; Server = $Server; Rule = @($target.DirectoryRule)
                    }
                    $null = & $ops['ObjectAccess'] @directoryArgs
                    ($target.Dn -split ',', 2)[0] -replace '^CN=', ''
                }

                if (-not $target.FolderHeld) {
                    $null = & $ops['FolderAccess'] -Path $target.Folder -Rule @($target.FolderRule)
                }
            }
        }
        # The working folder in folder mode (decision 489 item 11): the group's Modify entry, inherited by
        # every file and folder below. Setup wrote the folder's files as the admin, and the server's default
        # list lets other accounts add files but not change those. Never ownership: that would let the
        # gMSA rewrite the list. Held when an allow entry, explicit or inherited, gives at least Modify and
        # reaches files and folders.
        TestFolder     = {
            param ([string]$Group, [string]$Server, [string]$Path)

            $trustee = [string](Get-ADGroup -Identity $Group -Server $Server).SID
            $modifyMask = [int][System.Security.AccessControl.FileSystemRights]::Modify
            $bothInherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
            $sidType = [System.Security.Principal.SecurityIdentifier]
            $allowType = [System.Security.AccessControl.AccessControlType]::Allow
            $presentRule = @((& $ops['FolderAccess'] -Path $Path).GetAccessRules($true, $true, $sidType))
            $coveringRule = @(foreach ($candidate in $presentRule) {
                    if ($candidate.AccessControlType -eq $allowType -and
                        $candidate.IdentityReference.Value -eq $trustee -and
                        ([int]$candidate.FileSystemRights -band $modifyMask) -eq $modifyMask -and
                        $candidate.InheritanceFlags -eq $bothInherit -and
                        $candidate.PropagationFlags -eq [System.Security.AccessControl.PropagationFlags]::None) {
                        $candidate
                    }
                })
            $coveringRule.Count -gt 0
        }
        GrantFolder    = {
            param ([string]$Group, [string]$Server, [string]$Path)

            $trustee = [System.Security.Principal.SecurityIdentifier]::new(
                [string](Get-ADGroup -Identity $Group -Server $Server).SID)
            $folderRule = [System.Security.AccessControl.FileSystemAccessRule]::new($trustee,
                [System.Security.AccessControl.FileSystemRights]::Modify,
                [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow)
            $null = & $ops['FolderAccess'] -Path $Path -Rule @($folderRule)
        }
        # True when the gMSA is a direct member of Domain Admins, by SID (-512), never by its name.
        InDomainAdmins = {
            param ([string]$Name, [string]$Server)

            $facts = & $ops['DomainFacts'] -Server $Server
            $adminsSid = [System.Security.Principal.SecurityIdentifier]::new($facts.Sid + '-512')
            $admins = Get-ADGroup -Identity $adminsSid -Properties 'member' -Server $Server
            $gmsaFound = Get-ADServiceAccount -Identity $Name -Server $Server
            @($admins.member) -contains $gmsaFound.DistinguishedName
        }
        LeaveAdmins    = {
            param ([string]$Name, [string]$Server)

            $facts = & $ops['DomainFacts'] -Server $Server
            $adminsSid = [System.Security.Principal.SecurityIdentifier]::new($facts.Sid + '-512')
            $gmsaFound = Get-ADServiceAccount -Identity $Name -Server $Server
            Remove-ADGroupMember -Identity $adminsSid -Members $gmsaFound -Server $Server -Confirm:$false
        }
        # The rights list (src/data/gmsa-rights.json), read from the loaded module's folder.
        GmsaRights     = {
            $dataFolder = Join-Path -Path (& $hammerModule).ModuleBase -ChildPath 'data'
            $rightsFile = Join-Path -Path $dataFolder -ChildPath 'gmsa-rights.json'
            @(Get-Content -LiteralPath $rightsFile -Raw | ConvertFrom-Json)
        }
        # The number of GPOs: every object below CN=Policies, as GpoEditLacking counts them.
        GpoCount       = {
            param ([string]$Server)

            $facts = & $ops['DomainFacts'] -Server $Server
            $countArgs = @{
                SearchBase  = "CN=Policies,CN=System,$($facts.Dn)"
                SearchScope = 'OneLevel'
                Filter      = '*'
                Server      = $Server
            }
            @(Get-ADObject @countArgs).Count
        }
        # Writes applyGroup (a SID and its name) to the settings file.
        SetApplyGroup  = {
            param ([string]$Path, [string]$Sid, [string]$Name, [string]$Domain)

            # Set-SettingsFile reads a principal's Sid and Name; New-Principal is the module's own, not exported.
            $principal = [pscustomobject]@{ PSTypeName = 'GpoHammer.Principal'; Sid = $Sid; Name = $Name }
            $applyArgs = @{ Path = $Path; ApplyGroup = $principal; Confirm = $false }

            if ($Domain) {
                $applyArgs['Domain'] = $Domain
            }

            $null = Set-SettingsFile @applyArgs
        }
        # True when this console can draw the terminal UI and the GPOHammer module is loaded to draw it.
        TerminalUi     = {
            param ([string]$ModulePath)

            $null = $ModulePath
            $drawable = $false
            $uiModule = & $hammerModule

            if ($null -ne $uiModule) {
                $drawable = [bool](& $uiModule {
                        $null -ne (Get-Command -Name Import-TerminalUi -ErrorAction SilentlyContinue) -and
                        (Import-TerminalUi).Usable
                    })
            }

            $drawable
        }
        # Runs the setup view inside the module's scope; emits its result object.
        View           = {
            param ([string]$Name, [hashtable]$ViewArgument)

            $null = $Name
            $uiModule = & $hammerModule
            & $uiModule { param ($viewSplat) Invoke-SetupView @viewSplat } $ViewArgument
        }
    }

    foreach ($seamKey in $Seam.Keys) {
        if (-not $ops.ContainsKey($seamKey)) {
            throw [System.ArgumentException]::new("Unknown -Seam entry '$seamKey'.")
        }

        $ops[$seamKey] = $Seam[$seamKey]
    }

    # Refuses: one error line per text, then exit 4 (a refusal is a result, not a bug).
    $refuse = {
        param ([string[]]$RefusalLine)

        $ErrorActionPreference = 'Continue'

        foreach ($refusalText in $RefusalLine) {
            $refusalRecord = [System.Management.Automation.ErrorRecord]::new(
                [System.InvalidOperationException]::new($refusalText), 'GPOHammer.Setup.Refused',
                [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
            $PSCmdlet.WriteError($refusalRecord)
        }

        exit 4
    }

    # Colour only for a person at a console (decision 468): never with -NonInteractive, a redirect or NO_COLOR.
    $useColour = (-not $NonInteractive.IsPresent) -and [bool](& $ops['UseColour'])

    $paint = {
        param ([string]$PaintText, [string]$PaintStyle)

        if ($useColour) {
            $PaintStyle + $PaintText + $PSStyle.Reset
        } else {
            $PaintText
        }
    }

    # One line, or several, on the information stream. Tone: Heading (a blank line, then the section's
    # name), Step (indented), Skip (indented, dimmed), Done or Attention (a blank line, then the line
    # in green or yellow), Raw (as given).
    $say = {
        param ([string]$SayText, [string]$Tone = 'Step')

        switch ($Tone) {
            'Heading' {
                Write-Information -MessageData ''
                Write-Information -MessageData (& $paint -PaintText $SayText -PaintStyle (
                        $PSStyle.Bold + $PSStyle.Foreground.Cyan))
            }
            'Done' {
                Write-Information -MessageData ''
                Write-Information -MessageData (& $paint -PaintText $SayText -PaintStyle (
                        $PSStyle.Bold + $PSStyle.Foreground.Green))
            }
            'Attention' {
                Write-Information -MessageData ''
                Write-Information -MessageData (& $paint -PaintText $SayText -PaintStyle (
                        $PSStyle.Bold + $PSStyle.Foreground.Yellow))
            }
            'Raw' {
                Write-Information -MessageData $SayText
            }
            default {
                foreach ($sayLine in ($SayText -split "`n")) {
                    $shown = $sayLine.TrimEnd()

                    if ($Tone -eq 'Skip') {
                        $shown = & $paint -PaintText $shown -PaintStyle $PSStyle.Dim
                    }

                    Write-Information -MessageData ('  ' + $shown)
                }
            }
        }
    }

    # What the admin does next, said at the end: each step's text lines (the first numbered), then its
    # commands, in colour, under them.
    $nextStep = [System.Collections.Generic.List[object]]::new()

    $sayNext = {
        & $say -SayText 'Next' -Tone 'Heading'

        for ($stepIndex = 0; $stepIndex -lt $nextStep.Count; $stepIndex++) {
            $stepText = @($nextStep[$stepIndex].Text)
            Write-Information -MessageData ''
            Write-Information -MessageData ("  $($stepIndex + 1). " + $stepText[0])

            foreach ($textLine in @($stepText | Select-Object -Skip 1)) {
                Write-Information -MessageData ('     ' + $textLine)
            }

            foreach ($commandLine in @($nextStep[$stepIndex].Command)) {
                Write-Information -MessageData ('       ' + (& $paint -PaintText $commandLine -PaintStyle (
                            $PSStyle.Foreground.Cyan)))
            }
        }

        Write-Information -MessageData ''
    }

    # The one place that prompts (decision 452 item 6): a question, an optional default; the answer.
    $ask = {
        param ([string]$Question, [string]$Default)

        # In colour: the first line bold, each choice's name (an indented first word) cyan, the question
        # itself (the last line) yellow.
        $questionLine = @($Question -split "`n")
        $shownLine = for ($lineIndex = 0; $lineIndex -lt $questionLine.Count; $lineIndex++) {
            $plainLine = $questionLine[$lineIndex]

            if ($lineIndex -eq $questionLine.Count - 1) {
                & $paint -PaintText $plainLine -PaintStyle ($PSStyle.Bold + $PSStyle.Foreground.Yellow)
            } elseif ($lineIndex -eq 0) {
                & $paint -PaintText $plainLine -PaintStyle $PSStyle.Bold
            } elseif ($plainLine -match '^(  )(\S+)(.*)$') {
                $Matches[1] + (& $paint -PaintText $Matches[2] -PaintStyle $PSStyle.Foreground.Cyan) + $Matches[3]
            } else {
                $plainLine
            }
        }

        $answer = [string](& $ops['Prompt'] -Question (@($shownLine) -join "`n") -Default $Default)

        if ($answer.Trim() -eq '') {
            $Default
        } else {
            $answer.Trim()
        }
    }

    # "1 GPO definition", "2 GPO definitions".
    $count = {
        param ([int]$Number, [string]$Singular, [string]$Plural)

        $noun = if ($Number -eq 1) { $Singular } else { $Plural }
        "$Number $noun"
    }

    # One row of -Check's Checks: what was checked, Pass, Fail or Note, and the failure, the note or a fact.
    $checkRowOf = {
        param ([string]$RowText, [string]$RowResult, [string]$RowDetail)

        [ordered]@{ Text = $RowText; Result = $RowResult; Detail = $RowDetail }
    }

    # Step 3, the checks that need no answer: every failure, as lines, and every check made, as a row.
    # Sets $domainName and $pdcName in the caller's scope through the returned object.
    $checkDomain = {
        $failureLine = [System.Collections.Generic.List[string]]::new()
        $rowLine = [System.Collections.Generic.List[object]]::new()

        # A check's row, and its failure line when it failed.
        $addRow = {
            param ([string]$AddText, [bool]$AddPassed, [string]$AddFailure, [string]$AddFact)

            if ($AddPassed) {
                $rowLine.Add((& $checkRowOf -RowText $AddText -RowResult 'Pass' -RowDetail $AddFact))
            } else {
                $failureLine.Add($AddFailure)
                $rowLine.Add((& $checkRowOf -RowText $AddText -RowResult 'Fail' -RowDetail $AddFailure))
            }
        }

        # GPOHammer by its newest installed copy, not the first PSModulePath folder holding one: a copy in the
        # profile's Modules folder comes first on the path and would win over the one install put in Program Files.
        $newestModule = @(& $ops['ListModule']) | Sort-Object -Property { [version]$_.Version } |
            Select-Object -Last 1
        $moduleTarget = if ($null -eq $newestModule) { 'GPOHammer' } else { $newestModule.Path }

        $moduleLoads = @(@('powershell-yaml', $yamlVersion, 'powershell-yaml'), @('GPOHammer', '', $moduleTarget))

        foreach ($moduleLoad in $moduleLoads) {
            $loadFailure = & $ops['ImportModule'] -Name $moduleLoad[2] -Version $moduleLoad[1]
            $loadText = ($moduleLoad[0] + ' ' + $moduleLoad[1]).Trim() + ' loads'
            & $addRow -AddText $loadText -AddPassed ($null -eq $loadFailure) -AddFailure (
                "The module $($moduleLoad[0]) did not load: $loadFailure")
        }

        $ownFound = & $ops['DomainName']
        $domainFound = $ownFound
        $otherFound = $false
        $outsideFound = $false
        $pdcFound = $null
        & $addRow -AddText 'This computer is joined to a domain' -AddFact $ownFound -AddPassed (
            -not [string]::IsNullOrEmpty($ownFound)) -AddFailure (
            'This computer is not joined to a domain; GPOHammer manages a domain''s policy.')

        # -Domain: a domain of this computer's forest, in the forest's spelling. This computer's own domain, in
        # any case or with a trailing dot, is no other domain and needs no forest read.
        if (-not [string]::IsNullOrEmpty($ownFound) -and -not [string]::IsNullOrEmpty($Domain)) {
            $givenKey = $Domain.TrimEnd('.').ToLowerInvariant()

            if ($givenKey -cne $ownFound.TrimEnd('.').ToLowerInvariant()) {
                $forestDomain = @(& $ops['ForestDomains'])
                $forestMatch = @($forestDomain | Where-Object -FilterScript {
                        ([string]$_).TrimEnd('.').ToLowerInvariant() -ceq $givenKey
                    })
                $otherFound = $forestMatch.Count -gt 0
                $outsideFound = -not $otherFound
                $domainFound = if ($otherFound) { [string]$forestMatch[0] } else { $Domain }
                & $addRow -AddText 'The domain is in this computer''s forest' -AddFact $domainFound -AddPassed (
                    $otherFound) -AddFailure (
                    "The domain $Domain is not in this computer's forest ($($forestDomain -join ', ')); " +
                    'setup.ps1 -Domain sets up a domain of the forest this computer is joined to.')
            }
        }

        if (-not [string]::IsNullOrEmpty($domainFound) -and -not $outsideFound) {
            $pdcFound = & $ops['PdcEmulator'] -Domain $domainFound
            & $addRow -AddText 'The PDC emulator is found' -AddFact $pdcFound -AddPassed (
                -not [string]::IsNullOrEmpty($pdcFound)) -AddFailure (
                "The PDC emulator of $domainFound was not found.")

            if (-not [string]::IsNullOrEmpty($pdcFound)) {
                & $addRow -AddText 'The PDC emulator answers on LDAP (TCP 389)' -AddPassed (
                    [bool](& $ops['TestPort'] -Server $pdcFound -Port 389)) -AddFailure (
                    "The PDC emulator $pdcFound is not reachable (LDAP, TCP 389).")
            }

            $readFrom = if ([string]::IsNullOrEmpty($Server)) { $pdcFound } else { $Server }

            $adwsUp = & $ops['TestPort'] -Server $readFrom -Port 9389
            & $addRow -AddText 'Active Directory Web Services answers (TCP 9389)' -AddFact $readFrom -AddPassed (
                [bool]$adwsUp) -AddFailure (
                "Active Directory Web Services does not answer on $readFrom (TCP 9389); the AD cmdlets need it.")
        }

        # Domain Admins is read here but judged by $adminRow once the role is known (decision 517). For another
        # domain, Domain Admins of that domain or Enterprise Admins, read on its domain controller once it answers.
        $adminFound = if (-not $otherFound) {
            [bool](& $ops['IsDomainAdmin'])
        } elseif ($failureLine.Count -eq 0) {
            [bool](& $ops['IsDomainAdmin'] -Domain $domainFound -Server $readFrom)
        } else {
            $false
        }

        [pscustomobject]@{
            Failure = $failureLine.ToArray(); Row = $rowLine.ToArray(); Domain = $domainFound; Pdc = $pdcFound
            DomainAdmin = $adminFound; OwnDomain = $ownFound; OtherDomain = $otherFound
        }
    }

    # The Domain Admins row for a role (decision 517): Manage, Mirror, or '' when not known yet. Only a manage
    # needs the membership; a mirror only reads the domain. Emits Row, and Failure (or $null).
    $adminRefusal = 'The running account is not an enabled member of Domain Admins, which a manage needs. Run ' +
    'in a PowerShell started as a Domain Admin (elevated, if the token holds the group deny-only).'
    $adminRowText = 'The running account is an enabled member of Domain Admins'
    $adminRow = {
        param ([string]$AdminRole, [bool]$AdminFound)

        $adminText = $adminRowText

        if ($AdminFound) {
            [pscustomobject]@{ Row = (& $checkRowOf -RowText $adminText -RowResult 'Pass'); Failure = $null }
        } elseif ($AdminRole -ceq 'Manage') {
            [pscustomobject]@{
                Row     = (& $checkRowOf -RowText $adminText -RowResult 'Fail' -RowDetail $adminRefusal)
                Failure = $adminRefusal
            }
        } else {
            $adminNote = if ($AdminRole -ceq 'Mirror') {
                'Not a member; a mirror needs no rights in the domain.'
            } else {
                'Not a member: a manage needs Domain Admins, a mirror does not.'
            }
            [pscustomobject]@{
                Row = (& $checkRowOf -RowText $adminText -RowResult 'Note' -RowDetail $adminNote); Failure = $null
            }
        }
    }

    # Why a folder is refused, or nothing.
    $folderRefusal = {
        param ([string]$Folder)

        $fullFolder = [System.IO.Path]::GetFullPath($Folder).TrimEnd('\')
        $refusedText = $null

        $profilesRoot = [System.IO.Path]::GetFullPath((& $ops['ProfilesRoot'])).TrimEnd('\')
        $appDataPattern = '(?i)^' + [regex]::Escape($profilesRoot) + '\\[^\\]+\\AppData(\\|$)'

        if ($fullFolder -match $appDataPattern) {
            $refusedText = "The folder $fullFolder is under a profile's AppData; " +
            'Edge''s folder picker will not open it.'
        }

        $rootList = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:windir)

        foreach ($rootName in $rootList) {
            if (-not [string]::IsNullOrEmpty($rootName)) {
                $fullRoot = [System.IO.Path]::GetFullPath($rootName).TrimEnd('\')
                $isUnder = $fullFolder.Equals($fullRoot, [System.StringComparison]::OrdinalIgnoreCase) -or
                $fullFolder.StartsWith($fullRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)

                if ($isUnder -and $null -eq $refusedText) {
                    $refusedText = "The folder $fullFolder is under $fullRoot; " +
                    'Edge''s folder picker will not open it.'
                }
            }
        }

        $refusedText
    }

    # Why a folder cannot be the ADMX files' folder, or null when it can.
    $admxFolderProblem = {
        param ([string]$Folder)

        if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
            "'$Folder' is not a folder."
        } elseif (@(Get-ChildItem -LiteralPath $Folder -Filter '*.admx' -File).Count -eq 0) {
            "'$Folder' holds no .admx file."
        }
    }

    # One refusal file row: the GPO or WMI filter, and what the refusal knows of the setting. Path,
    # value and what is allowed are filled only where the refusal carries them; Reason is its message,
    # without the leading "GPO '<name>' {<GUID>}: " that the Name and GUID columns already give. A refused
    # part of a GPO (decision 572 item 5) leads its Reason, which is then the import's own for that part.
    $refusalRow = {
        param ([string]$RowKind, [string]$RowName, [object]$RowId, [object]$RowError, [string]$RowPart = '',
            [object]$RowReason = $null, [string]$RowCode = '')

        $reasonText = $RowError.Message -replace "^(GPO|WMI filter) '.*?' \{[0-9A-Fa-f-]+\}: ", ''

        if ($RowPart.Length -gt 0) {
            $reasonText = "${RowPart}: $(if ($null -ne $RowReason) { $RowReason } else { $reasonText })"
        }

        $known = @($RowError.PSObject.Properties.Name)
        $fieldOf = {
            param ([string]$Field)

            $fieldValue = $null

            if ($known -contains $Field) {
                $fieldValue = $RowError.$Field
            }

            if ($null -eq $fieldValue) {
                ''
            } else {
                @($fieldValue) -join ', '
            }
        }
        $allowedText = & $fieldOf -Field 'Allowed'
        $solutionText = ''

        if ($allowedText.Length -gt 0) {
            $solutionText = "Use one of: $allowedText"
        }

        [pscustomobject][ordered]@{
            'Kind'              = $RowKind
            'GPO Name'          = $RowName
            'GPO GUID'          = $(if ($null -eq $RowId) { '' } else { ([guid]$RowId).ToString('B').ToUpper() })
            'Category'          = & $fieldOf -Field 'Category'
            'Policy Path'       = & $fieldOf -Field 'Path'
            'Policy Value'      = & $fieldOf -Field 'Given'
            'Reason'            = $reasonText
            'Reason Code'       = $RowCode
            'Proposed Solution' = $solutionText
        }
    }

    # Writes a refused import's refusals to the refusal file, one row each, and says where it is: the
    # import's list when its refusal carries one, else the refusal alone. Does nothing otherwise.
    $refusalList = {
        param ([object]$Result)

        $rows = @()
        $referenceRow = @()

        # A refused GPO of an import that succeeded is a refused reference GPO (decision 572 item 5): its
        # parts are rows, as a refused import's are. A chosen reference was not refused.
        if ($null -ne $Result -and $Result.PSObject.Properties.Name -contains 'Reference') {
            $referenceRow = @(foreach ($reference in @($Result.Reference | Where-Object -FilterScript {
                            $_.Kind -ceq 'refused' })) {
                    $partList = @($reference.Part)

                    if ($partList.Count -eq 0) {
                        $partList = @([pscustomobject]@{ Part = ''; At = ''; Reason = ''; Code = '' })
                    }

                    foreach ($refusedPart in $partList) {
                        $partError = [pscustomobject]@{ Message = [string]$refusedPart.Reason }
                        $partArgs = @{
                            RowKind = 'GPO'; RowName = $reference.DisplayName; RowId = $reference.Id
                            RowError = $partError; RowPart = [string]$refusedPart.Part
                            RowReason = [string]$refusedPart.Reason
                            RowCode   = [string]$refusedPart.PSObject.Properties['Code']?.Value
                        }
                        & $refusalRow @partArgs
                    }
                })
        }

        if ($null -ne $Result -and $Result.PSObject.Properties.Name -contains 'Outcome' -and
            $Result.Outcome -eq 'Refused') {
            $refusalError = $null

            if (@($Result.Refusal.PSObject.Properties.Name) -contains 'Exception') {
                $refusalError = $Result.Refusal.Exception
            }

            if ($null -ne $refusalError -and $refusalError.Data.Contains('GpoHammer.ImportRefusal')) {
                $rows = @(foreach ($entry in @($refusalError.Data['GpoHammer.ImportRefusal'])) {
                        $rowArgs = @{
                            RowKind  = $entry.Kind
                            RowName  = $entry.Name
                            RowId    = $entry.Id
                            RowError = $entry.Exception
                            RowPart  = [string]$entry.PSObject.Properties['Part']?.Value
                            RowCode  = [string]$entry.PSObject.Properties['Code']?.Value
                        }

                        if ($null -ne $entry.PSObject.Properties['Reason']) {
                            $rowArgs['RowReason'] = $entry.Reason
                        }

                        & $refusalRow @rowArgs
                    })
            } else {
                $alone = $Result.Refusal

                if ($null -ne $refusalError) {
                    $alone = $refusalError
                }

                $rows = @(& $refusalRow -RowKind '' -RowName '' -RowId $null -RowError $alone)
            }
        }

        $rows = @($rows) + @($referenceRow)

        if ($rows.Count -gt 0) {
            $listPath = & $ops['RefusalFile'] -Row $rows
            & $say -Tone 'Attention' -SayText "Every refusal is listed, one per row, in $listPath"
        }
    }

    # Throws nothing: a refused result becomes the refusal lines and exit 4.
    $checkResult = {
        param ([object]$Result, [string]$StepName)

        if ($null -ne $Result -and $Result.PSObject.Properties.Name -contains 'Outcome' -and
            $Result.Outcome -eq 'Refused') {
            & $refuse -RefusalLine "$StepName was refused: $($Result.Refusal.Message)"
        }
    }

    # The reads below are shared by a run and by -Check, so -Check reports what a run would find.

    # The folder a run offers when -Path is not given.
    $folderDefault = {
        param ([string]$DefaultDomain)

        "C:\GPOHammer\$DefaultDomain"
    }

    # Why this session may not run the mode, or nothing.
    $elevationRefusal = {
        param ([string]$ElevationMode, [bool]$ElevationMirror)

        if ($ElevationMirror -and -not (& $ops['IsElevated'])) {
            'A mirror registers a scheduled task that runs as SYSTEM: run setup.ps1 in an elevated PowerShell.'
        } elseif (-not $ElevationMirror -and $ElevationMode -eq 'folder' -and -not (& $ops['IsElevated'])) {
            'Folder mode registers a scheduled task: run setup.ps1 in an elevated PowerShell.'
        }
    }

    # True when the policy folder already holds the imported domain.
    $importDone = {
        param ([string]$ImportPolicy)

        $doneGpoFolder = Join-Path -Path $ImportPolicy -ChildPath 'gpos'
        $doneBindings = Join-Path -Path $ImportPolicy -ChildPath 'bindings.yaml'
        $hasDefinitions = (Test-Path -LiteralPath $doneGpoFolder -PathType Container) -and
        @(Get-ChildItem -LiteralPath $doneGpoFolder -Filter '*.yaml' -File).Count -gt 0
        $hasDefinitions -and (Test-Path -LiteralPath $doneBindings -PathType Leaf)
    }

    # The workingMode the settings file declares, or nothing.
    $declaredModeIn = {
        param ([string]$SettingsPath)

        if (Test-Path -LiteralPath $SettingsPath -PathType Leaf) {
            $declaredLine = @(Get-Content -LiteralPath $SettingsPath | Where-Object -FilterScript {
                    $_ -match '^workingMode:\s*\S+'
                })

            if ($declaredLine.Count -gt 0) {
                ($declaredLine[0] -replace '^workingMode:\s*', '').Trim().Trim('"''')
            }
        }
    }

    # True when the settings file already declares role: mirror and the wanted interval (an absent interval is
    # PT1H, as the settings file reads it).
    $mirrorDeclared = {
        param ([string]$SettingsPath, [string]$WantedInterval)

        $declaredRole = ''
        $declaredInterval = 'PT1H'

        if (Test-Path -LiteralPath $SettingsPath -PathType Leaf) {
            foreach ($settingsLine in @(Get-Content -LiteralPath $SettingsPath)) {
                if ($settingsLine -match '^role:\s*(\S+)') {
                    $declaredRole = $Matches[1].Trim('"''')
                } elseif ($settingsLine -match '^mirrorInterval:\s*(\S+)') {
                    $declaredInterval = $Matches[1].Trim('"''')
                }
            }
        }

        $declaredRole -ceq 'mirror' -and $declaredInterval -ceq $WantedInterval
    }

    # A mirror's interval as the settings file writes it: PT1H for Hourly, PT24H for Daily.
    $mirrorIntervalOf = {
        param ([string]$IntervalName)

        if ($IntervalName -ieq 'Daily') { 'PT24H' } else { 'PT1H' }
    }

    # Why the role, working mode and interval do not go together: nothing, or one line each.
    $roleRefusal = {
        param ([bool]$RoleIsMirror, [string]$RoleWorkingMode, [bool]$RoleIntervalGiven, [bool]$RoleReplaceGiven)

        if ($RoleIsMirror -and $RoleWorkingMode -eq 'git-pr') {
            'A mirror works in folder or git-push mode, not git-pr: nobody reviews a pull request for a copy.'
        }

        if (-not $RoleIsMirror -and $RoleIntervalGiven) {
            '-MirrorInterval goes with -Role Mirror.'
        }

        if (-not $RoleIsMirror -and $RoleReplaceGiven) {
            '-ReplaceMirrorTask goes with -Role Mirror.'
        }
    }

    # The folder a held mirror task serves when it is not this policy folder, else '' (no task, the same
    # folder by full path ignoring case and a trailing slash, or a task that names none).
    $taskMovedFrom = {
        param ([object]$HeldTask, [string]$MovePolicy)

        $movedFrom = ''
        $heldWhere = ''

        if ($null -ne $HeldTask -and $null -ne $HeldTask.PSObject.Properties['WorkingDirectory']) {
            $heldWhere = [string]$HeldTask.WorkingDirectory
        }

        if (-not [string]::IsNullOrWhiteSpace($heldWhere)) {
            $trimChar = [char[]]@('\', '/')
            $heldFull = [System.IO.Path]::GetFullPath($heldWhere).TrimEnd($trimChar)
            $thisFull = [System.IO.Path]::GetFullPath($MovePolicy).TrimEnd($trimChar)

            if ($heldFull -ine $thisFull) {
                $movedFrom = [string]$HeldTask.WorkingDirectory
            }
        }

        $movedFrom
    }

    # What differs between a held mirror task and the wanted one, as short clauses; none when it matches.
    # Execute, Argument, the policy folder (as $taskMovedFrom compares paths), Interval and run account.
    # A field the held task does not carry counts as differing.
    $taskDifference = {
        param ([object]$HeldTask, [object]$WantedTask, [string]$WantedPolicy)

        $differs = [System.Collections.Generic.List[string]]::new()
        $heldField = {
            param ([string]$FieldName)

            $fieldValue = ''

            if ($null -ne $HeldTask.PSObject.Properties[$FieldName]) {
                $fieldValue = [string]$HeldTask.PSObject.Properties[$FieldName].Value
            }

            $fieldValue
        }

        if ((& $heldField 'Execute') -ne $WantedTask.Execute) {
            $differs.Add('its program differs')
        }

        if ((& $heldField 'Argument') -cne $WantedTask.Argument) {
            $differs.Add('its argument differs')
        }

        $heldWhere = & $heldField 'WorkingDirectory'

        if ([string]::IsNullOrWhiteSpace($heldWhere) -or
            (& $taskMovedFrom -HeldTask $HeldTask -MovePolicy $WantedPolicy) -ne '') {
            $differs.Add('its folder differs')
        }

        if ((& $heldField 'Interval') -cne $WantedTask.Interval) {
            $differs.Add("its interval is $(& $heldField 'Interval')")
        }

        # Task Scheduler reports NT AUTHORITY\SYSTEM as SYSTEM: compare the accounts' SIDs. A name that does
        # not resolve comes back as itself, so two such names compare as text.
        $heldAccount = & $heldField 'UserId'
        $sameAccount = $false

        if (-not [string]::IsNullOrWhiteSpace($heldAccount)) {
            $accountPair = [System.Security.Principal.IdentityReferenceCollection]::new()
            $accountPair.Add([System.Security.Principal.NTAccount]::new($heldAccount))
            $accountPair.Add([System.Security.Principal.NTAccount]::new([string]$WantedTask.Account))
            $accountSid = @($accountPair.Translate([System.Security.Principal.SecurityIdentifier], $false))
            $sameAccount = [string]$accountSid[0] -eq [string]$accountSid[1]
        }

        if (-not $sameAccount) {
            $differs.Add('its run account differs')
        }

        , $differs.ToArray()
    }

    # Why the mirror task cannot move to this folder without -ReplaceMirrorTask.
    $taskMoveRefusal = {
        param ([string]$MoveName, [string]$MoveDomain, [string]$MoveFrom)

        "The scheduled task '$MoveName' already keeps a mirror of $MoveDomain in $MoveFrom. One PC keeps one " +
        'mirror of a domain. To move it to this folder, run setup again with -ReplaceMirrorTask; the mirror ' +
        "in $MoveFrom then stops."
    }

    # True when a parameter only a manage uses is given.
    $manageGiven = $PSBoundParameters.ContainsKey('GmsaName') -or $PSBoundParameters.ContainsKey('GmsaRights') -or
    $PSBoundParameters.ContainsKey('GmsaGroup') -or $PSBoundParameters.ContainsKey('KdsRootKey') -or
    $PSBoundParameters.ContainsKey('Repository') -or
    ($PSBoundParameters.ContainsKey('WorkingMode') -and $WorkingMode -eq 'git-pr')

    # The role a folder already declares (decision 505 item 9): Role is '' for a folder with no settings file,
    # 'manage' for a settings file with no role line, else the role line's value; Interval is the declared
    # mirrorInterval, PT1H when absent.
    $heldRoleIn = {
        param ([string]$HeldFolder)

        # Not Join-Path, which throws for a drive that does not exist (the folder check refuses it later).
        $heldSettings = [System.IO.Path]::Combine($HeldFolder, 'policy', 'gpohammer.yaml')
        $heldRole = ''
        $heldInterval = 'PT1H'
        $heldDomain = ''

        if (Test-Path -LiteralPath $heldSettings -PathType Leaf) {
            $heldRole = 'manage'

            foreach ($heldLine in @(Get-Content -LiteralPath $heldSettings)) {
                if ($heldLine -match '^role:\s*(\S+)') {
                    $heldRole = $Matches[1].Trim('"''')
                } elseif ($heldLine -match '^mirrorInterval:\s*(\S+)') {
                    $heldInterval = $Matches[1].Trim('"''')
                } elseif ($heldLine -match '^domain:\s*(\S+)') {
                    $heldDomain = $Matches[1].Trim('"''')
                }
            }
        }

        [pscustomobject]@{ Role = $heldRole; Interval = $heldInterval; Domain = $heldDomain }
    }

    # Why the folder cannot serve the domain wanted: nothing, or one line. A folder belongs to one domain, the
    # one its settings file names (compared without case or a trailing dot).
    $heldDomainRefusal = {
        param ([string]$FolderHeld, [string]$DomainHeld, [string]$DomainWanted)

        if ($DomainHeld -ne '' -and $DomainWanted -ne '' -and
            $DomainHeld.TrimEnd('.').ToLowerInvariant() -cne $DomainWanted.TrimEnd('.').ToLowerInvariant()) {
            "The folder $FolderHeld keeps the policy of the domain $DomainHeld, and a folder belongs to one " +
            "domain. Run setup.ps1 with -Domain $DomainHeld for this folder, or with a new -Path for " +
            "$DomainWanted."
        }
    }

    # The workingMode the folder declares when the role wanted may use it (manage: any; mirror: folder or
    # git-push), else '' (decision 505 item 12c): a missing, unknown or disallowed mode is not taken.
    $heldModeIn = {
        param ([string]$HeldFolder, [bool]$WantedMirror)

        $heldMode = [string](& $declaredModeIn -SettingsPath (
                [System.IO.Path]::Combine($HeldFolder, 'policy', 'gpohammer.yaml')))
        $allowedMode = $modes

        if ($WantedMirror) {
            $allowedMode = @('folder', 'git-push')
        }

        if ($allowedMode -cnotcontains $heldMode) {
            $heldMode = ''
        }

        $heldMode
    }

    # Why the role wanted is not the role the folder holds: nothing, or one line.
    $heldRoleRefusal = {
        param ([string]$HeldRole, [bool]$WantedMirror, [string]$HeldDomain)

        if ($HeldRole -ceq 'mirror' -and -not $WantedMirror) {
            $retireName = (& $mirrorTask -MirrorPolicy '' -MirrorDomain $HeldDomain -MirrorEvery '').Name
            'This folder is a mirror: it keeps a copy of the domain and never applies. To manage the domain, ' +
            'run setup again with a new -Path (in git-push mode, with a new repository too). To retire the ' +
            "mirror: Unregister-ScheduledTask -TaskName '$retireName'."
        } elseif ($HeldRole -ne '' -and $HeldRole -cne 'mirror' -and $WantedMirror) {
            'This folder manages the domain. To keep a mirror of it, run setup again with a new -Path (in ' +
            'git-push mode, with a new repository too).'
        }
    }

    # The ADMX catalog's file under a working folder.
    $catalogOf = {
        param ([string]$CatalogFolder)

        Join-Path -Path (Join-Path -Path $CatalogFolder -ChildPath '.gpohammer') -ChildPath 'admx-catalog.json'
    }

    # True when the settings file names a folder of ADMX files as centralStore.
    $storeNamedIn = {
        param ([string]$SettingsPath)

        (Test-Path -LiteralPath $SettingsPath -PathType Leaf) -and
        @(Get-Content -LiteralPath $SettingsPath | Where-Object -FilterScript { $_ -match '^centralStore:\s*\S' }
        ).Count -gt 0
    }

    # The group the gMSA joins when -GmsaGroup is not given.
    $groupDefault = {
        param ([string]$DefaultRights)

        if ($DefaultRights -eq 'Delegated') { 'GPOHammer-Apply' } else { 'Domain Admins' }
    }

    # Each delegated right's test and grant in $ops, by the right's id in the rights list.
    $rightTestOp = @{
        'creator-owners' = 'TestCreators'; 'wmi-filters' = 'TestWmiFilter'; 'links' = 'TestLinks'
        'gpo-edit' = 'TestGpoEdit'; 'site-links' = 'TestSiteLinks'; 'working-folder' = 'TestFolder'
    }
    $rightGrantOp = @{
        'creator-owners' = 'GrantCreators'; 'wmi-filters' = 'GrantWmiFilter'; 'links' = 'GrantLinks'
        'gpo-edit' = 'GrantGpoEdit'; 'site-links' = 'GrantSiteLinks'; 'working-folder' = 'GrantFolder'
    }

    # A right's test or grant arguments. The working folder's right is on a path, not a domain object
    # (decision 489 item 11).
    $rightArgsFor = {
        param ([string]$RightId, [string]$ArgsGroup, [string]$ArgsServer, [string]$ArgsFolder)

        $forArgs = @{ Group = $ArgsGroup; Server = $ArgsServer }

        if ($RightId -eq 'working-folder') {
            $forArgs['Path'] = $ArgsFolder
        }

        $forArgs
    }

    # The delegated rights a run lists before "Grant these rights?", each with Id, Text and Held. Held is
    # read only when the apply group exists (and, for the working folder's right, the folder does).
    $grantList = {
        param (
            [string]$ListGroup, [object]$ListApplyGroup, [string]$ListFolder, [string]$ListPolicy,
            [string]$ListMode, [bool]$ListInAdmins, [object]$ListFacts, [string]$ListServer
        )

        $siteLinkFolder = Join-Path -Path $ListPolicy -ChildPath 'links'
        $siteLinkOrders = @()

        if (Test-Path -LiteralPath $siteLinkFolder -PathType Container) {
            $siteLinkOrders = @(Get-ChildItem -LiteralPath $siteLinkFolder -Filter 'site.*.yaml' -File)
        }

        $wantedWhen = @{
            always = $true; siteLinks = ($siteLinkOrders.Count -gt 0); inDomainAdmins = $ListInAdmins
            folderMode = ($ListMode -eq 'folder')
        }
        $gpoTotal = & $ops['GpoCount'] -Server $ListServer

        foreach ($listed in @(& $ops['GmsaRights'])) {
            if ($wantedWhen[[string]$listed.when]) {
                $itemText = ([string]$listed.text).Replace('{group}', $ListGroup).Replace('{gmsa}', $GmsaName)
                $itemText = $itemText.Replace('{domainDn}', $ListFacts.Dn)
                $itemText = $itemText.Replace('{configDn}', $ListFacts.ConfigDn)
                $itemText = $itemText.Replace('{gpoCount}', [string]$gpoTotal).Replace('{folder}', $ListFolder)
                $heldAlready = $false
                $listedId = [string]$listed.id
                $testable = $null -ne $ListApplyGroup -and $rightTestOp.ContainsKey($listedId) -and
                ($listedId -ne 'working-folder' -or (Test-Path -LiteralPath $ListFolder -PathType Container))

                if ($testable) {
                    $forArgs = @{
                        RightId = $listedId; ArgsGroup = $ListGroup
                        ArgsServer = $ListServer; ArgsFolder = $ListFolder
                    }
                    $testArgs = & $rightArgsFor @forArgs
                    $heldAlready = [bool](& $ops[$rightTestOp[$listedId]] @testArgs)
                }

                [pscustomobject]@{ Id = $listedId; Text = $itemText; Held = $heldAlready }
            }
        }
    }

    # Where install.ps1 put the stable launcher and the workflow patterns.
    $appFolder = Join-Path -Path $env:ProgramFiles -ChildPath 'GPOHammer'
    $stableScript = Join-Path -Path $appFolder -ChildPath 'GPOHammer.ps1'

    # The watcher's scheduled task for a policy folder: Name, Execute, Argument and Account.
    $watcherTask = {
        param ([string]$TaskPolicy, [string]$TaskNetbios, [string]$TaskDomain)

        # Decisions 491, 494: a definition deleted in the Studio deletes its GPO at the next tick. No GPMC
        # backup is taken (an unattended run has no one to restore it); folder mode keeps a retired copy.
        # Decision 521: the argument names the domain, and so does the task.
        $taskArgument = "-NoProfile -NonInteractive -File `"$stableScript`" -Mode Watch -Path `"$TaskPolicy`"" +
        " -Domain $TaskDomain -AllowUnboundGpo -AllowDelete -InformationAction Continue"
        # pwsh by its full path: as the gMSA, Task Scheduler did not find a bare pwsh.exe on the PATH
        # (0x80070002, lab 2026-11-13).
        [pscustomobject]@{
            Name     = "GPOHammer watcher $TaskDomain"
            Execute  = Join-Path -Path $PSHOME -ChildPath 'pwsh.exe'
            Argument = $taskArgument
            Account  = "$TaskNetbios\$GmsaName$"
        }
    }

    # The mirror's scheduled task: Name, Execute, Argument, Account and Interval. SYSTEM runs it, which has no
    # $env:UserDnsDomain, so the argument always names the domain.
    $mirrorTask = {
        param ([string]$MirrorPolicy, [string]$MirrorDomain, [string]$MirrorEvery)

        $mirrorArgument = "-NoProfile -NonInteractive -File `"$stableScript`" -Mode Mirror " +
        "-Path `"$MirrorPolicy`" -Domain $MirrorDomain"
        [pscustomobject]@{
            Name     = "GPOHammer mirror $MirrorDomain"
            Execute  = Join-Path -Path $PSHOME -ChildPath 'pwsh.exe'
            Argument = $mirrorArgument
            Account  = 'NT AUTHORITY\SYSTEM'
            Interval = $MirrorEvery
        }
    }

    # Where a git-push mirror's deploy key lives: the file src\cli\Mirror.ps1 reads, one folder per domain.
    $deployKeyOf = {
        param ([string]$KeyDomain)

        [System.IO.Path]::Combine($env:ProgramData, 'GPOHammer', 'mirror-key', $KeyDomain, 'id_ed25519')
    }

    # A mirror's interval in words: PT24H is daily, anything else hourly.
    $mirrorWordOf = {
        param ([string]$WordInterval)

        if ($WordInterval -ceq 'PT24H') { 'daily' } else { 'hourly' }
    }

    # Absent, Same (registered for this folder) or Other (a task of that name with another action).
    $taskStateOf = {
        param ([object]$ExistingTask, [object]$WantedTask)

        if ($null -eq $ExistingTask) {
            'Absent'
        } elseif ($ExistingTask.Execute -eq $WantedTask.Execute -and
            $ExistingTask.Argument -ceq $WantedTask.Argument) {
            'Same'
        } else {
            'Other'
        }
    }

    # Why a task of that name stops setup.
    $taskConflict = {
        param ([string]$ConflictName)

        "A scheduled task '$ConflictName' exists with a different action. Remove it " +
        "(Unregister-ScheduledTask -TaskName '$ConflictName' -Confirm:`$false) and run setup.ps1 again."
    }

    # The workflow patterns a git mode copies: Folder, Workflow and Owner (who approves a git-pr change,
    # decision 482; the admin names the team before the push).
    $patternSet = {
        param ([string]$PatternMode)

        $workflowList = @('apply.yml', 'sync-scopes.yml')
        $ownerList = @()

        if ($PatternMode -eq 'git-pr') {
            $workflowList = @('plan.yml', 'apply.yml', 'sync-scopes.yml', 'report.yml')
            $ownerList = @('CODEOWNERS')
        }

        [pscustomobject]@{
            Folder = Join-Path -Path $appFolder -ChildPath 'patterns'; Workflow = $workflowList; Owner = $ownerList
        }
    }

    # Why the patterns cannot be copied, or nothing.
    $patternRefusal = {
        param ([object]$PatternFound)

        $missingPattern = @(@($PatternFound.Workflow) + @($PatternFound.Owner) | Where-Object -FilterScript {
                -not (Test-Path -LiteralPath (Join-Path -Path $PatternFound.Folder -ChildPath $_) -PathType Leaf)
            })

        if ($missingPattern.Count -gt 0) {
            "The workflow patterns are missing from $($PatternFound.Folder): " + ($missingPattern -join ', ') +
            '. Run install.ps1 again.'
        }
    }
}

process {
    # Anything not a refusal is a bug: one error record and exit 1.
    trap {
        Write-Error -ErrorRecord $_ -ErrorAction Continue
        exit 1
    }

    # -Repository's refusal text for a working mode, or nothing: runner.ps1's owner/name shape, git modes only.
    $repositoryRefusal = {
        param ([string]$RepositoryMode)

        if (-not [string]::IsNullOrEmpty($Repository)) {
            if ($RepositoryMode -eq 'folder') {
                '-Repository is for the git modes: folder mode has no repository to push.'
            } elseif ($Repository -notmatch '^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$') {
                "The repository '$Repository' is not owner/name (for example contoso/gpo-policy)."
            }
        }
    }

    # Checks that need no answer, all before any change.
    $checked = & $checkDomain
    $failures = [System.Collections.Generic.List[string]]::new()
    $failures.AddRange([string[]]@($checked.Failure))
    $domainName = $checked.Domain
    $readServer = if ([string]::IsNullOrEmpty($Server)) { $checked.Pdc } else { $Server }
    # Another domain of this computer's forest (-Domain): its gMSA allows this computer of its own domain.
    $otherDomain = [bool]$checked.OtherDomain
    $ownDomain = $checked.OwnDomain
    # The domain the settings file names: the import writes it lower-cased, and so does setup.
    $settingsDomain = if ([string]::IsNullOrEmpty($domainName)) { '' } else { $domainName.ToLowerInvariant() }
    $deployKeyFile = & $deployKeyOf -KeyDomain $domainName

    if ($otherDomain) {
        $adminRowText = "The running account is an enabled member of Domain Admins of $domainName or of " +
        'Enterprise Admins'
        $adminRefusal = "The running account is not an enabled member of Domain Admins of $domainName or of " +
        'Enterprise Admins, which a manage of another domain needs. Run in a PowerShell started as such an ' +
        'account (elevated, if the token holds the group deny-only).'
    }

    # The terminal UI (decision 497 items 4-6): a run that would ask questions, at a console that can draw it,
    # with the module loaded by the checks above, goes to the wizard, which runs this script again as a child
    # with -NonInteractive. Anything else runs as below.
    if (-not $Check.IsPresent -and -not $NonInteractive.IsPresent -and [bool](& $ops['TerminalUi'])) {
        $viewArgument = @{ Script = $PSCommandPath }

        if ($PSBoundParameters.ContainsKey('Server')) {
            $viewArgument['Server'] = $Server
        }

        if ($PSBoundParameters.ContainsKey('Domain')) {
            $viewArgument['Domain'] = $domainName
        }

        $viewResult = & $ops['View'] -Name 'Setup' -ViewArgument $viewArgument
        $viewOutcome = [string]$viewResult.Outcome
        $viewCode = $viewResult.ExitCode

        $viewExit = switch ($viewOutcome) {
            'Refused' { 4 }
            'Failed' { if ($null -ne $viewCode -and [int]$viewCode -gt 0) { [int]$viewCode } else { 1 } }
            default { 0 }
        }

        if ($viewOutcome -eq 'Cancelled') {
            & $say -SayText 'Nothing was changed.' -Tone 'Raw'
        }

        # The setup wizard's Next steps and any refusal, printed once it has closed, where they can be copied
        # (2026-11-18: the GitHub steps could only be read on its Run page).
        $afterLine = @(if ($null -ne $viewResult -and $viewResult.PSObject.Properties.Name -contains 'After') {
                $viewResult.After
            })

        foreach ($afterText in $afterLine) {
            & $say -SayText $afterText -Tone 'Raw'
        }

        exit $viewExit
    }

    # -Check: every check and what a run would do, as one JSON object; nothing asked, nothing changed. The
    # domain is read only when the checks above pass, as a run reads it only then.
    if ($Check.IsPresent) {
        $checkRows = [System.Collections.Generic.List[object]]::new()
        $checkRows.AddRange([object[]]@($checked.Row))
        $checkFailures = [System.Collections.Generic.List[string]]::new()
        $checkFailures.AddRange([string[]]@($checked.Failure))
        $stepLine = [System.Collections.Generic.List[string]]::new()

        # A row from a refusal text (or nothing): Fail and a failure, else Pass, or Note when a note is given.
        $addCheckRow = {
            param ([string]$CheckText, [object]$CheckProblem, [string]$CheckNote = '', [string]$CheckFact = '')

            if ($null -ne $CheckProblem) {
                $checkFailures.Add([string]$CheckProblem)
                $checkRows.Add((& $checkRowOf -RowText $CheckText -RowResult 'Fail' -RowDetail $CheckProblem))
            } elseif ($CheckNote -ne '') {
                $checkRows.Add((& $checkRowOf -RowText $CheckText -RowResult 'Note' -RowDetail $CheckNote))
            } else {
                $checkRows.Add((& $checkRowOf -RowText $CheckText -RowResult 'Pass' -RowDetail $CheckFact))
            }
        }

        $checkFolder = $Path

        if (-not $PSBoundParameters.ContainsKey('Path')) {
            $checkFolder = & $folderDefault -DefaultDomain $domainName
        }

        $checkHeld = & $heldRoleIn -HeldFolder $checkFolder
        $checkRoleHeld = -not $PSBoundParameters.ContainsKey('Role') -and $checkHeld.Role -ne ''
        $checkMirror = $Role -ieq 'Mirror'

        if ($checkRoleHeld) {
            $checkMirror = $checkHeld.Role -ceq 'mirror' -and -not $manageGiven
        }

        # The Domain Admins row in its place after the domain's checks, judged for the role a run would take:
        # not known when a run would ask it.
        $checkRoleKnown = $PSBoundParameters.ContainsKey('Role') -or $checkRoleHeld -or $manageGiven -or
        $NonInteractive.IsPresent
        $checkAdminRole = if ($checkMirror) { 'Mirror' } elseif ($checkRoleKnown) { 'Manage' } else { '' }
        $checkAdmin = & $adminRow -AdminRole $checkAdminRole -AdminFound $checked.DomainAdmin
        $checkRows.Insert(@($checked.Row).Count, $checkAdmin.Row)

        if ($null -ne $checkAdmin.Failure) {
            $checkFailures.Add($checkAdmin.Failure)
        }

        # The domain is read only when the checks so far pass, as a run reads it only then.
        $domainRead = $checkFailures.Count -eq 0

        $checkInterval = & $mirrorIntervalOf -IntervalName $MirrorInterval

        if ($checkRoleHeld -and $checkMirror -and -not $PSBoundParameters.ContainsKey('MirrorInterval')) {
            $checkInterval = $checkHeld.Interval
        }

        # The interval in words for the admin (hourly or daily), not PT1H (the user, 2026-11-24).
        $checkEvery = & $mirrorWordOf -WordInterval $checkInterval

        $checkHeldMode = ''

        if ($PSBoundParameters.ContainsKey('Path')) {
            $checkHeldMode = & $heldModeIn -HeldFolder $checkFolder -WantedMirror $checkMirror
        }

        $checkMode = if ($PSBoundParameters.ContainsKey('WorkingMode')) {
            $WorkingMode
        } elseif ($checkHeldMode -ne '') {
            $checkHeldMode
        } elseif ($checkMirror) {
            'folder'
        } else {
            'git-pr'
        }

        $roleArgs = @{
            RoleIsMirror = $checkMirror; RoleWorkingMode = $checkMode
            RoleIntervalGiven = $PSBoundParameters.ContainsKey('MirrorInterval')
            RoleReplaceGiven  = $ReplaceMirrorTask.IsPresent
        }

        foreach ($roleProblem in @(& $roleRefusal @roleArgs)) {
            & $addCheckRow -CheckText 'The role goes with the working mode and interval' -CheckProblem $roleProblem
        }

        $checkFolder = [System.IO.Path]::GetFullPath($checkFolder)
        $checkPolicy = Join-Path -Path $checkFolder -ChildPath 'policy'
        & $addCheckRow -CheckText 'The working folder can be used' -CheckFact $checkFolder -CheckProblem (
            & $folderRefusal -Folder $checkFolder)
        $checkHeldProblem = & $heldRoleRefusal -HeldRole $checkHeld.Role -WantedMirror $checkMirror -HeldDomain (
            $domainName)
        if ($checkHeld.Role -ne '') {
            & $addCheckRow -CheckText 'The folder keeps its role' -CheckProblem $checkHeldProblem
        }

        if ($checkHeld.Domain -ne '') {
            $checkDomainArgs = @{
                FolderHeld = $checkFolder; DomainHeld = $checkHeld.Domain; DomainWanted = $domainName
            }
            $folderDomainRow = @{
                CheckText = 'The folder belongs to the domain'; CheckFact = $checkHeld.Domain
                CheckProblem = & $heldDomainRefusal @checkDomainArgs
            }
            & $addCheckRow @folderDomainRow
        }

        $elevated = [bool](& $ops['IsElevated'])
        $elevationNote = if ($elevated) { '' } else { 'Folder mode needs an elevated PowerShell.' }
        & $addCheckRow -CheckText 'PowerShell is elevated' -CheckNote $elevationNote -CheckProblem (
            & $elevationRefusal -ElevationMode $checkMode -ElevationMirror $checkMirror)

        # A bare check (the wizard's first page) comes before the working mode is chosen: what only the git modes
        # need is a note then, not a failure, as folder mode needs none of it (2026-11-26).
        $checkModeKnown = $PSBoundParameters.ContainsKey('WorkingMode') -or $checkHeldMode -ne '' -or
        $checkMirror -or $NonInteractive.IsPresent
        $gitModeNote = {
            param ([string]$GitText, [object]$GitProblem)

            if ($null -ne $GitProblem -and -not $checkModeKnown) {
                $gitNote = "$GitProblem Folder mode does not need it."
                & $addCheckRow -CheckText $GitText -CheckProblem $null -CheckNote $gitNote
            } else {
                & $addCheckRow -CheckText $GitText -CheckProblem $GitProblem
            }
        }

        if ($checkMode -ne 'folder') {
            & $gitModeNote -GitText 'Git is installed, with a name and email to commit as' -GitProblem (
                & $ops['GitReady'])
        }

        $checkRepoProblem = & $repositoryRefusal -RepositoryMode $checkMode

        if ($null -ne $checkRepoProblem) {
            $checkFailures.Add([string]$checkRepoProblem)
        }

        $gitHubFact = & $ops['GhStatus']

        # A mirror's task and, in git-push mode, its deploy key: read here, planned below.
        $mirrorWanted = $null
        $mirrorHeld = $null
        $keyHeld = $null

        if ($checkMirror) {
            $mirrorArgs = @{
                MirrorPolicy = $checkPolicy; MirrorDomain = $domainName; MirrorEvery = $checkInterval
            }
            $mirrorWanted = & $mirrorTask @mirrorArgs
            $mirrorHeld = & $ops['GetMirrorTask'] -Name $mirrorWanted.Name
            $mirrorText = "The scheduled task $($mirrorWanted.Name) is registered"

            if ($null -eq $mirrorHeld) {
                & $addCheckRow -CheckText $mirrorText -CheckProblem $null -CheckNote (
                    "Not registered; a run registers it, $checkEvery, as $($mirrorWanted.Account).")
            } else {
                $heldEvery = [string]$mirrorHeld.Interval
                & $addCheckRow -CheckText $mirrorText -CheckProblem $null -CheckFact "every $heldEvery"
            }

            $checkMovedFrom = & $taskMovedFrom -HeldTask $mirrorHeld -MovePolicy $checkPolicy
            $checkDiffers = @()

            if ($null -ne $mirrorHeld) {
                $differArgs = @{ HeldTask = $mirrorHeld; WantedTask = $mirrorWanted; WantedPolicy = $checkPolicy }
                $checkDiffers = & $taskDifference @differArgs
            }

            if ($checkMovedFrom -ne '' -and -not $ReplaceMirrorTask.IsPresent) {
                $moveRowText = "The scheduled task $($mirrorWanted.Name) serves this folder"
                $moveRefusalArgs = @{
                    MoveName = $mirrorWanted.Name; MoveDomain = $domainName; MoveFrom = $checkMovedFrom
                }
                & $addCheckRow -CheckText $moveRowText -CheckProblem (& $taskMoveRefusal @moveRefusalArgs)
            }

            if ($checkMode -eq 'git-push') {
                $keyHeld = & $ops['GetDeployKey'] -KeyFile $deployKeyFile
                $keyText = 'The deploy key exists'

                if ($null -eq $keyHeld) {
                    & $addCheckRow -CheckText $keyText -CheckProblem $null -CheckNote (
                        "Not made; a run makes it at $deployKeyFile.")
                } else {
                    & $addCheckRow -CheckText $keyText -CheckProblem $null -CheckFact $deployKeyFile
                }
            }
        }

        $catalogNeeded = -not (Test-Path -LiteralPath (& $catalogOf -CatalogFolder $checkFolder) -PathType Leaf)
        $settingsPath = Join-Path -Path $checkPolicy -ChildPath 'gpohammer.yaml'
        $storeNamed = & $storeNamedIn -SettingsPath $settingsPath
        $storeGiven = $null
        # Null, not false, until the domain is read: a report must not state what it never looked at.
        $inSysvol = $null

        if ($PSBoundParameters.ContainsKey('CentralStore')) {
            $storeGiven = [System.IO.Path]::GetFullPath($CentralStore)
        }

        if ($domainRead) {
            $inSysvol = [bool](& $ops['SysvolStore'] -Server $readServer -Domain $domainName)
            $storeNote = ''

            if (-not $inSysvol) {
                $storeNote = "$domainName has no central store in SYSVOL; the ADMX catalog needs a folder of " +
                'ADMX files.'
            }

            $storeText = 'The domain has a central store in SYSVOL'
            & $addCheckRow -CheckText $storeText -CheckNote $storeNote -CheckProblem $null
        }

        if ($catalogNeeded -and $null -ne $storeGiven) {
            & $addCheckRow -CheckText 'The folder of ADMX files holds .admx files' -CheckProblem (
                & $admxFolderProblem -Folder $CentralStore)
        }

        $kdsHeld = $null
        $gmsaFound = $null
        $checkRights = if ($PSBoundParameters.ContainsKey('GmsaRights')) { $GmsaRights } else { 'Delegated' }
        $checkGroup = $GmsaGroup

        if (-not $PSBoundParameters.ContainsKey('GmsaGroup')) {
            $checkGroup = & $groupDefault -DefaultRights $checkRights
        }

        $grantRow = @()

        if ($domainRead -and -not $checkMirror) {
            # Get-KdsRootKey emits nothing for an account outside Domain Admins, also when the forest has a key
            # (2026-11-26): read it only as a Domain Admin, else leave it not known (null), not absent.
            if ($checked.DomainAdmin) {
                $kdsHeld = $null -ne (& $ops['KdsRootKey'])
                $kdsNote = if ($kdsHeld) { '' } else { 'The forest has no KDS root key, which a gMSA needs.' }
            } else {
                $kdsNote = 'Not read: only a Domain Admin can see the forest''s KDS root keys.'
            }

            & $addCheckRow -CheckText 'The forest has a KDS root key' -CheckNote $kdsNote -CheckProblem $null
            $gmsaFound = & $ops['GetGmsa'] -Name $GmsaName -Server $readServer
        }

        $checkPatterns = [pscustomobject]@{ Workflow = @(); Owner = @() }

        if ($checkMode -ne 'folder' -and -not $checkMirror) {
            $checkPatterns = & $patternSet -PatternMode $checkMode
            & $gitModeNote -GitText 'The workflow patterns are installed' -GitProblem (
                & $patternRefusal -PatternFound $checkPatterns)
        }

        # What a run would do, in its order: only when the checks a run makes first pass.
        if ($domainRead) {
            $computerName = & $ops['ComputerName']
            $gmsaExists = $null -ne $gmsaFound

            if (-not (Test-Path -LiteralPath $checkPolicy -PathType Container)) {
                $stepLine.Add("Make the policy folder $checkPolicy.")
            }

            $importRuns = -not (& $importDone -ImportPolicy $checkPolicy)

            if ($importRuns) {
                $importTotal = & $ops['GpoCount'] -Server $readServer
                $stepLine.Add("Import the domain $domainName into ${checkPolicy}: every GPO ($importTotal), WMI " +
                    'filter, link order and the scopes file. This can take several minutes.' + $(
                        if ($DoNotManageUnlinked.IsPresent) {
                            ' Every unlinked GPO is kept as a chosen reference GPO, not managed.'
                        } else { '' }))
            }

            $settingsStale = -not ((& $declaredModeIn -SettingsPath $settingsPath) -ceq $checkMode) -or
            $checkHeld.Domain.TrimEnd('.').ToLowerInvariant() -cne $settingsDomain

            if ($checkMirror) {
                $settingsStale = $settingsStale -or -not (
                    & $mirrorDeclared -SettingsPath $settingsPath -WantedInterval $checkInterval)
            }

            if ($settingsStale -and $checkMirror) {
                $stepLine.Add("Write workingMode: $checkMode, role: mirror, mirrorInterval: $checkInterval and " +
                    "domain: $settingsDomain to the settings file.")
            } elseif ($settingsStale) {
                $stepLine.Add("Write workingMode: $checkMode and domain: $settingsDomain to the settings file.")
            }

            $scopesPath = Join-Path -Path $checkPolicy -ChildPath 'scopes.yaml'

            if (-not $importRuns -and -not (Test-Path -LiteralPath $scopesPath -PathType Leaf)) {
                $stepLine.Add('Sync the scopes file from the domain.')
            }

            if ($catalogNeeded) {
                if ($null -ne $storeGiven) {
                    $stepLine.Add("Write centralStore: $storeGiven in the settings file.")
                } elseif (-not $storeNamed -and -not $inSysvol) {
                    $stepLine.Add("Ask for a folder of ADMX files: $domainName has no central store in SYSVOL.")
                }

                $stepLine.Add('Build the ADMX catalog.')
            }

            $stepLine.Add('Write the settings reports that are missing or out of date.')

            if (-not $checkMirror) {
                if ($false -eq $kdsHeld) {
                    if (-not $PSBoundParameters.ContainsKey('KdsRootKey')) {
                        $stepLine.Add('Create a KDS root key for the forest, which a gMSA needs (asked first).')
                    } elseif ($KdsRootKey -eq 'Backdate') {
                        $stepLine.Add('Create a KDS root key for the forest, backdated 10 hours so a gMSA works ' +
                            'now.')
                    } else {
                        $stepLine.Add('Create a KDS root key for the forest, then stop: it takes effect in 10 ' +
                            'hours.')
                    }
                }

                if ($otherDomain) {
                    # Another domain's gMSA: this computer allowed by its SID, and the gMSA's name known here.
                    $checkComputerSid = & $ops['ComputerSid'] -Computer $computerName -Domain $ownDomain
                    $checkGmsaNetbios = & $ops['DomainNetbios'] -Domain $domainName -Server $readServer
                    $checkGmsaAccount = "$checkGmsaNetbios\$GmsaName$"
                    $checkAllowed = $gmsaExists -and @($gmsaFound.AllowedSid) -contains $checkComputerSid

                    if (-not $gmsaExists) {
                        $stepLine.Add("Make the gMSA $GmsaName in $domainName; $computerName of $ownDomain may " +
                            'retrieve its password.')
                    } elseif (-not $checkAllowed) {
                        $stepLine.Add("Allow $computerName of $ownDomain to retrieve the password of the gMSA " +
                            "$GmsaName in $domainName.")
                    }

                    $gmsaTested = $checkAllowed -and
                    [string](& $ops['AccountSid'] -Account $checkGmsaAccount) -ceq [string]$gmsaFound.Sid

                    if (-not $gmsaTested) {
                        $stepLine.Add("Check that $checkGmsaAccount is known on ${computerName}: a gMSA of " +
                            'another domain takes about 90 seconds after it is made, up to 5 minutes.')
                    }
                } else {
                    if (-not $gmsaExists) {
                        $stepLine.Add("Make the gMSA $GmsaName; $computerName may retrieve its password.")
                    } elseif (@($gmsaFound.Allowed) -notcontains ($computerName + '$')) {
                        $stepLine.Add("Allow $computerName to retrieve the password of the gMSA $GmsaName.")
                    }

                    # A failed test warns; the step below says it, and a warning would break the JSON.
                    $gmsaTested = $gmsaExists -and [bool](& $ops['TestGmsa'] -Name $GmsaName 3> $null)

                    if (-not $gmsaTested) {
                        $stepLine.Add("Install the gMSA $GmsaName on $computerName and test it.")
                    }
                }

                if ($checkRights -eq 'DomainAdmins') {
                    $isMember = $gmsaExists -and
                    [bool](& $ops['IsGroupMember'] -Group $checkGroup -Name $GmsaName -Server $readServer)

                    if (-not $isMember) {
                        $stepLine.Add("Add the gMSA to $checkGroup.")
                    }
                } else {
                    $checkFacts = & $ops['DomainFacts'] -Server $readServer
                    $checkApplyGroup = & $ops['GetApplyGroup'] -Name $checkGroup -Server $readServer
                    $checkInAdmins = $gmsaExists -and
                    [bool](& $ops['InDomainAdmins'] -Name $GmsaName -Server $readServer)
                    # With no gMSA yet, nothing is read as held: the run makes the gMSA first.
                    $heldGroup = if ($gmsaExists) { $checkApplyGroup } else { $null }
                    $checkListArgs = @{
                        ListGroup = $checkGroup; ListApplyGroup = $heldGroup; ListFolder = $checkFolder
                        ListPolicy = $checkPolicy; ListMode = $checkMode; ListInAdmins = $checkInAdmins
                        ListFacts = $checkFacts; ListServer = $readServer
                    }
                    $checkItem = @(& $grantList @checkListArgs)
                    $grantRow = @(foreach ($listedItem in $checkItem) {
                            [ordered]@{ Id = $listedItem.Id; Text = $listedItem.Text; Held = $listedItem.Held }
                        })

                    if ($null -eq $checkApplyGroup) {
                        $stepLine.Add("Make the group $checkGroup.")
                    }

                    $isMember = $gmsaExists -and $null -ne $checkApplyGroup -and
                    [bool](& $ops['IsGroupMember'] -Group $checkGroup -Name $GmsaName -Server $readServer)

                    if (-not $isMember) {
                        $stepLine.Add("Add the gMSA to $checkGroup.")
                    }

                    foreach ($listedItem in $checkItem) {
                        if (-not $listedItem.Held) {
                            $stepLine.Add($listedItem.Text)
                        }
                    }

                    $stepLine.Add('Write applyGroup to the settings file.')

                    $editMissing = @($checkItem | Where-Object -FilterScript {
                            $_.Id -eq 'gpo-edit' -and -not $_.Held
                        })
                    if ($editMissing.Count -gt 0) {
                        $stepLine.Add(('Import again each GPO whose permissions setup changes, so the policy ' +
                                'folder holds what AD stores.'))
                    }
                }
            }

            if ($checkMode -eq 'folder' -and -not $checkMirror) {
                $checkNetbios = & $ops['DomainNetbios'] -Domain $domainName -Server $readServer
                $watcherArgs = @{
                    TaskPolicy = $checkPolicy; TaskNetbios = $checkNetbios; TaskDomain = $domainName
                }
                $checkWatcher = & $watcherTask @watcherArgs
                $checkTaskState = & $taskStateOf -WantedTask $checkWatcher -ExistingTask (
                    & $ops['GetTask'] -Name $checkWatcher.Name)
                $taskProblem = $null

                if ($checkTaskState -eq 'Other') {
                    $taskProblem = & $taskConflict -ConflictName $checkWatcher.Name
                }

                $taskText = "The scheduled task $($checkWatcher.Name) can be registered"
                & $addCheckRow -CheckText $taskText -CheckProblem $taskProblem

                if ($checkTaskState -eq 'Absent') {
                    $stepLine.Add("Register the scheduled task $($checkWatcher.Name): every five minutes, as " +
                        "$($checkWatcher.Account).")
                }
            } elseif ($checkMode -ne 'folder') {
                if (-not (Test-Path -LiteralPath (Join-Path -Path $checkFolder -ChildPath '.git'))) {
                    $stepLine.Add("Run git init in $checkFolder.")
                }

                $githubFolder = Join-Path -Path $checkFolder -ChildPath '.github'
                $workflowFolder = Join-Path -Path $githubFolder -ChildPath 'workflows'

                foreach ($workflowFile in @($checkPatterns.Workflow)) {
                    $workflowPath = Join-Path -Path $workflowFolder -ChildPath $workflowFile

                    if (-not (Test-Path -LiteralPath $workflowPath -PathType Leaf)) {
                        $stepLine.Add("Copy the workflow $workflowFile to .github\workflows.")
                    }
                }

                foreach ($ownerFile in @($checkPatterns.Owner)) {
                    $ownerPath = Join-Path -Path $githubFolder -ChildPath $ownerFile

                    if (-not (Test-Path -LiteralPath $ownerPath -PathType Leaf)) {
                        $stepLine.Add("Copy $ownerFile to .github.")
                    }
                }

                $attributesPath = Join-Path -Path $checkFolder -ChildPath '.gitattributes'

                if (-not (Test-Path -LiteralPath $attributesPath -PathType Leaf)) {
                    $stepLine.Add('Write .gitattributes: line endings stay LF.')
                }

                if ($checkMirror) {
                    $stepLine.Add('Commit the policy and the reports.')
                } else {
                    $stepLine.Add('Commit the policy, the reports and the workflows.')
                    $stepLine.Add("Record $checkFolder for Invoke-Proposal.")
                }
            }

            if ($checkMirror) {
                if ($checkMode -eq 'git-push' -and $null -eq $keyHeld) {
                    $stepLine.Add("Make the deploy key $deployKeyFile.")
                }

                $mirrorVerb = if ($null -eq $mirrorHeld) { 'Register' } else { 'Replace' }
                if ($checkMovedFrom -ne '' -and $ReplaceMirrorTask.IsPresent) {
                    $stepLine.Add("Move the scheduled task $($mirrorWanted.Name) from $checkMovedFrom to " +
                        "${checkPolicy}: $checkEvery, as $($mirrorWanted.Account), and start it.")
                } elseif ($null -eq $mirrorHeld -or $checkDiffers.Count -gt 0) {
                    $differClause = ''

                    if ($null -ne $mirrorHeld) {
                        $differClause = " ($($checkDiffers -join '; '))"
                    }

                    $stepLine.Add("$mirrorVerb the scheduled task $($mirrorWanted.Name)${differClause}: " +
                        "$checkEvery, as $($mirrorWanted.Account), and start it.")
                }
            } else {
                $stepLine.Add('Run the first plan and show it.')
            }
        }

        # A mirror has no gMSA: the same keys, unread (null), as the report holds before the domain is read.
        $gmsaReport = [ordered]@{
            Name = $null; Exists = $null; KdsRootKey = $null; Rights = $null; Group = $null
        }

        if (-not $checkMirror) {
            $gmsaReport = [ordered]@{
                Name = $GmsaName; Exists = $(if ($domainRead) { $null -ne $gmsaFound } else { $null })
                KdsRootKey = $kdsHeld; Rights = $checkRights; Group = $checkGroup
            }
        }

        $reportRole = 'manage'
        $reportInterval = $null

        if ($checkMirror) {
            $reportRole = 'mirror'
            $reportInterval = $checkInterval
        }

        $checkReport = [ordered]@{
            FormatVersion  = 1
            Domain         = $domainName
            PdcEmulator    = $checked.Pdc
            Checks         = $checkRows.ToArray()
            Failures       = $checkFailures.ToArray()
            WorkingMode    = $checkMode
            Role           = $reportRole
            MirrorInterval = $reportInterval
            Path           = $checkFolder
            PathExists     = [bool](Test-Path -LiteralPath $checkFolder -PathType Container)
            CentralStore   = [ordered]@{ InSysvol = $inSysvol; Folder = $storeGiven }
            Gmsa           = $gmsaReport
            GitHub         = [ordered]@{ Gh = [bool]$gitHubFact.Gh; Account = [string]$gitHubFact.Account }
            Grants         = [object[]]$grantRow
            Steps          = $stepLine.ToArray()
        }
        ConvertTo-Json -InputObject $checkReport -Depth 5

        if ($checkFailures.Count -gt 0) {
            exit 4
        }

        exit 0
    }

    # Manage or Mirror (decision 505 item 2), asked first in Step 4. Not asked with -NonInteractive, which
    # manages, nor when a parameter only a manage uses is given.
    $isMirror = $Role -ieq 'Mirror'

    # A folder keeps its role (decision 505 item 9): with no -Role, the role the folder holds is taken and not
    # asked. Without -Path the folder is only asked for later, so the role is not known yet: the question is
    # asked, and the refusal below still stops a different role. Read before the -WorkingMode check, which
    # needs the role to know which modes the folder's declared mode may be.
    $held = [pscustomobject]@{ Role = ''; Interval = 'PT1H'; Domain = '' }

    if ($PSBoundParameters.ContainsKey('Path')) {
        $held = & $heldRoleIn -HeldFolder $Path
    }

    $roleHeld = -not $PSBoundParameters.ContainsKey('Role') -and $held.Role -ne ''

    if ($roleHeld) {
        $isMirror = $held.Role -ceq 'mirror' -and -not $manageGiven
    }

    # With no -WorkingMode, the mode the folder declares, when the role may use it (decision 505 item 12c).
    $keptMode = ''

    if (-not $PSBoundParameters.ContainsKey('WorkingMode') -and $PSBoundParameters.ContainsKey('Path')) {
        $keptMode = & $heldModeIn -HeldFolder $Path -WantedMirror $isMirror
    }

    if (-not $PSBoundParameters.ContainsKey('WorkingMode') -and $keptMode -eq '' -and $NonInteractive.IsPresent) {
        $failures.Add('-WorkingMode is required with -NonInteractive: folder, git-push or git-pr.')
    }

    if (-not $PSBoundParameters.ContainsKey('Path') -and $NonInteractive.IsPresent) {
        $failures.Add('-Path is required with -NonInteractive: the working folder.')
    }

    # Only a manage needs Domain Admins (decision 517): refused here, with the other failures, when the role is
    # known already; when it is asked, refused once the answer is manage.
    $roleAsked = -not $PSBoundParameters.ContainsKey('Role') -and -not $roleHeld -and
    -not $NonInteractive.IsPresent -and -not $manageGiven

    if (-not $roleAsked -and -not $isMirror -and -not $checked.DomainAdmin) {
        $failures.Insert(@($checked.Failure).Count, $adminRefusal)
    }

    if ($failures.Count -gt 0) {
        & $refuse -RefusalLine $failures.ToArray()
    }

    # Step 4: the answers.
    $mode = $WorkingMode
    & $say -SayText 'GPOHammer setup' -Tone 'Heading'

    if ($roleAsked) {
        $roleChosen = $false

        while (-not $roleChosen) {
            $roleAnswer = & $ask -Default 'manage' -Question (@(
                    'Role of this setup, what it does with the domain:'
                    '  manage  GPOHammer applies your YAML to the domain (a gMSA and rights are set up)'
                    '  mirror  GPOHammer only keeps a copy of the domain as files; nothing is granted or applied'
                    'Which role?'
                ) -join "`n")

            if ($roleAnswer -match '^(?i)man') {
                $roleChosen = $true
            } elseif ($roleAnswer -match '^(?i)mir') {
                $roleChosen = $true
                $isMirror = $true
            }
        }

        if (-not $isMirror -and -not $checked.DomainAdmin) {
            & $refuse -RefusalLine $adminRefusal
        }
    }

    if ($keptMode -ne '') {
        $mode = $keptMode
        & $say "The folder declares workingMode: $keptMode; kept."
    }

    $roleArgs = @{
        RoleIsMirror = $isMirror; RoleWorkingMode = $mode
        RoleIntervalGiven = $PSBoundParameters.ContainsKey('MirrorInterval')
        RoleReplaceGiven  = $ReplaceMirrorTask.IsPresent
    }
    $roleProblem = @(& $roleRefusal @roleArgs)

    if ($roleProblem.Count -gt 0) {
        & $refuse -RefusalLine $roleProblem
    }

    $modeChoice = $modes

    if ($isMirror) {
        $modeChoice = @('folder', 'git-push')
    }

    while (-not $PSBoundParameters.ContainsKey('WorkingMode') -and $modeChoice -notcontains $mode) {
        if ($isMirror) {
            $mode = & $ask -Default 'folder' -Question (@(
                    'Working mode, where the copy is kept:'
                    '  folder    a plain folder: a copy of the domain, with a mirror copy each time it changes'
                    '  git-push  a commit pushed to main each time it changes'
                    'Which working mode?'
                ) -join "`n")
        } else {
            $mode = & $ask -Default 'git-pr' -Question (@(
                    'Working mode, how a change reaches the domain:'
                    '  folder    a plain folder: Save in the Studio, a scheduled task applies it'
                    '  git-push  a commit pushed to main, a workflow applies it'
                    '  git-pr    a pull request, reviewed and merged, a workflow applies it'
                    'Which working mode?'
                ) -join "`n")
        }
    }

    # How often a mirror imports the domain: asked for a mirror, unless -MirrorInterval or -NonInteractive.
    $mirrorChoice = 'Hourly'

    if ($isMirror -and $PSBoundParameters.ContainsKey('MirrorInterval')) {
        $mirrorChoice = $MirrorInterval
    } elseif ($isMirror -and $roleHeld) {
        $mirrorChoice = if ($held.Interval -ceq 'PT24H') { 'Daily' } else { 'Hourly' }
    } elseif ($isMirror -and -not $NonInteractive.IsPresent) {
        $mirrorChoice = $null

        while ($null -eq $mirrorChoice) {
            $intervalAnswer = & $ask -Default 'hourly' -Question (@(
                    'Mirror interval, how often the domain is copied:'
                    '  hourly  every hour'
                    '  daily   every 24 hours'
                    'Which interval?'
                ) -join "`n")

            if ($intervalAnswer -match '^(?i)h') {
                $mirrorChoice = 'Hourly'
            } elseif ($intervalAnswer -match '^(?i)d') {
                $mirrorChoice = 'Daily'
            }
        }
    }

    $mirrorDuration = & $mirrorIntervalOf -IntervalName $mirrorChoice

    $repositoryProblem = & $repositoryRefusal -RepositoryMode $mode

    if ($null -ne $repositoryProblem) {
        & $refuse -RefusalLine $repositoryProblem
    }

    $folder = $Path

    if (-not $PSBoundParameters.ContainsKey('Path')) {
        $folderOffered = & $folderDefault -DefaultDomain $domainName
        $folder = & $ask -Default $folderOffered -Question 'Folder to keep the policy in?'
    }

    $folderProblem = & $folderRefusal -Folder $folder

    if ($null -ne $folderProblem) {
        & $refuse -RefusalLine $folderProblem
    }

    $heldAtFolder = & $heldRoleIn -HeldFolder $folder
    $heldArgs = @{ HeldRole = $heldAtFolder.Role; WantedMirror = $isMirror; HeldDomain = $domainName }
    $heldProblem = @(& $heldRoleRefusal @heldArgs)

    if ($heldProblem.Count -gt 0) {
        & $refuse -RefusalLine $heldProblem
    }

    $domainHeldArgs = @{
        FolderHeld = [System.IO.Path]::GetFullPath($folder); DomainHeld = $heldAtFolder.Domain
        DomainWanted = $domainName
    }
    $domainHeldProblem = @(& $heldDomainRefusal @domainHeldArgs)

    if ($domainHeldProblem.Count -gt 0) {
        & $refuse -RefusalLine $domainHeldProblem
    }

    $elevationProblem = & $elevationRefusal -ElevationMode $mode -ElevationMirror $isMirror

    if ($null -ne $elevationProblem) {
        & $refuse -RefusalLine $elevationProblem
    }

    # One PC keeps one mirror of a domain: a task serving another folder moves only when asked to.
    $movedFrom = ''

    if ($isMirror) {
        $movePolicy = Join-Path -Path ([System.IO.Path]::GetFullPath($folder)) -ChildPath 'policy'
        $moveName = (& $mirrorTask -MirrorPolicy $movePolicy -MirrorDomain $domainName -MirrorEvery '').Name
        $movedFrom = & $taskMovedFrom -HeldTask (& $ops['GetMirrorTask'] -Name $moveName) -MovePolicy $movePolicy
    }

    if ($movedFrom -ne '' -and -not $ReplaceMirrorTask.IsPresent) {
        $moveText = & $taskMoveRefusal -MoveName $moveName -MoveDomain $domainName -MoveFrom $movedFrom
        $moveYes = $false

        if (-not $NonInteractive.IsPresent) {
            $moveAnswer = & $ask -Default 'n' -Question "$moveText`nMove it to this folder? (y/n)"
            $moveYes = $moveAnswer -match '^(?i)y'
        }

        if (-not $moveYes) {
            & $refuse -RefusalLine $moveText
        }
    }

    if ($mode -ne 'folder') {
        $gitProblem = & $ops['GitReady']

        if ($null -ne $gitProblem) {
            & $refuse -RefusalLine $gitProblem
        }
    }

    # Which rights the gMSA gets (decision 489 item 2): asked for, unless -GmsaRights or -NonInteractive.
    # Asked with the other answers, before the import, which leaves an existing apply group out.
    $rightsChoice = 'Delegated'

    if ($isMirror) {
        # A mirror grants nothing: no rights, no group.
        $rightsChoice = 'None'
    } elseif ($PSBoundParameters.ContainsKey('GmsaRights')) {
        $rightsChoice = $GmsaRights
    } elseif (-not $NonInteractive.IsPresent) {
        $rightsChoice = $null

        while ($null -eq $rightsChoice) {
            $rightsAnswer = & $ask -Default 'delegated' -Question (@(
                    'Rights for the gMSA, what the apply may do in the domain:'
                    '  delegated      a group that holds only the rights the apply uses (listed before any'
                    '                 is granted)'
                    '  domain-admins  Domain Admins: everything, far more than an apply needs'
                    'Which rights?'
                ) -join "`n")

            if ($rightsAnswer -match '^(?i)deleg') {
                $rightsChoice = 'Delegated'
            } elseif ($rightsAnswer -match '^(?i)domain') {
                $rightsChoice = 'DomainAdmins'
            }
        }
    }

    $groupName = $GmsaGroup

    if ($isMirror) {
        $groupName = ''
    } elseif (-not $PSBoundParameters.ContainsKey('GmsaGroup')) {
        $groupName = & $groupDefault -DefaultRights $rightsChoice
    }

    $folder = [System.IO.Path]::GetFullPath($folder)
    $policy = Join-Path -Path $folder -ChildPath 'policy'
    $null = New-Item -ItemType Directory -Force -Path $policy
    & $say -SayText 'Working in' -Tone 'Heading'
    & $say "Mode     $mode"
    & $say "Folder   $folder"
    & $say "Domain   $domainName, read and written on $readServer"

    & $say -SayText 'Policy' -Tone 'Heading'

    # Step 5.1: the whole domain.
    $importedScopes = $false
    # The SID of the apply group written before the import, '' for none.
    $applyWritten = ''

    if (& $importDone -ImportPolicy $policy) {
        & $say -Tone 'Skip' -SayText (
            'The domain is already imported (policy\gpos and policy\bindings.yaml exist); skipped.')

        if ($DoNotManageUnlinked.IsPresent) {
            & $say -Tone 'Attention' -SayText ('-DoNotManageUnlinked did nothing: the domain was already ' +
                'imported. Set-ReferenceDefinition leaves a single GPO alone.')
        }
    } else {
        # An apply group that already exists is written first: the import leaves the settings file's apply group
        # out of every definition, and a definition naming it is refused (2026-11-18: 209 of 212 were).
        if ($rightsChoice -eq 'Delegated') {
            $earlyGroup = & $ops['GetApplyGroup'] -Name $groupName -Server $readServer

            if ($null -ne $earlyGroup) {
                $earlyNetbios = & $ops['DomainNetbios'] -Domain $domainName -Server $readServer
                $earlyName = "$earlyNetbios\$($earlyGroup.Name)"
                $earlyArgs = @{
                    Path = $policy; Sid = $earlyGroup.Sid; Name = $earlyName; Domain = $settingsDomain
                }
                & $ops['SetApplyGroup'] @earlyArgs
                $applyWritten = [string]$earlyGroup.Sid
                & $say ("The group $groupName exists: wrote applyGroup to the settings file first, so the " +
                    'import leaves it out of the definitions.')
            }
        }

        $gpoTotal = & $ops['GpoCount'] -Server $readServer
        & $say -Tone 'Attention' -SayText ("Importing every GPO in $domainName ($gpoTotal), with its WMI " +
            'filters and links. This can take several minutes, with nothing shown until it is done.')
        $importDomainArgs = @{ Path = $policy; Server = $readServer; Domain = $domainName }

        if ($DoNotManageUnlinked.IsPresent) {
            $importDomainArgs['DoNotManageUnlinked'] = $true
        }

        $imported = & $ops['ImportDomain'] @importDomainArgs
        & $refusalList -Result $imported
        & $checkResult -Result $imported -StepName 'The domain import'
        $kinds = @($imported.File | ForEach-Object -Process { $_.Kind })
        $gpoCount = @($kinds | Where-Object -FilterScript { $_ -eq 'gpo' }).Count
        $filterCount = @($kinds | Where-Object -FilterScript { $_ -eq 'wmi-filter' }).Count
        $orderCount = @($kinds | Where-Object -FilterScript { $_ -eq 'link-order' }).Count
        $importedScopes = $kinds -contains 'scopes'
        $orderText = & $count -Number $orderCount -Singular 'link order' -Plural 'link orders'
        $orderText = if ($importedScopes) { "$orderText and the scopes file" } else { $orderText }
        & $say ('Imported the domain: ' +
            (& $count -Number $gpoCount -Singular 'GPO definition' -Plural 'GPO definitions') + ', ' +
            (& $count -Number $filterCount -Singular 'WMI filter' -Plural 'WMI filters') + ', ' +
            $orderText + '.')

        # The GPOs kept as reference GPOs: plan lists them apart and apply never writes them (decision 572).
        $keptReference = @()

        if ($imported.PSObject.Properties.Name -contains 'Reference') {
            $keptReference = @($imported.Reference)
        }

        $refusedCount = @($keptReference | Where-Object -FilterScript { $_.Kind -ceq 'refused' }).Count
        $chosenCount = $keptReference.Count - $refusedCount

        if ($refusedCount -gt 0) {
            $refusedText = & $count -Number $refusedCount -Singular 'GPO was' -Plural 'GPOs were'
            & $say -Tone 'Attention' -SayText ("$refusedText kept as reference GPOs: setup could not " +
                'read every part of them. Plan lists them apart; Set-ReferenceDefinition leaves one alone on ' +
                'purpose.')
        }

        if ($chosenCount -gt 0) {
            $chosenText = & $count -Number $chosenCount -Singular 'unlinked GPO was' -Plural 'unlinked GPOs were'
            & $say "$chosenText left alone as chosen reference GPOs (-DoNotManageUnlinked)."
        }
    }

    # Step 5.2: the settings file with the mode.
    $settingsFile = Join-Path -Path $policy -ChildPath 'gpohammer.yaml'
    $declared = & $declaredModeIn -SettingsPath $settingsFile

    # The domain too: a folder whose file names no domain yet (one set up before the setting) gets it written.
    $domainDeclared = (& $heldRoleIn -HeldFolder $folder).Domain.TrimEnd('.').ToLowerInvariant()
    $settingsDone = $declared -ceq $mode -and $domainDeclared -ceq $settingsDomain

    if ($isMirror) {
        $settingsDone = $settingsDone -and (
            & $mirrorDeclared -SettingsPath $settingsFile -WantedInterval $mirrorDuration)
    }

    if ($settingsDone -and $isMirror) {
        & $say -Tone 'Skip' -SayText (
            "The settings file already declares workingMode: $mode, role: mirror, mirrorInterval: " +
            "$mirrorDuration and domain: $settingsDomain; skipped.")
    } elseif ($settingsDone) {
        & $say -Tone 'Skip' -SayText (
            "The settings file already declares workingMode: $mode and domain: $settingsDomain; skipped.")
    } elseif ($isMirror) {
        $mirrorArgs = @{
            Path = $policy; WorkingMode = $mode; Role = 'mirror'; MirrorInterval = $mirrorDuration
            Domain = $settingsDomain
        }
        $setting = & $ops['SetSettings'] @mirrorArgs
        & $say ("Wrote the settings file: workingMode: $($setting.WorkingMode), role: mirror, " +
            "mirrorInterval: $mirrorDuration, domain: $settingsDomain.")
    } else {
        $setting = & $ops['SetSettings'] -Path $policy -WorkingMode $mode -Domain $settingsDomain
        & $say "Wrote the settings file: workingMode: $($setting.WorkingMode), domain: $settingsDomain."
    }

    # Step 5.3: the scopes file.
    $scopesFile = Join-Path -Path $policy -ChildPath 'scopes.yaml'

    if ($importedScopes) {
        # Step 5.1 wrote the scopes file and said so; nothing to add.
    } elseif (Test-Path -LiteralPath $scopesFile -PathType Leaf) {
        & $say -Tone 'Skip' -SayText 'The scopes file is already there (policy\scopes.yaml); skipped.'
    } else {
        $scoped = & $ops['ImportScopes'] -Path $policy -Server $readServer -Domain $domainName
        & $checkResult -Result $scoped -StepName 'The scopes sync'
        $scopeCount = @($scoped.File).Count
        & $say ('Synced the scopes: ' +
            (& $count -Number $scopeCount -Singular 'file written' -Plural 'files written') + '.')
    }

    # Step 5.4: the ADMX catalog.
    $catalogFile = & $catalogOf -CatalogFolder $folder

    if (Test-Path -LiteralPath $catalogFile -PathType Leaf) {
        & $say -Tone 'Skip' -SayText 'The ADMX catalog is already there (.gpohammer\admx-catalog.json); skipped.'
    } else {
        # A lab with no central store in SYSVOL names a folder of ADMX files once, in the settings file
        # (decision 465); the catalog is built from it.
        $storeNamed = & $storeNamedIn -SettingsPath $settingsFile

        $storeFolder = $CentralStore

        if (-not $PSBoundParameters.ContainsKey('CentralStore') -and -not $storeNamed -and
            -not (& $ops['SysvolStore'] -Server $readServer -Domain $domainName)) {
            if ($NonInteractive.IsPresent) {
                & $refuse -RefusalLine ("$domainName has no central store in SYSVOL: pass -CentralStore with " +
                    'a folder of ADMX files.')
            }

            & $say "$domainName has no central store in SYSVOL; the ADMX catalog needs a folder of ADMX files."
            $storeFolder = ''

            while ($storeFolder -eq '') {
                $storeDefault = Join-Path -Path $env:windir -ChildPath 'PolicyDefinitions'
                $storeAnswer = & $ask -Default $storeDefault -Question (@(
                        'ADMX files: a Windows PolicyDefinitions folder, or any folder of .admx files.'
                        'Which folder?'
                    ) -join "`n")
                $storeProblem = & $admxFolderProblem -Folder $storeAnswer

                if ($null -eq $storeProblem) {
                    $storeFolder = $storeAnswer
                } else {
                    & $say $storeProblem
                }
            }
        } elseif ($PSBoundParameters.ContainsKey('CentralStore')) {
            $storeProblem = & $admxFolderProblem -Folder $CentralStore

            if ($null -ne $storeProblem) {
                & $refuse -RefusalLine $storeProblem
            }
        }

        if ($storeFolder) {
            $storeFolder = [System.IO.Path]::GetFullPath($storeFolder)
            $storeArgs = @{
                Path = $policy; WorkingMode = $mode; CentralStore = $storeFolder; Domain = $settingsDomain
            }
            $null = & $ops['SetSettings'] @storeArgs
            & $say "Wrote centralStore: $storeFolder in the settings file."
        }

        $catalog = & $ops['ExportCatalog'] -Path $policy -Server $readServer -Domain $domainName
        & $say "Built the ADMX catalog: $($catalog.Policies) policies."
    }

    # Step 5.5: the settings reports (the command itself writes only what is missing or stale).
    $reports = @(& $ops['ExportReports'] -Path $policy)

    if ($reports.Count -eq 0) {
        & $say 'The settings reports are up to date; none written.'
    } else {
        $reportCount = & $count -Number $reports.Count -Singular 'settings report' -Plural 'settings reports'
        & $say "Wrote $reportCount."
    }

    if (-not $isMirror) {
        # Step 6: the gMSA (decision 449).
        & $say -SayText 'gMSA' -Tone 'Heading'
        $kdsKey = & $ops['KdsRootKey']

        if ($null -eq $kdsKey) {
            if ($NonInteractive.IsPresent -and -not $PSBoundParameters.ContainsKey('KdsRootKey')) {
                & $refuse -RefusalLine ('The forest has no KDS root key, which a gMSA needs. Run Add-KdsRootKey ' +
                    '(forest-wide; effective after 10 hours, or backdated with -EffectiveTime in a lab) and run ' +
                    'setup.ps1 again.')
            }

            if ($PSBoundParameters.ContainsKey('KdsRootKey')) {
                # The parameter answers both questions: the key is wanted, and Backdate says a lab.
                $isLab = $KdsRootKey -eq 'Backdate'
            } else {
                $wantKey = & $ask -Default 'n' -Question (@(
                        'The forest has no KDS root key, which a gMSA needs.'
                        'A root key is forest-wide and cannot be undone.'
                        'Create one? (y/n)'
                    ) -join "`n")

                if ($wantKey -notmatch '^(?i)y') {
                    & $refuse -RefusalLine ('No KDS root key, so no gMSA. Create one (Add-KdsRootKey) and run ' +
                        'setup.ps1 again.')
                }

                $isLab = (& $ask -Default 'n' -Question (@(
                            'Is this a lab?'
                            '  y  the key is backdated 10 hours, so a gMSA works now'
                            '  n  the key takes effect in 10 hours; run setup.ps1 again then'
                            'Lab? (y/n)'
                        ) -join "`n")) -match '^(?i)y'
            }

            & $ops['AddKdsRootKey'] -Lab $isLab

            if (-not $isLab) {
                & $refuse -RefusalLine ('Created the KDS root key. It takes effect in 10 hours: run setup.ps1 ' +
                    'again then.')
            }

            & $say 'Created a backdated KDS root key (lab).'
        }

        $computerName = & $ops['ComputerName']
        $gmsa = & $ops['GetGmsa'] -Name $GmsaName -Server $readServer

        if ($otherDomain) {
            # A gMSA of another domain of the forest (live, 2026-11-26): made with -Server on that domain's DC,
            # this computer read from its own domain and allowed by its SID. Test-ADServiceAccount cannot see
            # it, so the check is the SID in msDS-GroupMSAMembership, then the name translating to the gMSA's
            # SID here, which took about 90 seconds after the create ("No mapping" before).
            $computerText = "$computerName of $ownDomain"
            $gmsaText = "$GmsaName in $domainName"
            $computerSid = & $ops['ComputerSid'] -Computer $computerName -Domain $ownDomain
            $foreignArgs = @{
                Name = $GmsaName; Computer = $computerName; Server = $readServer; ComputerDomain = $ownDomain
            }

            if ($null -eq $gmsa) {
                $null = & $ops['NewGmsa'] @foreignArgs -Domain $domainName
                & $say "Made the gMSA $gmsaText; $computerText may retrieve its password."
                $gmsa = & $ops['GetGmsa'] -Name $GmsaName -Server $readServer
            } elseif (@($gmsa.AllowedSid) -contains $computerSid) {
                & $say -Tone 'Skip' -SayText (
                    "The gMSA $gmsaText exists and $computerText may retrieve its password; skipped.")
            } else {
                & $ops['AllowGmsa'] @foreignArgs
                & $say "The gMSA $gmsaText exists; allowed $computerText to retrieve its password."
                $gmsa = & $ops['GetGmsa'] -Name $GmsaName -Server $readServer
            }

            if ($null -eq $gmsa -or @($gmsa.AllowedSid) -notcontains $computerSid) {
                & $refuse -RefusalLine ("The gMSA $gmsaText does not allow $computerText to retrieve its " +
                    'password, though setup set it. Check its PrincipalsAllowedToRetrieveManagedPassword on ' +
                    "$readServer, and run setup.ps1 again.")
            }

            $gmsaNetbios = & $ops['DomainNetbios'] -Domain $domainName -Server $readServer
            $gmsaAccount = "$gmsaNetbios\$GmsaName$"
            $gmsaSid = [string]$gmsa.Sid
            $waitCount = 0
            $gmsaKnown = [string](& $ops['AccountSid'] -Account $gmsaAccount) -ceq $gmsaSid

            if (-not $gmsaKnown) {
                & $say ("Waiting for $gmsaAccount to be known on ${computerName}: a gMSA of another domain " +
                    'takes about 90 seconds after it is made, up to 5 minutes.')
            }

            # Every 15 seconds, for up to 5 minutes.
            while (-not $gmsaKnown -and $waitCount -lt 20) {
                & $ops['WaitSeconds'] -Seconds 15
                $waitCount++
                $gmsaKnown = [string](& $ops['AccountSid'] -Account $gmsaAccount) -ceq $gmsaSid
            }

            if (-not $gmsaKnown) {
                & $refuse -RefusalLine ("The name $gmsaAccount does not translate to the gMSA's SID on " +
                    "$computerName after 5 minutes, so a scheduled task cannot run as it. Check that " +
                    "$domainName has replicated the gMSA, and run setup.ps1 again.")
            }

            & $say "The gMSA $gmsaAccount is known on $computerName, which may retrieve its password."
        } elseif ($null -eq $gmsa) {
            $newGmsaArgs = @{
                Name = $GmsaName; Computer = $computerName; Domain = $domainName; Server = $readServer
            }
            $null = & $ops['NewGmsa'] @newGmsaArgs
            & $say "Made the gMSA $GmsaName; $computerName may retrieve its password."
        } elseif (@($gmsa.Allowed) -contains ($computerName + '$')) {
            & $say -Tone 'Skip' -SayText (
                "The gMSA $GmsaName exists and $computerName may retrieve its password; skipped.")
        } else {
            & $ops['AllowGmsa'] -Name $GmsaName -Computer $computerName -Server $readServer
            & $say "The gMSA $GmsaName exists; allowed $computerName to retrieve its password."
        }

        if (-not $otherDomain -and -not (& $ops['TestGmsa'] -Name $GmsaName)) {
            & $ops['InstallGmsa'] -Name $GmsaName
            & $say "Installed the gMSA $GmsaName on $computerName."
        }

        if (-not $otherDomain -and -not (& $ops['TestGmsa'] -Name $GmsaName)) {
            & $refuse -RefusalLine ("Test-ADServiceAccount is false for $GmsaName on ${computerName}: the " +
                'account cannot retrieve its password here. Check the KDS root key has taken effect and ' +
                'replicated, and ' +
                'that this computer is allowed to retrieve it.')
        }

        if ($rightsChoice -eq 'DomainAdmins') {
            if (& $ops['IsGroupMember'] -Group $groupName -Name $GmsaName -Server $readServer) {
                & $say -Tone 'Skip' -SayText "The gMSA is already a member of $groupName; skipped."
            } else {
                & $ops['AddGroupMember'] -Group $groupName -Name $GmsaName -Server $readServer
                & $say "Added the gMSA to $groupName."
            }

            # Not a warning now but a step at the end, which says what to do about it (decision 468).
            if ($groupName -eq 'Domain Admins') {
                $nextStep.Add(@{
                        Text    = @(
                            'Narrow the gMSA''s rights: Domain Admins is far more than an apply needs.'
                            'Make a group that may edit the managed GPOs, link at their scopes and write SYSVOL on'
                            'the PDC emulator, add the gMSA to it, and take it out of Domain Admins:'
                        )
                        Command = @(
                            "& '$PSCommandPath' -WorkingMode $mode -Path '$folder' -GmsaRights DomainAdmins " +
                            "-GmsaGroup '<your group>'"
                            "Remove-ADGroupMember -Identity 'Domain Admins' -Members '$GmsaName`$'"
                        )
                    })
            }
        } else {
            # Delegated (decision 489 items 3-6): the list, the agreement, the grants, the read-back.
            $facts = & $ops['DomainFacts'] -Server $readServer
            $applyGroup = & $ops['GetApplyGroup'] -Name $groupName -Server $readServer
            $inAdmins = [bool](& $ops['InDomainAdmins'] -Name $GmsaName -Server $readServer)
            $listArgs = @{
                ListGroup = $groupName; ListApplyGroup = $applyGroup; ListFolder = $folder; ListPolicy = $policy
                ListMode = $mode; ListInAdmins = $inAdmins; ListFacts = $facts; ListServer = $readServer
            }
            $rightItem = @(& $grantList @listArgs)

            & $say "Setup will give the gMSA these rights, through the group ${groupName}:"

            foreach ($listedItem in $rightItem) {
                if ($listedItem.Held) {
                    & $say -Tone 'Skip' -SayText "$($listedItem.Text) Already granted; skipped."
                } else {
                    & $say $listedItem.Text
                }
            }

            $pendingItem = @($rightItem | Where-Object -FilterScript { -not $_.Held })
            $agreed = $true

            if ($pendingItem.Count -gt 0 -and -not $NonInteractive.IsPresent) {
                $agreed = (& $ask -Default 'y' -Question 'Grant these rights? (y/n)') -match '^(?i)y'
            }

            if (-not $agreed) {
                & $refuse -RefusalLine ('The rights were not granted, and nothing was changed. Run setup.ps1 ' +
                    'again and agree, or run it with -GmsaRights DomainAdmins to add the gMSA to Domain ' +
                    'Admins, or ' +
                    "with -GmsaRights DomainAdmins -GmsaGroup '<your group>' for a group you gave the rights.")
            }

            if ($null -eq $applyGroup) {
                $applyGroup = & $ops['NewApplyGroup'] -Name $groupName -Server $readServer
                & $say "Made the group $groupName."
            }

            if (& $ops['IsGroupMember'] -Group $groupName -Name $GmsaName -Server $readServer) {
                & $say -Tone 'Skip' -SayText "The gMSA is already a member of $groupName; skipped."
            } else {
                & $ops['AddGroupMember'] -Group $groupName -Name $GmsaName -Server $readServer
                & $say "Added the gMSA to $groupName."
            }

            $netbiosName = & $ops['DomainNetbios'] -Domain $domainName -Server $readServer
            # The GPOs whose directory list the grant wrote, by GUID: imported again below (decision 522).
            $rewrittenGpo = [System.Collections.Generic.List[string]]::new()

            foreach ($listedItem in $rightItem) {
                if ($listedItem.Held -or -not $rightGrantOp.ContainsKey($listedItem.Id)) {
                    continue
                }

                $granted = $true
                $forArgs = @{
                    RightId = $listedItem.Id; ArgsGroup = $groupName; ArgsServer = $readServer
                    ArgsFolder = $folder
                }
                $rightArgs = & $rightArgsFor @forArgs

                try {
                    $grantOutput = @(& $ops[$rightGrantOp[$listedItem.Id]] @rightArgs)

                    if ($listedItem.Id -eq 'gpo-edit') {
                        foreach ($gpoGuid in $grantOutput) {
                            $rewrittenGpo.Add([string]$gpoGuid)
                        }
                    }
                } catch {
                    # Setup is an exit-code boundary (decision 489 item 3.5): an account that may not write
                    # CN=Sites is told what to run, and the other rights still go in. Any other error goes up.
                    if ($_.Exception -isnot [System.UnauthorizedAccessException]) {
                        throw
                    }

                    $granted = $false
                    $siteAccount = "$netbiosName\$groupName"
                    $nextStep.Add(@{
                            Text    = @(
                                'Grant the apply group the site link right: this account may not'
                                '(Enterprise Admins may). Run this as an Enterprise Admin:'
                            )
                            Command = @(
                                "dsacls 'CN=Sites,$($facts.ConfigDn)' /I:T /G '${siteAccount}:WP;gPLink' " +
                                "'${siteAccount}:WP;gPOptions'"
                            )
                        })
                    & $say -Tone 'Attention' -SayText "Not granted: $($listedItem.Text) See Next."
                }

                if ($granted) {
                    if (-not [bool](& $ops[$rightTestOp[$listedItem.Id]] @rightArgs)) {
                        & $refuse -RefusalLine ("Granted, but read back as missing: $($listedItem.Text) Nothing " +
                            'was removed from Domain Admins.')
                    }

                    & $say "Granted: $($listedItem.Text)"
                }
            }

            # An OU that blocks inherited permissions never gets the domain head's links right: name it, with
            # the command, and grant nothing there (decision 489 item 3.7).
            $orderOu = @(& $ops['LinkOrderOu'] -Path $policy)
            $blockedOu = @()

            if ($orderOu.Count -gt 0) {
                $blockedArgs = @{ Group = $groupName; Server = $readServer; DistinguishedName = $orderOu }
                $blockedOu = @(& $ops['LinksBlocked'] @blockedArgs)
            }

            if ($blockedOu.Count -gt 0) {
                $blockedAccount = "$netbiosName\$groupName"
                $nextStep.Add(@{
                        Text    = @(
                            'These OUs block inherited permissions, so the apply cannot write their links. Setup'
                            'grants nothing on them. Run this for each, as an account that may change its access'
                            'list:'
                        )
                        Command = @(foreach ($blockedDn in $blockedOu) {
                                "dsacls `"$blockedDn`" /G `"${blockedAccount}:WP;gPLink`" " +
                                "`"${blockedAccount}:WP;gPOptions`""
                            })
                    })
                & $say -Tone 'Attention' -SayText (
                    "$($blockedOu.Count) OU(s) block the links right and were left alone. See Next.")
            }

            if (@($rightItem | Where-Object -FilterScript { $_.Id -eq 'leave-domain-admins' }).Count -gt 0) {
                & $ops['LeaveAdmins'] -Name $GmsaName -Server $readServer
                & $say 'Removed the gMSA from Domain Admins.'
            }

            if ($applyWritten -cne [string]$applyGroup.Sid) {
                $applyName = "$netbiosName\$($applyGroup.Name)"
                $applyArgs = @{
                    Path = $policy; Sid = $applyGroup.Sid; Name = $applyName; Domain = $settingsDomain
                }
                & $ops['SetApplyGroup'] @applyArgs
                & $say 'Wrote applyGroup to the settings file.'
            }

            # Writing a GPO's directory list can make AD store it in another form than the import read: the
            # Default GPOs' repeated Domain Admins entry is merged (live-probes). Import each such GPO again,
            # now that applyGroup is written, so policy\ holds what AD stores (decision 522).
            if ($rewrittenGpo.Count -gt 0) {
                foreach ($gpoGuid in $rewrittenGpo) {
                    $againArgs = @{ Path = $policy; Server = $readServer; Domain = $domainName; Gpo = $gpoGuid }
                    $again = & $ops['ImportGpo'] @againArgs
                    & $refusalList -Result $again
                    & $checkResult -Result $again -StepName "The import of GPO $gpoGuid again"
                }

                & $say ('Imported again ' +
                    (& $count -Number $rewrittenGpo.Count -Singular 'GPO' -Plural 'GPOs') +
                    ' whose permissions setup changed, so the policy folder holds what AD stored.')
            }
        }
    }

    # Step 7: the mode's own setup.
    if ($mode -eq 'folder' -and -not $isMirror) {
        & $say -SayText 'Scheduled task' -Tone 'Heading'
        $netbios = & $ops['DomainNetbios'] -Domain $domainName -Server $readServer
        $watcher = & $watcherTask -TaskPolicy $policy -TaskNetbios $netbios -TaskDomain $domainName
        $taskName = $watcher.Name
        $taskAccount = $watcher.Account
        $existingTask = & $ops['GetTask'] -Name $taskName
        $taskState = & $taskStateOf -ExistingTask $existingTask -WantedTask $watcher

        if ($taskState -eq 'Absent') {
            $registerArgs = @{
                Name = $taskName; Execute = $watcher.Execute; Argument = $watcher.Argument; PolicyFolder = $policy
                Account = $taskAccount
            }
            & $ops['RegisterTask'] @registerArgs
            & $say "Registered the scheduled task '$taskName' (every five minutes, as $taskAccount)."
        } elseif ($taskState -eq 'Same') {
            & $say -Tone 'Skip' -SayText (
                "The scheduled task '$taskName' is already registered for this folder; skipped.")
        } else {
            & $refuse -RefusalLine (& $taskConflict -ConflictName $taskName)
        }
    } elseif ($mode -ne 'folder') {
        & $say -SayText 'Git' -Tone 'Heading'
        $patterns = & $patternSet -PatternMode $mode
        $patternFolder = $patterns.Folder
        $workflowName = @($patterns.Workflow)
        $ownerName = @($patterns.Owner)
        $patternProblem = & $patternRefusal -PatternFound $patterns

        # A mirror copies no workflow and records no clone: nothing applies it and nothing proposes from it.
        if ($isMirror) {
            $workflowName = @()
            $ownerName = @()
            $patternProblem = $null
        }

        if ($null -ne $patternProblem) {
            & $refuse -RefusalLine $patternProblem
        }

        if (Test-Path -LiteralPath (Join-Path -Path $folder -ChildPath '.git')) {
            & $say -Tone 'Skip' -SayText 'The folder is already a git repository; skipped git init.'
        } else {
            & $ops['GitInit'] -Path $folder
            & $say 'Ran git init.'
        }

        $workflowFolder = Join-Path -Path (Join-Path -Path $folder -ChildPath '.github') -ChildPath 'workflows'

        if (-not $isMirror) {
            $null = New-Item -ItemType Directory -Force -Path $workflowFolder
        }

        foreach ($workflowFile in $workflowName) {
            $workflowTarget = Join-Path -Path $workflowFolder -ChildPath $workflowFile

            if (Test-Path -LiteralPath $workflowTarget -PathType Leaf) {
                & $say -Tone 'Skip' -SayText "The workflow $workflowFile is already there; skipped."
            } else {
                $workflowSource = Join-Path -Path $patternFolder -ChildPath $workflowFile
                Copy-Item -LiteralPath $workflowSource -Destination $workflowTarget
                & $say "Copied the workflow $workflowFile to .github\workflows."
            }
        }

        foreach ($ownerFile in $ownerName) {
            $ownerTarget = Join-Path -Path (Join-Path -Path $folder -ChildPath '.github') -ChildPath $ownerFile
            $teamsTarget = [System.IO.Path]::Combine($folder, 'policy', 'teams.yaml')

            if (Test-Path -LiteralPath $ownerTarget -PathType Leaf) {
                & $say -Tone 'Skip' -SayText "The $ownerFile file is already there; skipped."
            } elseif (Test-Path -LiteralPath $teamsTarget -PathType Leaf) {
                # A teams file generates the code owners file (decision 512 item 20): not the static copy.
                $teamsSay = "policy\teams.yaml is there; run Export-CodeOwnersFile for $ownerFile."
                & $say -Tone 'Skip' -SayText $teamsSay
            } else {
                $ownerSource = Join-Path -Path $patternFolder -ChildPath $ownerFile
                Copy-Item -LiteralPath $ownerSource -Destination $ownerTarget
                & $say "Copied $ownerFile to .github: name your approvers' team in it."
            }
        }

        # Line endings stay LF as GPOHammer writes them, so git with core.autocrlf (Git for Windows' default)
        # neither warns on every file nor rewrites them (decision 468). A stored script is SYSVOL's bytes, which
        # plan compares exactly: git must not turn its CRLF into LF (decision 506).
        $attributesFile = Join-Path -Path $folder -ChildPath '.gitattributes'

        if (Test-Path -LiteralPath $attributesFile -PathType Leaf) {
            & $say -Tone 'Skip' -SayText 'The .gitattributes file is already there; skipped.'
        } else {
            $attributesText = "* text=auto eol=lf`npolicy/scripts/** -text`n"
            [System.IO.File]::WriteAllText($attributesFile, $attributesText)
            & $say 'Wrote .gitattributes: line endings stay LF; scripts stay as SYSVOL holds them.'
        }

        # Not the ADMX catalog: it stays out of git, under .gpohammer's own .gitignore (decision 330).
        $commitItem = @('.gitattributes', 'policy', 'reports', '.github')
        $commitMessage = 'GPOHammer setup: the domain imported'
        $committed = & $ops['GitCommit'] -Path $folder -Item $commitItem -Message $commitMessage

        if ($committed) {
            $committedText = 'Committed the policy, the reports and the workflows.'

            if ($isMirror) {
                $committedText = 'Committed the policy and the reports.'
            }

            & $say $committedText
        } else {
            & $say 'Nothing new to commit.'
        }

        if (-not $isMirror) {
            $recorded = & $ops['RecordClone'] -Folder $folder
            if ($recorded -eq 'Added') {
                & $say "Recorded $folder for Invoke-Proposal."
            } elseif ($recorded -eq 'Present') {
                & $say -Tone 'Skip' -SayText "$folder is already recorded for Invoke-Proposal; skipped."
            } else {
                & $refuse -RefusalLine $recorded
            }

            $protectionSteps = Join-Path -Path $patternFolder -ChildPath 'branch-protection.md'
            $branchText = @(
                'Protect main from force pushes and deletion (a push to main is what applies); the steps are in'
                "$protectionSteps, untested."
            )

            if ($mode -eq 'git-pr') {
                $branchText = @(
                    'Protect main so a change needs a pull request, a code owner''s approval and a passing plan:'
                    'name your approvers in .github\CODEOWNERS (two people at least), then follow the steps in'
                    "$protectionSteps (untested; a private repo needs a paid GitHub plan to enforce them)."
                )
            }

            # runner.ps1 sits beside this script; the command is filled in for the repository given, or says
            # owner/name literally when setup does not know it (decision 507 item 10).
            $runnerScript = Join-Path -Path (Split-Path -Path $PSCommandPath -Parent) -ChildPath 'runner.ps1'
            $runnerRepository = if ([string]::IsNullOrEmpty($Repository)) { '<owner/name>' } else { $Repository }
            $runnerCommand = "& '$runnerScript' -Repository $runnerRepository -GmsaName $GmsaName"

            if (-not [string]::IsNullOrEmpty($Repository)) {
                & $say -SayText 'GitHub' -Tone 'Heading'
                $gitHubNow = & $ops['GhStatus']

                if ([string]::IsNullOrEmpty($gitHubNow.Account)) {
                    & $refuse -RefusalLine ('gh is not signed in, so setup cannot make or push to the ' +
                        'repository. Run gh auth login, then setup.ps1 again; the import and the commit stand.')
                }

                $repoState = & $ops['GhRepo'] -Repository $Repository

                if ($repoState -eq 'Commits') {
                    & $refuse -RefusalLine ("$Repository already holds commits. To add this server as a " +
                        "runner, run runner.ps1 -Repository $Repository.")
                }

                if ($repoState -eq 'Missing') {
                    $madeFailure = -join @(& $ops['NewGhRepo'] -Repository $Repository)

                    if ($madeFailure.Length -gt 0) {
                        & $refuse -RefusalLine ("$madeFailure The import and the commit stand: make the " +
                            "private repository $Repository on GitHub, then push this folder to it.")
                    }

                    & $say "Made the private repository $Repository."
                } else {
                    & $say -Tone 'Skip' -SayText "$Repository exists and is empty; skipped making it."
                }

                $pushFailure = -join @(& $ops['GitPush'] -Folder $folder -Repository $Repository)

                if ($pushFailure.Length -gt 0) {
                    & $refuse -RefusalLine ("$pushFailure The import and the commit stand: push this folder " +
                        "to $Repository (git -C '$folder' push -u origin main), then run runner.ps1 " +
                        "-Repository $Repository.")
                }

                & $say "Pushed main to $Repository."

                & $say -SayText 'Runner' -Tone 'Heading'
                $runnerArgument = @{
                    Script = $runnerScript; Repository = $Repository; GmsaName = $GmsaName
                    Quiet = $NonInteractive.IsPresent
                }
                $runnerExit = @(& $ops['RunRunner'] @runnerArgument)[-1]

                if ($runnerExit -ne 0) {
                    & $refuse -RefusalLine @(
                        "Setup's import, commit and push are done. The runner is not installed: fix the above, " +
                        'then run:'
                        $runnerCommand
                    )
                }
            }

            # Before the gMSA's step: GitHub is what makes the repository work at all.
            $gitHubStep = @(
                @{
                    Text    = @('Make a private repository on GitHub, then push this folder to it:')
                    Command = @("git -C '$folder' remote add origin <url>", "git -C '$folder' push -u origin main")
                }
                @{
                    Text    = @(
                        'Install the runner on this server, in an elevated pwsh:'
                        "it runs as $GmsaName`$, labelled gpohammer."
                    )
                    Command = @($runnerCommand)
                }
                @{
                    Text    = @('Add a repository secret SYNC_TOKEN: a token that may push the scopes sync ' +
                        'branch.')
                    Command = @()
                }
                @{ Text = $branchText; Command = @() }
            )
            # With a repository setup has made and pushed it, and run the runner: only those steps are left.
            if (-not [string]::IsNullOrEmpty($Repository)) {
                $gitHubStep = @($gitHubStep | Select-Object -Skip 2)
            }

            $nextStep.InsertRange(0, [object[]]$gitHubStep)
        }
    }

    # A mirror is never planned (decision 505 item 1): it is done once the domain is imported.
    if ($isMirror) {
        $mirrorEvery = & $mirrorWordOf -WordInterval $mirrorDuration
        $mirrorWanted = & $mirrorTask -MirrorPolicy $policy -MirrorDomain $domainName -MirrorEvery $mirrorDuration

        # The deploy key first: the task's first run, started below, is the first that can push.
        if ($mode -eq 'git-push') {
            & $say -SayText 'Deploy key' -Tone 'Heading'
            $deployKey = & $ops['GetDeployKey'] -KeyFile $deployKeyFile

            if ($null -ne $deployKey) {
                & $say -Tone 'Skip' -SayText "The deploy key $deployKeyFile is already there; kept."
            } else {
                $keyComment = 'gpohammer-mirror@' + (& $ops['ComputerName'])
                & $ops['NewDeployKey'] -KeyFile $deployKeyFile -Comment $keyComment
                & $say ("Made the deploy key $deployKeyFile; only SYSTEM and Administrators may read its " +
                    'folder.')
                $deployKey = & $ops['GetDeployKey'] -KeyFile $deployKeyFile
            }

            $keyStep = @{
                Text    = @(
                    'Add this public key to the GitHub repository as a deploy key WITH write access'
                    '(Settings, Deploy keys, Add deploy key, tick Allow write access):'
                )
                Command = @([string]$deployKey.PublicKey)
            }

            if ([string]::IsNullOrWhiteSpace([string]$deployKey.PublicKey)) {
                $keyStep = @{
                    Text    = @("The public key file $deployKeyFile.pub is missing. Make it, then add it to the " +
                        'GitHub repository as a deploy key WITH write access:')
                    Command = @("ssh-keygen -y -f '$deployKeyFile' > '$deployKeyFile.pub'")
                }
            }

            $nextStep.Add($keyStep)
            $nextStep.Add(@{
                    Text    = @(
                        'Point the copy at that repository. The mirror pushes on its next run:'
                    )
                    Command = @("git -C '$folder' remote add origin git@github.com:<owner>/<repo>.git")
                })
        }

        # Step 7b: the mirror's task, run as SYSTEM. A task that already matches is left alone;
        # else registering replaces it.
        & $say -SayText 'Scheduled task' -Tone 'Heading'
        $registerMirror = @{
            Name = $mirrorWanted.Name; Execute = $mirrorWanted.Execute; Argument = $mirrorWanted.Argument
            PolicyFolder = $policy; Account = $mirrorWanted.Account; Interval = $mirrorDuration
        }
        $heldNow = & $ops['GetMirrorTask'] -Name $mirrorWanted.Name
        $nowDiffers = @()

        if ($null -ne $heldNow) {
            $nowArgs = @{ HeldTask = $heldNow; WantedTask = $mirrorWanted; WantedPolicy = $policy }
            $nowDiffers = & $taskDifference @nowArgs
        }

        if ($null -ne $heldNow -and $nowDiffers.Count -eq 0) {
            & $say -Tone 'Skip' -SayText (
                "The scheduled task '$($mirrorWanted.Name)' is registered as wanted; skipped.")
        } else {
            & $ops['AddMirrorTask'] @registerMirror
            & $say ("Registered the scheduled task '$($mirrorWanted.Name)' ($mirrorEvery, as " +
                "$($mirrorWanted.Account)) and started it.")

            if ($movedFrom -ne '') {
                & $say "Replaced the scheduled task's folder $movedFrom with $policy."
            }
        }
        $nextStep.Add(@{
                Text    = @(
                    "The task '$($mirrorWanted.Name)' copies the domain $mirrorEvery ($mirrorDuration), as SYSTEM."
                    'Run it now:'
                )
                Command = @("Start-ScheduledTask -TaskName '$($mirrorWanted.Name)'")
            })
        $nextStep.Add(@{ Text = @('Open the Studio from the Start menu, or run:'); Command = @('Invoke-Studio') })
        & $say -Tone 'Done' -SayText "Setup is done: the domain is imported as a mirror, copied $mirrorEvery."
        & $sayNext
        exit 0
    }

    # Step 8: the first plan. GPOs bound to no definition are allowed only when the plan finds some.
    $allowUnbound = $false
    $plan = & $ops['RunPlan'] -Path $policy -Server $readServer -Domain $domainName -AllowUnbound $false
    $unboundDrift = @($plan.Drift | Where-Object -FilterScript { $_.Action -eq 'Import' })

    if ($null -eq $plan.Refusal -and $unboundDrift.Count -gt 0) {
        $allowUnbound = $true
        $plan = & $ops['RunPlan'] -Path $policy -Server $readServer -Domain $domainName -AllowUnbound $true
    }

    & $say -SayText 'First plan' -Tone 'Heading'
    & $say (& $ops['ShowTable'] -Result $plan)

    if ($null -ne $plan.Refusal) {
        & $refuse -RefusalLine "The first plan was refused: $($plan.Refusal.Message)"
    }

    $nextStep.Add(@{ Text = @('Open the Studio from the Start menu, or run:'); Command = @('Invoke-Studio') })

    if ($plan.ExitCode -eq 0) {
        $unboundNote = ''

        if ($allowUnbound) {
            $unboundNote = ' (GPOs bound to no definition are listed, not counted)'
        }

        & $say -SayText "Setup is done: the first plan found no drift$unboundNote." -Tone 'Done'
        & $sayNext
        exit 0
    }

    # A first plan of a domain just imported finds mostly cleanups: settings held in a form GPMC no longer
    # writes, which apply rewrites without changing what clients receive. Say so plainly, or "drift" reads
    # as something wrong (seen on the first import of a real domain, 2026-11-17).
    $cleanupGuide = Join-Path -Path $appFolder -ChildPath 'patterns\cleanup-items.md'
    $driftItems = @($plan.Drift | Where-Object -FilterScript { $_.Action -ne 'Import' })
    $cleanupItems = @($driftItems | Where-Object -FilterScript { -not [string]::IsNullOrEmpty($_.Cleanup) })
    $otherCount = $driftItems.Count - $cleanupItems.Count
    $cleanupWord = if ($cleanupItems.Count -eq 1) { 'is a cleanup' } else { 'are cleanups' }

    if ($driftItems.Count -gt 0 -and $otherCount -eq 0) {
        & $say -Tone 'Done' -SayText ('Setup is done. Every item the first plan lists is a cleanup, not a ' +
            'problem.')
        & $say -SayText ("All $($cleanupItems.Count) $cleanupWord (each line starting 'cleanup:'): a GPO " +
            "holds a setting in a form`nGPMC no longer writes, a leftover from an old edit, or an account " +
            "that no longer exists. Apply`nrewrites them the way GPMC does today. Nothing is broken, and " +
            "most change nothing a computer or`nuser receives; the few that can are marked in " +
            "$cleanupGuide.")
        $applyText = 'Apply it to tidy these up, or let the {0} workflow or task do it:'
    } else {
        & $say -SayText 'Setup finished, but the first plan found drift.' -Tone 'Attention'

        if ($cleanupItems.Count -gt 0) {
            & $say -SayText ("Of the $($driftItems.Count) items, $($cleanupItems.Count) $cleanupWord (lines " +
                "starting 'cleanup:'): tidying GPMC's old forms,`nmostly with no effect on clients; " +
                "$cleanupGuide explains each kind.`nRead the other $otherCount before you apply: the " +
                'definitions and the domain differ there.')
        }

        $applyText = 'Apply it, or let the {0} workflow or task do it:'
    }

    $nextStep.Insert(0, @{
            Text    = @($applyText -f $mode)
            Command = @("& '$stableScript' -Mode Apply -Path '$policy'")
        })
    & $sayNext
    exit 2
}
