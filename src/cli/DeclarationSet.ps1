# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The import command - ADR-0006 rules 3, 3b and 7; project decisions 72, 79, 80, 84 and 90.
#
# Import reads the whole domain from the PDC emulator once the prerequisites on it have passed,
# makes the declarations, bindings and cleanup list, and writes them into a new policy/ folder.
# Like the run command it never calls exit and returns a refusal on its result rather than writing
# an error record, so a caller running under ErrorActionPreference Stop still gets it.
#
# The verb reads against PowerShell's usual Import-: this command reads the domain and writes files.
# It keeps the glossary's word for adopting a domain (decision 80).

# ADR-0006 rule 7: each outcome's exit code. Changing one is an ADR-level change.
$script:DeclarationSetExitCode = @{
    Imported = 0
    Refused  = 4
}

# Each kind's dictionary on the declaration set read back, in the order the result lists its files.
$script:DeclarationSetFileKind = [ordered]@{
    'gpo'        = 'Gpo'
    'wmi-filter' = 'WmiFilter'
    'link-order' = 'LinkOrder'
}

$script:DeclarationSetIdentityAdr = 'docs/adr/0004-gpo-identity.md'

# Each certificate file written (project decision 118), Kind certificate, then each script file
# (PRD-0014), Kind script, each by name ordinally.
$script:DeclarationSetStoredFile = {
    [CmdletBinding()]
    param ([string]$Root, [System.Collections.IDictionary]$CertificateFile,
        [System.Collections.IDictionary]$ScriptFile, [System.Collections.IDictionary]$ScriptFolder)

    # Decision 616: an owned script folder's files list as script files, by path from scripts/.
    $folderFile = [System.Collections.Generic.Dictionary[string, byte[]]]::new([System.StringComparer]::Ordinal)

    foreach ($folderName in @($ScriptFolder.Keys)) {
        foreach ($inner in @($ScriptFolder[$folderName].Keys)) {
            $folderFile[(Join-Path -Path $folderName -ChildPath $inner)] = $ScriptFolder[$folderName][$inner]
        }
    }

    $folders = @(
        , @('certificates', 'certificate', $CertificateFile)
        , @('scripts', 'script', $ScriptFile)
        , @('scripts', 'script', $folderFile)
    )

    foreach ($folder in $folders) {
        $names = [string[]]@($folder[2].Keys)
        [array]::Sort($names, [System.StringComparer]::Ordinal)

        foreach ($name in $names) {
            $path = Join-Path -Path (Join-Path -Path $Root -ChildPath $folder[0]) -ChildPath $name
            & $script:DeclarationSetFile -Path $path -Kind $folder[1] -Action 'Written'
        }
    }
}

# One file the import result lists.
$script:DeclarationSetFile = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Kind, [string]$Action)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.ImportFile'
        Path       = $Path
        Kind       = $Kind
        Action     = $Action
    }
}

# The note for a settings file the import wrote: which mode, and why (decision 408 item 6).
$script:DeclarationSetSettingsNote = {
    [CmdletBinding()]
    param ([object]$Made)

    "policy/gpohammer.yaml declares workingMode: $($Made.WorkingMode), $($Made.Reason); change it with " +
    'Set-SettingsFile'
}

# The one GPO a display name names, ignoring case as AD compares names (ADR-0004 rule 4: display
# names are neither unique nor an identity, so several are refused).
$script:DeclarationSetNamed = {
    [CmdletBinding()]
    param ([object]$Snapshot, [string]$Name)

    $named = @($Snapshot.GroupPolicyContainer | Where-Object -FilterScript { $_.DisplayName -eq $Name })

    if ($named.Count -eq 0) {
        $text = "The domain holds no GPO named '$Name'"
        throw [GpoHammerException]::new($text, 'Precondition', $script:DeclarationSetIdentityAdr)
    }

    if ($named.Count -gt 1) {
        $ids = @($named | ForEach-Object -Process { '{' + ([guid]$_.Id).ToString().ToUpperInvariant() + '}' })
        $text = "$($named.Count) GPOs are named '$Name' ($($ids -join ', ')); import one with -Gpo"
        throw [GpoHammerException]::new($text, 'Precondition', $script:DeclarationSetIdentityAdr)
    }

    [guid]$named[0].Id
}


function Import-DeclarationSet {
    <#
        .SYNOPSIS
            Imports the domain: reads every GPO, WMI filter and link order, and writes a new policy/.

        .DESCRIPTION
            Emits one GpoHammer.ImportResult: Mode, Domain; Outcome, Imported or Refused, and
            ExitCode, 0 or 4; Path, the policy/ folder as a full path; Server, the
            PDC emulator read (null when it was not found); File, one GpoHammer.ImportFile (Path,
            Kind, Action Written) per file, as the folder is read back: GPO definitions, WMI filter
            definitions and link orders, each by name, then the certificate files written (Kind
            certificate), then the bindings file (Kind bindings);
            Cleanup, the GpoHammer.ImportCleanup list, everything apply will change on the first
            run; Reference, one GpoHammer.ImportReference (Name, Id, DisplayName, Kind, Note, Part)
            for each reference GPO written, by definition name; Refusal, null or the refusal record.

            A GPO the import cannot read is not a refusal of the import: it is written as a refused
            reference GPO, a definition that names the GPO, the WMI filter it points at, its version
            numbers, and each part of it that was refused (Part, At, Reason), reading on past one part to
            the next. Plan then tracks the GPO by identity and its link order, and manages nothing else
            of it. With -DoNotManageUnlinked, each GPO that no OU, site or domain links, enabled or
            disabled, is written as a chosen reference GPO with the note "Unlinked when imported", and
            is not read.

            Writes only into a folder that does not exist or holds no file.
            A GpoHammerException from any step is a refusal: the import returns a Refused result
            with no files and no cleanups, and writes no error record. What the import cannot make a
            definition of (two GPOs or two WMI filters that make one definition name, a GPO with no
            usable name, a link order) does not stop it from checking the rest: one refusal lists
            them all. A failure to read the domain itself stops the import there. A refusal before the
            write leaves the folder as it was. Any other exception is a bug and passes through.

            With -Gpo or -Name, imports one GPO into the existing policy/:
            Mode Gpo. It reads policy/ (Get-DeclarationSet), the domain with the link orders'
            scopes, the bindings (Get-Binding) and every scope holding links (Get-Scope, for the
            notes), then writes what ConvertTo-DeclarationSet -Gpo
            makes with Set-DeclarationSet -Existing: the GPO's definition, any WMI filter
            definition it needs, each link order it inserts a link into, and the bindings file.
            File lists each, Written when new, Edited when it replaced a file; Cleanup is the
            GPO's; Note names each choice between equivalent ADMX policies, where a policy the existing
            definition names is kept, and each link order whose own order differs from the domain's.
            Refused, Precondition: a display name no GPO has, or several have. A GPO whose definition is
            a refused reference GPO is imported as a managed definition, its binding moving out of the
            reference section; one whose definition is a chosen reference GPO is refused unless -Manage
            is given.

            A domain import writes into a new or empty policy/, or one holding only
            policy/gpohammer.yaml: then the apply group that file names is never written into a
            definition, as for one GPO below, and the file is listed as Edited.

            A domain import also writes policy/scopes.yaml, every scope from Get-Scope -Every, listed after the
            bindings file (Kind scopes), and then
            policy/gpohammer.yaml with Set-SettingsFile, its working mode the default for where
            policy/ is (Kind settings). Its Note says which mode that is and
            why, when no site was read, that the forest holds more than one domain, and each choice
            between equivalent ADMX policies: the definition, the policy taken and the others. ADMX
            policies are equivalent when they write the same registry values, in any order, with the
            same client extensions. An import of one GPO
            leaves the scopes file alone, and writes the settings
            file only when policy/ has none, listed last and noted first. When policy/ has one, the
            apply group it names is never written into the definition, as apply gives it
            EditDeleteModifySecurity on every GPO; held any other way, it is listed as a cleanup.

        .PARAMETER Path
            The policy/ folder to write. A relative path is taken from the current location.

        .PARAMETER Gpo
            The GPO to import into the existing policy/, by its GUID.

        .PARAMETER Name
            The GPO to import into the existing policy/, by its display name.

        .PARAMETER Domain
            The domain's DNS name. Left out, the settings file's domain, else the signed-in user's domain,
            else the domain this computer is in; a computer in no domain is refused.

        .PARAMETER OverridePdcEmulator
            An override of the PDC emulator: read from this domain
            controller of the domain instead, by DNS host name or short name. The PDC emulator is
            not contacted.

        .PARAMETER Expanded
            Writes each preference item in full, every field at its default included (an expanded
            definition). Left out, those fields are left out (a compact definition). Either reads
            the same to plan.

        .PARAMETER DoNotManageUnlinked
            For a domain import: writes each GPO that no OU, site or domain of the forest that can be
            read links, enabled or disabled, as a chosen reference GPO, and does not read it. Not
            recommended: a GPO left out is not managed. Left out, every GPO that can be read is managed.

        .PARAMETER Manage
            For one GPO: manages a GPO again that is a chosen reference GPO (left alone on purpose).
            Without it, such a GPO is refused.

        .EXAMPLE
            $result = Import-DeclarationSet -Path 'C:\repos\gpo\policy'

            Writes the declarations and bindings; $result.Cleanup lists what the first apply
            changes.

        .EXAMPLE
            $result = Import-DeclarationSet -Path 'C:\repos\gpo\policy' -Name 'Probe Adopt 01'

            Adds that GPO's definition, binding and links to the existing policy/.
    #>

    # No SupportsShouldProcess: -WhatIf belongs to the adapters (ADR-0001 rule 8), and the writer it
    # calls, Set-DeclarationSet, declares it.
    [CmdletBinding(DefaultParameterSetName = 'Domain')]
    [OutputType('GpoHammer.ImportResult')]
    param (
        # The policy/ folder to write.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # One GPO, by its GUID.
        [Parameter(Mandatory, ParameterSetName = 'Gpo')]
        [guid]$Gpo,

        # One GPO, by its display name.
        [Parameter(Mandatory, ParameterSetName = 'Name')]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator,

        # Every preference field written in full.
        [Parameter()]
        [switch]$Expanded,

        # Leave each GPO no OU, site or domain links alone, as a chosen reference GPO.
        [Parameter(ParameterSetName = 'Domain')]
        [switch]$DoNotManageUnlinked,

        # Manage a GPO that is a chosen reference GPO again.
        [Parameter(ParameterSetName = 'Gpo')]
        [Parameter(ParameterSetName = 'Name')]
        [switch]$Manage
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $one = $PSCmdlet.ParameterSetName -ne 'Domain'
        $server = $null
        $file = [object[]]@()
        $cleanup = [object[]]@()
        $note = [string[]]@()
        $reference = [object[]]@()
        $refusal = $null

        # The one catch that does not rethrow (ADR-0006 rules 3b and 5): a refusal becomes the
        # result. Every other exception passes through untouched.
        try {
            # The domain setting (decision 521): a settings file that names a domain, names this run's; a
            # folder with none yet takes the run's.
            $dcFile = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
            $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
            $domainName = & $script:SettingsFileRunDomain -Path $dcFile -Domain $givenDomain

            $dcName = & $script:SettingsFileController -Path $dcFile -Override $OverridePdcEmulator
            $server = (Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName).Name
            $null = Test-Prerequisite -Server $server

            if ($one) {
                $existing = Get-DeclarationSet -Path $full
                $scopes = [string[]]@($existing.LinkOrder.Values | ForEach-Object -Process {
                        [string]$_.Content['scope']
                    })
                $snapshot = Get-DomainSnapshot -Server $server -DistinguishedName $scopes

                $id = if ($PSCmdlet.ParameterSetName -eq 'Name') {
                    & $script:DeclarationSetNamed -Snapshot $snapshot -Name $Name
                } else {
                    $Gpo
                }

                # Decision 572 item 10: a refused reference is managed again by importing it; a chosen one,
                # left alone on purpose, only with -Manage.
                foreach ($pair in $existing.Bindings.Gpo.GetEnumerator()) {
                    $heldBlock = $existing.Gpo[[string]$pair.Key].Content['reference']
                    $isChosen = $heldBlock -is [System.Collections.IDictionary] -and
                    $heldBlock['kind'] -ceq 'chosen'

                    if ([guid]$pair.Value -eq $id -and $isChosen -and -not $Manage) {
                        $text = "GPO '$($pair.Key)' is a chosen reference GPO, left alone on purpose; pass " +
                        '-Manage to manage it again'
                        throw [GpoHammerException]::new($text, 'Precondition', $script:DeclarationSetIdentityAdr)
                    }
                }

                $binding = @(Get-Binding -DeclarationSet $existing -DomainSnapshot $snapshot)
                # ADR-0010 rule 9: the apply group the settings file names, if policy/ has one, is
                # implicit on every GPO, so the definition never declares it.
                $settingsPath = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
                $applyGroup = $null

                if (Test-Path -LiteralPath $settingsPath -PathType Leaf) {
                    $applyGroup = (Get-SettingsFile -Path $settingsPath).ApplyGroup
                }

                # Every scope and site holding links, to note one linking the GPO that no link order
                # manages (project decision 303).
                $convertArgs = @{
                    DomainSnapshot = $snapshot
                    DeclarationSet = $existing
                    Binding        = $binding
                    Gpo            = $id
                    Scope          = @(Get-Scope -Server $server) + @(Get-Scope -Server $server -Site)
                    Expanded       = $Expanded
                    ApplyGroup     = $applyGroup
                }
                $content = ConvertTo-DeclarationSet @convertArgs
                $hadBindings = Test-Path -LiteralPath $existing.Bindings.Path -PathType Leaf

                # Confirmed here: a run never prompts (ADR-0006 rule 9).
                $set = Set-DeclarationSet -Path $full -Content $content -Existing -Confirm:$false

                $file = [object[]]@(
                    foreach ($kind in $script:DeclarationSetFileKind.GetEnumerator()) {
                        $had = [string[]]@($existing.($kind.Value).Keys)

                        foreach ($written in @($content.($kind.Value).Keys)) {
                            $fileArgs = @{
                                Path   = $set.($kind.Value)[$written].Path
                                Kind   = $kind.Key
                                Action = if ($had -ccontains $written) { 'Edited' } else { 'Written' }
                            }
                            & $script:DeclarationSetFile @fileArgs
                        }
                    }

                    $storedArgs = @{
                        CertificateFile = $content.CertificateFile
                        ScriptFile      = $content.ScriptFile
                        ScriptFolder    = if ($content.PSObject.Properties['ScriptFolder']) {
                            $content.ScriptFolder
                        } else {
                            @{}
                        }
                    }
                    & $script:DeclarationSetStoredFile -Root $full @storedArgs
                    $action = if ($hadBindings) { 'Edited' } else { 'Written' }
                    & $script:DeclarationSetFile -Path $set.Bindings.Path -Kind 'bindings' -Action $action
                )
                $note = [string[]]@($content.Note)

                # Decision 408 item 6: a policy/ with no settings file gets one.
                if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) {
                    $made = Set-SettingsFile -Path $full -Domain $domainName.ToLowerInvariant() -Confirm:$false
                    $settingsArgs = @{ Path = $made.Path; Kind = 'settings'; Action = 'Written' }
                    $settingsFile = & $script:DeclarationSetFile @settingsArgs
                    $file = [object[]]@($file) + @($settingsFile)
                    $note = [string[]]@(& $script:DeclarationSetSettingsNote -Made $made) + $note
                }
            } else {
                # Decision 504: a policy/ holding only the settings file counts as empty, and the apply
                # group it names is left out of every definition, as for one GPO (ADR-0010 rule 9).
                $settingsPath = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
                $hadSettings = Test-Path -LiteralPath $settingsPath -PathType Leaf
                $applyGroup = $null

                if ($hadSettings) {
                    $applyGroup = (Get-SettingsFile -Path $settingsPath).ApplyGroup
                }

                $snapshot = Get-DomainSnapshot -Server $server -CollectRefusal
                $contentArgs = @{
                    DomainSnapshot      = $snapshot
                    Expanded            = $Expanded
                    ApplyGroup          = $applyGroup
                    DoNotManageUnlinked = $DoNotManageUnlinked
                }
                # Decision 572 item 5: a refused reference records the version that refused it, which is
                # known only inside the loaded module.
                $running = $ExecutionContext.SessionState.Module

                if ($null -ne $running) {
                    $contentArgs['ModuleVersion'] = $running.Version
                }

                $content = ConvertTo-DeclarationSet @contentArgs
                $reference = [object[]]@($content.Reference)

                # Confirmed here: a run never prompts (ADR-0006 rule 9).
                $set = Set-DeclarationSet -Path $full -Content $content -Confirm:$false
                # The scopes file, every scope recorded (PRD-0033, decision 405 item 5).
                $every = [object[]]@(Get-Scope -Server $server -Every)
                $scopesPath = Join-Path -Path $full -ChildPath $script:ScopesFileLeaf
                $null = Set-ScopesFile -Path $scopesPath -Scope $every -Confirm:$false
                # The settings file, its mode the default by place (decision 408 item 6).
                $made = Set-SettingsFile -Path $full -Domain $domainName.ToLowerInvariant() -Confirm:$false
                $note = [string[]]@(
                    & $script:DeclarationSetSettingsNote -Made $made
                    & $script:ScopesFileImportNoSite -Scope $every
                    $content.Note
                )

                $file = [object[]]@(
                    foreach ($kind in $script:DeclarationSetFileKind.GetEnumerator()) {
                        foreach ($declaration in $set.($kind.Value).Values) {
                            & $script:DeclarationSetFile -Path $declaration.Path -Kind $kind.Key -Action 'Written'
                        }
                    }

                    $storedArgs = @{
                        CertificateFile = $content.CertificateFile
                        ScriptFile      = $content.ScriptFile
                        ScriptFolder    = if ($content.PSObject.Properties['ScriptFolder']) {
                            $content.ScriptFolder
                        } else {
                            @{}
                        }
                    }
                    & $script:DeclarationSetStoredFile -Root $full @storedArgs
                    & $script:DeclarationSetFile -Path $set.Bindings.Path -Kind 'bindings' -Action 'Written'
                    & $script:DeclarationSetFile -Path $scopesPath -Kind 'scopes' -Action 'Written'
                    $settingsAction = if ($hadSettings) { 'Edited' } else { 'Written' }
                    & $script:DeclarationSetFile -Path $made.Path -Kind 'settings' -Action $settingsAction
                )
            }

            $cleanup = [object[]]@($content.Cleanup)
        } catch [GpoHammerException] {
            $refusal = New-RefusalRecord -Exception $_.Exception
        }

        $outcome = if ($null -ne $refusal) { 'Refused' } else { 'Imported' }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.ImportResult'
            Mode       = if ($one) { 'Gpo' } else { 'Domain' }
            Outcome    = $outcome
            ExitCode   = $script:DeclarationSetExitCode[$outcome]
            Path       = $full
            Server     = $server
            File       = $file
            Cleanup    = $cleanup
            Note       = $note
            Reference  = $reference
            Refusal    = $refusal
        }
    }
}
