# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The definition form command - project decision 210. It rewrites policy/'s GPO definitions with
# every preference default written out, or every one left out. Plan reads every form the same, so a
# rewrite is never drift. It is not a run: it reads no domain and is not a mode of GPOHammer.ps1.

$script:DefinitionFormAdr = 'docs/adr/0004-gpo-identity.md'
$script:DefinitionFormRegistryAdr = 'docs/adr/0008-registry-setting-declarations.md'

# Each form's converter.
$script:DefinitionFormConverter = @{
    Expanded = 'ConvertTo-ExpandedDefinition'
    Compact  = 'ConvertTo-CompactDefinition'
}

# Each side's content block.
$script:DefinitionFormBlock = [ordered]@{ Machine = 'computer'; User = 'user' }

# The central store copy -ConvertRaw reads the templates from (decision 465's order, as validate has it):
# the one given, else the settings file's centralStore, else PolicyDefinitions/ beside policy/.
$script:DefinitionFormStorePath = {
    [CmdletBinding()]
    param ([string]$Policy, [string]$Given)

    $repo = Split-Path -Path $Policy -Parent
    $named = ''
    $settingsFile = Join-Path -Path $Policy -ChildPath $script:SettingsFileLeaf

    if ($Given.Length -gt 0) {
        $named = $Given
    } elseif (Test-Path -LiteralPath $settingsFile -PathType Leaf) {
        $named = (Get-SettingsFile -Path $settingsFile).CentralStore
    }

    $conventional = Join-Path -Path $repo -ChildPath 'PolicyDefinitions'

    if ($named.Length -eq 0 -and (Test-Path -LiteralPath $conventional -PathType Container)) {
        $named = $conventional
    }

    if ($named.Length -eq 0) {
        $text = '-ConvertRaw reads the ADMX templates, and there is no central store copy: pass ' +
        '-CentralStore, name centralStore in gpohammer.yaml, or put the copy in PolicyDefinitions/ beside policy/'
        throw [GpoHammerException]::new($text, 'Precondition', $script:DefinitionFormRegistryAdr)
    }

    $place = $named

    if (-not [System.IO.Path]::IsPathRooted($named)) {
        $place = [System.IO.Path]::GetFullPath((Join-Path -Path $repo -ChildPath $named))
    }

    $place
}

# What one compiled side does to clients: its Registry.pol bytes, and the extension names its policies
# and raw registry settings (and the certificates, firewall and AppLocker records beside them) derive.
$script:DefinitionFormEffect = {
    [CmdletBinding()]
    param ([object]$Declared, [string]$Side)

    $policies = @($Declared."${Side}AdmxPolicy")
    $admx = @(if ($policies.Count -gt 0) { Get-AdmxRecord -Side $Side -Policy $policies })
    $rawRecords = @($Declared."${Side}RawRegistrySetting") + @($Declared."${Side}CertificateRecord")

    if ($Side -ceq 'Machine') {
        $rawRecords += @($Declared.FirewallRecord)
        $rawRecords += @($Declared.AppLockerRecord)
    }

    $nameArgs = @{ Side = $Side; AdmxRecord = $admx; RawRecord = $rawRecords }
    $bytes = [byte[]](Set-RegistryPol -Record @($Declared."${Side}RegistryPol".Record))

    [pscustomobject]@{ Byte = $bytes; Name = (New-ExtensionName @nameArgs).Value }
}

# A side's policies and raw settings as the YAML entries a definition holds them in, from the typed
# policies and records ConvertFrom-GpoDefinition and the registry reading both give.
$script:DefinitionFormEntry = {
    [CmdletBinding()]
    param ([object[]]$Policy, [object[]]$Raw, [string]$Side)

    $block = $script:DefinitionFormBlock[$Side]
    $cleanup = [System.Collections.Generic.List[object]]::new()
    $rawArgs = @{ Record = @($Raw); Side = $Side; Block = $block; Cleanup = $cleanup }

    [pscustomobject]@{
        Policy = @(& $script:GpoDefinitionAdmxContent -Policy @($Policy))
        Raw    = @(& $script:GpoDefinitionRawContent @rawArgs)
    }
}

# A definition's content with one side's policies and registry entries replaced, the block's other
# entries kept in their order after them (the order ConvertTo-GpoDefinition writes).
$script:DefinitionFormReplace = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [string]$Side, [object]$Entry)

    $name = $script:DefinitionFormBlock[$Side]
    $held = $Content[$name]
    $block = [ordered]@{}

    if ($Entry.Policy.Count -gt 0) {
        $block['policies'] = $Entry.Policy
    }

    if ($Entry.Raw.Count -gt 0) {
        $block['registry'] = $Entry.Raw
    }

    if ($held -is [System.Collections.IDictionary]) {
        foreach ($key in @($held.get_Keys())) {
            if ($key -cne 'policies' -and $key -cne 'registry') {
                $block[$key] = $held[$key]
            }
        }
    }

    $next = [ordered]@{}

    foreach ($key in @($Content.get_Keys())) {
        $next[$key] = $Content[$key]
    }

    $next[$name] = $block
    $next
}

# One definition with every side's covered raw data turned into policies (decision 543 items 3 and 4), or
# the definition's own content when nothing converts. Each side's compiled Registry.pol records are read
# as import reads a live file, given the definition's policy names and its derived extension names, so the
# policies and raw settings that come back are what import would write. The new definition is compiled
# again and refused unless every side's Registry.pol bytes and extension names are the old ones.
$script:DefinitionFormConvert = {
    [CmdletBinding()]
    param ([string]$Name, [System.Collections.IDictionary]$Content, [pscustomobject]$Store,
        [object]$Set)

    $fromArgs = @{
        CentralStore    = $Store
        CertificateFile = $Set.CertificateFile
        ScriptFile      = $Set.ScriptFile
    }

    if ($Set.PSObject.Properties['ScriptFolder']) {
        $fromArgs.ScriptFolder = $Set.ScriptFolder
    }

    $declared = ConvertFrom-GpoDefinition @fromArgs -Content $Content
    $next = $Content

    foreach ($side in $script:DefinitionFormBlock.get_Keys()) {
        $effect = & $script:DefinitionFormEffect -Declared $declared -Side $side
        $records = @($declared."${side}RegistryPol".Record)
        $records = @(& $script:FirewallOther -Side $side -Record $records)
        $records = @(& $script:RuleCollectionOther -Side $side -Record $records)
        $readArgs = @{
            CentralStore  = $Store
            Side          = $side
            Record        = $records
            DeclaredName  = [string[]]@($declared."${side}AdmxPolicy" | ForEach-Object -MemberName Name)
            ExtensionName = [string[]]@((Get-ExtensionName -Value $effect.Name).Entry |
                    ForEach-Object -MemberName Cse)
        }
        $read = & $script:ImportContentRegistry @readArgs
        $held = & $script:DefinitionFormEntry -Side $side -Policy @($declared."${side}AdmxPolicy") -Raw @(
            $declared."${side}RawRegistrySetting")
        $made = & $script:DefinitionFormEntry -Side $side -Policy @($read.Policy) -Raw @($read.Raw)

        if ((ConvertTo-Yaml -Data $made) -cne (ConvertTo-Yaml -Data $held)) {
            $next = & $script:DefinitionFormReplace -Content $next -Side $side -Entry $made
        }
    }

    if (-not [object]::ReferenceEquals($next, $Content)) {
        $again = ConvertFrom-GpoDefinition @fromArgs -Content $next

        foreach ($side in $script:DefinitionFormBlock.get_Keys()) {
            $was = & $script:DefinitionFormEffect -Declared $declared -Side $side
            $now = & $script:DefinitionFormEffect -Declared $again -Side $side
            $sameBytes = [System.Linq.Enumerable]::SequenceEqual([byte[]]$was.Byte, [byte[]]$now.Byte)

            if (-not $sameBytes -or $was.Name -cne $now.Name) {
                $text = "Converting the $side side of definition '$Name' would change what it writes to " +
                'clients (its Registry.pol or its extension names); nothing was written'
                # A bug, not a refusal (ADR-0006): the conversion must keep the data exactly.
                throw [System.InvalidOperationException]::new($text)
            }
        }
    }

    $next
}


function Set-DefinitionForm {
    <#
        .SYNOPSIS
            Rewrites policy/'s GPO definitions in the expanded or the compact form, or turns the
            raw registry settings an ADMX policy covers into that policy.

        .DESCRIPTION
            Reads policy/ with Get-DeclarationSet and converts each GPO definition, or each one
            -Name names, with ConvertTo-ExpandedDefinition or ConvertTo-CompactDefinition. Only a definition
            whose YAML changes is written, through
            Set-DeclarationSet -Existing: staged, read back, and only then copied in, so a refusal
            leaves policy/ as it was. The bindings file is written again as it was read.

            With -ConvertRaw, each side's policies and raw registry settings are rewritten as import
            would read the definition's Registry.pol: raw data that a whole ADMX policy explains
            becomes that policy, and a raw value equal to a policy's value is removed. The data and
            the client extension names stay exactly as they were (a policy or raw setting states its
            own clientExtension where the template would differ). The definition's certificates,
            firewall and AppLocker content are not touched. The ADMX templates come from -CentralStore.
            -ConvertRaw may be given without -Form; with both, the form is applied after the conversion.
            Before anything is written, every converted definition is compiled again: when a side's
            Registry.pol bytes or extension names would differ, the command stops (Category Bug) and
            names the definition and side.

            Emits one GpoHammer.ImportFile (Path, Kind gpo, Action Edited) per definition written,
            by name ordinally; nothing when every definition is already in the form and has
            nothing to convert.

            A rewrite drops the file's comments. It changes no policy: plan reads every form the
            same, so it is never drift.

            Refused with a GpoHammerException, Category Precondition, before anything is written:
            a name no GPO definition has, and -ConvertRaw with no central store copy. What
            Get-DeclarationSet, Get-CentralStore, ConvertFrom-GpoDefinition and Set-DeclarationSet
            refuse passes through.

        .PARAMETER Path
            The policy/ folder. A relative path is taken from the current location.

        .PARAMETER Form
            Expanded: every preference default written out. Compact: every one left out. Needed
            unless -ConvertRaw is given.

        .PARAMETER ConvertRaw
            Turns raw registry settings that a whole ADMX policy covers into that policy.

        .PARAMETER CentralStore
            For -ConvertRaw: the folder holding a copy of the domain's ADMX templates. Left out, the
            centralStore gpohammer.yaml names, else PolicyDefinitions/ beside policy/.

        .PARAMETER Name
            The GPO definitions to rewrite, by definition name. Left out, every one.

        .EXAMPLE
            $written = Set-DefinitionForm -Path 'C:\repos\gpo\policy' -Form Compact

            Leaves every preference default out of every GPO definition; $written lists the files
            changed.

        .EXAMPLE
            $written = Set-DefinitionForm -Path './policy' -Form Expanded -Name 'probe-random'

            Writes out every preference default of one definition.

        .EXAMPLE
            $written = Set-DefinitionForm -Path './policy' -ConvertRaw -Name 'team-one-gpo'

            Turns the raw registry settings of one definition into the ADMX policies that cover them.
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Form')]
    [OutputType('GpoHammer.ImportFile')]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # Expanded or Compact.
        [Parameter(Mandatory, ParameterSetName = 'Form')]
        [Parameter(ParameterSetName = 'Convert')]
        [ValidateSet('Expanded', 'Compact')]
        [string]$Form,

        # Turns covered raw registry settings into policies.
        [Parameter(Mandatory, ParameterSetName = 'Convert')]
        [switch]$ConvertRaw,

        # The ADMX templates' folder, for -ConvertRaw.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$CentralStore,

        # The definitions to rewrite.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $existing = Get-DeclarationSet -Path $full
        $ordinal = [System.StringComparer]::Ordinal
        $chosen = [string[]]@($existing.Gpo.Keys)

        if ($PSBoundParameters.ContainsKey('Name')) {
            $unknown = @($Name | Where-Object -FilterScript { -not $existing.Gpo.ContainsKey($_) })

            if ($unknown.Count -gt 0) {
                $text = "policy/ holds no GPO definition named '$($unknown -join "', '")'"
                throw [GpoHammerException]::new($text, 'Precondition', $script:DefinitionFormAdr)
            }

            $chosen = [string[]]@($Name | Select-Object -Unique)
        }

        [array]::Sort($chosen, $ordinal)
        $converter = $null
        $store = $null
        $what = @()

        if ($PSBoundParameters.ContainsKey('Form')) {
            $converter = $script:DefinitionFormConverter[$Form]
            $what += "in the $Form form"
        }

        if ($ConvertRaw) {
            $given = ''

            if ($PSBoundParameters.ContainsKey('CentralStore')) {
                $given = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CentralStore)
            }

            $storePath = & $script:DefinitionFormStorePath -Policy $full -Given $given
            $store = Get-CentralStore -Path $storePath
            $what += 'with covered raw registry settings as policies'
        }

        $changed = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)

        foreach ($one in $chosen) {
            $held = $existing.Gpo[$one].Content
            $converted = $held

            if ($ConvertRaw) {
                $convertArgs = @{ Name = $one; Content = $held; Store = $store; Set = $existing }
                # The conversion only reads; -WhatIf would also make ForEach-Object -MemberName return nothing.
                $converted = & {
                    $WhatIfPreference = $false
                    & $script:DefinitionFormConvert @convertArgs
                }
            }

            if ($null -ne $converter) {
                $converted = & $converter -Content $converted
            }

            if ((ConvertTo-Yaml -Data $converted) -cne (ConvertTo-Yaml -Data $held)) {
                $changed[$one] = $converted
            }
        }

        $action = "Write $($changed.Count) GPO definition(s) $($what -join ', ')"

        if ($changed.Count -gt 0 -and $PSCmdlet.ShouldProcess($full, $action)) {
            $content = [pscustomobject]@{
                PSTypeName       = 'GpoHammer.DeclarationSetContent'
                Gpo              = $changed
                WmiFilter        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                LinkOrder        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                GpoBinding       = $existing.Bindings.Gpo
                WmiFilterBinding = $existing.Bindings.WmiFilter
                CertificateFile  = [ordered]@{}
                ScriptFile       = [ordered]@{}
            }
            # Confirmed by this command's own ShouldProcess.
            $set = Set-DeclarationSet -Path $full -Content $content -Existing -Confirm:$false

            foreach ($one in $changed.Keys) {
                [pscustomobject]@{
                    PSTypeName = 'GpoHammer.ImportFile'
                    Path       = $set.Gpo[$one].Path
                    Kind       = 'gpo'
                    Action     = 'Edited'
                }
            }
        }
    }
}
