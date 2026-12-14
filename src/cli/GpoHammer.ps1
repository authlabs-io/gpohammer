# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The run command - ADR-0006 rules 3, 3a, 3b, 6 and 7; project decisions 79, 80, 83, 84, 86, 91 and
# 103 to 106.
#
# A run reads in a fixed order, each step only once the one before has passed: the PDC emulator
# (ADR-0005 rule 1), the prerequisites on it (ADR-0002), the declaration set (decision 75), for
# apply the clean-tree gate (decision 106), the domain snapshot with only the scopes the link orders
# name (decision 77 item 1), the bindings and the drift. Apply then checks the drift before its
# first write (decisions 103 and 104), writes, and reads everything again: the re-compare. The
# command never calls exit: an exit in a function closes the caller's session, so the outcome and
# its exit code go on the result, and the shipped script turns them into the process's exit code. A
# refusal is returned on the result, never written as an error record, so a caller running under
# ErrorActionPreference Stop still gets it (decision 83).

$script:GpoHammerAdr = 'docs/adr/0006-output-and-errors.md'

# ADR-0006 rule 7: each outcome's exit code. Changing one is an ADR-level change.
$script:GpoHammerExitCode = @{
    NoDrift       = 0
    Drift         = 2
    Applied       = 0
    PartialApply  = 5
    Refused       = 4
    # Get-Requirement's outcomes (decision 584 item 2); Refused is the same 4.
    Met           = 0
    Creatable     = 2
    Unmet         = 4
    # Seed (decision 584 item 2).
    Seeded        = 0
    AlreadySeeded = 0
}

# A GPO's content parts (ADR-0005), which New-GroupPolicyTemplate renders; 'file' is a Registry.pol
# holding entries a later entry cancels (decisions 53, 543), the one file item that is drift.
$script:GpoHammerContentPart = [string[]]@(
    'computer.policies', 'computer.registry', 'computer.certificates', 'user.policies', 'user.registry',
    'user.certificates', 'computer.securityTemplate', 'user.preferences.driveMaps',
    'computer.preferences.registry', 'user.preferences.registry', 'computer.preferences.registryCollections',
    'user.preferences.registryCollections', 'computer.preferences.files',
    'user.preferences.files', 'computer.preferences.folders', 'user.preferences.folders',
    'computer.preferences.shortcuts', 'user.preferences.shortcuts', 'computer.preferences.scheduledTasks',
    'user.preferences.scheduledTasks', 'computer.preferences.localGroups', 'user.preferences.localGroups',
    'computer.preferences.localUsers', 'user.preferences.localUsers', 'computer.preferences.dataSources',
    'computer.preferences.devices', 'computer.preferences.environmentVariables',
    'user.preferences.environmentVariables', 'computer.preferences.iniFiles',
    'computer.preferences.networkOptions', 'computer.preferences.networkShares',
    'computer.preferences.powerOptions', 'computer.preferences.printers', 'computer.preferences.services',
    'computer.preferences.folderOptions', 'user.preferences.dataSources', 'user.preferences.devices',
    'user.preferences.folderOptions', 'user.preferences.iniFiles', 'user.preferences.networkOptions',
    'user.preferences.powerOptions', 'user.preferences.printers', 'user.preferences.regionalOptions',
    'computer.advancedAuditPolicy', 'computer.firewall', 'computer.firewall.profiles',
    'computer.firewall.inboundRules', 'computer.firewall.outboundRules', 'computer.firewall.ipsecSettings',
    'computer.firewall.connectionSecurityRules', 'computer.firewall.mainModeRules', 'file'
)
# The AppLocker parts (PRD-0023): the records, and each rule collection's settings and rules.
$script:GpoHammerContentPart += [string[]]@('computer.applocker') + [string[]]@(
    $script:RuleCollectionStored.Keys | ForEach-Object -Process {
        "computer.applocker.$_"
        "computer.applocker.$_.rules"
    })
# The Scripts parts (PRD-0014): each script event's stored scripts, its two tabs' entries and its
# PowerShell order, on either side (an entry of the other side's event is drift there).
$script:GpoHammerContentPart += [string[]]@(& {
        foreach ($block in 'computer', 'user') {
            foreach ($scriptEvent in 'startup', 'shutdown', 'logon', 'logoff') {
                "$block.scripts.$scriptEvent"
                "$block.scripts.$scriptEvent.scripts"
                "$block.scripts.$scriptEvent.powerShellScripts"
                "$block.scripts.$scriptEvent.powerShellOrder"
            }
        }
    })
# The Folder Redirection parts (PRD-0016): the block, and each folder of the GPMC tree.
$script:GpoHammerContentPart += [string[]]@('user.folderRedirection') +
[string[]]@($script:RedirectedFolderKey | ForEach-Object -Process { "user.folderRedirection.$_" })
# The GPO comment (decision 300): GPO.cmt, which bumps no version.
$script:GpoHammerContentPart += [string[]]@('comment')
# The wired policy (PRD-0024): an object under the container, written as content (ADR-0022 rule 1).
$script:GpoHammerContentPart += [string[]]@($script:WiredPolicyWhere)
# The wireless policy (PRD-0026), likewise.
$script:GpoHammerContentPart += [string[]]@($script:WirelessPolicyWhere)
# Each side's deployed printers (PRD-0025): objects under the container too.
$script:GpoHammerContentPart += [string[]]@($script:DeployedPrinterWhere)

# An empty content file's item (decision 102): Part file, Action Remove. A Registry.pol out of
# canonical order is also Part file, but a Change, and stays drift.
$script:GpoHammerIsEmptyFile = {
    [CmdletBinding()]
    param ([object]$Item)

    $Item.Part -ceq 'file' -and $Item.Action -ceq 'Remove'
}

# The run's note on a stale central store copy (decision 393): PolicyDefinitions/ beside policy/, when
# it exists, compared with the store the run read. No copy, no note. A copy with no hash list is noted
# too, as it cannot be compared.
$script:GpoHammerStoreNote = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Read)

    $repo = Split-Path -Path $Path.TrimEnd('\', '/') -Parent
    $folder = Join-Path -Path $repo -ChildPath 'PolicyDefinitions'
    $snapshot = $Read.DomainSnapshot
    $listFile = Join-Path -Path $folder -ChildPath 'central-store.json'

    if (Test-Path -LiteralPath $folder -PathType Container) {
        if (-not (Test-Path -LiteralPath $listFile -PathType Leaf)) {
            'PolicyDefinitions/ has no central-store.json, so it cannot be compared with the central store on ' +
            "$($snapshot.Server); run Export-CentralStore and commit the result"
        } else {
            $copy = Get-CentralStoreCopy -Path $folder
            $compareArgs = @{ Path = $snapshot.CentralStore.Path; Server = $snapshot.Server }
            Compare-CentralStoreCopy -CentralStoreCopy $copy @compareArgs
        }
    }
}

# The permission lists apply writes (PRD-0006 decision 7), custom entries included (decision 120).
$script:GpoHammerPermissionPart = [string[]]@(
    'permissions.securityFiltering', 'permissions.delegation', 'permissions.denyApply', 'permissions.custom'
)

# A GPO's name, status and WMI filter reference: each is one container attribute, and none bumps the
# version (the name and status probe, docs/reference/live-probes.md).
$script:GpoHammerAttributePart = [string[]]@('name', 'status', 'wmiFilter')

# A WMI filter definition's parts (project decisions 113 and 474): its fields, msWMI-Name,
# msWMI-Parm1 and msWMI-Parm2, all the queries in the last.
$script:GpoHammerFilterPart = [string[]]@('name', 'description', 'queries')

# The parts apply can write so far, by kind (decision 103): a drift item in any other part of its
# kind refuses the run. A part is its kind's own: a WMI filter's name is not a GPO's
# (.claude/rules/traps-powershell.md).
$script:GpoHammerApplyPart = @{
    # (gpo): a GPO apply creates (project decision 116).
    'gpo'        = @('(gpo)') + $script:GpoHammerContentPart + $script:GpoHammerPermissionPart +
    $script:GpoHammerAttributePart
    # (wmi-filter): an orphan WMI filter apply deletes (project decision 117).
    'wmi-filter' = $script:GpoHammerFilterPart + [string[]]@('(wmi-filter)')
    'link-order' = [string[]]@('links', 'blockInheritance')
}

# A GUID as SYSVOL and the bindings file spell it.
$script:GpoHammerBraced = {
    [CmdletBinding()]
    param ([guid]$Id)

    '{' + $Id.ToString().ToUpperInvariant() + '}'
}

# Each bound GPO definition's GUID, by definition name.
$script:GpoHammerBoundId = {
    [CmdletBinding()]
    param ([object[]]$Binding)

    $ids = @{}

    foreach ($one in @($Binding | Where-Object -FilterScript { $_.Kind -eq 'gpo' -and $null -ne $_.Id })) {
        $ids[$one.Definition] = [guid]$one.Id
    }

    $ids
}

# Which clean-tree gate an apply passes, from the settings file's workingMode and whether a git repo
# holds policy/ (decision 408 item 8): Whole, SettingsFileOnly or Off. A git mode on a plain folder
# is refused. Plan passes none, and never looks for git.
$script:GpoHammerGateKind = {
    [CmdletBinding()]
    param ([string]$Path, [string]$WorkingMode, [bool]$IsApply)

    if ($IsApply) {
        $inRepository = & $script:CleanTreeGateInRepository -Path $Path
        $isGitMode = $WorkingMode -cne 'folder'

        if ($isGitMode -and -not $inRepository) {
            $text = "'$Path' is in no git repo, and workingMode: $WorkingMode applies only a committed" +
            ' policy/ folder; to apply a plain folder, set workingMode: folder in policy/gpohammer.yaml.' +
            ' Nothing was written'
            throw [GpoHammerException]::new($text, 'Precondition', $script:CleanTreeGateAdr)
        }

        if ($isGitMode) {
            'Whole'
        } elseif ($inRepository) {
            'SettingsFileOnly'
        } else {
            'Off'
        }
    }
}

# One read of the domain against policy/: the declaration set, then the clean-tree gate the run
# passes (Whole, SettingsFileOnly, or none), the snapshot of the scopes the link orders name, the
# bindings and every drift item. ApplyGroup is the settings file's apply group, or null for none.
$script:GpoHammerRead = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Server, [string]$Gate, [object]$ApplyGroup = $null)

    $set = Get-DeclarationSet -Path $Path

    if ($Gate -ceq 'Whole') {
        $null = Test-CleanTreeGate -Path $Path
    } elseif ($Gate -ceq 'SettingsFileOnly') {
        $null = Test-CleanTreeGate -Path $Path -SettingsFileOnly
    }

    # PRD-0033, decision 413: with a scopes file, a link order whose scope was renamed or moved is
    # followed in memory, and one deleted refused, before the snapshot reads the scopes.
    $scopesCompare = & $script:ScopesFileImportCompare -Path $Path -Server $Server
    $scopeChange = [object[]]@()

    if ($null -ne $scopesCompare) {
        $scopeChange = $scopesCompare.Change
        & $script:ScopesFileFollow -DeclarationSet $set -Every $scopesCompare.Every -Change $scopeChange
    }

    $scopes = [string[]]@($set.LinkOrder.Values | ForEach-Object -Process { [string]$_.Content['scope'] })
    # Project decision 145: plan checks each declared target group, held by a GPO or not.
    $declaredSids = [string[]]@(foreach ($definition in $set.Gpo.Values) {
            & $script:PreferenceTargetDeclaredSid -Content $definition.Content
            # ADR-0009 rule 4: each declared local group member's SID is checked likewise.
            & $script:PreferenceLocalGroupDeclaredSid -Content $definition.Content
            # PRD-0020: each declared global audit entry's SID likewise.
            & $script:AuditDeclaredSid -Content $definition.Content
            # PRD-0016: each declared redirection group's SID likewise.
            & $script:RedirectedFolderDeclaredSid -Content $definition.Content
            # PRD-0017, PRD-0018: each declared firewall rule and tunnel list principal's SID likewise.
            & $script:FirewallDeclaredSid -Content $definition.Content
            # PRD-0023: each declared AppLocker rule's user likewise.
            & $script:RuleCollectionDeclaredSid -Content $definition.Content
            # ADR-0009 rules 4 and 8: each declared security template principal's SID likewise.
            & $script:SecurityTemplateDeclaredSid -Content $definition.Content
        })
    # Project decision 174: plan resolves each account a declared scheduled task names.
    $declaredAccounts = [string[]]@(foreach ($definition in $set.Gpo.Values) {
            & $script:PreferenceScheduledTaskDeclaredAccount -Content $definition.Content
        })
    # Project decision 295: plan checks each declared target OU and site.
    $declaredPlaces = [object[]]@(foreach ($definition in $set.Gpo.Values) {
            & $script:PreferenceTargetDeclaredScope -Content $definition.Content
        })
    $snapshotArgs = @{
        Server            = $Server
        DistinguishedName = $scopes
        Sid               = $declaredSids
        AccountName       = $declaredAccounts
        TargetScope       = $declaredPlaces
    }
    $snapshot = Get-DomainSnapshot @snapshotArgs
    $binding = [object[]]@(Get-Binding -DeclarationSet $set -DomainSnapshot $snapshot)
    # ADR-0010 rule 9: the apply group is in every GPO's declared permissions.
    $driftArgs = @{ DeclarationSet = $set; DomainSnapshot = $snapshot; Binding = $binding }
    $found = [object[]]@(Get-Drift @driftArgs -ApplyGroup $ApplyGroup)
    # Decision 572 item 8: the reference GPOs, in their own list; never drift. The module's version is
    # known only inside the loaded module.
    $running = $ExecutionContext.SessionState.Module
    $referenceArgs = @{ DeclarationSet = $set; DomainSnapshot = $snapshot; Binding = $binding }

    if ($null -ne $running) {
        $referenceArgs['ModuleVersion'] = $running.Version
    }

    $reference = [object[]]@(Get-ReferenceGpo @referenceArgs)

    [pscustomobject]@{
        Reference      = $reference
        DeclarationSet = $set
        DomainSnapshot = $snapshot
        Binding        = $binding
        Found          = $found
        ScopeChange    = $scopeChange
        ApplyGroup     = $ApplyGroup
    }
}

# Decision 512 item 21: with a teams file, each changed definition or link order drift item gets Team, the
# owning team's name (the adTeam value for the AD team). A GPO or WMI filter belongs to the team whose prefix
# starts its definition name, a link order to the team whose scopes hold its scope. Without a teams file
# the items are left as they are.
$script:GpoHammerTeamLabel = {
    [CmdletBinding()]
    param ([string]$Path, [object]$DeclarationSet, [object[]]$Item)

    $teamsPath = Join-Path -Path $Path -ChildPath 'teams.yaml'
    $teamsFile = $null

    if (Test-Path -LiteralPath $teamsPath -PathType Leaf) {
        $teamsFile = Get-TeamsFile -Path $teamsPath
    }

    if ($null -ne $teamsFile) {
        $prepared = @(& $script:TeamOwnershipPrepared -Team @($teamsFile.Teams))
        $adTeam = [string]$teamsFile.AdTeam.Value

        foreach ($one in $Item) {
            if ($one.Action -cne 'Import') {
                $owner = $null

                if ($one.Kind -ceq 'link-order') {
                    $declared = $DeclarationSet.LinkOrder[[string]$one.Definition]

                    if ($null -ne $declared) {
                        $key = & $script:TeamOwnershipRdn -DistinguishedName ([string]$declared.Content['scope'])
                        $owner = & $script:TeamOwnershipScopeOwner -Key $key -Prepared $prepared
                    }
                } else {
                    $name = [string]$one.Definition
                    $owner = & $script:TeamOwnershipDefinitionOwner -Name $name -Prepared $prepared
                }

                $team = if ($null -eq $owner) { $adTeam } else { $owner.Name }
                $one | Add-Member -NotePropertyName 'Team' -NotePropertyValue $team -Force
            }
        }
    }
}
# A version as the table shows it: each half (ADR-0005 rule 11).
$script:GpoHammerHalves = {
    [CmdletBinding()]
    param ([uint32]$Value)

    "user $($Value -shr 16), computer $($Value -band 0xFFFF)"
}

# The network policy areas apply writes, each an object under the container (PRD-0024, PRD-0026):
# the drift Part naming it, the definition's and snapshot's property, its render and its adapter.
$script:GpoHammerNetworkPolicy = @(
    @{
        Part     = $script:WiredPolicyWhere
        Property = 'WiredPolicy'
        Xml      = $script:WiredPolicyXml
        Set      = 'Set-WiredPolicy'
        Remove   = 'Remove-WiredPolicy'
    }
    @{
        Part     = $script:WirelessPolicyWhere
        Property = 'WirelessPolicy'
        Xml      = $script:WirelessPolicyXml
        Set      = 'Set-WirelessPolicy'
        Remove   = 'Remove-WirelessPolicy'
    }
)

# A network policy field's value as an edit's write lists it: a scalar as itself, none as (none), a
# list or mapping as compressed JSON.
$script:GpoHammerNetworkPolicyField = {
    [CmdletBinding()]
    param ([object]$FieldValue)

    if ($null -eq $FieldValue) {
        '(none)'
    } elseif ($FieldValue -is [string] -or $FieldValue.GetType().IsPrimitive) {
        [string]$FieldValue
    } else {
        ConvertTo-Json -InputObject $FieldValue -Compress -Depth 10 -WarningAction SilentlyContinue
    }
}

# Writes a GPO's network policy object of the area given when drift names it: created, edited and
# renamed in place, or deleted, through the adapter (ADR-0022 rules 1 and 4), its XML as GPMC writes it.
# An edit's write lists each field drift names as "field: value", old and new, not the policy's name
# twice; a cleanup lists its reason.
$script:GpoHammerNetworkPolicyWrite = {
    [CmdletBinding()]
    param ([hashtable]$Area, [object]$Held, [object]$Declared, [string]$Server, [string]$Container,
        [hashtable]$Where, [object[]]$Item = @(), [System.Collections.Generic.List[object]]$Write)

    if ($null -eq $Declared) {
        if ($null -ne $Held) {
            $gone = & $Area.Remove -Server $Server -DistinguishedName $Held.DistinguishedName -Confirm:$false
            $Write.Add((New-Write @Where -Target $gone -Action Remove -Current $Held.Name -Desired $null))
        }
    } else {
        $setArgs = @{
            Server      = $Server
            Container   = $Container
            Name        = $Declared.Name
            Description = $Declared.Description
            PolicyData  = & $Area.Xml -Word $Declared.Word -Held $Held
        }
        $was = $null
        $will = $Declared.Name

        if ($null -ne $Held) {
            $setArgs['DistinguishedName'] = $Held.DistinguishedName
            $was = [string[]]@(foreach ($field in $Item) {
                    if ($null -ne $field.Cleanup) {
                        "$($field.Subject): $($field.Cleanup)"
                    } else {
                        "$($field.Subject): $(& $script:GpoHammerNetworkPolicyField -FieldValue $field.Current)"
                    }
                })
            $will = [string[]]@(foreach ($field in $Item) {
                    if ($null -ne $field.Cleanup) {
                        "$($field.Subject): as GPMC writes it"
                    } else {
                        "$($field.Subject): $(& $script:GpoHammerNetworkPolicyField -FieldValue $field.Desired)"
                    }
                })
        }

        $made = & $Area.Set @setArgs -Confirm:$false
        $Write.Add((New-Write @Where -Target $made -Action Set -Current $was -Desired $will))
    }
}

# Writes a side's deployed printers when drift names them (PRD-0025, decision 315): each declared path
# the side does not hold created, then each held path not declared deleted, ignoring case, then the
# side's container deleted once it holds none (decision 313).
$script:GpoHammerDeployedPrinterWrite = {
    [CmdletBinding()]
    param ([object]$Held, [object[]]$Declared, [string]$Server, [string]$Container, [string]$Side,
        [hashtable]$Where, [System.Collections.Generic.List[object]]$Write)

    $heldPrinter = @(if ($null -ne $Held) { $Held.Printer })
    $heldPath = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $declaredPath = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $printerArgs = @{ Server = $Server; Confirm = $false }

    foreach ($one in $heldPrinter) {
        $null = $heldPath.Add($one.Path)
    }

    foreach ($one in $Declared) {
        $null = $declaredPath.Add($one.Path)

        if (-not $heldPath.Contains($one.Path)) {
            $made = Set-DeployedPrinter @printerArgs -Container $Container -Side $Side -Path $one.Path
            $Write.Add((New-Write @Where -Target $made -Action Set -Current $null -Desired $one.Path))
        }
    }

    foreach ($one in $heldPrinter) {
        if (-not $declaredPath.Contains($one.Path)) {
            $gone = Remove-DeployedPrinter @printerArgs -DistinguishedName $one.DistinguishedName
            $Write.Add((New-Write @Where -Target $gone -Action Remove -Current $one.Path -Desired $null))
        }
    }

    if ($Declared.Count -eq 0 -and $null -ne $Held -and $null -ne $Held.Container) {
        $gone = Remove-DeployedPrinter @printerArgs -DistinguishedName $Held.Container
        $Write.Add((New-Write @Where -Target $gone -Action Remove -Current 'container' -Desired $null))
    }
}

# Writes each GPO's content that drift names, GPO by GPO in drift order, in ADR-0005 rule 2's order:
# its content files, then its wired policy, then its deployed printers, then its extension names,
# then gpt.ini's Version, then
# versionNumber last. Before
# a GPO's first write, its gPCFunctionalityVersion must be 2 and its GPT folder writable (rule 6).
# Each write is added to the list as it is made, so a refusal part way keeps what was written.
$script:GpoHammerContentWrite = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift, [string]$Server, [System.Collections.Generic.List[object]]$Write)

    $snapshot = $Read.DomainSnapshot
    $ids = & $script:GpoHammerBoundId -Binding $Read.Binding
    $content = @($Drift | Where-Object -FilterScript {
            $_.Kind -ceq 'gpo' -and $_.Part -cin $script:GpoHammerContentPart
        })
    $names = @($content | ForEach-Object -Process { $_.Definition } | Select-Object -Unique)

    foreach ($name in $names) {
        $id = $ids[$name]
        $container = @($snapshot.GroupPolicyContainer | Where-Object -FilterScript { [guid]$_.Id -eq $id })[0]
        $template = @($snapshot.GroupPolicyTemplate | Where-Object -FilterScript { [guid]$_.Id -eq $id })[0]

        if ($container.FunctionalityVersion -ne 2) {
            $text = "GPO $name has gPCFunctionalityVersion $($container.FunctionalityVersion); must be 2 or" +
            ' the GPO is denied'
            throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0005-sysvol-write-model.md')
        }

        $null = Test-GroupPolicyTemplate -Path $template.Path
        $definition = $Read.DeclarationSet.Gpo[$name].Content
        $fromArgs = @{
            CentralStore    = $snapshot.CentralStore
            Content         = $definition
            CertificateFile = $Read.DeclarationSet.CertificateFile
            ScriptFile      = $Read.DeclarationSet.ScriptFile
        }
        $declared = ConvertFrom-GpoDefinition @fromArgs
        $nextArgs = @{
            Declared      = $declared
            Template      = $template
            Container     = $container
            Drift         = @($content | Where-Object -Property Definition -CEQ -Value $name)
            NtAccountName = $snapshot.NtAccountName
            DomainSid     = $snapshot.DomainSid
            # A new scheduled task's Author is the run account (project decision 177).
            Author        = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        }
        $next = New-GroupPolicyTemplate @nextArgs
        $where = @{ Kind = 'gpo'; Definition = $name }

        foreach ($file in $next.File) {
            $fileArgs = @{ Path = $template.Path; File = $file.Path; Content = $file.Content }
            $null = Set-GroupPolicyTemplate @fileArgs -Confirm:$false
            $held = if ($file.Existed) { 'file' } else { $null }

            if ($null -eq $file.Content) {
                $Write.Add((New-Write @where -Target $file.Path -Action Remove -Current $held -Desired $null))
            } else {
                $size = "$($file.Content.Length) bytes"
                $Write.Add((New-Write @where -Target $file.Path -Action Set -Current $held -Desired $size))
            }
        }

        # The snapshot's wired and wireless policies and deployed printers are aligned with its
        # containers (ADR-0022 rule 10).
        $containers = @($snapshot.GroupPolicyContainer)
        $at = 0

        while ([guid]$containers[$at].Id -ne $id) {
            $at++
        }

        foreach ($area in $script:GpoHammerNetworkPolicy) {
            $areaItems = @($nextArgs.Drift | Where-Object -Property Part -CEQ -Value $area.Part)

            if ($areaItems.Count -gt 0) {
                $areaArgs = @{
                    Area      = $area
                    Held      = @($snapshot.($area.Property))[$at]
                    Declared  = $declared.($area.Property)
                    Server    = $Server
                    Container = $container.DistinguishedName
                    Where     = $where
                    Item      = $areaItems
                    Write     = $Write
                }
                & $script:GpoHammerNetworkPolicyWrite @areaArgs
            }
        }

        foreach ($side in $script:DeployedPrinterBlock.Keys) {
            $printerPart = "$($script:DeployedPrinterBlock[$side]).deployedPrinters"
            $printerItems = @($nextArgs.Drift | Where-Object -Property Part -CEQ -Value $printerPart)

            if ($printerItems.Count -gt 0) {
                $heldPrinters = @($snapshot.DeployedPrinter)[$at]
                $printerArgs = @{
                    Held      = $(if ($null -ne $heldPrinters) { $heldPrinters.$side })
                    Declared  = @($declared."${side}DeployedPrinter")
                    Server    = $Server
                    Container = $container.DistinguishedName
                    Side      = $side
                    Where     = $where
                    Write     = $Write
                }
                & $script:GpoHammerDeployedPrinterWrite @printerArgs
            }
        }

        $extensions = [ordered]@{}

        foreach ($side in 'Machine', 'User') {
            $derived = $next."${side}ExtensionNames"
            $was = [string]$container."${side}ExtensionNames"

            if ($null -ne $derived -and $derived -cne $was.Trim()) {
                $extensions["gPC${side}ExtensionNames"] = @{ Was = $was; Now = $derived }
            }
        }

        if ($extensions.Count -gt 0) {
            $attribute = @{}

            foreach ($key in $extensions.Keys) {
                $attribute[$key] = $extensions[$key].Now
            }

            $setArgs = @{
                Server            = $Server
                DistinguishedName = $container.DistinguishedName
                Attribute         = $attribute
            }
            $null = Set-GroupPolicyContainer @setArgs -Confirm:$false

            foreach ($key in $extensions.Keys) {
                $was = $extensions[$key].Was
                $now = $extensions[$key].Now
                $held = if ($was.Trim().Length -gt 0) { $was } else { $null }

                if ($now.Length -eq 0) {
                    $Write.Add((New-Write @where -Target $key -Action Remove -Current $held -Desired $null))
                } else {
                    $Write.Add((New-Write @where -Target $key -Action Set -Current $held -Desired $now))
                }
            }
        }

        if ($null -ne $next.Version) {
            $before = [uint32]([int64]$container.VersionNumber -band 0xFFFFFFFF)
            $after = $next.Version.Value
            $gptArgs = @{ Path = $template.Path; File = 'gpt.ini'; Content = $next.GptIni }
            $null = Set-GroupPolicyTemplate @gptArgs -Confirm:$false
            $fileWas = & $script:GpoHammerHalves -Value $template.GptIni.Version
            $now = & $script:GpoHammerHalves -Value $after
            $Write.Add((New-Write @where -Target 'gpt.ini' -Action Set -Current $fileWas -Desired $now))

            # versionNumber is a signed 32-bit attribute holding the unsigned value.
            $signed = [int64]$after

            if ($signed -gt [int]::MaxValue) {
                $signed -= 4294967296
            }

            $versionArgs = @{
                Server            = $Server
                DistinguishedName = $container.DistinguishedName
                Attribute         = @{ versionNumber = [int]$signed }
            }
            $null = Set-GroupPolicyContainer @versionArgs -Confirm:$false
            $directoryWas = & $script:GpoHammerHalves -Value $before
            $Write.Add((New-Write @where -Target 'versionNumber' -Action Set -Current $directoryWas -Desired $now))
        }
    }
}

# Refuses an apply whose drift it cannot remove, before any write: first a GPO no definition binds,
# unless allowed (decision 104), then any drift item in a part not yet built (decision 103).
$script:GpoHammerApplyCheck = {
    [CmdletBinding()]
    param ([object[]]$Drift, [bool]$AllowUnboundGpo)

    $unbound = @($Drift | Where-Object -Property Action -CEQ -Value 'Import')

    if ($unbound.Count -gt 0 -and -not $AllowUnboundGpo) {
        $text = "$($unbound.Count) GPO(s) in the domain are bound to no definition, and apply never touches one,"
        $text += ' so the run could not end clean. Import or delete each, or pass -AllowUnboundGpo to apply'
        $text += ' around them. Nothing was written:'

        foreach ($item in $unbound) {
            $text += "`n  $($item.Subject) $($item.Definition)`n    $($item.Note)"
        }

        throw [GpoHammerException]::new($text, 'Precondition', $script:GpoHammerAdr)
    }

    # Decision 572 item 3: unbinding a reference leaves a GPO no definition binds, as above.
    $unbinding = @($Drift | Where-Object -FilterScript { $_.Action -ceq 'Unbind' -and $null -eq $_.Cleanup })

    if ($unbinding.Count -gt 0 -and -not $AllowUnboundGpo) {
        $text = "$($unbinding.Count) reference GPO(s) lost their definition, and apply only unbinds one, leaving"
        $text += ' a GPO no definition binds, so the run could not end clean. Put the definition back, delete'
        $text += ' the GPO in GPMC, or pass -AllowUnboundGpo to unbind it and apply around it.'
        $text += ' Nothing was written:'

        foreach ($item in $unbinding) {
            $text += "`n  gpo '$($item.Definition)': '$($item.Subject)'`n    $($item.Note)"
        }

        throw [GpoHammerException]::new($text, 'Precondition', $script:GpoHammerAdr)
    }

    $unbuilt = @($Drift | Where-Object -FilterScript {
            $parts = $script:GpoHammerApplyPart[[string]$_.Kind]
            $writable = $null -ne $parts -and $parts -ccontains $_.Part
            $_.Action -cne 'Import' -and -not $writable
        })

    if ($unbuilt.Count -gt 0) {
        $text = 'Apply cannot write these parts yet. Nothing was written:'

        # Each part in the order plan found it first, not sorted as Group-Object would; a part of
        # another kind than a GPO named with its kind, as a WMI filter's name is not a GPO's.
        $byPart = [ordered]@{}

        foreach ($item in $unbuilt) {
            $label = if ($item.Kind -ceq 'gpo') { $item.Part } else { "$($item.Kind) $($item.Part)" }

            if (-not $byPart.Contains($label)) {
                $byPart[$label] = [System.Collections.Generic.List[object]]::new()
            }

            $byPart[$label].Add($item)
        }

        foreach ($part in $byPart.Keys) {
            $names = @($byPart[$part] | ForEach-Object -Process { $_.Definition } | Select-Object -Unique)
            $text += "`n  ${part}: $($byPart[$part].Count) item(s), in $($names -join ', ')"
        }

        throw [GpoHammerException]::new($text, 'Precondition', $script:GpoHammerAdr)
    }
}

# Each orphan's Remove apply deletes (project decision 117): every one that is no cleanup, in drift
# order. A cleanup (its object already gone) only drops its binding.
$script:GpoHammerDeletion = {
    [CmdletBinding()]
    param ([object[]]$Drift)

    @($Drift | Where-Object -FilterScript {
            $_.Part -cin '(gpo)', '(wmi-filter)' -and $_.Action -ceq 'Remove' -and $null -eq $_.Cleanup
        })
}

# Decision 572 item 1: apply never writes a reference GPO. Refuses, before any write, Category
# Precondition, citing ADR-0004, any GPO drift item whose definition is a reference (an Import names
# a GUID and an Unbind a deleted definition, so neither does); plan makes none, so one is a compare's
# mistake that must not reach the domain.
$script:GpoHammerReferenceCheck = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift)

    $declared = $Read.DeclarationSet.Gpo
    $written = @($Drift | Where-Object -FilterScript {
            $_.Kind -ceq 'gpo' -and $declared.ContainsKey([string]$_.Definition) -and
            $null -ne (& $script:DriftReferenceBlock -Declaration $declared[[string]$_.Definition])
        })

    if ($written.Count -gt 0) {
        $text = 'Apply never writes a reference GPO, and these drift items would. Nothing was written:'

        foreach ($item in $written) {
            $text += "`n  gpo '$($item.Definition)': $($item.Action) $($item.Part) $($item.Subject)"
        }

        throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0004-gpo-identity.md')
    }
}

# Decision 572 item 3: the binding of each reference orphan's Unbind item, which apply drops with the
# orphans' (never deleting the GPO), in drift order.
$script:GpoHammerUnbind = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift)

    foreach ($item in @($Drift | Where-Object -Property Action -CEQ -Value 'Unbind')) {
        @($Read.Binding | Where-Object -FilterScript {
                $_.Source -ceq 'ReferenceOrphan' -and $_.Kind -ceq $item.Kind -and
                $_.Definition -ceq $item.Definition
            })
    }
}

# Each orphan's binding, by its kind and definition name.
$script:GpoHammerOrphan = {
    [CmdletBinding()]
    param ([object[]]$Binding)

    $byKey = @{}

    foreach ($one in @($Binding | Where-Object -FilterScript { $_.Source -ceq 'Orphan' })) {
        $byKey["$($one.Kind) $($one.Definition)"] = $one
    }

    $byKey
}

# Project decision 494 item 3: the two Default GPOs, by GUID, from src/data/default-gpos.json.
$script:GpoHammerDefaultGpo = [System.Collections.Generic.Dictionary[guid, string]]::new()

foreach ($one in @(Get-Content -Raw -LiteralPath (
            Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data\default-gpos.json'
        ) | ConvertFrom-Json)) {
    $script:GpoHammerDefaultGpo.Add([guid]$one.id, [string]$one.name)
}

# A run whose drift deletes a Default GPO (project decision 494 item 3), plan or apply, -AllowDelete or
# not: refused, Category Precondition, citing ADR-0004, every such definition listed. The GUIDs are
# compared as [guid], so case does not matter.
$script:GpoHammerDefaultGpoCheck = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift)

    $orphan = & $script:GpoHammerOrphan -Binding $Read.Binding
    $lines = [System.Collections.Generic.List[string]]::new()

    $deletes = @(& $script:GpoHammerDeletion -Drift $Drift)

    foreach ($item in @($deletes | Where-Object -Property Kind -CEQ -Value 'gpo')) {
        $id = [guid]$orphan["gpo $($item.Definition)"].Id
        $name = $null

        if ($script:GpoHammerDefaultGpo.TryGetValue($id, [ref]$name)) {
            $lines.Add("`n  gpo '$($item.Definition)': $(& $script:GpoHammerBraced -Id $id) '$name'")
        }
    }

    if ($lines.Count -gt 0) {
        $text = 'GPOHammer never deletes the Default Domain Policy or the Default Domain Controllers' +
        ' Policy; put these definitions back. Nothing was written:' + ($lines -join '')

        throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0004-gpo-identity.md')
    }
}

# Apply's deletes (project decision 117), checked before any write. Refused first, Category
# Precondition, citing ADR-0004, without -AllowDelete: each orphan apply would delete. Then together:
# a -BackupPath that is not a folder, when a GPO is deleted; an orphan GPO linked on a scope no link
# order manages, the domain's scopes and its sites read whole (Get-Scope), each link listed; an orphan
# WMI filter a GPO apply does not clear still points at (one no definition binds, or a reference, decision
# 572 item 2), each such GPO listed.
$script:GpoHammerDeleteCheck = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift, [string]$Server, [bool]$AllowDelete, [string]$BackupPath)

    $deletes = @(& $script:GpoHammerDeletion -Drift $Drift)
    $orphan = & $script:GpoHammerOrphan -Binding $Read.Binding
    $adr = 'docs/adr/0004-gpo-identity.md'

    if ($deletes.Count -gt 0 -and -not $AllowDelete) {
        $text = 'Apply would delete these; pass -AllowDelete to delete them. Nothing was' +
        ' written:'

        foreach ($item in $deletes) {
            $braced = & $script:GpoHammerBraced -Id $orphan["$($item.Kind) $($item.Definition)"].Id
            $text += "`n  $($item.Kind) '$($item.Definition)': $braced '$($item.Subject)'"
        }

        throw [GpoHammerException]::new($text, 'Precondition', $adr)
    }

    $lines = [System.Collections.Generic.List[string]]::new()
    $gpoName = [System.Collections.Generic.Dictionary[guid, string]]::new()

    foreach ($item in @($deletes | Where-Object -Property Kind -CEQ -Value 'gpo')) {
        $gpoName[[guid]$orphan["gpo $($item.Definition)"].Id] = $item.Definition
    }

    if ($gpoName.Count -gt 0) {
        if ($BackupPath.Length -gt 0 -and -not (Test-Path -LiteralPath $BackupPath -PathType Container)) {
            $lines.Add("-BackupPath '$BackupPath' is not a folder; create it, or leave -BackupPath out")
        }

        $managed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($order in @($Read.DeclarationSet.LinkOrder.Values)) {
            $null = $managed.Add([string]$order.Content['scope'])
        }

        foreach ($scope in @(Get-Scope -Server $Server) + @(Get-Scope -Server $Server -Site)) {
            if (-not $managed.Contains($scope.DistinguishedName)) {
                foreach ($link in @($scope.LinkOrder.Link)) {
                    $name = $null

                    if ($gpoName.TryGetValue([guid]$link.GpoId, [ref]$name)) {
                        $braced = & $script:GpoHammerBraced -Id $link.GpoId
                        $lines.Add("gpo '$name': cannot delete ${braced}: it is linked on" +
                            " $($scope.DistinguishedName), which has no link order")
                    }
                }
            }
        }
    }

    # Decision 572 item 2: apply clears a managed GPO's pointer before the delete, and deletes an orphan
    # GPO first; every other GPO pointing at the filter (a reference, a reference orphan, or a GPO no
    # definition binds) keeps its pointer, so the delete is refused.
    $boundBy = @{}

    foreach ($one in @($Read.Binding | Where-Object -FilterScript { $_.Kind -ceq 'gpo' -and $null -ne $_.Id })) {
        $boundBy[[guid]$one.Id] = $one
    }

    foreach ($item in @($deletes | Where-Object -Property Kind -CEQ -Value 'wmi-filter')) {
        $id = [guid]$orphan["wmi-filter $($item.Definition)"].Id

        foreach ($container in @($Read.DomainSnapshot.GroupPolicyContainer)) {
            $holder = & $script:GpoHammerBraced -Id $container.Id
            $one = $boundBy[[guid]$container.Id]
            $why = if ($null -eq $one) {
                'which no definition binds'
            } elseif ($one.Source -ceq 'ReferenceOrphan') {
                "which reference GPO definition '$($one.Definition)' bound, and apply only unbinds"
            } elseif ($one.Source -cne 'Orphan' -and $null -ne (& $script:DriftReferenceBlock -Declaration (
                        $Read.DeclarationSet.Gpo[$one.Definition]))) {
                "which reference GPO definition '$($one.Definition)' binds, and apply never writes"
            }

            if ($null -ne $why) {
                $points = & $script:DriftFilterId -Reference ([string]$container.WmiFilter) -Gpo $holder

                if ($null -ne $points -and $points -eq $id) {
                    $braced = & $script:GpoHammerBraced -Id $id
                    $lines.Add("wmi-filter '$($item.Definition)': cannot delete ${braced}: GPO $holder" +
                        " '$($container.DisplayName)', $why, uses it")
                }
            }
        }
    }

    if ($lines.Count -gt 0) {
        $text = 'Apply cannot delete these. Nothing was written:'

        foreach ($line in $lines) {
            $text += "`n  " + $line
        }

        throw [GpoHammerException]::new($text, 'Precondition', $adr)
    }
}

# Apply's renames (ADR-0004 rule 7, project decision 111 item 4), checked before any write and
# ordered so each runs once the definition name it takes is free: a chain needs one apply. Refused
# together, Category Precondition: a rename onto the definition name of a GPO that keeps its name,
# bound or not; a GPO apply creates whose name clashes the same way, against the names after this
# run's renames (project decision 116 item 4); renames that form a cycle (a swap, or A to B to C to
# A), named from the first definition by name. A rename in case alone keeps its own definition name.
# Emits each rename in the order to write: Definition, Id, From and To.
$script:GpoHammerRename = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift)

    $ids = & $script:GpoHammerBoundId -Binding $Read.Binding
    $renames = @(foreach ($item in @($Drift | Where-Object -FilterScript {
                    $_.Kind -ceq 'gpo' -and $_.Part -ceq 'name'
                })) {
            [pscustomobject]@{
                Definition = $item.Definition
                Id         = $ids[$item.Definition]
                From       = [string]$item.Current
                To         = [string]$item.Desired
            }
        })
    # A GPO apply creates takes its name as a rename from no name would (project decision 116 item 4).
    $creates = @($Drift | Where-Object -FilterScript {
            $_.Kind -ceq 'gpo' -and $_.Part -ceq '(gpo)' -and $_.Action -ceq 'Add'
        })
    $ordinal = [System.StringComparer]::Ordinal

    # Each definition name in the domain, to the GPO whose name makes it (Get-Binding refused two).
    $holder = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
    $containers = @(if ($renames.Count + $creates.Count -gt 0) { $Read.DomainSnapshot.GroupPolicyContainer })

    foreach ($container in $containers) {
        $key = & $script:DefinitionNameNormal -Text $container.DisplayName

        if ($key.Length -gt 0) {
            $holder[$key] = $container
        }
    }

    $renaming = [System.Collections.Generic.Dictionary[guid, object]]::new()

    foreach ($one in $renames) {
        $renaming[$one.Id] = $one
    }

    # Each rename waiting on another: the rename that frees the name it takes.
    $after = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
    $lines = [System.Collections.Generic.List[string]]::new()

    foreach ($one in $renames) {
        $key = & $script:DefinitionNameNormal -Text $one.To
        $held = $null

        if ($holder.TryGetValue($key, [ref]$held) -and [guid]$held.Id -ne $one.Id) {
            $next = $null

            if ($renaming.TryGetValue([guid]$held.Id, [ref]$next)) {
                $after[$one.Definition] = $next
            } else {
                $lines.Add("gpo '$($one.Definition)': renaming $(& $script:GpoHammerBraced -Id $one.Id) to " +
                    "'$($one.To)' clashes with $(& $script:GpoHammerBraced -Id $held.Id) '$($held.DisplayName)'," +
                    ' which keeps its name')
            }
        }
    }

    # A created GPO's name is free once the GPO holding it is renamed to a name that makes another
    # definition name; it is created before the renames, and a clash meanwhile is no refusal.
    foreach ($one in $creates) {
        $key = & $script:DefinitionNameNormal -Text ([string]$one.Desired)
        $held = $null
        $next = $null

        if ($holder.TryGetValue($key, [ref]$held)) {
            $freed = $renaming.TryGetValue([guid]$held.Id, [ref]$next) -and
            (& $script:DefinitionNameNormal -Text $next.To) -cne $key

            if (-not $freed) {
                $lines.Add("gpo '$($one.Definition)': creating '$($one.Desired)' clashes with " +
                    "$(& $script:GpoHammerBraced -Id $held.Id) '$($held.DisplayName)', which keeps its name")
            }
        }
    }

    # Each rename after the one it waits on. A rename waits on at most one, so following the waits
    # from a rename ends at one that waits on none, at one already placed, or back on itself: a cycle.
    $placed = [System.Collections.Generic.HashSet[string]]::new($ordinal)
    $ordered = [System.Collections.Generic.List[object]]::new()

    foreach ($one in $renames) {
        $path = [System.Collections.Generic.List[object]]::new()
        $onPath = [System.Collections.Generic.Dictionary[string, int]]::new($ordinal)
        $at = $one

        while ($null -ne $at -and -not $placed.Contains($at.Definition) -and
            -not $onPath.ContainsKey($at.Definition)) {
            $onPath[$at.Definition] = $path.Count
            $path.Add($at)
            $at = if ($after.ContainsKey($at.Definition)) { $after[$at.Definition] } else { $null }
        }

        if ($null -ne $at -and $onPath.ContainsKey($at.Definition)) {
            $cycle = @($path.GetRange($onPath[$at.Definition], $path.Count - $onPath[$at.Definition]))
            $start = 0

            for ($index = 1; $index -lt $cycle.Count; $index++) {
                if ([string]::CompareOrdinal($cycle[$index].Definition, $cycle[$start].Definition) -lt 0) {
                    $start = $index
                }
            }

            $turned = @(for ($index = 0; $index -lt $cycle.Count; $index++) {
                    $cycle[($start + $index) % $cycle.Count]
                })
            $who = @($turned | ForEach-Object -Process { "gpo '$($_.Definition)'" }) -join ', '
            $chain = @(@($turned) + @($turned[0]) | ForEach-Object -Process { "'$($_.From)'" }) -join ' -> '
            $lines.Add("${who}: the renames form a cycle ($chain); rename one to a free name, apply, then apply" +
                ' again')
        } else {
            for ($index = $path.Count - 1; $index -ge 0; $index--) {
                $ordered.Add($path[$index])
            }
        }

        foreach ($step in $path) {
            $null = $placed.Add($step.Definition)
        }
    }

    if ($lines.Count -gt 0) {
        $text = 'Apply cannot rename or create these GPOs. Nothing was written:'

        foreach ($line in $lines) {
            $text += "`n  $line"
        }

        throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0004-gpo-identity.md')
    }

    $ordered.ToArray()
}

# Writes each rename in the order given, then each GPO's status and WMI filter reference in drift
# order, both in one container call; one write per attribute. A status is the container's flags
# (MS-GPOL 2.2.4); a reference is '[<domain>;{GUID};0]', as GPMC writes it, to the filter its
# definition is bound to, and a reference removed is the attribute cleared. Nothing is bumped and
# gpt.ini is left alone (the name and status probe, docs/reference/live-probes.md).
$script:GpoHammerAttributeWrite = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Rename, [object[]]$Drift, [string]$Server,
        [System.Collections.Generic.List[object]]$Write)

    $snapshot = $Read.DomainSnapshot
    $items = @($Drift | Where-Object -FilterScript {
            $_.Kind -ceq 'gpo' -and $_.Part -cin @('status', 'wmiFilter')
        })
    $dnById = @{}
    $containers = @(if ($Rename.Count + $items.Count -gt 0) { $snapshot.GroupPolicyContainer })

    foreach ($container in $containers) {
        $dnById[[guid]$container.Id] = $container.DistinguishedName
    }

    foreach ($one in $Rename) {
        $renameArgs = @{
            Server            = $Server
            DistinguishedName = $dnById[$one.Id]
            Attribute         = @{ displayName = $one.To }
        }
        $null = Set-GroupPolicyContainer @renameArgs -Confirm:$false
        $where = @{ Kind = 'gpo'; Definition = $one.Definition; Target = 'displayName' }
        $Write.Add((New-Write @where -Action Set -Current $one.From -Desired $one.To))
    }

    $ids = & $script:GpoHammerBoundId -Binding $Read.Binding
    $filterIds = @{}

    foreach ($one in @($Read.Binding | Where-Object -Property Kind -EQ -Value 'wmi-filter')) {
        $filterIds[$one.Definition] = $one.Id
    }

    $flagsOf = @{}

    foreach ($flags in $script:GpoStatusName.Keys) {
        $flagsOf[$script:GpoStatusName[$flags]] = $flags
    }

    $names = @($items | ForEach-Object -Process { $_.Definition } | Select-Object -Unique)

    foreach ($name in $names) {
        $attribute = [ordered]@{}
        $done = [System.Collections.Generic.List[object]]::new()

        foreach ($item in @($items | Where-Object -Property Definition -CEQ -Value $name)) {
            $made = @{ Kind = 'gpo'; Definition = $name; Current = $item.Current; Desired = $item.Desired }

            if ($item.Part -ceq 'status') {
                $attribute['flags'] = [int]$flagsOf[$item.Desired]
                $done.Add((New-Write @made -Target 'flags' -Action Set))
            } elseif ($null -eq $item.Desired) {
                $attribute['gPCWQLFilter'] = $null
                $done.Add((New-Write @made -Target 'gPCWQLFilter' -Action Remove))
            } else {
                $filter = & $script:GpoHammerBraced -Id $filterIds[$item.Desired]
                $attribute['gPCWQLFilter'] = "[$($snapshot.Domain);$filter;0]"
                $done.Add((New-Write @made -Target 'gPCWQLFilter' -Action Set))
            }
        }

        $setArgs = @{ Server = $Server; DistinguishedName = $dnById[$ids[$name]]; Attribute = $attribute }
        $null = Set-GroupPolicyContainer @setArgs -Confirm:$false
        $Write.AddRange($done)
    }
}

# Deletes each empty content file plan listed (decision 102), after the content writes: a file the
# content writes already wrote or deleted this run is left alone. No version bump and no extension
# name change (decision 107; extension names come from settings, which an empty file has none of).
$script:GpoHammerEmptyFileWrite = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$EmptyContentFile, [System.Collections.Generic.List[object]]$Write)

    $snapshot = $Read.DomainSnapshot
    $done = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($one in @($Write | Where-Object -Property Kind -CEQ -Value 'gpo')) {
        $null = $done.Add("$($one.Definition)|$($one.Target)")
    }

    $ids = & $script:GpoHammerBoundId -Binding $Read.Binding
    $checked = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

    foreach ($item in $EmptyContentFile) {
        if ($done.Contains("$($item.Definition)|$($item.Subject)")) {
            continue
        }

        $id = $ids[$item.Definition]
        $template = @($snapshot.GroupPolicyTemplate | Where-Object -FilterScript { [guid]$_.Id -eq $id })[0]

        if ($checked.Add($item.Definition)) {
            $null = Test-GroupPolicyTemplate -Path $template.Path
        }

        $null = Set-GroupPolicyTemplate -Path $template.Path -File $item.Subject -Content $null -Confirm:$false
        $where = @{ Kind = 'gpo'; Definition = $item.Definition; Target = $item.Subject }
        $Write.Add((New-Write @where -Action Remove -Current 'empty file' -Desired $null))
    }
}

# Writes each GPO's permission drift (PRD-0006 decision 7, decisions 110 and 120), GPO by GPO in drift
# order, principals by SID, in four passes so each raw write follows every Set-GPPermission call,
# which rewrites the whole descriptor: each level that differs, or is held in a cleanup form, through
# Set-GPPermission -Replace (None removes it), a principal held as custom and declared otherwise
# purged raw first; then each deny-apply that differs once -Replace has dropped the deny of the
# principals it touched; then each dead SID, removed raw from both lists; then the custom entries of
# each principal declared custom whose entries differ, and of every one when the GPO had a
# Set-GPPermission call, as that rebuilds SYSVOL from AD. A principal declared custom is in neither
# of the first two passes. No version moves (GPMC's permission changes moved neither, apply probes).
$script:GpoHammerPermissionWrite = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift, [string]$Server, [System.Collections.Generic.List[object]]$Write)

    $snapshot = $Read.DomainSnapshot
    $ids = & $script:GpoHammerBoundId -Binding $Read.Binding
    $items = @($Drift | Where-Object -FilterScript {
            $_.Kind -ceq 'gpo' -and $_.Part -cin $script:GpoHammerPermissionPart
        })
    # Decision 489: a GPO created in this run holds what New-GPO gave it, which plan could not read, so
    # each principal it holds and its definition does not declare (the run account's own entry) goes too.
    $createdNames = @($Read.Binding | Where-Object -FilterScript {
            $_.Kind -ceq 'gpo' -and $_.Source -ceq 'New' -and $null -ne $_.Id
        } | ForEach-Object -Process { $_.Definition })
    $names = @(@($items | ForEach-Object -Process { $_.Definition }) + $createdNames | Select-Object -Unique)

    foreach ($name in $names) {
        $id = $ids[$name]
        $container = @($snapshot.GroupPolicyContainer | Where-Object -FilterScript { [guid]$_.Id -eq $id })[0]
        $template = @($snapshot.GroupPolicyTemplate | Where-Object -FilterScript { [guid]$_.Id -eq $id })[0]
        $readArgs = @{
            DirectoryAccessList = $container.AccessList
            SysvolAccessList    = $template.AccessList
            DomainSid           = $snapshot.DomainSid
            NtAccountName       = $snapshot.NtAccountName
        }
        $have = @{}
        $want = @{}

        foreach ($one in @(Get-GpoPermission @readArgs)) {
            $have[$one.Principal.Sid] = $one
        }

        $definition = $Read.DeclarationSet.Gpo[$name].Content
        $fromArgs = @{
            CentralStore    = $snapshot.CentralStore
            Content         = $definition
            CertificateFile = $Read.DeclarationSet.CertificateFile
            ScriptFile      = $Read.DeclarationSet.ScriptFile
            ApplyGroup      = $Read.ApplyGroup
        }
        $declared = ConvertFrom-GpoDefinition @fromArgs

        foreach ($one in @($declared.Permission)) {
            $want[$one.Principal.Sid] = $one
        }

        $sids = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)

        foreach ($item in @($items | Where-Object -Property Definition -CEQ -Value $name)) {
            $principal = if ($null -ne $item.Current) { $item.Current.Principal } else { $item.Desired.Principal }
            $null = $sids.Add($principal.Sid)
        }

        if ($createdNames -ccontains $name) {
            foreach ($sid in @($have.Keys | Where-Object -FilterScript { -not $want.ContainsKey($_) })) {
                $null = $sids.Add($sid)
            }
        }

        # ADR-0010 rule 9, probe P1: the apply group's entry is written before any other entry is removed,
        # so the account running apply keeps its rights on the GPO throughout.
        $writeOrder = [System.Collections.Generic.List[string]]::new()

        if ($null -ne $Read.ApplyGroup -and $sids.Contains($Read.ApplyGroup.Sid)) {
            $writeOrder.Add($Read.ApplyGroup.Sid)
        }

        foreach ($sid in $sids) {
            if (-not $writeOrder.Contains($sid)) {
                $writeOrder.Add($sid)
            }
        }

        $where = @{ Kind = 'gpo'; Definition = $name }
        $deny = [System.Collections.Generic.List[object]]::new()
        $dead = [System.Collections.Generic.List[object]]::new()
        $customSids = [System.Collections.Generic.List[string]]::new()
        $levelCall = $false
        $rawArgs = @{ Server = $Server; DistinguishedName = $container.DistinguishedName; Path = $template.Path }

        foreach ($sid in $writeOrder) {
            $held = $have[$sid]
            $wanted = $want[$sid]

            if ($null -ne $held -and $held.Dead) {
                $dead.Add($held)
                continue
            }

            # Declared custom: written last, whatever it holds now (decision 120 item 9).
            if ($null -ne $wanted -and $null -ne $wanted.Custom) {
                $customSids.Add($sid)
                continue
            }

            $who = if ($null -ne $held) { $held.Principal.Name } else { $wanted.Principal.Name }

            # Held as custom, declared otherwise: purged raw, then given its level as one holding nothing.
            if ($null -ne $held -and $null -ne $held.Custom) {
                $null = Remove-GpoPermission @rawArgs -Sid $sid -Confirm:$false
                $done = @{ Target = "permission $who"; Current = 'custom entries'; Desired = $null }
                $Write.Add((New-Write @where @done -Action Remove))
                $held = $null
            }

            $heldLevel = if ($null -ne $held) { $held.Level } else { $null }
            $wantedLevel = if ($null -ne $wanted) { $wanted.Level } else { $null }
            $denied = $null -ne $held -and $held.DenyApply
            $dropped = $false

            if ($heldLevel -cne $wantedLevel -or ($null -ne $held -and $null -ne $held.Cleanup)) {
                $done = @{ Target = "permission $who"; Current = $heldLevel; Desired = $wantedLevel }

                # Removal is a raw purge: Set-GPPermission -PermissionLevel None prompts for Authenticated
                # Users, which no parameter suppresses, and fails without a console (decision 433).
                if ($null -eq $wantedLevel) {
                    $null = Remove-GpoPermission @rawArgs -Sid $sid -Confirm:$false
                } else {
                    $levelArgs = @{ Server = $Server; Domain = $snapshot.Domain; Id = $id; Sid = $sid }
                    $null = Set-GpoPermission @levelArgs -Name $who -Level $wantedLevel -Confirm:$false
                    $levelCall = $true
                }

                if ($null -eq $wantedLevel) {
                    $Write.Add((New-Write @where @done -Action Remove))
                } else {
                    $Write.Add((New-Write @where @done -Action Set))
                }

                # -Replace drops the principal's deny-apply (apply probes).
                $dropped = $denied
                $denied = $false
            }

            $deny.Add([pscustomobject]@{
                    Sid     = $sid
                    Name    = $who
                    Denied  = $denied
                    Dropped = $dropped
                    Wanted  = $null -ne $wanted -and $wanted.DenyApply
                })
        }

        foreach ($one in @($deny | Where-Object -FilterScript { $_.Denied -ne $_.Wanted })) {
            $denyArgs = @{ Server = $Server; DistinguishedName = $container.DistinguishedName; Sid = $one.Sid }
            $null = Set-GpoPermission @denyArgs -DenyApply $one.Wanted -Confirm:$false
            $target = "deny apply $($one.Name)"

            if ($one.Wanted) {
                $was = if ($one.Dropped) { 'removed by Set-GPPermission -Replace' } else { $null }
                $Write.Add((New-Write @where -Target $target -Action Set -Current $was -Desired 'Deny'))
            } else {
                $Write.Add((New-Write @where -Target $target -Action Remove -Current 'Deny' -Desired $null))
            }
        }

        foreach ($one in $dead) {
            $removeArgs = @{
                Server            = $Server
                DistinguishedName = $container.DistinguishedName
                Path              = $template.Path
                Sid               = $one.Principal.Sid
            }
            $null = Remove-GpoPermission @removeArgs -Confirm:$false
            $target = "permission $($one.Principal.Sid)"
            $Write.Add((New-Write @where -Target $target -Action Remove -Current 'dead SID' -Desired $null))
        }

        # Every principal declared custom when Set-GPPermission ran here, else those whose entries differ.
        $rewrite = if ($levelCall) {
            @($want.Values | Where-Object -FilterScript { $null -ne $_.Custom } |
                    ForEach-Object -Process { $_.Principal.Sid } | Sort-Object -Unique)
        } else {
            @($customSids)
        }

        foreach ($sid in $rewrite) {
            $wanted = $want[$sid]
            $held = $have[$sid]
            $sides = @{}

            foreach ($side in 'Directory', 'Sysvol') {
                $entries = 'D:' + $wanted.Custom.$side
                $descriptor = Get-SecurityDescriptor -Text $entries -DomainSid $snapshot.DomainSid
                $sides[$side + 'Entry'] = @($descriptor.Dacl.Entry)
            }

            if (Set-GpoPermission @rawArgs @sides -Sid $sid -Confirm:$false) {
                $was = if ($customSids -cnotcontains $sid) {
                    'changed by Set-GPPermission'
                } elseif ($null -eq $held) {
                    $null
                } elseif ($null -ne $held.Custom) {
                    'custom entries'
                } else {
                    $parts = @($held.Level) + @(if ($held.DenyApply) { 'Deny' })
                    @($parts | Where-Object -FilterScript { $_ }) -join ', '
                }
                $done = @{ Target = "permission $($wanted.Principal.Name)"; Current = $was }
                $done.Desired = 'custom entries'
                $Write.Add((New-Write @where @done -Action Set))
            }
        }
    }
}

# Writes each WMI filter definition's drift (project decision 113), definition by definition in
# drift order, first of all the writes, so a GPO can point at a filter made this run. A definition no
# filter is bound to creates one, with a new ID, which its binding then holds (Source stays New), as
# one write; a bound one is edited in one Set-WmiFilter call, one write per field attribute: the name
# (msWMI-Name), the description (msWMI-Parm1, removed when empty), and the queries together
# (msWMI-Parm2, written whole). Set-WmiFilter adds the author and change date, which are not listed.
$script:GpoHammerFilterWrite = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift, [string]$Server, [System.Collections.Generic.List[object]]$Write)

    $snapshot = $Read.DomainSnapshot
    $items = @($Drift | Where-Object -FilterScript {
            $_.Kind -ceq 'wmi-filter' -and $_.Part -cin $script:GpoHammerFilterPart
        })
    $names = @($items | ForEach-Object -Process { $_.Definition } | Select-Object -Unique)
    $date = [datetime]::UtcNow

    foreach ($name in $names) {
        $one = @($Read.Binding | Where-Object -FilterScript {
                $_.Kind -ceq 'wmi-filter' -and $_.Definition -ceq $name
            })[0]
        $declared = ConvertFrom-WmiFilterDefinition -Content $Read.DeclarationSet.WmiFilter[$name].Content
        $where = @{ Kind = 'wmi-filter'; Definition = $name }

        if ($null -eq $one.Id) {
            $id = [guid]::NewGuid()
            $newArgs = @{
                Server      = $Server
                Domain      = $snapshot.Domain
                Id          = $id
                Name        = $declared.Name
                Description = $declared.Description
                Query       = $declared.Query
                Date        = $date
            }
            $null = New-WmiFilter @newArgs -Confirm:$false
            $one.Id = $id
            $made = & $script:GpoHammerBraced -Id $id
            $Write.Add((New-Write @where -Target 'WMI filter' -Action Set -Current $null -Desired $made))
        } else {
            $held = @($snapshot.WmiFilter | Where-Object -FilterScript { [guid]$_.Id -eq [guid]$one.Id })[0]
            $attribute = [ordered]@{}
            $done = [System.Collections.Generic.List[object]]::new()

            foreach ($item in @($items | Where-Object -Property Definition -CEQ -Value $name)) {
                if ($item.Part -ceq 'name') {
                    $attribute['msWMI-Name'] = $declared.Name
                    $nameArgs = @{ Target = 'msWMI-Name'; Current = $held.Name; Desired = $declared.Name }
                    $done.Add((New-Write @where @nameArgs -Action Set))
                } elseif ($item.Part -ceq 'description') {
                    $attribute['msWMI-Parm1'] = $declared.Description
                    # Get-WmiFilter reads an absent description as null.
                    $made = @{ Target = 'msWMI-Parm1'; Current = $held.Description }

                    if ($declared.Description.Length -eq 0) {
                        $done.Add((New-Write @where @made -Action Remove -Desired $null))
                    } else {
                        $done.Add((New-Write @where @made -Action Set -Desired $declared.Description))
                    }
                } elseif (-not $attribute.Contains('msWMI-Parm2')) {
                    $attribute['msWMI-Parm2'] = $declared.Query
                    $queryArgs = @{ Target = 'msWMI-Parm2'; Current = $held.Query; Desired = $declared.Query }
                    $done.Add((New-Write @where @queryArgs -Action Set))
                }
            }

            $setArgs = @{ Server = $Server; DistinguishedName = $held.DistinguishedName; Attribute = $attribute }
            $null = Set-WmiFilter @setArgs -Date $date -Confirm:$false
            $Write.AddRange($done)
        }
    }
}

# Creates each GPO plan shows as an Add (project decision 116), in drift order, after the WMI filter
# writes and before bindings.yaml: New-GroupPolicyContainer on the PDC emulator, its binding then
# holding the new ID (Source stays New), one write each, target GPO, the braced ID as the value. The
# created GPOs are then read back from the server, container and template, into the run's snapshot,
# so the writes after them find each as they find any GPO. Emits whether any GPO was created.
$script:GpoHammerCreateWrite = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift, [string]$Server, [System.Collections.Generic.List[object]]$Write)

    $snapshot = $Read.DomainSnapshot
    $items = @($Drift | Where-Object -FilterScript {
            $_.Kind -ceq 'gpo' -and $_.Part -ceq '(gpo)' -and $_.Action -ceq 'Add'
        })
    $made = [System.Collections.Generic.List[guid]]::new()

    foreach ($item in $items) {
        $one = @($Read.Binding | Where-Object -FilterScript {
                $_.Kind -ceq 'gpo' -and $_.Definition -ceq $item.Definition
            })[0]
        $newArgs = @{ Server = $Server; Domain = $snapshot.Domain; Name = [string]$item.Desired }
        $id = New-GroupPolicyContainer @newArgs -Confirm:$false
        $one.Id = $id
        $made.Add($id)
        $braced = & $script:GpoHammerBraced -Id $id
        $where = @{ Kind = 'gpo'; Definition = $item.Definition; Target = 'GPO' }
        $Write.Add((New-Write @where -Action Set -Current $null -Desired $braced))
    }

    if ($made.Count -gt 0) {
        $containers = @(Get-GroupPolicyContainer -Server $Server | Where-Object -FilterScript {
                $made.Contains([guid]$_.Id)
            })

        foreach ($id in $made) {
            if (@($containers | Where-Object -FilterScript { [guid]$_.Id -eq $id }).Count -eq 0) {
                $text = "GPO $(& $script:GpoHammerBraced -Id $id) was created but '$Server' does not hold it"
                throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0005-sysvol-write-model.md')
            }
        }

        $templates = @($containers | Get-GroupPolicyTemplate -Server $Server)
        $snapshot.GroupPolicyContainer = @($snapshot.GroupPolicyContainer) + $containers
        $snapshot.GroupPolicyTemplate = @($snapshot.GroupPolicyTemplate) + $templates
        # Decision 489: New-GPO gives a run account outside Domain Admins (the gMSA) its own entry,
        # a SID no GPO held when the snapshot was read; each such SID is named now, in one lookup.
        $unnamed = [System.Collections.Generic.List[string]]::new()

        foreach ($list in @($containers + $templates | ForEach-Object -Process { $_.AccessList })) {
            $descriptor = Get-SecurityDescriptor -Text $list -DomainSid $snapshot.DomainSid

            foreach ($entry in @($descriptor.Dacl.Entry)) {
                if ($null -ne $entry.Sid -and -not $snapshot.NtAccountName.ContainsKey($entry.Sid) -and
                    -not $unnamed.Contains($entry.Sid)) {
                    $unnamed.Add($entry.Sid)
                }
            }
        }

        if ($unnamed.Count -gt 0) {
            foreach ($answer in @(Get-NtAccountName -Server $Server -Sid $unnamed.ToArray())) {
                $snapshot.NtAccountName[$answer.Sid] = $answer.Name
            }
        }
    }

    $made.Count -gt 0
}

# A scope's links as a write shows them: each GPO's definition name (or braced GUID when bound to
# none) in link order, with (disabled) and (enforced); null for none, or 'a single space' for GPMC's
# leftover.
$script:GpoHammerLinkText = {
    [CmdletBinding()]
    param ([object]$LinkOrder, [hashtable]$NameById)

    if ($LinkOrder.Link.Count -eq 0) {
        if ($LinkOrder.Raw -ceq ' ') { 'a single space' } else { $null }
    } else {
        @(foreach ($link in $LinkOrder.Link) {
                $id = [guid]$link.GpoId
                $name = & $script:GpoHammerBraced -Id $id

                if ($NameById.ContainsKey($id)) {
                    $name = $NameById[$id]
                }

                $flags = @(if (-not $link.Enabled) { 'disabled' }; if ($link.NoOverride) { 'enforced' })

                if ($flags.Count -gt 0) { "$name ($($flags -join ', '))" } else { $name }
            }) -join ', '
    }
}

# Apply's link writes (project decision 115), worked out before any write so a refusal comes first:
# for each link order with drift, in drift order, the gPLink and gPOptions ConvertFrom-LinkOrder
# builds, and the writes, gPLink first; an attribute already as built is left out, and a scope with
# neither is dropped. Refused (Precondition) by ConvertFrom-LinkOrder: a link to an unbound definition.
# Before any write, each GPO apply creates is given a stand-in GUID, so its links are checked
# (project decision 116 item 6); once the GPOs are created, the plan is worked out again with
# their own.
$script:GpoHammerLinkPlan = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift, [bool]$StandIn)

    $snapshot = $Read.DomainSnapshot
    $ids = & $script:GpoHammerBoundId -Binding $Read.Binding

    if ($StandIn) {
        $new = @($Read.Binding | Where-Object -FilterScript { $_.Kind -eq 'gpo' -and $null -eq $_.Id })

        foreach ($one in $new) {
            $ids[$one.Definition] = [guid]::NewGuid()
        }
    }

    $nameById = @{}

    foreach ($name in $ids.Keys) {
        $nameById[$ids[$name]] = $name
    }

    $names = @($Drift | Where-Object -Property Kind -CEQ -Value 'link-order' | ForEach-Object -Process {
            $_.Definition
        } | Select-Object -Unique)

    foreach ($name in $names) {
        $content = $Read.DeclarationSet.LinkOrder[$name].Content
        $scope = $snapshot.Scope[[string]$content['scope']]
        $held = $scope.LinkOrder
        $built = ConvertFrom-LinkOrder -Definition $name -Scope $scope -Desired $content -Binding $ids
        $written = Set-LinkOrder -LinkOrder $built
        $attribute = [ordered]@{}
        $done = [System.Collections.Generic.List[object]]::new()
        $where = @{ Kind = 'link-order'; Definition = $name }

        if ($written.Text -cne [string]$held.Raw) {
            $attribute['gPLink'] = $written.Text
            $was = & $script:GpoHammerLinkText -LinkOrder $held -NameById $nameById

            if ($written.Text.Length -eq 0) {
                $done.Add((New-Write @where -Target 'gPLink' -Action Remove -Current $was -Desired $null))
            } else {
                $now = & $script:GpoHammerLinkText -LinkOrder $built -NameById $nameById
                $done.Add((New-Write @where -Target 'gPLink' -Action Set -Current $was -Desired $now))
            }
        }

        if ($written.Option -ne $held.Option) {
            $attribute['gPOptions'] = $written.Option
            $made = @{ Target = 'gPOptions'; Current = $held.Option; Desired = $written.Option }

            if ($null -eq $written.Option) {
                $done.Add((New-Write @where @made -Action Remove))
            } else {
                $done.Add((New-Write @where @made -Action Set))
            }
        }

        if ($attribute.Count -gt 0) {
            [pscustomobject]@{
                DistinguishedName = $scope.DistinguishedName
                Attribute         = $attribute
                Write             = $done
            }
        }
    }
}

# Writes each scope's planned gPLink and gPOptions in one Set-Scope call, last of all the writes
# (project decision 115 item 7), and adds its writes.
$script:GpoHammerLinkWrite = {
    [CmdletBinding()]
    param ([object[]]$Plan, [string]$Server, [System.Collections.Generic.List[object]]$Write)

    foreach ($one in $Plan) {
        $setArgs = @{ Server = $Server; DistinguishedName = $one.DistinguishedName; Attribute = $one.Attribute }
        $null = Set-Scope @setArgs -Confirm:$false
        $Write.AddRange($one.Write)
    }
}

# Writes bindings.yaml whole from each binding holding an ID, but those dropped (each kind and
# definition name, project decision 117).
$script:GpoHammerBindingSave = {
    [CmdletBinding()]
    param ([string]$Path, [object[]]$Binding, [System.Collections.Generic.HashSet[string]]$Dropped)

    $ordinal = [System.StringComparer]::Ordinal
    $gpo = [System.Collections.Generic.Dictionary[string, guid]]::new($ordinal)
    $filter = [System.Collections.Generic.Dictionary[string, guid]]::new($ordinal)

    foreach ($one in @($Binding | Where-Object -FilterScript { $null -ne $_.Id })) {
        if (-not $Dropped.Contains("$($one.Kind) $($one.Definition)")) {
            $section = if ($one.Kind -eq 'gpo') { $gpo } else { $filter }
            $section[$one.Definition] = [guid]$one.Id
        }
    }

    $file = Join-Path -Path $Path -ChildPath 'bindings.yaml'
    $null = Set-BindingsFile -Path $file -Gpo $gpo -WmiFilter $filter -Confirm:$false
}

# Writes one orphan GPO's retired copy into Folder (project decision 494 item 2): the GPO converted as
# one GPO's import converts it, into an empty declaration set, so every certificate and script file
# its definition names is written beside it, and with every WMI filter binding read as an orphan's, so
# the filter its definition names is written too, under its definition name. Only the definitions and
# those files are kept: no bindings, no link orders, and the empty bindings.yaml Set-DeclarationSet
# writes is removed, so copying the folder into policy/ cannot replace the bindings. Emits Folder.
# Anything that fails becomes a GpoHammerException, Category Write, and the GPO is not deleted.
$script:GpoHammerRetiredCopy = {
    [CmdletBinding()]
    param ([object]$Read, [object]$Orphan, [string]$Folder)

    try {
        $ordinal = [System.StringComparer]::Ordinal
        $ignoring = [System.StringComparer]::OrdinalIgnoreCase
        $bare = [pscustomobject]@{
            PSTypeName      = 'GpoHammer.DeclarationSet'
            Path            = $Folder
            Gpo             = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            WmiFilter       = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            LinkOrder       = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            Bindings        = [pscustomobject]@{
                Gpo       = [System.Collections.Generic.Dictionary[string, guid]]::new($ordinal)
                WmiFilter = [System.Collections.Generic.Dictionary[string, guid]]::new($ordinal)
            }
            CertificateFile = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoring)
            ScriptFile      = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoring)
        }
        $filterBinding = @($Read.Binding | Where-Object -FilterScript {
                $_.Kind -ceq 'wmi-filter' -and $null -ne $_.Id
            } | ForEach-Object -Process {
                [pscustomobject]@{
                    Kind = $_.Kind; Definition = $_.Definition; Id = $_.Id; Source = 'Orphan'; Name = $_.Name
                }
            })
        $convertArgs = @{
            DomainSnapshot = $Read.DomainSnapshot
            DeclarationSet = $bare
            Binding        = [object[]](@($Orphan) + $filterBinding)
            Gpo            = [guid]$Orphan.Id
            Scope          = [object[]]@()
            ApplyGroup     = $Read.ApplyGroup
        }
        $converted = ConvertTo-DeclarationSet @convertArgs
        $kept = [pscustomobject]@{
            PSTypeName       = 'GpoHammer.DeclarationSetContent'
            Gpo              = $converted.Gpo
            WmiFilter        = $converted.WmiFilter
            LinkOrder        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            GpoBinding       = [System.Collections.Generic.Dictionary[string, guid]]::new($ordinal)
            WmiFilterBinding = [System.Collections.Generic.Dictionary[string, guid]]::new($ordinal)
            CertificateFile  = $converted.CertificateFile
            ScriptFile       = $converted.ScriptFile
            Cleanup          = [System.Collections.Generic.List[object]]::new()
            Note             = [string[]]@()
        }
        # Confirmed here: a run never prompts (ADR-0006 rule 9).
        $null = Set-DeclarationSet -Path $Folder -Content $kept -Confirm:$false
        $bindingsCopy = Join-Path -Path $Folder -ChildPath 'bindings.yaml'

        if (Test-Path -LiteralPath $bindingsCopy -PathType Leaf) {
            Remove-Item -LiteralPath $bindingsCopy -Force
        }
    } catch {
        $text = "gpo '$($Orphan.Definition)': could not write its retired copy to $Folder, so it was not" +
        " deleted: $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, 'Write', 'docs/adr/0004-gpo-identity.md', $_.Exception)
    }

    $Folder
}

# Deletes each orphan, last of all the writes (project decision 117 build choice 3), in drift order,
# GPOs before WMI filters: each GPO through Remove-GroupPolicyContainer, backed up first into
# -BackupPath when given, the backup and the delete one write each; each filter through
# Remove-WmiFilter, one write. In folder mode (WorkingMode 'folder'; none under -SkipCleanTreeGate),
# each GPO's retired copy is written first, one write, into <repo>/.gpohammer/retired/
# <yyyyMMdd-HHmmss>-<definition>, one timestamp per run (project decision 494 item 2); git modes write
# none, as the pull request's history holds the definition. Emits the orphan bindings to drop: each
# deleted, and each whose object was already gone (a cleanup). A failed copy or delete stops here, so
# its binding and the ones after it stay.
$script:GpoHammerDeleteWrite = {
    [CmdletBinding()]
    param ([object]$Read, [object[]]$Drift, [string]$Server, [string]$BackupPath, [string]$WorkingMode,
        [string]$PolicyPath, [System.Collections.Generic.List[object]]$Write)

    $snapshot = $Read.DomainSnapshot
    $orphan = & $script:GpoHammerOrphan -Binding $Read.Binding
    $items = @($Drift | Where-Object -FilterScript {
            $_.Part -cin '(gpo)', '(wmi-filter)' -and $_.Action -ceq 'Remove'
        })
    $retiredRoot = $null
    $stamp = [datetime]::Now.ToString('yyyyMMdd-HHmmss', [cultureinfo]::InvariantCulture)

    if ($WorkingMode -ceq 'folder') {
        $lockFolder = Split-Path -Path (& $script:ApplyLockFile -PolicyPath $PolicyPath) -Parent
        $retiredRoot = Join-Path -Path $lockFolder -ChildPath 'retired'
    }

    foreach ($kind in 'gpo', 'wmi-filter') {
        foreach ($item in @($items | Where-Object -Property Kind -CEQ -Value $kind)) {
            $one = $orphan["$kind $($item.Definition)"]

            if ($null -eq $item.Cleanup) {
                $braced = & $script:GpoHammerBraced -Id $one.Id
                $where = @{ Kind = $kind; Definition = $item.Definition }

                if ($kind -ceq 'gpo') {
                    if ($null -ne $retiredRoot) {
                        $copyFolder = Join-Path -Path $retiredRoot -ChildPath "$stamp-$($item.Definition)"
                        $copied = & $script:GpoHammerRetiredCopy -Read $Read -Orphan $one -Folder $copyFolder
                        $copyArgs = @{ Target = 'retired copy'; Current = $null; Desired = $copied }
                        $Write.Add((New-Write @where @copyArgs -Action Set))
                    }

                    $removeArgs = @{ Server = $Server; Domain = $snapshot.Domain; Id = $one.Id }
                    $folder = Remove-GroupPolicyContainer @removeArgs -BackupPath $BackupPath -Confirm:$false

                    if ($null -ne $folder) {
                        $backupArgs = @{ Target = 'GPO backup'; Current = $null; Desired = $folder }
                        $Write.Add((New-Write @where @backupArgs -Action Set))
                    }

                    $Write.Add((New-Write @where -Target 'GPO' -Action Remove -Current $braced -Desired $null))
                } else {
                    $held = @($snapshot.WmiFilter | Where-Object -FilterScript {
                            [guid]$_.Id -eq [guid]$one.Id
                        })[0]
                    $removeArgs = @{ Server = $Server; DistinguishedName = $held.DistinguishedName }
                    $null = Remove-WmiFilter @removeArgs -Confirm:$false
                    $filterArgs = @{ Target = 'WMI filter'; Current = $braced; Desired = $null }
                    $Write.Add((New-Write @where @filterArgs -Action Remove))
                }
            }

            $one
        }
    }
}

# Writes bindings.yaml again, after the deletes, without the orphan bindings given (project decision
# 117 build choice 3), and adds one write per binding dropped.
$script:GpoHammerBindingDrop = {
    [CmdletBinding()]
    param ([string]$Path, [object[]]$Binding, [object[]]$Dropped,
        [System.Collections.Generic.List[object]]$Write)

    if ($Dropped.Count -gt 0) {
        $gone = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

        foreach ($one in $Dropped) {
            $null = $gone.Add("$($one.Kind) $($one.Definition)")
        }

        & $script:GpoHammerBindingSave -Path $Path -Binding $Binding -Dropped $gone

        foreach ($one in $Dropped) {
            $braced = & $script:GpoHammerBraced -Id $one.Id
            $writeArgs = @{ Kind = $one.Kind; Definition = $one.Definition; Target = 'bindings.yaml' }
            $Write.Add((New-Write @writeArgs -Action Remove -Current $braced -Desired $null))
        }
    }
}

# Writes bindings.yaml when a binding was matched by name (ADR-0004 rule 5, decision 91), or a WMI
# filter or a GPO was created this run (its New binding now holding an ID), or a file binding sits in
# the section of the other GPO definition form (decision 572 item 3: Set-BindingsFile moves it), and
# adds one write per binding recorded or moved. An orphan's binding stays until its object is deleted
# (decision 117).
$script:GpoHammerBindingWrite = {
    [CmdletBinding()]
    param ([string]$Path, [object[]]$Binding, [object]$DeclarationSet,
        [System.Collections.Generic.List[object]]$Write)

    $matched = @($Binding | Where-Object -FilterScript {
            $_.Source -ceq 'Name' -or ($_.Source -ceq 'New' -and $null -ne $_.Id)
        })
    # A declaration set read before bindings.yaml had a reference section, or a fake of one, has none.
    $bindingsFound = $DeclarationSet.PSObject.Properties['Bindings']
    $referenceFound = if ($null -ne $bindingsFound -and $null -ne $bindingsFound.Value) {
        $bindingsFound.Value.PSObject.Properties['Reference']
    }
    $inReference = @(if ($null -ne $referenceFound -and $null -ne $referenceFound.Value) {
            $referenceFound.Value.Keys
        })
    $moved = @($Binding | Where-Object -FilterScript {
            $_.Kind -ceq 'gpo' -and $_.Source -ceq 'File' -and $DeclarationSet.Gpo.ContainsKey($_.Definition) -and
            ($null -ne (& $script:DriftReferenceBlock -Declaration $DeclarationSet.Gpo[$_.Definition])) -ne
            ($inReference -ccontains $_.Definition)
        })

    if ($matched.Count -gt 0 -or $moved.Count -gt 0) {
        $none = [System.Collections.Generic.HashSet[string]]::new()
        & $script:GpoHammerBindingSave -Path $Path -Binding $Binding -Dropped $none

        foreach ($one in $matched) {
            $braced = '{' + ([guid]$one.Id).ToString().ToUpperInvariant() + '}'
            $writeArgs = @{ Kind = $one.Kind; Definition = $one.Definition; Target = 'bindings.yaml' }
            $Write.Add((New-Write @writeArgs -Action Set -Current $null -Desired $braced))
        }

        foreach ($one in $moved) {
            $from = if ($inReference -ccontains $one.Definition) { 'reference' } else { 'gpo' }
            $to = if ($from -ceq 'gpo') { 'reference' } else { 'gpo' }
            $writeArgs = @{ Kind = 'gpo'; Definition = $one.Definition; Target = 'bindings.yaml section' }
            $Write.Add((New-Write @writeArgs -Action Set -Current $from -Desired $to))
        }
    }
}


function Invoke-GpoHammer {
    <#
        .SYNOPSIS
            Runs a plan, an apply or a validation: compares a policy/ folder with the domain, for
            apply makes the domain match it, and for validate checks it with no domain.

        .DESCRIPTION
            Emits one GpoHammer.RunResult: Mode; Outcome and ExitCode; Path, the
            policy/ folder as a full path; WorkingMode, as policy/gpohammer.yaml declares it, and
            CleanTreeGate, the gate apply passes for it (Whole, SettingsFileOnly or Off; null for
            plan), both null when the settings file is refused; Server, the PDC
            emulator read (null when it was not
            found); Drift, every drift item in Get-Drift's order but those for an empty content
            file; EmptyContentFile, those (each Part file and Action Remove; a Registry.pol out of
            canonical order is a Change, and drift), which apply deletes but which
            are not drift; Binding, every definition's binding with its
            Source; Write, each write apply made, in order; Remaining, the re-compare's drift items
; Note, what to check before apply, such as a PolicyDefinitions/
            copy that differs from the central store, or a scope created,
            renamed, moved or deleted since policy/scopes.yaml was written (nothing is read when there
            is none); Reference, one row per reference GPO with its kind, parts or note, version and the
            notices on it (never drift, never in the exit code); Refusal, null or the
            refusal record.

            Plan's outcome is NoDrift (0) or Drift (2). A run with no drift item is NoDrift even when
            bindings were matched by name: apply only records them. A GPO no
            definition binds is a drift item, so it makes the run Drift, unless
            -AllowUnboundGpo: then it is listed but not counted. An empty content
            file alone does not. Plan's Write and Remaining are empty.

            Both modes first read policy/gpohammer.yaml (Get-SettingsFile), and refuse without one.
            Apply then passes the clean-tree gate its working mode names (Test-CleanTreeGate):
            for git-pr and git-push, every file under policy/ but
            bindings.yaml committed, and a policy/ no git repo holds refused; for folder, only
            gpohammer.yaml committed in a git repo, and nothing on a plain folder. It reads as
            plan does. Before any write it refuses: a GPO no definition binds,
            unless -AllowUnboundGpo; any drift item in a part apply cannot write yet (it creates a
            GPO; writes a GPO's content: Registry.pol, GptTmpl.inf, and a Registry.pol out of
            canonical order; its securityFiltering, delegation, denyApply and custom permissions;
            and its name, status and
            WMI filter reference; and a link order's links and blockInheritance); a rename or a
            GPO to create onto the definition name of a GPO that keeps its name, and renames that
            form a cycle; an orphan
            to delete without -AllowDelete, a -BackupPath that is not a folder, an orphan GPO
            linked on a scope or site no link order manages, and an orphan WMI filter a GPO no
            definition binds uses. A link to a GPO apply
            creates is worked out with a stand-in GUID.
            It writes the WMI filters first; then creates each new GPO with New-GPO and reads it
            back; then writes bindings.yaml when a binding was matched by name or
            an object created; then, for each GPO
            with content drift, after checking its gPCFunctionalityVersion is 2 and its GPT folder
            is writable (Test-GroupPolicyTemplate), the files New-GroupPolicyTemplate renders, the
            extension names that changed, gpt.ini's Version and versionNumber last; then deletes each empty
            content file the content writes did not touch, bumping no
            version; then, for each GPO with permission drift, each level that
            differs through Set-GpoPermission -Level (a principal held as custom and declared
            otherwise purged by Remove-GpoPermission first; one no longer declared purged by it
            instead), each deny-apply after them, each dead
            SID through Remove-GpoPermission, and each principal's custom
            entries through Set-GpoPermission -Custom; then each rename as
            displayName alone, ordered so each name is free when taken, then each GPO's status (flags)
            and WMI filter reference (gPCWQLFilter) in one container write, bumping nothing; then, last,
            each scope whose links or Block Inheritance differ, its whole gPLink and its gPOptions
            in one Set-Scope call, a staying link kept as stored, no links and not blocked cleared
; then each orphan GPO (backed up first with -BackupPath) and then each
            orphan WMI filter is deleted, and bindings.yaml written again without them and without
            each orphan whose object was already gone; and reads everything again.
            Applied
            (0) when the re-compare finds no drift (under -AllowUnboundGpo, none but unbound GPOs);
            PartialApply (5) otherwise, or when a refusal stops it after a write, its record kept.

            A GpoHammerException before any write is a refusal: the run stops there and returns a
            Refused result (4) with no drift and no bindings, and writes no error record. Any other
            exception is a bug and passes through.

            Validate reads no domain and emits one GpoHammer.ValidationResult instead, as
            Invoke-Validation describes: Valid (0), Invalid (4) with every error, or Refused (4).
            -Draft, -DraftText and -CentralStore are for Validate only; -Domain,
            -OverridePdcEmulator and the Allow and Backup parameters for Plan and Apply only. Either
            given with the other mode throws an ArgumentException, a usage error.

        .PARAMETER Mode
            Plan: report drift, change nothing. Apply: make the domain match policy/. Validate:
            check policy/, or a draft with it, with no domain.

        .PARAMETER Path
            The policy/ folder. A relative path is taken from the current location. With Validate, a
            GPO blueprint file (a path ending .yaml) instead: checked alone, as Invoke-Validation
            describes.

        .PARAMETER Draft
            Validate only: where the draft stands in policy/, gpos/, wmi-filters/ or links/ then
            its file name; the draft replaces that file, or joins the folder when there is none.
            Given with -DraftText.

        .PARAMETER DraftText
            Validate only: the draft's YAML, as text. With a blueprint -Path, given alone: the
            blueprint's unsaved text.

        .PARAMETER CentralStore
            Validate only: the central store copy to check ADMX policies against, a folder
            Export-CentralStore wrote. Left out, PolicyDefinitions beside policy/ when it exists;
            else ADMX policies are left to plan.

        .PARAMETER Domain
            The domain's DNS name, whose PDC emulator is read. Left out, the signed-in user's
            domain (USERDNSDOMAIN); a run with neither is refused.

        .PARAMETER OverridePdcEmulator
            An override of the PDC emulator: read from and write to this
            domain controller of the domain instead, by DNS host name or short name, as GPMC's
            Change Domain Controller does. The PDC emulator is not contacted.

        .PARAMETER AllowUnboundGpo
            Go ahead when the domain holds GPOs no definition binds. Apply never touches them. Plan's
            Drift and apply's re-compare list them, and they do not count toward the outcome
.

        .PARAMETER AllowDelete
            Apply only: delete each GPO and WMI filter whose definition file was deleted (an
            orphan). Without it, an apply that would delete one is refused.

        .PARAMETER BackupPath
            Apply only: an existing folder that Backup-GPO backs each GPO up into before apply
            deletes it. Left out, nothing is backed up.

        .EXAMPLE
            $result = Invoke-GpoHammer -Mode Plan -Path 'C:\repos\gpo\policy'

            Returns the run result; $result.Drift lists each difference, $result.ExitCode is 2 when
            there is any.

        .EXAMPLE
            $result = Invoke-GpoHammer -Mode Apply -Path './policy' -Domain 'contoso.com'

            Applies the committed policy/ to the named domain's PDC emulator; $result.Write lists
            each write.

        .EXAMPLE
            $result = Invoke-GpoHammer -Mode Validate -Path './policy'

            Checks policy/ with no domain; $result.Error lists each error, $result.ExitCode is 4
            when there is any.
    #>

    # No SupportsShouldProcess: -WhatIf belongs to adapters (ADR-0001 rule 8); plan is apply's
    # what-if.
    [CmdletBinding()]
    [OutputType('GpoHammer.RunResult')]
    [OutputType('GpoHammer.ValidationResult')]
    param (
        # The run's mode.
        [Parameter(Mandatory)]
        [ValidateSet('Plan', 'Apply', 'Validate')]
        [string]$Mode,

        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # Validate only: the draft's place in policy/.
        [Parameter()]
        [string]$Draft = '',

        # Validate only: the draft's YAML text.
        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [object]$DraftText = $null,

        # Validate only: the central store copy.
        [Parameter()]
        [string]$CentralStore = '',

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain = $env:UserDnsDomain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator,

        # Apply around GPOs no definition binds.
        [Parameter()]
        [switch]$AllowUnboundGpo,

        # Delete orphans.
        [Parameter()]
        [switch]$AllowDelete,

        # Back each GPO up here before deleting it.
        [Parameter()]
        [string]$BackupPath = ''
    )

    process {
        $validateOnly = @('Draft', 'DraftText', 'CentralStore')
        $runOnly = @('Domain', 'OverridePdcEmulator', 'AllowUnboundGpo', 'AllowDelete', 'BackupPath')
        $wrong = if ($Mode -eq 'Validate') { $runOnly } else { $validateOnly }
        $given = @($wrong | Where-Object -FilterScript { $PSBoundParameters.ContainsKey($_) })

        if ($given.Count -gt 0 -and $Mode -eq 'Validate') {
            throw [System.ArgumentException]::new("-$($given[0]) is for -Mode Plan and Apply, not Validate")
        } elseif ($given.Count -gt 0) {
            throw [System.ArgumentException]::new("-$($given[0]) is for -Mode Validate only")
        }

        if ($Mode -eq 'Validate') {
            $validationArgs = @{}

            foreach ($name in @('Path') + $validateOnly) {
                if ($PSBoundParameters.ContainsKey($name)) {
                    $validationArgs[$name] = $PSBoundParameters[$name]
                }
            }

            Invoke-Validation @validationArgs
        } else {
            Invoke-Run @PSBoundParameters
        }
    }
}


function Invoke-Run {
    <#
        .SYNOPSIS
            Runs a plan or an apply, as Invoke-GpoHammer does, with apply's clean-tree gate optional.

        .DESCRIPTION
            Invoke-GpoHammer's run: every behaviour and result is as its help describes. Private to
            the module. -SkipCleanTreeGate leaves out the settings file and apply's clean-tree gate
            (Test-CleanTreeGate, decisions 106 and 408), for a policy/ folder no repo holds:
            Import-GpoBlueprint -DirectDomainWrite's staging folder (decision 356). The run's
            WorkingMode is then null, and its CleanTreeGate Off for apply. The settings file's apply
            group, when it names one, is in every GPO's declared permissions at
            EditDeleteModifySecurity, and apply writes its entry on a GPO before removing any other
            (ADR-0010 rule 9); without the settings file there is none.

        .PARAMETER Mode
            Plan or Apply.

        .PARAMETER Path
            The policy/ folder.

        .PARAMETER Domain
            The domain's DNS name; left out, the signed-in user's.

        .PARAMETER OverridePdcEmulator
            A DC to use in place of the PDC emulator.

        .PARAMETER AllowUnboundGpo
            Go ahead when the domain holds GPOs no definition binds; they are listed, not counted.

        .PARAMETER AllowDelete
            Apply only: delete each orphan.

        .PARAMETER BackupPath
            Apply only: back each GPO up here before deleting it.

        .PARAMETER SkipCleanTreeGate
            Run without the settings file, and apply without the clean-tree gate.

        .EXAMPLE
            $run = Invoke-Run -Mode Apply -Path $stage -Domain $Domain -AllowUnboundGpo -SkipCleanTreeGate

            Applies a staging folder no repo holds, around the domain's other GPOs.

        .LINK
            docs/decisions/0356-direct-write-skips-the-clean-tree-gate.md
    #>

    # No SupportsShouldProcess: -WhatIf belongs to adapters (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.RunResult')]
    param (
        # The run's mode.
        [Parameter(Mandatory)]
        [ValidateSet('Plan', 'Apply')]
        [string]$Mode,

        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain = $env:UserDnsDomain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator,

        # Apply around GPOs no definition binds.
        [Parameter()]
        [switch]$AllowUnboundGpo,

        # Delete orphans.
        [Parameter()]
        [switch]$AllowDelete,

        # Back each GPO up here before deleting it.
        [Parameter()]
        [string]$BackupPath = '',

        # Leave out apply's clean-tree gate.
        [Parameter()]
        [switch]$SkipCleanTreeGate
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $isApply = $Mode -ceq 'Apply'
        $workingMode = $null
        $reapplyInterval = $null
        $applyGroup = $null
        $gate = $null
        $server = $null
        $drift = [object[]]@()
        $empty = [object[]]@()
        $binding = [object[]]@()
        $write = [System.Collections.Generic.List[object]]::new()
        $remaining = [object[]]@()
        $rename = [object[]]@()
        $linkPlan = [object[]]@()
        $refusal = $null
        $note = [string[]]@()
        $reference = [object[]]@()
        $allowed = $AllowUnboundGpo.IsPresent

        $applyOnly = @(if (-not $isApply) {
                'AllowDelete', 'BackupPath' | Where-Object -FilterScript {
                    $PSBoundParameters.ContainsKey($_)
                }
            })

        if ($applyOnly.Count -gt 0) {
            throw [System.ArgumentException]::new("-$($applyOnly[0]) is for -Mode Apply only")
        }

        # Decision 411 item 7: an apply holds the policy folder's apply lock from the settings read to
        # the re-compare, so a second apply on the folder is refused rather than writing beside it.
        $lock = $null
        try {
            # The one catch that does not rethrow (ADR-0006 rules 3b and 5): a refusal becomes the
            # result. Every other exception passes through untouched.
            try {
                # Decision 408: the settings file is read before the domain is asked anything.
                # -SkipCleanTreeGate's staging folder holds none, and passes no gate.
                if ($SkipCleanTreeGate.IsPresent -and $isApply) {
                    $gate = 'Off'
                } elseif (-not $SkipCleanTreeGate.IsPresent) {
                    $settingsPath = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
                    $settings = Get-SettingsFile -Path $settingsPath

                    # Decision 505 item 1: a mirror is changed in the GPMC; nothing plans or applies it.
                    if ($settings.Role -ceq 'mirror') {
                        $text = "'$full' is a mirror (role: mirror): GPMC changes the domain, and nothing plans" +
                        ' or applies it'
                        throw [GpoHammerException]::new($text, 'Precondition', $script:GpoHammerAdr)
                    }

                    $workingMode = $settings.WorkingMode
                    $reapplyInterval = $settings.ReapplyInterval
                    # ADR-0010 rule 9: the apply group is implicit on every GPO plan compares and apply writes.
                    $applyGroup = $settings.ApplyGroup
                    $gate = & $script:GpoHammerGateKind -Path $full -WorkingMode $workingMode -IsApply $isApply
                }

                # A staging folder (-SkipCleanTreeGate) is the run's own, so it takes no lock.
                if ($isApply -and -not $SkipCleanTreeGate.IsPresent) {
                    $lock = & $script:ApplyLockOpen -PolicyPath $full
                }

                # The domain setting (decision 521): the settings file names the domain, and a -Domain that
                # differs is refused. The staging folder (-SkipCleanTreeGate) holds none: the run's is used.
                $dcFile = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
                $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
                $domainName = & $script:SettingsFileDomain -Path $dcFile -Domain $givenDomain

                if ([string]::IsNullOrEmpty($domainName)) {
                    $domainName = $Domain
                }

                if ([string]::IsNullOrEmpty($domainName)) {
                    $text = 'No domain is named and the signed-in user has none; pass -Domain with the domain''s' +
                    ' DNS name'
                    throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0005-sysvol-write-model.md')
                }

                $dcName = & $script:SettingsFileController -Path $dcFile -Override $OverridePdcEmulator
                $server = (Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName).Name
                $null = Test-Prerequisite -Server $server
                $read = & $script:GpoHammerRead -Path $full -Server $server -Gate $gate -ApplyGroup $applyGroup
                $binding = $read.Binding
                $reference = [object[]]@($read.Reference)
                # Decision 102: an empty content file is cleaned by apply but is not drift.
                $isEmpty = $script:GpoHammerIsEmptyFile
                $drift = [object[]]@($read.Found | Where-Object -FilterScript { -not (& $isEmpty -Item $_) })
                $empty = [object[]]@($read.Found | Where-Object -FilterScript { & $isEmpty -Item $_ })
                $note = [string[]]@(
                    & $script:GpoHammerStoreNote -Path $full -Read $read
                    & $script:ScopesFileImportStale -Change $read.ScopeChange
                )

                & $script:GpoHammerDefaultGpoCheck -Read $read -Drift $drift
                & $script:GpoHammerTeamLabel -Path $full -DeclarationSet $read.DeclarationSet -Item $drift

                if ($isApply) {
                    & $script:GpoHammerApplyCheck -Drift $drift -AllowUnboundGpo $allowed
                    & $script:GpoHammerReferenceCheck -Read $read -Drift $drift
                    $deleteArgs = @{ Read = $read; Drift = $drift; Server = $server; BackupPath = $BackupPath }
                    & $script:GpoHammerDeleteCheck @deleteArgs -AllowDelete $AllowDelete.IsPresent
                    $rename = [object[]]@(& $script:GpoHammerRename -Read $read -Drift $drift)
                    $linkPlan = [object[]]@(& $script:GpoHammerLinkPlan -Read $read -Drift $drift -StandIn $true)
                }
            } catch [GpoHammerException] {
                # A refusal at the drift compare, or apply's check, comes after the bindings and the drift
                # were resolved; a refused run carries neither (decision 86). A refused settings file
                # leaves no working mode and no gate (decision 408 item 10).
                $refusal = New-RefusalRecord -Exception $_.Exception
                $workingMode = $null
                $reapplyInterval = $null
                $gate = $null
                $binding = [object[]]@()
                $drift = [object[]]@()
                $empty = [object[]]@()
                $reference = [object[]]@()
            }

            if ($isApply -and $null -eq $refusal) {
                try {
                    & $script:GpoHammerFilterWrite -Read $read -Drift $drift -Server $server -Write $write
                    $createArgs = @{ Read = $read; Drift = $drift; Server = $server }
                    $created = & $script:GpoHammerCreateWrite @createArgs -Write $write

                    if ($created) {
                        $linkArgs = @{ Read = $read; Drift = $drift }
                        $linkPlan = [object[]]@(& $script:GpoHammerLinkPlan @linkArgs -StandIn $false)
                    }

                    $bindingArgs = @{ Path = $full; Binding = $binding; DeclarationSet = $read.DeclarationSet }
                    & $script:GpoHammerBindingWrite @bindingArgs -Write $write
                    & $script:GpoHammerContentWrite -Read $read -Drift $drift -Server $server -Write $write
                    & $script:GpoHammerEmptyFileWrite -Read $read -EmptyContentFile $empty -Write $write
                    & $script:GpoHammerPermissionWrite -Read $read -Drift $drift -Server $server -Write $write
                    $attributeArgs = @{ Read = $read; Rename = $rename; Drift = $drift; Server = $server }
                    & $script:GpoHammerAttributeWrite @attributeArgs -Write $write
                    & $script:GpoHammerLinkWrite -Plan $linkPlan -Server $server -Write $write
                    $deleteArgs = @{ Read = $read; Drift = $drift; Server = $server; BackupPath = $BackupPath }
                    $deleteArgs += @{ WorkingMode = $workingMode; PolicyPath = $full }
                    $dropped = [object[]]@(
                        & $script:GpoHammerDeleteWrite @deleteArgs -Write $write
                        & $script:GpoHammerUnbind -Read $read -Drift $drift
                    )
                    & $script:GpoHammerBindingDrop -Path $full -Binding $binding -Dropped $dropped -Write $write
                } catch [GpoHammerException] {
                    $refusal = New-RefusalRecord -Exception $_.Exception
                }

                # The re-compare runs after a refusal too, so Remaining shows what was not written.
                try {
                    $again = & $script:GpoHammerRead -Path $full -Server $server -Gate '' -ApplyGroup $applyGroup
                    $remaining = [object[]]@($again.Found | Where-Object -FilterScript {
                            -not (& $script:GpoHammerIsEmptyFile -Item $_)
                        })
                } catch [GpoHammerException] {
                    if ($null -eq $refusal) {
                        $refusal = New-RefusalRecord -Exception $_.Exception
                    }
                }
            }
        } finally {
            # The apply lock is released however the run ends (decision 411 item 7).
            if ($null -ne $lock) {
                $lock.Dispose()
            }
        }

        # Under -AllowUnboundGpo a GPO no definition binds is listed but not counted (decisions 104, 370).
        $isCounted = { -not ($allowed -and $_.Action -ceq 'Import') }
        $counted = @($remaining | Where-Object -FilterScript $isCounted)
        $outcome = if (-not $isApply) {
            $planned = @($drift | Where-Object -FilterScript $isCounted)
            if ($null -ne $refusal) { 'Refused' } elseif ($planned.Count -gt 0) { 'Drift' } else { 'NoDrift' }
        } elseif ($null -ne $refusal -and $write.Count -eq 0) {
            # Nothing was written, so the domain is as it was: a refusal (ADR-0006 rule 7, exit 4).
            'Refused'
        } elseif ($null -ne $refusal -or $counted.Count -gt 0) {
            'PartialApply'
        } else {
            'Applied'
        }

        [pscustomobject]@{
            PSTypeName       = 'GpoHammer.RunResult'
            Mode             = $Mode
            Outcome          = $outcome
            ExitCode         = $script:GpoHammerExitCode[$outcome]
            Path             = $full
            WorkingMode      = $workingMode
            ReapplyInterval  = $reapplyInterval
            CleanTreeGate    = $gate
            Server           = $server
            Drift            = $drift
            EmptyContentFile = $empty
            Binding          = $binding
            Write            = [object[]]$write.ToArray()
            Remaining        = $remaining
            Note             = $note
            Reference        = $reference
            Refusal          = $refusal
        }
    }
}
