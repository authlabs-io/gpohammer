# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Validation, offline validate (PRD-0029; project decisions 261, 262, 374-394): every check of a
# policy/ folder that needs no domain, every error collected. The reader's checks run in their
# collecting form (Get-DeclarationSet's stages); then the value layer, ConvertFrom-GpoDefinition and
# ConvertFrom-WmiFilterDefinition, runs on each definition the reader passed, first whole and, when
# that fails, once per item on a copy holding that item alone (decisions 376, 389, 394). The one
# catch is here: a value error becomes an error of the result. What only plan can check is listed.

$script:ValidationAdr = 'docs/adr/0006-output-and-errors.md'

# ADR-0006 rule 7: each outcome's exit code (decision 374).
$script:ValidationExitCode = @{
    Valid   = 0
    Invalid = 4
    Refused = 4
}

# Where a definition's items sit (decision 389), as paths whose * is any key: each entry of a list,
# and each key of a keyed object, is one item; a preference item carries its own targets (decision
# 486). Everything else, single objects, is kept in every copy, a side's refused preferenceTargets
# block among them, so it is reported once.
$script:ValidationSlot = [string[]]@(
    '*/policies', '*/registry', '*/certificates', '*/deployedPrinters', '*/preferences/*',
    'computer/firewall/inboundRules', 'computer/firewall/outboundRules',
    'computer/firewall/connectionSecurityRules', 'computer/firewall/mainModeRules', 'computer/firewall/profiles',
    'computer/applocker/*/rules',
    '*/scripts/*/scripts', '*/scripts/*/powerShellScripts', 'computer/wirelessPolicy/profiles',
    'computer/advancedAuditPolicy/globalObjectAccess/*', 'computer/advancedAuditPolicy/auditPolicies',
    'computer/securityTemplate/*', 'user/folderRedirection', 'permissions/*'
)

# Every item list and keyed object a definition holds, in $script:ValidationSlot's order: Segment,
# its path; Node, the list or object; IsList.
$script:ValidationSlotFind = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    foreach ($pattern in $script:ValidationSlot) {
        $reached = @([pscustomobject]@{ Node = $Content; Segment = [string[]]@() })

        foreach ($part in $pattern.Split('/')) {
            $reached = @(foreach ($one in $reached) {
                    if ($one.Node -is [System.Collections.IDictionary]) {
                        $keys = @(if ($part -ceq '*') { $one.Node.Keys } else { $part })

                        foreach ($key in $keys) {
                            if ($key -cne 'preferenceTargets' -and $one.Node.Contains($key)) {
                                [pscustomobject]@{
                                    Node    = $one.Node[$key]
                                    Segment = [string[]](@($one.Segment) + @([string]$key))
                                }
                            }
                        }
                    }
                })
        }

        foreach ($one in $reached) {
            if ($one.Node -is [System.Collections.IList] -or $one.Node -is [System.Collections.IDictionary]) {
                [pscustomobject]@{
                    Segment = $one.Segment
                    Node    = $one.Node
                    IsList  = $one.Node -is [System.Collections.IList]
                }
            }
        }
    }
}

# The item lists a copy keeps as [] when it holds none of their entries: their object requires
# them. Every other one is left out, with any object it leaves empty, as an admin would: the
# firewall and AppLocker refuse an area declared empty (decisions 244, 297).
$script:ValidationSlotRequired = [string[]]@(
    'permissions/*', '*/scripts/*/scripts', '*/scripts/*/powerShellScripts', 'computer/applocker/*/rules',
    'computer/wirelessPolicy/profiles'
)

# Whether a slot's path matches a pattern of $script:ValidationSlot's form.
$script:ValidationSlotMatch = {
    [CmdletBinding()]
    param ([string[]]$Segment, [string]$Pattern)

    $parts = $Pattern.Split('/')
    $isMatch = $parts.Count -eq $Segment.Count

    for ($at = 0; $isMatch -and $at -lt $parts.Count; $at++) {
        $isMatch = $parts[$at] -ceq '*' -or $parts[$at] -ceq $Segment[$at]
    }

    $isMatch
}

# Node with Value at Segment from At on, each map on the way copied: the original is untouched.
# Remove leaves the key out instead, and any map that leaves empty.
$script:ValidationCopyAt = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Node, [string[]]$Segment, [int]$At, [object]$Value, [bool]$Remove)

    $clone = [ordered]@{}

    foreach ($key in $Node.Keys) {
        $clone[$key] = $Node[$key]
    }

    $segmentKey = $Segment[$At]

    if ($At -eq $Segment.Count - 1 -and $Remove) {
        $clone.Remove($segmentKey)
    } elseif ($At -eq $Segment.Count - 1) {
        $clone[$segmentKey] = $Value
    } elseif ($Node[$segmentKey] -is [System.Collections.IDictionary]) {
        # Not a map only where an earlier removal already left it out.
        $childArgs = @{
            Node    = $Node[$segmentKey]
            Segment = $Segment
            At      = $At + 1
            Value   = $Value
            Remove  = $Remove
        }
        $child = & $script:ValidationCopyAt @childArgs

        if ($Remove -and $child.Count -eq 0) {
            $clone.Remove($segmentKey)
        } else {
            $clone[$segmentKey] = $child
        }
    }

    $clone
}

# A copy of Content with each slot of Slot emptied, except slot Keep, which holds its entry Entry
# alone (a list index or a key). With Trim, a copy holding no AppLocker rule leaves AppLocker out.
$script:ValidationCopy = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [object[]]$Slot, [int]$Keep = -1, [object]$Entry = $null,
        [bool]$Trim = $true)

    $copy = $Content

    for ($at = 0; $at -lt $Slot.Count; $at++) {
        $held = $Slot[$at]

        # Assigned in each branch: an empty list emitted from an if would arrive as null.
        if ($held.IsList) {
            $value = [System.Collections.Generic.List[object]]::new()
        } else {
            $value = [ordered]@{}
        }

        if ($at -eq $Keep) {
            $entryValue = $held.Node[$Entry]

            if ($held.IsList) {
                $value.Add($entryValue)
            } else {
                $value[$Entry] = $entryValue
            }
        }

        $isRequired = $false

        foreach ($pattern in $script:ValidationSlotRequired) {
            $isRequired = $isRequired -or (& $script:ValidationSlotMatch -Segment $held.Segment -Pattern $pattern)
        }

        $remove = $at -ne $Keep -and -not $isRequired
        $copy = & $script:ValidationCopyAt -Node $copy -Segment $held.Segment -At 0 -Value $value -Remove $remove
    }

    # A copy holding no AppLocker rule leaves AppLocker out: its enforcement modes alone may be what
    # decision 297 item 9 refuses as an editor's leftovers. The whole definition checks them.
    $computer = if ($Trim -and $copy.Contains('computer')) { $copy['computer'] } else { $null }
    $appLocker = if ($computer -is [System.Collections.IDictionary]) { $computer['applocker'] } else { $null }

    if ($appLocker -is [System.Collections.IDictionary]) {
        $ruleCount = 0

        foreach ($collection in $appLocker.Values) {
            $isRuleList = $collection -is [System.Collections.IDictionary] -and
            $collection['rules'] -is [System.Collections.IList]

            if ($isRuleList) {
                $ruleCount += $collection['rules'].Count
            }
        }

        if ($ruleCount -eq 0) {
            $applocker = @('computer', 'applocker')
            $copy = & $script:ValidationCopyAt -Node $copy -Segment $applocker -At 0 -Value $null -Remove $true
        }
    }

    $copy
}

# The value layer on one content: its refusal, or nothing when it passes.
$script:ValidationValue = {
    [CmdletBinding()]
    param ([string]$Kind, [System.Collections.IDictionary]$Content, [object]$Store, [object]$Set)

    # The one catch (ADR-0006 rule 5, decision 376): a value refusal is an error of the result.
    try {
        if ($Kind -ceq 'gpo') {
            $fromArgs = @{
                CentralStore    = $Store
                Content         = $Content
                CertificateFile = $Set.CertificateFile
                ScriptFile      = $Set.ScriptFile
            }

            if ($Set.PSObject.Properties['ScriptFolder']) {
                $fromArgs.ScriptFolder = $Set.ScriptFolder
            }

            $null = ConvertFrom-GpoDefinition @fromArgs
        } else {
            $null = ConvertFrom-WmiFilterDefinition -Content $Content
        }
    } catch [GpoHammerException] {
        $_.Exception
    }
}

# One definition's value errors (decisions 376, 389, 394), each { Exception, Message, Segment }:
# nothing when the whole passes; else the first error of each item, the copy without items' own
# error once, and the whole definition's when it is none of those. NoStore: no central store copy,
# so the policies lists are left out of every run (they are left to plan).
$script:ValidationDefinition = {
    [CmdletBinding()]
    param ([string]$Kind, [System.Collections.IDictionary]$Content, [object]$Store, [object]$Set, [bool]$NoStore)

    $slots = @(if ($Kind -ceq 'gpo') { & $script:ValidationSlotFind -Content $Content })
    $policySlots = [System.Collections.Generic.List[object]]::new()
    $itemSlots = [System.Collections.Generic.List[object]]::new()

    foreach ($slot in $slots) {
        if ($NoStore -and $slot.Segment.Count -eq 2 -and $slot.Segment[1] -ceq 'policies') {
            $policySlots.Add($slot)
        } else {
            $itemSlots.Add($slot)
        }
    }

    $whole = $Content

    if ($policySlots.Count -gt 0) {
        $whole = & $script:ValidationCopy -Content $Content -Slot $policySlots.ToArray() -Trim $false
    }

    $valueArgs = @{ Kind = $Kind; Store = $Store; Set = $Set }
    $first = & $script:ValidationValue @valueArgs -Content $whole

    if ($null -ne $first -and $itemSlots.Count -eq 0) {
        [pscustomobject]@{ Exception = $first; Message = $first.Message; Segment = [string[]]@() }
    } elseif ($null -ne $first) {
        $allSlots = [object[]]($policySlots.ToArray() + $itemSlots.ToArray())
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $baseCopy = & $script:ValidationCopy -Content $Content -Slot $allSlots
        $base = & $script:ValidationValue @valueArgs -Content $baseCopy

        if ($null -ne $base) {
            $null = $seen.Add($base.Message)
            [pscustomobject]@{ Exception = $base; Message = $base.Message; Segment = [string[]]@() }
        }

        for ($at = $policySlots.Count; $at -lt $allSlots.Count; $at++) {
            $held = $allSlots[$at]
            $entries = @(
                if ($held.IsList) { [System.Linq.Enumerable]::Range(0, $held.Node.Count) } else { $held.Node.Keys }
            )

            foreach ($entry in $entries) {
                $copyArgs = @{ Content = $Content; Slot = $allSlots; Keep = $at; Entry = $entry }
                $found = & $script:ValidationValue @valueArgs -Content (& $script:ValidationCopy @copyArgs)
                $message = if ($null -ne $found) { $found.Message } else { '' }

                # The copy holds the entry first: its message names it as [1], put back to its place.
                if ($held.IsList -and $entry -gt 0) {
                    $dotted = $held.Segment -join '.'
                    $message = $message.Replace($dotted + '[1]', $dotted + '[' + ($entry + 1) + ']')
                }

                if ($null -ne $found -and -not ($null -ne $base -and $found.Message -ceq $base.Message)) {
                    $null = $seen.Add($message)
                    $segment = [string[]](@($held.Segment) + @([string]$entry))
                    [pscustomobject]@{ Exception = $found; Message = $message; Segment = $segment }
                }
            }
        }

        if (-not $seen.Contains($first.Message)) {
            [pscustomobject]@{ Exception = $first; Message = $first.Message; Segment = [string[]]@() }
        }
    }
}

# A GPO blueprint's errors and report, for Invoke-Validation (decision 420): the reader's errors,
# collected, each worded as Get-GpoBlueprint words it and its File relative to the folder holding the
# blueprint's folder; with none, the blueprint's settings report rows. Text, where given, stands in
# for the file's.
$script:ValidationBlueprint = {
    [CmdletBinding()]
    param ([string]$File, [object]$Text)

    $repo = Split-Path -Path (Split-Path -Path $File -Parent) -Parent
    $read = & $script:GpoBlueprintReadAll -Path $File -Text $Text
    $found = [System.Collections.Generic.List[object]]::new()
    $rows = [object[]]@()

    foreach ($record in $read.Errors) {
        $errorArgs = @{
            RuleId   = $null
            Category = 'Schema'
            File     = & $script:ValidationFile -Repo $repo -Path $record.Path
            Line     = $record.Line
            Column   = $record.Column
            Pointer  = $record.Pointer
            Given    = $record.Given
            Allowed  = $record.Allowed
            Message  = $record.Message
            Adr      = if ($null -ne $record.Adr) { $record.Adr } else { $script:GpoBlueprintReader.Adr }
        }
        $found.Add((& $script:ValidationError @errorArgs))
    }

    if ($found.Count -eq 0) {
        $byte = if ($null -ne $Text) {
            [System.Text.Encoding]::UTF8.GetBytes([string]$Text)
        } else {
            [System.IO.File]::ReadAllBytes($File)
        }
        $rows = [object[]]@(& $script:SettingsReportBlueprint -File $File -Content $read.Entry.Content -Byte $byte)
    }

    [pscustomobject]@{ Error = $found.ToArray(); Report = $rows }
}

# A path as the result gives it: relative to Repo, with forward slashes (decision 390).
$script:ValidationFile = {
    [CmdletBinding()]
    param ([string]$Repo, [string]$Path)

    $relative = $Path

    if ([System.IO.Path]::IsPathRooted($Path)) {
        $relative = [System.IO.Path]::GetRelativePath($Repo, $Path)
    }

    $relative.Replace('\', '/')
}

# One error of the result (decision 390).
$script:ValidationError = {
    [CmdletBinding()]
    param ([object]$RuleId, [string]$Category, [string]$File, [int]$Line, [int]$Column, [object]$Pointer,
        [object]$Given, [object]$Allowed, [string]$Message, [object]$Adr)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.ValidationError'
        RuleId     = $RuleId
        Category   = $Category
        File       = $File
        Line       = if ($Line -gt 0) { $Line } else { $null }
        Column     = if ($Column -gt 0) { $Column } else { $null }
        Path       = $Pointer
        Given      = $Given
        Allowed    = if ($null -ne $Allowed) { [string[]]@($Allowed) } else { $null }
        Message    = $Message
        Adr        = $Adr
    }
}

# The principals and scopes a declaration set names, the one collector validate and Get-Requirement
# share (decision 584 item 4): Sid, every SID the definitions declare; AccountName, every account a
# scheduled task names; LinkOrderScope, each link order's scope; each ordinal-sorted and distinct; and
# TargetPlace, each preference target's OU or site as a place { Kind, Name, Label }, as declared.
$script:ValidationNamed = {
    [CmdletBinding()]
    param ([object]$Set)

    $ordinal = [System.StringComparer]::Ordinal
    $sidSet = [System.Collections.Generic.SortedSet[string]]::new($ordinal)
    $accountSet = [System.Collections.Generic.SortedSet[string]]::new($ordinal)
    $scopeSet = [System.Collections.Generic.SortedSet[string]]::new($ordinal)
    $places = [System.Collections.Generic.List[object]]::new()

    foreach ($definition in $Set.Gpo.Values) {
        $content = $definition.Content

        foreach ($sid in @(& $script:ValidationSid -Node $content)) {
            $null = $sidSet.Add($sid)
        }

        $declared = @(
            & $script:PreferenceTargetDeclaredSid -Content $content
            & $script:PreferenceLocalGroupDeclaredSid -Content $content
            & $script:AuditDeclaredSid -Content $content
            & $script:RedirectedFolderDeclaredSid -Content $content
            & $script:FirewallDeclaredSid -Content $content
            & $script:RuleCollectionDeclaredSid -Content $content
            & $script:SecurityTemplateDeclaredSid -Content $content
        )

        foreach ($principal in $declared) {
            if (-not [string]::IsNullOrEmpty($principal)) {
                $null = $sidSet.Add([string]$principal)
            }
        }

        foreach ($account in @(& $script:PreferenceScheduledTaskDeclaredAccount -Content $content)) {
            if (-not [string]::IsNullOrEmpty($account)) {
                $null = $accountSet.Add([string]$account)
            }
        }

        foreach ($place in @(& $script:PreferenceTargetDeclaredScope -Content $content)) {
            $places.Add($place)
        }
    }

    foreach ($linkOrder in $Set.LinkOrder.Values) {
        if ($linkOrder.Content['scope'] -is [string]) {
            $null = $scopeSet.Add($linkOrder.Content['scope'])
        }
    }

    [pscustomobject]@{
        Sid            = [string[]]@($sidSet)
        AccountName    = [string[]]@($accountSet)
        LinkOrderScope = [string[]]@($scopeSet)
        TargetPlace    = $places.ToArray()
    }
}

# What only plan can check (decisions 262, 390): every principal, scope and bound GUID the set
# names, and with no central store copy every ADMX policy, each { Kind, Count, Subject }.
$script:ValidationLeft = {
    [CmdletBinding()]
    param ([object]$Set, [bool]$NoStore)

    $byKind = [ordered]@{}

    foreach ($kind in 'principal', 'scope', 'boundGuid', 'admxPolicy') {
        $byKind[$kind] = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    }

    $named = & $script:ValidationNamed -Set $Set

    foreach ($principal in @($named.Sid) + @($named.AccountName)) {
        $null = $byKind['principal'].Add($principal)
    }

    foreach ($scopeName in $named.LinkOrderScope) {
        $null = $byKind['scope'].Add($scopeName)
    }

    foreach ($place in $named.TargetPlace) {
        $null = $byKind['scope'].Add($place.Name)
    }

    foreach ($definition in $Set.Gpo.Values) {
        $content = $definition.Content

        foreach ($side in 'computer', 'user') {
            $block = if ($content.Contains($side)) { $content[$side] } else { $null }
            $policies = $null

            if ($block -is [System.Collections.IDictionary]) {
                $policies = $block['policies']
            }

            if ($NoStore -and $policies -is [System.Collections.IList]) {
                foreach ($policy in $policies) {
                    if ($policy -is [System.Collections.IDictionary] -and $policy['policy'] -is [string]) {
                        $null = $byKind['admxPolicy'].Add($policy['policy'])
                    }
                }
            }
        }
    }

    foreach ($bound in @($Set.Bindings.Gpo.Values) + @($Set.Bindings.WmiFilter.Values)) {
        $null = $byKind['boundGuid'].Add($bound.ToString('B').ToUpperInvariant())
    }

    foreach ($kind in $byKind.Keys) {
        if ($byKind[$kind].Count -gt 0) {
            [pscustomobject]@{
                PSTypeName = 'GpoHammer.LeftToPlan'
                Kind       = $kind
                Count      = $byKind[$kind].Count
                Subject    = [string[]]@($byKind[$kind])
            }
        }
    }
}

# Each link order whose scope the scopes file does not record (decision 405 item 11), { Path, Scope },
# compared canonically. Nothing when there is no scopes file, or it failed its own checks.
$script:ValidationUnrecorded = {
    [CmdletBinding()]
    param ([object]$Set, [object]$ScopesRead)

    if ($null -ne $ScopesRead.Entry) {
        $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
        $recordedKey = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)

        foreach ($one in @($ScopesRead.Entry.Content['scopes'])) {
            $null = $recordedKey.Add((& $script:ScopesFileKey -DistinguishedName ([string]$one['dn'])))
        }

        foreach ($linkOrder in $Set.LinkOrder.Values) {
            $scopeName = $linkOrder.Content['scope']

            if ($scopeName -is [string]) {
                $scopeKey = & $script:ScopesFileKey -DistinguishedName $scopeName

                if ($null -eq $scopeKey -or -not $recordedKey.Contains($scopeKey)) {
                    [pscustomobject]@{ Path = $linkOrder.Path; Scope = $scopeName }
                }
            }
        }
    }
}

# The code owners file's staleness (decision 512 item 20), { Message } or nothing: in a git working mode,
# with a teams file, <repo>/.github/CODEOWNERS must be the text ConvertTo-CodeOwnersFile makes. Folder mode
# has no .github, and no teams file means no check.
$script:ValidationCodeOwners = {
    [CmdletBinding()]
    param ([string]$Repo, [object]$WorkingMode)

    $teamsPath = [System.IO.Path]::Combine($Repo, 'policy', 'teams.yaml')
    $isGit = $WorkingMode -is [string] -and $WorkingMode.Length -gt 0 -and $WorkingMode -cne 'folder'

    # A teams file with errors of its own is reported with the other files' errors; nothing to compare.
    $teamsRead = & $script:TeamsFileReadAll -Path $teamsPath -Collect $true

    if ($isGit -and $null -ne $teamsRead.Entry) {
        $teamsFile = & $script:TeamsFileObject -Path $teamsPath -Entry $teamsRead.Entry
        $ownersPath = [System.IO.Path]::Combine($Repo, '.github', 'CODEOWNERS')
        $wanted = ConvertTo-CodeOwnersFile -TeamsFile $teamsFile
        $held = $null

        if (Test-Path -LiteralPath $ownersPath -PathType Leaf) {
            $held = [System.IO.File]::ReadAllText($ownersPath)
        }

        if ($held -cne $wanted) {
            $state = if ($null -eq $held) { 'is missing' } else { 'differs from policy/teams.yaml' }

            [pscustomobject]@{
                Message = ".github/CODEOWNERS $state; run Export-CodeOwnersFile -Path '$Repo' to write it"
            }
        }
    }
}
# Every principal's SID a content declares: a map's sid, at any depth.
$script:ValidationSid = {
    [CmdletBinding()]
    param ([object]$Node)

    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($key in @($Node.Keys)) {
            if ($key -ceq 'sid' -and $Node[$key] -is [string] -and $Node[$key] -cmatch '^S-1-') {
                $Node[$key]
            } else {
                & $script:ValidationSid -Node $Node[$key]
            }
        }
    } elseif ($Node -is [System.Collections.IList]) {
        foreach ($child in $Node) {
            & $script:ValidationSid -Node $child
        }
    }
}

# A central store standing in for none: no policy, so the policies lists are left out of the runs.
$script:ValidationNoStore = {
    [CmdletBinding()]
    param ()
    $compare = $script:CentralStoreCompare
    $claimType = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]
    [pscustomobject]@{
        PSTypeName = 'GpoHammer.CentralStore'
        Path       = $null
        Hash       = ''
        Language   = $script:CentralStoreLanguage
        File       = @()
        Policy     = [System.Collections.Generic.Dictionary[string, object]]::new($compare)
        Claim      = $claimType::new($compare)
        ListClaim  = $claimType::new($compare)
    }
}

# The central store copy validate uses (decisions 379, 387, 465): the parameter's, else the settings
# file's centralStore, else <repo>/PolicyDefinitions/ when it exists, else none.
$script:ValidationStorePlace = {
    [CmdletBinding()]
    param ([string]$Repo, [string]$Given, [string]$Named)

    $conventional = Join-Path -Path $Repo -ChildPath 'PolicyDefinitions'

    if ($Given.Length -gt 0) {
        if (-not (Test-Path -LiteralPath $Given -PathType Container)) {
            $text = "The central store copy '$Given' is not a folder; run Export-CentralStore, or pass" +
            ' the folder that holds it'
            throw [GpoHammerException]::new($text, 'Precondition', $script:ValidationAdr)
        }

        [pscustomobject]@{ PSTypeName = 'GpoHammer.ValidationStore'; Path = $Given; From = 'Parameter' }
    } elseif ($Named.Length -gt 0) {
        if (-not (Test-Path -LiteralPath $Named -PathType Container)) {
            $text = "The central store copy '$Named' is not a folder; fix centralStore in gpohammer.yaml, or" +
            ' pass -CentralStore'
            throw [GpoHammerException]::new($text, 'Precondition', $script:ValidationAdr)
        }

        [pscustomobject]@{ PSTypeName = 'GpoHammer.ValidationStore'; Path = $Named; From = 'Setting' }
    } elseif (Test-Path -LiteralPath $conventional -PathType Container) {
        [pscustomobject]@{ PSTypeName = 'GpoHammer.ValidationStore'; Path = $conventional; From = 'Convention' }
    } else {
        [pscustomobject]@{ PSTypeName = 'GpoHammer.ValidationStore'; Path = $null; From = 'None' }
    }
}


# What the value checks read from the central store (project decision 396): each ADMX policy the
# definitions name, and each raw registry setting's key, whose claims New-RegistryPolFile checks.
$script:ValidationStoreNeed = {
    [CmdletBinding()]
    param ([object[]]$Definition)

    $policyNames = [System.Collections.Generic.List[string]]::new()
    $registryKeys = [System.Collections.Generic.List[string]]::new()

    foreach ($one in $Definition) {
        foreach ($side in 'computer', 'user') {
            $block = if ($one.Content -is [System.Collections.IDictionary]) { $one.Content[$side] } else { $null }

            if ($block -isnot [System.Collections.IDictionary]) {
                continue
            }

            foreach ($entry in @($block['policies'])) {
                if ($entry -is [System.Collections.IDictionary] -and $entry['policy'] -is [string]) {
                    $policyNames.Add($entry['policy'])
                }
            }

            foreach ($entry in @($block['registry'])) {
                if ($entry -is [System.Collections.IDictionary] -and $entry['key'] -is [string]) {
                    $registryKeys.Add($entry['key'])
                }
            }
        }
    }

    [pscustomobject]@{ PolicyName = $policyNames.ToArray(); RegistryKey = $registryKeys.ToArray() }
}

function Invoke-Validation {
    <#
        .SYNOPSIS
            Checks a policy/ folder, or a draft file with it, with no domain.

        .DESCRIPTION
            Validation (PRD-0029): the reader's checks, collected; then each definition the reader
            passed goes through the value checks, whole first and, when that fails, item by item, so
            each item's first error is reported (project decisions 376, 389, 394); with a draft,
            only the draft goes through them (project decision 396). ADMX policies
            are checked against the central store copy: -CentralStore, else the settings file's
            centralStore, else PolicyDefinitions/ beside policy/, else they are left to plan. The
            scopes file (policy/scopes.yaml) is read too: its own errors, and a link order whose
            scope it does not record, are errors; with none, LeftToPlan lists Kind scopes, 'no
            scopes file' (PRD-0033). The settings file
            (policy/gpohammer.yaml) is required: a missing or bad one is an error, and WorkingMode
            is its working mode, null then (project decision 408). In a git working mode, with a
            policy/teams.yaml, a missing or stale .github/CODEOWNERS is an error naming
            Export-CodeOwnersFile; with no teams file it is not checked. With a teams file, each team
            ownership rule it breaks is an error at its position (decision 512); with none,
            LeftToPlan lists Kind teams, 'no teams file'. A refusal, such as a
            folder that does not exist, is returned on the result; the outcome is Valid (exit 0),
            Invalid or Refused (exit 4).

        .PARAMETER Path
            The policy/ folder; or a file ending .yaml, picked by its kind (project decision 424): a
            GPO blueprint, checked alone, or a definition, checked as the draft of its policy/ folder.

        .PARAMETER Draft
            A file's place under the folder, such as gpos/web.yaml, whose text is DraftText: it
            stands in for that file, new or saved (project decision 377).

        .PARAMETER DraftText
            The draft's YAML. A valid draft's settings report rows are on the result. With a file
            Path, alone: that file's unsaved text.

        .PARAMETER CentralStore
            The central store copy's folder for this run, in place of the settings file's centralStore
            and PolicyDefinitions/ beside policy/.

        .EXAMPLE
            $result = Invoke-Validation -Path './policy'

            Checks the folder; $result.Error lists each error with its file and line.
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.ValidationResult')]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        [Parameter()]
        [string]$Draft = '',

        [Parameter()]
        [AllowNull()]
        [object]$DraftText = $null,

        [Parameter()]
        [string]$CentralStore = ''
    )
    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $repo = Split-Path -Path $full -Parent
        $store = [pscustomobject]@{ PSTypeName = 'GpoHammer.ValidationStore'; Path = $null; From = 'None' }
        $errors = [System.Collections.Generic.List[object]]::new()
        $left = [object[]]@()
        $report = [object[]]@()
        $refusal = $null
        $workingMode = $null
        $reapplyInterval = $null
        $hasDraft = $Draft.Length -gt 0
        # The folder read, the draft's place in it and the draft's text: the parameters, unless Path
        # is a definition's file (project decision 424).
        $folder = $full
        $draftAt = $Draft
        $draftBody = $DraftText

        # A .yaml Path is a file, checked by its kind (project decisions 420, 424): a definition's
        # file is the draft of the policy/ folder it sits in; anything else is a GPO blueprint,
        # whose reader refuses a kind it does not know.
        $isFile = $full -match '\.yaml$'
        $fileKind = $null

        if ($isFile) {
            $parseArgs = @{ File = 0; Path = $full; Reader = $script:DeclarationReader; Text = $DraftText }
            $parse = & $script:DeclarationParse @parseArgs -Collect $true

            if ($null -ne $parse.Read -and $parse.Read.Content -is [System.Collections.IDictionary]) {
                $fileKind = $parse.Read.Content['kind']
            }
        }

        $isDefinitionFile = $fileKind -is [string] -and $fileKind -cin @($script:DeclarationSetKind.Keys)
        $isBlueprint = $isFile -and -not $isDefinitionFile

        if ($isFile -and $hasDraft) {
            $text = '-Draft is for a policy/ folder; a file''s unsaved text is -DraftText alone'
            throw [System.ArgumentException]::new($text)
        } elseif ($isBlueprint -and $CentralStore.Length -gt 0) {
            throw [System.ArgumentException]::new('-CentralStore is for GPO definitions, not a blueprint')
        } elseif (-not $isFile -and $hasDraft -ne ($null -ne $DraftText)) {
            throw [System.ArgumentException]::new('-Draft and -DraftText go together')
        }

        $isPlace = $Draft -match '^(gpos|wmi-filters|links)[\\/][^\\/]+\.yaml$'

        if ($hasDraft -and -not $isPlace) {
            $text = "-Draft '$Draft' is not a file's place under the folder, such as gpos/web.yaml"
            throw [System.ArgumentException]::new($text)
        }

        if ($isDefinitionFile) {
            $kindFolder = Split-Path -Path $full -Parent
            $folder = Split-Path -Path $kindFolder -Parent
            $repo = Split-Path -Path $folder -Parent
            $draftAt = $script:DeclarationSetKind[$fileKind].Folder + '/' + (Split-Path -Path $full -Leaf)
            $hasDraft = $true

            if ($null -eq $draftBody) {
                $draftBody = Get-Content -LiteralPath $full -Raw -Encoding 'utf8'
            }
        }

        # The one catch that does not rethrow (ADR-0006 rules 3b and 5): a refusal becomes the result.
        try {
            if ($isDefinitionFile -and
                (Split-Path -Path $kindFolder -Leaf) -cne $script:DeclarationSetKind[$fileKind].Folder) {
                $noun = $script:DeclarationSetKind[$fileKind].Noun
                $text = "'$full' is a $noun (kind: $fileKind) but not in a policy/ folder's " +
                "$($script:DeclarationSetKind[$fileKind].Folder)/; validate the folder it belongs to"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ValidationAdr)
            }

            if ($isBlueprint) {
                $blueprintRead = & $script:ValidationBlueprint -File $full -Text $DraftText
                $errors.AddRange([object[]]$blueprintRead.Error)
                $report = $blueprintRead.Report
            } else {
                $storeGiven = ''

                if ($CentralStore.Length -gt 0) {
                    $storeGiven = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CentralStore)
                }

                $readArgs = @{ Path = $folder; Collect = $true; Draft = $draftAt; DraftText = [string]$draftBody }
                $read = & $script:DeclarationSetReadAll @readArgs
                # The scopes file, read beside the set (PRD-0033, decision 405 items 11 and 13).
                $scopesPath = Join-Path -Path $folder -ChildPath $script:ScopesFileLeaf
                $scopesRead = & $script:ScopesFileReadAll -Path $scopesPath -Collect $true
                # The settings file, required (project decision 408 items 2 and 7).
                $settingsPath = Join-Path -Path $folder -ChildPath $script:SettingsFileLeaf
                $settingsRead = & $script:SettingsFileReadAll -Path $settingsPath -Collect $true

                if ($null -ne $settingsRead.Entry) {
                    $workingMode = [string]$settingsRead.Entry.Content['workingMode']
                    $reapplyInterval = [string]$settingsRead.Entry.Content['reapplyInterval']
                }

                $storeNamed = & $script:SettingsFileCentralStorePath -Entry $settingsRead.Entry -Repo $repo
                $placeArgs = @{ Repo = $repo; Given = $storeGiven; Named = $storeNamed }
                $store = & $script:ValidationStorePlace @placeArgs

                foreach ($record in @($read.Errors) + @($scopesRead.Errors) + @($settingsRead.Errors)) {
                    $errorArgs = @{
                        RuleId   = $null
                        Category = 'Schema'
                        File     = & $script:ValidationFile -Repo $repo -Path $record.Path
                        Line     = $record.Line
                        Column   = $record.Column
                        Pointer  = $record.Pointer
                        Given    = $record.Given
                        Allowed  = $record.Allowed
                        Message  = $record.Message
                        Adr      = $record.Adr
                    }
                    $errors.Add((& $script:ValidationError @errorArgs))
                }

                $definitions = @(@($read.Set.Gpo.Values) + @($read.Set.WmiFilter.Values))
                $draftFull = ''

                # Project decision 396: a draft's value checks are its own; the reader checked every file.
                if ($hasDraft) {
                    $draftPlace = $draftAt.Replace('/', [System.IO.Path]::DirectorySeparatorChar)
                    $draftFull = Join-Path -Path $folder -ChildPath $draftPlace
                    $definitions = @($definitions | Where-Object -FilterScript { $_.Path -eq $draftFull })
                }

                $noStore = $store.From -ceq 'None'
                $storeRead = & $script:ValidationNoStore

                if (-not $noStore) {
                    $need = & $script:ValidationStoreNeed -Definition $definitions
                    $storeArgs = @{
                        Path        = $store.Path
                        PolicyName  = $need.PolicyName
                        RegistryKey = $need.RegistryKey
                    }
                    $storeRead = Get-CentralStore @storeArgs
                }

                $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
                $rootOf = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)

                foreach ($entry in $read.Entry) {
                    $rootOf[$entry.Path] = $entry.Root
                }

                foreach ($definition in $definitions) {
                    $definitionArgs = @{
                        Kind    = $definition.Kind
                        Content = $definition.Content
                        Store   = $storeRead
                        Set     = $read.Set
                        NoStore = $noStore
                    }

                    foreach ($found in @(& $script:ValidationDefinition @definitionArgs)) {
                        $exception = $found.Exception
                        $root = $rootOf[$definition.Path]
                        $position = & $script:DeclarationPosition -Root $root -Segment $found.Segment
                        $pointer = $exception.Path

                        if ($null -eq $pointer -and $found.Segment.Count -gt 0) {
                            $pointer = & $script:DeclarationPointer -Segment $found.Segment
                        }

                        $errorArgs = @{
                            RuleId   = $exception.RuleId
                            Category = $exception.Category
                            File     = & $script:ValidationFile -Repo $repo -Path $definition.Path
                            Line     = if ($found.Segment.Count -gt 0) { $position.Line } else { 0 }
                            Column   = if ($found.Segment.Count -gt 0) { $position.Column } else { 0 }
                            Pointer  = $pointer
                            Given    = $exception.Given
                            Allowed  = $exception.Allowed
                            Message  = $found.Message
                            Adr      = $exception.Adr
                        }
                        $errors.Add((& $script:ValidationError @errorArgs))
                    }
                }

                foreach ($found in @(& $script:ValidationUnrecorded -Set $read.Set -ScopesRead $scopesRead)) {
                    $position = & $script:DeclarationPosition -Root $rootOf[$found.Path] -Segment @('scope')
                    $errorArgs = @{
                        RuleId   = $null
                        Category = 'Schema'
                        File     = & $script:ValidationFile -Repo $repo -Path $found.Path
                        Line     = $position.Line
                        Column   = $position.Column
                        Pointer  = '/scope'
                        Given    = $found.Scope
                        Allowed  = $null
                        Message  = "scope: '$($found.Scope)' is not recorded in " +
                        "policy/$($script:ScopesFileLeaf); " +
                        'run Import-ScopesFile, or correct the scope'
                        Adr      = $script:ScopesFileAdr
                    }
                    $errors.Add((& $script:ValidationError @errorArgs))
                }

                foreach ($stale in @(& $script:ValidationCodeOwners -Repo $repo -WorkingMode $workingMode)) {
                    $errorArgs = @{
                        RuleId   = $null
                        Category = 'Precondition'
                        File     = '.github/CODEOWNERS'
                        Line     = 0
                        Column   = 0
                        Pointer  = $null
                        Given    = $null
                        Allowed  = $null
                        Message  = $stale.Message
                        Adr      = 'docs/adr/0003-declaration-model.md'
                    }
                    $errors.Add((& $script:ValidationError @errorArgs))
                }
                $left = [object[]]@(& $script:ValidationLeft -Set $read.Set -NoStore $noStore)

                if (-not (Test-Path -LiteralPath $scopesPath -PathType Leaf)) {
                    $left += [pscustomobject]@{
                        PSTypeName = 'GpoHammer.LeftToPlan'
                        Kind       = 'scopes'
                        Count      = 1
                        Subject    = [string[]]@('no scopes file')
                    }
                }
                $teamsPath = Join-Path -Path $folder -ChildPath 'teams.yaml'

                if (-not (Test-Path -LiteralPath $teamsPath -PathType Leaf)) {
                    $left += [pscustomobject]@{
                        PSTypeName = 'GpoHammer.LeftToPlan'
                        Kind       = 'teams'
                        Count      = 1
                        Subject    = [string[]]@('no teams file')
                    }
                }
                $draftName = [System.IO.Path]::GetFileNameWithoutExtension($draftAt)
                $isDraftGpo = $hasDraft -and $draftAt -match '^gpos[\\/]' -and
                $read.Set.Gpo.ContainsKey($draftName)

                if ($errors.Count -eq 0 -and $isDraftGpo) {
                    $sourceArgs = @{
                        PolicyPath = $folder
                        File       = $draftFull
                        Byte       = [System.Text.Encoding]::UTF8.GetBytes([string]$draftBody)
                    }
                    $reportArgs = @{
                        Content    = $read.Set.Gpo[$draftName].Content
                        Definition = $draftName
                        PolicyPath = $folder
                        Source     = & $script:SettingsReportSource @sourceArgs
                    }
                    $report = [object[]]@(& $script:SettingsReportRead @reportArgs)
                }
            }
        } catch [GpoHammerException] {
            $refusal = New-RefusalRecord -Exception $_.Exception
            $errors.Clear()
            $left = [object[]]@()
            $report = [object[]]@()
        }

        $order = @(
            @{ Expression = { $_.File } }
            @{ Expression = { [int]$_.Line } }
            @{ Expression = { [int]$_.Column } }
        )
        $sorted = [object[]]@($errors | Sort-Object -Property $order -Stable)
        $outcome = 'Valid'

        if ($null -ne $refusal) {
            $outcome = 'Refused'
        } elseif ($sorted.Count -gt 0) {
            $outcome = 'Invalid'
        }

        [pscustomobject]@{
            PSTypeName      = 'GpoHammer.ValidationResult'
            Mode            = 'Validate'
            Outcome         = $outcome
            ExitCode        = $script:ValidationExitCode[$outcome]
            Path            = $full
            WorkingMode     = $workingMode
            ReapplyInterval = $reapplyInterval
            CentralStore    = [pscustomobject]@{ Path = $store.Path; From = $store.From }
            Error           = $sorted
            LeftToPlan      = $left
            Report          = $report
            Refusal         = $refusal
        }
    }
}
