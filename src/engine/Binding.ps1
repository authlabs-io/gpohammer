# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Resolving each definition to its object in the domain - ADR-0004 rules 3, 4, 8 and 11, project
# decisions 76 and 117. Pure: the declaration set and the domain snapshot are read already.

$script:BindingAdr = 'docs/adr/0004-gpo-identity.md'

# Each kind: the set's and the bindings file's property, the snapshot's list, the field that names
# an object there, and what one is called.
$script:BindingKind = [ordered]@{
    'gpo'        = [pscustomobject]@{
        Property = 'Gpo'
        Domain   = 'GroupPolicyContainer'
        Field    = 'DisplayName'
        Noun     = 'GPO'
    }
    'wmi-filter' = [pscustomobject]@{
        Property = 'WmiFilter'
        Domain   = 'WmiFilter'
        Field    = 'Name'
        Noun     = 'WMI filter'
    }
}

# A GUID as SYSVOL and the bindings file spell it.
$script:BindingBraced = {
    [CmdletBinding()]
    param ([guid]$Id)

    '{' + $Id.ToString().ToUpperInvariant() + '}'
}

# ADR-0004 rule 7 (project decision 111 item 2): refuses, before any binding, the GPOs in the domain
# whose names make one definition name, bound or not; WMI filter names are not checked. Each clash
# by definition name, ordinally; within one, the GPO first by GUID paired with each of the others.
$script:BindingClash = {
    [CmdletBinding()]
    param ([object[]]$Container)

    $byId = @($Container | ForEach-Object -Process {
            [pscustomobject]@{ Name = $_.DisplayName; Id = [guid]$_.Id; Key = & $script:BindingBraced -Id $_.Id }
        })
    $sorted = [System.Collections.Generic.List[object]]::new([object[]]$byId)
    $sorted.Sort([System.Comparison[object]] { param ($a, $b) [string]::CompareOrdinal($a.Key, $b.Key) })
    $found = [object[]]@(& $script:DefinitionNameClash -Item $sorted)
    $groups = [System.Collections.Generic.List[object]]::new($found)

    if ($groups.Count -gt 0) {
        $groups.Sort([System.Comparison[object]] { param ($a, $b) [string]::CompareOrdinal($a.Name, $b.Name) })
        $lines = [System.Collections.Generic.List[string]]::new()

        foreach ($group in $groups) {
            $first = $group.Item[0]

            foreach ($other in @($group.Item | Select-Object -Skip 1)) {
                $both = "$($first.Key) '$($first.Name)' and $($other.Key) '$($other.Name)'"
                $lines.Add("GPOs $both both make the definition name '$($group.Name)'; rename one in GPMC")
            }
        }

        $text = 'GPOs in the domain have names that make one definition name ({0} errors). Nothing was compared' +
        ' or written:'
        $text = $text -f $lines.Count

        foreach ($line in $lines) {
            $text += "`n  " + $line
        }

        throw [GpoHammerException]::new($text, 'Binding', $script:BindingAdr)
    }
}


function Get-Binding {
    <#
        .SYNOPSIS
            Resolves each GPO and WMI filter definition to its object in the domain.

        .DESCRIPTION
            Emits one GpoHammer.Binding per definition, GPO definitions by name ordinally, then WMI
            filter definitions: Kind (gpo or wmi-filter), Definition (its definition name), Id
            (the object's GUID, or null) and Source:
              - File: the bindings file binds it, whatever the object is now called (ADR-0004
                rule 1);
              - Name: unbound, and exactly one object has its name: field, ignoring case as AD
                matches names; plan reports the binding apply would write (rule 5);
              - New: unbound, and no object has its name; apply would create one (decision 76);
              - Orphan: the bindings file binds a definition name no definition has, its file
                deleted (rule 8, project decision 117); Id is the bound GUID, held or not;
              - ReferenceOrphan: an orphan the bindings file's reference section binds, which plan
                unbinds and never deletes (project decision 572 item 3).
            and Name, the definition's name: field, which a Name binding matched (decision 91), or
            for an orphan the object's name, null when the domain holds no such object. Each kind's
            orphans follow its definitions, by definition name ordinally.

            Bindings from the file are claimed first, orphans' included, so when a definition
            matched by name resolves to an object the file binds to another definition, the one
            matched by name is refused; for an orphan's object, the refusal says a forgotten
            binding rename looks like this (decision 117 build choice 5).

            Refused first, Category Binding, when two GPOs in the domain, bound or not, have names
            that make one definition name (ADR-0004 rule 7, project decision 111 item 2): every
            clash listed, by definition name, each naming both GPOs with their GUIDs; the fix is a
            rename in GPMC. WMI filter names are not checked.

            Refused with one GpoHammerException, Category Binding, listing every error in output
            order:
              - a binding to an object the domain does not hold (rule 3: never a replacement);
              - a name that more than one object has, listing their GUIDs (rule 4);
              - two definitions of one kind resolving to one object;
              - a definition matched by name to an orphan's object.

        .PARAMETER DeclarationSet
            The declarations and bindings, from Get-DeclarationSet.

        .PARAMETER DomainSnapshot
            The domain's GPOs and WMI filters, from Get-DomainSnapshot.

        .EXAMPLE
            $bindings = @(Get-Binding -DeclarationSet $set -DomainSnapshot $snapshot)

            Returns each definition's binding, or refuses with every one that cannot be bound.

        .LINK
            docs/adr/0004-gpo-identity.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.Binding')]
    param (
        # The declarations and bindings.
        [Parameter(Mandatory)]
        [object]$DeclarationSet,

        # The domain's GPOs and WMI filters.
        [Parameter(Mandatory)]
        [object]$DomainSnapshot
    )

    process {
        & $script:BindingClash -Container @($DomainSnapshot.GroupPolicyContainer)

        $errors = [System.Collections.Generic.List[string]]::new()
        $emitted = [System.Collections.Generic.List[object]]::new()

        foreach ($kind in $script:BindingKind.Keys) {
            $about = $script:BindingKind[$kind]
            $declared = $DeclarationSet.($about.Property)
            $fileBound = $DeclarationSet.Bindings.($about.Property)
            $objects = @($DomainSnapshot.($about.Domain))
            $held = [System.Collections.Generic.HashSet[guid]]::new()

            foreach ($object in $objects) {
                $null = $held.Add([guid]$object.Id)
            }

            $names = [string[]]@($declared.Keys)
            [array]::Sort($names, [System.StringComparer]::Ordinal)
            $orphans = [string[]]@($fileBound.Keys | Where-Object -FilterScript { -not $declared.ContainsKey($_) })
            [array]::Sort($orphans, [System.StringComparer]::Ordinal)
            $orphaned = [System.Collections.Generic.HashSet[string]]::new([string[]]$orphans)

            # Each definition's resolution, then each object's claimant: the file's bindings first.
            $resolved = @{}
            $claimedBy = [System.Collections.Generic.Dictionary[guid, string]]::new()
            $ordinal = [System.StringComparer]::Ordinal
            $problem = [System.Collections.Generic.Dictionary[string, string]]::new($ordinal)

            foreach ($name in $names) {
                if ($fileBound.ContainsKey($name)) {
                    $id = [guid]$fileBound[$name]
                    $resolved[$name] = [pscustomobject]@{ Id = $id; Source = 'File' }

                    if (-not $held.Contains($id)) {
                        $problem[$name] = "bound to $(& $script:BindingBraced -Id $id), which no " +
                        "$($about.Noun) in the domain has; refusing to create a replacement"
                    } else {
                        $claimedBy[$id] = $name
                    }
                }
            }

            foreach ($name in $orphans) {
                $id = [guid]$fileBound[$name]

                if ($held.Contains($id)) {
                    $claimedBy[$id] = $name
                }
            }

            foreach ($name in $names) {
                if ($fileBound.ContainsKey($name)) {
                    continue
                }

                $wanted = [string]$declared[$name].Content['name']
                $ignoringCase = [System.StringComparison]::OrdinalIgnoreCase
                $matching = @($objects | Where-Object -FilterScript {
                        [string]::Equals([string]$_.($about.Field), $wanted, $ignoringCase)
                    })

                if ($matching.Count -eq 0) {
                    $resolved[$name] = [pscustomobject]@{ Id = $null; Source = 'New' }
                } elseif ($matching.Count -gt 1) {
                    $ids = @($matching | ForEach-Object -Process { & $script:BindingBraced -Id $_.Id })
                    [array]::Sort($ids, [System.StringComparer]::Ordinal)
                    $problem[$name] = "the name '$wanted' matches $($matching.Count) $($about.Noun)s " +
                    "($($ids -join ', ')); bind the right one in policy/bindings.yaml"
                } else {
                    $id = [guid]$matching[0].Id
                    $resolved[$name] = [pscustomobject]@{ Id = $id; Source = 'Name' }
                    $other = $null

                    if ($claimedBy.TryGetValue($id, [ref]$other) -and $orphaned.Contains($other)) {
                        $problem[$name] = "the name '$wanted' matches $(& $script:BindingBraced -Id $id), " +
                        "which policy/bindings.yaml binds to $kind '$other', whose definition was deleted; if " +
                        'you renamed the file, rename its binding in policy/bindings.yaml too'
                    } elseif ($claimedBy.ContainsKey($id)) {
                        $problem[$name] = "the name '$wanted' matches $(& $script:BindingBraced -Id $id), " +
                        "which is already bound to $kind '$other'; two definitions cannot be one $($about.Noun)"
                    } else {
                        $claimedBy[$id] = $name
                    }
                }
            }

            foreach ($name in $names) {
                if ($problem.ContainsKey($name)) {
                    $errors.Add("$kind '$name': $($problem[$name])")
                } else {
                    $emitted.Add([pscustomobject]@{
                            PSTypeName = 'GpoHammer.Binding'
                            Kind       = $kind
                            Definition = $name
                            Id         = $resolved[$name].Id
                            Source     = $resolved[$name].Source
                            Name       = [string]$declared[$name].Content['name']
                        })
                }
            }

            # Decision 572 item 3: an orphan from the reference section is unbound, never deleted.
            $referenceBound = @()
            $referenceFound = $DeclarationSet.Bindings.PSObject.Properties['Reference']

            if ($kind -ceq 'gpo' -and $null -ne $referenceFound -and $null -ne $referenceFound.Value) {
                $referenceBound = @($referenceFound.Value.Keys)
            }

            foreach ($name in $orphans) {
                $id = [guid]$fileBound[$name]
                $object = @($objects | Where-Object -FilterScript { [guid]$_.Id -eq $id })
                $emitted.Add([pscustomobject]@{
                        PSTypeName = 'GpoHammer.Binding'
                        Kind       = $kind
                        Definition = $name
                        Id         = $id
                        Source     = if ($referenceBound -ccontains $name) { 'ReferenceOrphan' } else { 'Orphan' }
                        Name       = if ($object.Count -gt 0) { [string]$object[0].($about.Field) } else { $null }
                    })
            }
        }

        if ($errors.Count -gt 0) {
            $text = 'Definitions cannot be bound ({0} errors):' -f $errors.Count

            foreach ($line in $errors) {
                $text += "`n  " + $line
            }

            throw [GpoHammerException]::new($text, 'Binding', $script:BindingAdr)
        }

        $emitted.ToArray()
    }
}
