# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The scopes file compare - PRD-0033, project decisions 346 and 405 items 5, 7, 8 and 12.
#
# The scopes file, as written, against every scope AD holds now, matched by objectGUID: a rename or a
# move keeps it. A scope whose distinguished name changed only because an OU above it was renamed or
# moved is Followed, so the sync and plan's note name the one change made, not every scope under it.
# Pure: the caller reads both sides. Distinguished names compare canonically (ADR-0003 rule 8), by the
# scopes file reader's key (src/adapters/ScopesFile.ps1, which shares this module's script scope).

# A distinguished name without its first RDN, or '' for one RDN or text that does not split.
$script:ScopesFileCompareParent = {
    [CmdletBinding()]
    param ([string]$DistinguishedName)

    $first = [regex]::new($script:LinkOrderFileNameRdn).Match($DistinguishedName)

    if ($first.Success -and $first.Index -eq 0 -and $first.Groups['end'].Value -eq ',') {
        $DistinguishedName.Substring($first.Length)
    } else {
        ''
    }
}

# A distinguished name's first RDN, canonically: its type and unescaped value, as one key.
$script:ScopesFileCompareOwn = {
    [CmdletBinding()]
    param ([string]$DistinguishedName)

    $first = [regex]::new($script:LinkOrderFileNameRdn).Match($DistinguishedName)
    & $script:ScopesFileKey -DistinguishedName $first.Value.TrimEnd(',')
}

# One change.
$script:ScopesFileCompareChange = {
    [CmdletBinding()]
    param ([string]$Change, [guid]$Id, [object]$ObjectClass, [object]$From, [object]$To)

    [pscustomobject]@{
        PSTypeName  = 'GpoHammer.ScopesFileChange'
        Change      = $Change
        Id          = $Id
        ObjectClass = $ObjectClass
        From        = $From
        To          = $To
    }
}

# Decision 413: a link order whose scope AD no longer holds by that name, but the scopes file records,
# is followed to where AD holds the scope's GUID now, in memory for this run; a scope recorded and
# since deleted is refused. A name AD still holds is left (a recreated OU keeps its link order), and
# so is one the file does not record, for the snapshot read to refuse. The caller's stale note says
# what was followed. Nothing is written.
$script:ScopesFileFollow = {
    [CmdletBinding()]
    param ([object]$DeclarationSet, [object[]]$Every, [object[]]$Change)

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $heldKey = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    $changeByKey = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)

    foreach ($one in $Every) {
        $key = & $script:ScopesFileKey -DistinguishedName ([string]$one.DistinguishedName)

        if ($null -ne $key) {
            $null = $heldKey.Add($key)
        }
    }

    # A created scope has no From, so no key.
    foreach ($one in $Change) {
        $key = & $script:ScopesFileKey -DistinguishedName ([string]$one.From)

        if ($null -ne $key) {
            $changeByKey[$key] = $one
        }
    }

    foreach ($name in @($DeclarationSet.LinkOrder.Keys)) {
        $content = $DeclarationSet.LinkOrder[$name].Content
        $named = [string]$content['scope']
        $key = & $script:ScopesFileKey -DistinguishedName $named
        $found = $null

        if ($null -ne $key -and -not $heldKey.Contains($key) -and $changeByKey.TryGetValue($key, [ref]$found)) {
            if ($found.Change -ceq 'Deleted') {
                $text = "Link order '$name' names the scope '$named', which was deleted: " +
                "policy/$($script:ScopesFileLeaf) records it and the domain no longer holds it; " +
                'run Import-ScopesFile, or remove the link order'
                throw [GpoHammerException]::new($text, 'Precondition', $script:ScopesFileAdr)
            }

            $content['scope'] = [string]$found.To
        }
    }
}


function Compare-ScopesFile {
    <#
        .SYNOPSIS
            Compares the scopes file with every scope AD holds now, by GUID.

        .DESCRIPTION
            Emits one GpoHammer.ScopesFileChange (Change, Id, ObjectClass, From, To) per scope that
            is not recorded as AD holds it, first each scope read, in the order given, then each
            recorded scope AD no longer holds, in the file's order:
              - Created: a scope whose GUID is not recorded (From null);
              - Renamed: a recorded GUID whose distinguished name now differs in its own RDN, under
                the same parent (same parent GUID);
              - Moved: one under another parent, or one whose parent is not found on both sides;
              - Followed: one whose own RDN and parent are unchanged, its name changed only by a
                rename or move above it;
              - Deleted: a recorded GUID AD no longer holds (To and ObjectClass null).
            Distinguished names compare canonically, RDN by RDN ignoring case (ADR-0003 rule 8), so
            a change of case or spacing alone is no change. Parents are matched by GUID: the
            recorded one through the file, the new one through the scopes read.

        .PARAMETER ScopesFile
            The scopes file, from Get-ScopesFile.

        .PARAMETER Scope
            Every scope AD holds, from Get-Scope -Every.

        .EXAMPLE
            $changes = @(Compare-ScopesFile -ScopesFile $recorded -Scope @(Get-Scope -Server $pdc -Every))

            Returns each scope created, renamed, moved or deleted since the file was written.

        .LINK
            docs/prd/0033-scopes-file.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.ScopesFileChange')]
    param (
        # The scopes file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.ScopesFile')]
        [object]$ScopesFile,

        # Every scope AD holds.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Scope
    )

    process {
        $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
        $recordedById = [System.Collections.Generic.Dictionary[guid, object]]::new()
        $recordedIdByKey = [System.Collections.Generic.Dictionary[string, guid]]::new($ignoreCase)
        $heldIdByKey = [System.Collections.Generic.Dictionary[string, guid]]::new($ignoreCase)
        $held = [System.Collections.Generic.HashSet[guid]]::new()

        foreach ($one in $ScopesFile.Scope) {
            $recordedById[$one.Id] = $one
            $key = & $script:ScopesFileKey -DistinguishedName $one.DistinguishedName
            $recordedIdByKey[$key] = $one.Id
        }

        foreach ($one in $Scope) {
            $key = & $script:ScopesFileKey -DistinguishedName ([string]$one.DistinguishedName)
            $heldIdByKey[$key] = [guid]$one.Id
        }

        foreach ($one in $Scope) {
            $id = [guid]$one.Id
            $to = [string]$one.DistinguishedName
            $null = $held.Add($id)
            $changeArgs = @{ Id = $id; ObjectClass = [string]$one.ObjectClass; To = $to }

            if (-not $recordedById.ContainsKey($id)) {
                & $script:ScopesFileCompareChange -Change 'Created' -From $null @changeArgs
                continue
            }

            $from = $recordedById[$id].DistinguishedName
            $fromKey = & $script:ScopesFileKey -DistinguishedName $from
            $toKey = & $script:ScopesFileKey -DistinguishedName $to

            if ($ignoreCase.Equals($fromKey, $toKey)) {
                continue
            }

            $oldParentName = & $script:ScopesFileCompareParent -DistinguishedName $from
            $newParentName = & $script:ScopesFileCompareParent -DistinguishedName $to
            $oldParentKey = & $script:ScopesFileKey -DistinguishedName $oldParentName
            $newParentKey = & $script:ScopesFileKey -DistinguishedName $newParentName
            $oldParent = [guid]::Empty
            $newParent = [guid]::Empty
            $isSite = [string]$one.ObjectClass -ceq 'site'
            $sameParent = $isSite -and $ignoreCase.Equals($oldParentKey, $newParentKey)

            if (-not $sameParent -and $null -ne $oldParentKey -and $null -ne $newParentKey) {
                $foundOld = $recordedIdByKey.TryGetValue($oldParentKey, [ref]$oldParent)
                $foundNew = $heldIdByKey.TryGetValue($newParentKey, [ref]$newParent)
                $sameParent = $foundOld -and $foundNew -and $oldParent -eq $newParent
            }

            $change = 'Moved'

            if ($sameParent) {
                $ownFrom = & $script:ScopesFileCompareOwn -DistinguishedName $from
                $ownTo = & $script:ScopesFileCompareOwn -DistinguishedName $to
                $change = if ($ignoreCase.Equals($ownFrom, $ownTo)) { 'Followed' } else { 'Renamed' }
            }

            & $script:ScopesFileCompareChange -Change $change -From $from @changeArgs
        }

        foreach ($one in $ScopesFile.Scope) {
            if (-not $held.Contains($one.Id)) {
                $goneArgs = @{ Id = $one.Id; ObjectClass = $null; From = $one.DistinguishedName; To = $null }
                & $script:ScopesFileCompareChange -Change 'Deleted' @goneArgs
            }
        }
    }
}
