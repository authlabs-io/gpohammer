# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The settings catalog - ADR-0021; decisions 324 and 325.
#
# Pure: a parsed schema and data tables in, catalog entries out; node files in, catalog nodes out.
# tooling/catalog.ps1 reads the files and writes src/catalog/ and docs/catalog/.
#
# An entry ID is an RFC 9535 JSONPath query in one canonical form (decision 325): '$' first, dot
# notation where section 2.5.1.1's grammar allows the name, ['...'] where not; [*] after a list, .*
# after a map whose keys the admin chooses. A map whose property carries x-keys, a JSON Pointer into
# a src/data/ table ('security-template-keys.json#/integer/System Access'), is one entry per key.
# A key is gathered from properties, and from the then, else and allOf branches; an if only states
# a condition, so its keys are not the declaration's. A key in several branches is one entry, its
# types merged. The schemas hold no reference cycle; a nesting cap stops one all the same.

$script:SettingsCatalogAdr = 'docs/adr/0021-settings-catalog.md'
$script:SettingsCatalogDepth = 64

$script:SettingsCatalogRefuse = {
    [CmdletBinding()]
    param ([string]$Message)

    throw [GpoHammerException]::new($Message, 'Schema', $script:SettingsCatalogAdr)
}

# A member name as an ID writes it (RFC 9535 sections 2.5.1.1 and 2.7).
$script:CatalogEntryMember = {
    [CmdletBinding()]
    param ([string]$Name)

    $plain = $Name.Length -gt 0

    for ($index = 0; $plain -and $index -lt $Name.Length; $index++) {
        $code = [int]$Name[$index]
        $letter = ($code -ge 0x41 -and $code -le 0x5A) -or ($code -ge 0x61 -and $code -le 0x7A)
        $first = $letter -or $code -eq 0x5F -or $code -ge 0x80
        $plain = $first -or ($index -gt 0 -and $code -ge 0x30 -and $code -le 0x39)
    }

    if ($plain) {
        ".$Name"
    } else {
        $text = [System.Text.StringBuilder]::new()
        $named = @{ 8 = '\b'; 9 = '\t'; 10 = '\n'; 12 = '\f'; 13 = '\r'; 39 = "\'"; 92 = '\\' }

        foreach ($character in $Name.ToCharArray()) {
            $code = [int]$character

            if ($named.ContainsKey($code)) {
                [void]$text.Append($named[$code])
            } elseif ($code -lt 0x20) {
                [void]$text.Append('\u00').Append($code.ToString('x2'))
            } else {
                [void]$text.Append($character)
            }
        }

        "['$text']"
    }
}

# A JSON Pointer reference token (RFC 6901 section 3).
$script:CatalogEntryToken = {
    [CmdletBinding()]
    param ([string]$Name)

    $Name.Replace('~', '~0').Replace('/', '~1')
}

# The node a pointer names under a root, or null; tokens are RFC 6901's.
$script:CatalogEntryAt = {
    [CmdletBinding()]
    param ([object]$Root, [string]$Pointer)

    $node = $Root

    if ($Pointer.Length -gt 0) {
        foreach ($token in $Pointer.Substring(1).Split('/')) {
            $name = $token.Replace('~1', '/').Replace('~0', '~')

            if ($node -is [System.Collections.IDictionary] -and $node.Contains($name)) {
                $node = $node[$name]
            } else {
                $node = $null
                break
            }
        }
    }

    Write-Output -InputObject $node -NoEnumerate
}

# A schema node and every branch whose keys are its own: what it references, its allOf items, its
# then and else. Each branch carries its pointer and the definition that declares it.
$script:CatalogEntryBranch = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Schema, [object]$Node, [string]$Pointer, [string]$Definition)

    $pending = [System.Collections.Generic.Queue[object]]::new()
    $pending.Enqueue(@($Node, $Pointer, $Definition, $false))

    while ($pending.Count -gt 0) {
        $item = $pending.Dequeue()
        $schemaNode = $item[0]

        if ($schemaNode -isnot [System.Collections.IDictionary]) {
            continue
        }

        # Conditional: reached through a then or an else, so its required keys are required only
        # when the condition holds.
        [pscustomobject]@{
            Node        = $schemaNode
            Pointer     = $item[1]
            Definition  = $item[2]
            Conditional = $item[3]
        }

        if ($schemaNode.Contains('$ref')) {
            $reference = [string]$schemaNode['$ref']

            if (-not $reference.StartsWith('#')) {
                & $script:SettingsCatalogRefuse -Message "'$reference' is not a reference inside the schema"
            }

            $target = & $script:CatalogEntryAt -Root $Schema -Pointer $reference.Substring(1)

            if ($null -eq $target) {
                & $script:SettingsCatalogRefuse -Message "'$reference' names nothing in the schema"
            }

            $owner = $item[2]

            if ($reference -match '^#/\$defs/([^/]+)$') {
                $owner = $Matches[1].Replace('~1', '/').Replace('~0', '~')
            }

            $pending.Enqueue(@($target, $reference, $owner, $item[3]))
        }

        if ($schemaNode.Contains('allOf')) {
            $position = 0

            foreach ($part in $schemaNode['allOf']) {
                $pending.Enqueue(@($part, "$($item[1])/allOf/$position", $item[2], $item[3]))
                $position++
            }
        }

        # An if that only tests the value's type picks a shape rather than a condition on the
        # object's keys, so what its branch requires stays required.
        $typeTest = $schemaNode['if'] -is [System.Collections.IDictionary] -and
        @($schemaNode['if'].Keys | Where-Object -FilterScript { $_ -cne 'type' }).Count -eq 0

        foreach ($word in 'then', 'else') {
            if ($schemaNode.Contains($word)) {
                $conditional = $item[3] -or -not $typeTest
                $pending.Enqueue(@($schemaNode[$word], "$($item[1])/$word", $item[2], $conditional))
            }
        }
    }
}

# A branch's own type words: choice for an enum or const, list for an array, map for an object whose
# keys the admin chooses.
$script:CatalogEntryKind = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Node)

    $isMap = ($Node.Contains('additionalProperties') -and
        $Node['additionalProperties'] -is [System.Collections.IDictionary]) -or $Node.Contains('patternProperties')

    if ($Node.Contains('enum') -or $Node.Contains('const')) {
        'choice'
    } elseif ($Node.Contains('type')) {
        foreach ($word in @($Node['type'])) {
            switch ([string]$word) {
                'array' {
                    'list'
                }
                'object' {
                    if ($isMap -and -not $Node.Contains('properties')) { 'map' } else { 'object' }
                }
                default {
                    [string]$word
                }
            }
        }
    } elseif ($Node.Contains('properties')) {
        'object'
    } elseif ($Node.Contains('items')) {
        'list'
    } elseif ($isMap) {
        'map'
    }
}

# What a '<file>#<JSON Pointer>' reference names in a data table; Word is the annotation naming it.
$script:CatalogEntryTable = {
    [CmdletBinding()]
    param ([string]$Word, [string]$Source, [System.Collections.IDictionary]$DataTable)

    $parts = $Source.Split('#', 2)

    if ($parts.Count -ne 2 -or $null -eq $DataTable -or -not $DataTable.Contains($parts[0])) {
        & $script:SettingsCatalogRefuse -Message "$Word '$Source' names no data table given"
    }

    $held = & $script:CatalogEntryAt -Root $DataTable[$parts[0]] -Pointer $parts[1]

    if ($null -eq $held) {
        & $script:SettingsCatalogRefuse -Message "$Word '$Source' names nothing in the table"
    }

    Write-Output -InputObject $held -NoEnumerate
}

# The keys an x-keys reference gives, each with its table row or null: a list of names, a list of
# objects with a name, or a map's keys.
$script:CatalogEntryTableKey = {
    [CmdletBinding()]
    param ([string]$Source, [System.Collections.IDictionary]$DataTable)

    $held = & $script:CatalogEntryTable -Word 'x-keys' -Source $Source -DataTable $DataTable
    $file = $Source.Split('#', 2)[0]

    if ($held -is [System.Collections.IDictionary]) {
        foreach ($key in $held.Keys) {
            [pscustomobject]@{ Name = [string]$key; Row = $null; File = $file }
        }
    } elseif ($held -is [System.Collections.IList]) {
        foreach ($member in $held) {
            if ($member -is [string]) {
                [pscustomobject]@{ Name = $member; Row = $null; File = $file }
            } elseif ($member -is [System.Collections.IDictionary] -and $member['name'] -is [string]) {
                [pscustomobject]@{ Name = $member['name']; Row = $member; File = $file }
            } else {
                & $script:SettingsCatalogRefuse -Message "x-keys '$Source' does not hold names"
            }
        }
    } else {
        & $script:SettingsCatalogRefuse -Message "x-keys '$Source' does not hold names"
    }
}

# The facts a schema branch states about its key, added to Fact where Fact has none yet, so the
# branch nearest the key wins (ADR-0021 rules 1 and 5).
$script:CatalogEntryFactWord = [ordered]@{
    'x-label'           = 'Label'
    'x-gpmc'            = 'Gpmc'
    'description'       = 'Description'
    'x-node'            = 'Node'
    'x-unit'            = 'Unit'
    'x-means'           = 'Means'
    'x-keywords'        = 'Keywords'
    'x-values'          = 'Values'
    'x-free-text'       = 'FreeText'
    'x-unique'          = 'Unique'
    'x-range'           = 'Range'
    'x-duplicates'      = 'Duplicates'
    'examples'          = 'Examples'
    # Decision 339: what validate leaves to plan (decision 262), said so the catalog can mark it.
    'x-checked-at-plan' = 'CheckedAtPlan'
    # Decision 567: a GPMC check box, left out when unticked, so a form shows a check box.
    'x-checkbox'        = 'Checkbox'
}
# Whether a schema node holds only annotations: x- keywords, $comment and the fact words, nothing
# that constrains a value.
$script:CatalogEntryAnnotationOnly = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Node)

    $Node.Count -gt 0 -and @($Node.Keys | Where-Object -FilterScript {
            -not ([string]$_).StartsWith('x-') -and $_ -cne '$comment' -and
            -not $script:CatalogEntryFactWord.Contains([string]$_)
        }).Count -eq 0
}

$script:CatalogEntryLimitWord = @(
    'minimum', 'maximum', 'minLength', 'maxLength', 'pattern', 'minItems', 'maxItems', 'uniqueItems'
)

$script:CatalogEntryFact = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Fact, [System.Collections.IDictionary]$Node)

    foreach ($word in $script:CatalogEntryFactWord.Keys) {
        $name = $script:CatalogEntryFactWord[$word]

        if ($Node.Contains($word) -and -not $Fact.Contains($name)) {
            $Fact[$name] = $Node[$word]
        }
    }

    foreach ($word in $script:CatalogEntryLimitWord) {
        if ($Node.Contains($word) -and -not $Fact.Limit.Contains($word)) {
            $Fact.Limit[$word] = $Node[$word]
        }
    }

    $allowed = @(
        if ($Node.Contains('enum')) {
            $Node['enum']
        } elseif ($Node.Contains('const')) {
            , $Node['const']
        }
    )

    foreach ($value in $allowed) {
        if (-not $Fact.Choice.Contains($value)) {
            $Fact.Choice.Add($value)
        }
    }
}

# A table row's columns, named as the annotations without x- (ADR-0021 rule 1), over the schema's.
$script:CatalogEntryRowWord = [ordered]@{
    'label'       = 'Label'
    'gpmc'        = 'Gpmc'
    'description' = 'Description'
    'node'        = 'Node'
    'unit'        = 'Unit'
    'means'       = 'Means'
    'keywords'    = 'Keywords'
    'range'       = 'Range'
    'values'      = 'Values'
}

# The values an x-values annotation lists: each { value, label, meaning }, or a table reference
# whose rows give value (or word, or name), label and meaning.
$script:CatalogEntryValue = {
    [CmdletBinding()]
    param ([object]$Given, [System.Collections.IDictionary]$DataTable)

    foreach ($item in @($Given)) {
        $rows = if ($item -is [string]) {
            & $script:CatalogEntryTable -Word 'x-values' -Source $item -DataTable $DataTable
        } else {
            , $item
        }

        foreach ($row in @($rows)) {
            if ($row -is [System.Collections.IDictionary]) {
                $value = $row['value']

                foreach ($column in 'word', 'name') {
                    if ($null -eq $value -and $row.Contains($column)) {
                        $value = $row[$column]
                    }
                }

                [ordered]@{ value = $value; label = $row['label']; meaning = $row['meaning']; with = $row['with'] }
            } else {
                [ordered]@{ value = $row; label = $null; meaning = $null; with = $null }
            }
        }
    }
}

# Decision 422: a value's with names the sibling fields a pick of it writes, each a key of the same
# item the sibling's own schema allows (its choice, or its pattern).
$script:CatalogEntryWith = {
    [CmdletBinding()]
    param ([string]$Id, [object[]]$Value, [System.Collections.IDictionary]$Entry)

    foreach ($one in $Value) {
        $with = $one['with']

        if ($null -eq $with) {
            continue
        }

        $parent = $Id.Substring(0, [Math]::Max(0, $Id.LastIndexOf('.')))

        if ($with -isnot [System.Collections.IDictionary] -or $with.Count -eq 0) {
            & $script:SettingsCatalogRefuse -Message (
                "x-values at '$Id' gives '$($one['value'])' a with that names no field")
        }

        foreach ($key in $with.Keys) {
            $sibling = "$parent.$key"

            if (-not $Entry.Contains($sibling) -or $sibling -ceq $Id) {
                & $script:SettingsCatalogRefuse -Message (
                    "x-values at '$Id' gives '$($one['value'])' with '$key', " +
                    'which is not another field of its item')
            }

            $siblingFact = $Entry[$sibling].Fact
            $given = $with[$key]
            $allowed = if ($siblingFact.Choice.Count -gt 0) {
                $siblingFact.Choice.Contains($given)
            } elseif ($siblingFact.Limit.Contains('pattern')) {
                $given -is [string] -and $given -cmatch $siblingFact.Limit['pattern']
            } else {
                $true
            }

            if (-not $allowed) {
                & $script:SettingsCatalogRefuse -Message (
                    "x-values at '$Id' gives '$($one['value'])' with $key '$given', " +
                    "which '$sibling' does not allow")
            }
        }
    }
}

# Walks one schema node at one ID, adding to State an entry per key below it.
$script:CatalogEntryWalk = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$State,
        [object]$Node,
        [string]$Pointer,
        [string]$Definition,
        [string]$Path,
        [int]$Depth,
        [string[]]$Only,
        [string]$Area,
        [object[]]$SiteNode,
        [object]$KeyRow
    )

    if ($Depth -gt $script:SettingsCatalogDepth) {
        & $script:SettingsCatalogRefuse -Message (
            "the schema nests deeper than $script:SettingsCatalogDepth levels at $Path")
    }

    $branchArgs = @{ Schema = $State.Schema; Node = $Node; Pointer = $Pointer; Definition = $Definition }
    $branches = @(& $script:CatalogEntryBranch @branchArgs)
    $keySource = $null

    # An x-keys on the node, or on a site that only annotates it (decision 335).
    foreach ($site in @($branches.Node) + @($SiteNode)) {
        if ($null -eq $keySource -and $site -is [System.Collections.IDictionary] -and $site.Contains('x-keys')) {
            $keySource = [string]$site['x-keys']
        }
    }

    # A table row lists the named properties its value has (members); the others are not its.
    $member = $null

    if ($null -ne $KeyRow -and $KeyRow.Row -is [System.Collections.IDictionary]) {
        $listed = $KeyRow.Row['members']
        $member = if ($listed -is [System.Collections.IDictionary]) { $listed } else { @{} }
        $named = @($branches.Node | Where-Object -FilterScript { $_.Contains('properties') } |
                ForEach-Object -Process { $_['properties'].Keys })

        foreach ($one in $member.Keys) {
            if ($one -cnotin $named) {
                & $script:SettingsCatalogRefuse -Message (
                    "row '$($KeyRow.Name)' lists member '$one', which the schema's value does not have")
            }
        }
    }

    # Each child: its ID, schema node, pointer, declaring definition, whether it is an entry, whether
    # its parent requires it, and its data table row.
    $children = [System.Collections.Generic.List[object]]::new()

    foreach ($branch in $branches) {
        $arm = $branch.Node
        $required = @(if ($arm.Contains('required') -and -not $branch.Conditional) { $arm['required'] })

        if ($arm.Contains('properties')) {
            # A key only this branch has goes before the first of its later keys an earlier branch
            # placed, so each branch's order holds in the entries' (decision 339).
            $own = [System.Collections.Generic.List[object]]::new()

            # A map with x-keys whose own property names a table key gives that key its schema from the
            # property, with the table's row, below (System Access's two names among its numbers).
            $tableOwned = @()

            if ($null -ne $keySource -and $null -eq $member -and $arm.Contains('additionalProperties') -and
                $arm['additionalProperties'] -is [System.Collections.IDictionary]) {
                $tableArgs = @{ Source = $keySource; DataTable = $State.DataTable }
                $tableOwned = @(& $script:CatalogEntryTableKey @tableArgs | ForEach-Object -Process { $_.Name })
            }

            foreach ($name in $arm['properties'].Keys) {
                if ($null -ne $Only -and $Only -cnotcontains $name) {
                    continue
                }

                if ($tableOwned -ccontains $name) {
                    continue
                }

                $row = $null

                if ($null -ne $member) {
                    if (-not $member.Contains($name)) {
                        continue
                    }

                    $row = [pscustomobject]@{ Name = $name; Row = $member[$name]; File = $KeyRow.File }
                }

                $child = $arm['properties'][$name]
                $token = & $script:CatalogEntryToken -Name $name
                $own.Add(@(
                        ($Path + (& $script:CatalogEntryMember -Name $name)), $child,
                        "$($branch.Pointer)/properties/$token", $branch.Definition, $true,
                        ($required -ccontains $name), $row))
            }

            # A key a branch forbids or allows as anything, or only annotates (labels for a shared
            # definition's key), does not place it: the definition's own order holds.
            $placing = {
                param ([object]$Child)

                $Child[1] -is [System.Collections.IDictionary] -and
                -not (& $script:CatalogEntryAnnotationOnly -Node $Child[1])
            }
            # Each child's ID where it places its key, else '', so an index is the child's.
            $placedIds = {
                param ([object]$Placement)

                @($Placement | ForEach-Object -Process { if (& $placing -Child $_) { $_[0] } else { '' } })
            }
            $placed = @(& $placedIds -Placement $children)

            for ($index = 0; $index -lt $own.Count; $index++) {
                $at = -1

                if ($placed -cnotcontains $own[$index][0]) {
                    for ($later = $index + 1; $later -lt $own.Count -and $at -lt 0; $later++) {
                        if (& $placing -Child $own[$later]) {
                            $at = [array]::IndexOf($placed, $own[$later][0])
                        }
                    }
                }

                if ($at -lt 0) {
                    $children.Add($own[$index])
                } else {
                    $children.Insert($at, $own[$index])
                    $placed = @(& $placedIds -Placement $children)
                }
            }
        }

        if ($arm.Contains('items') -and $arm['items'] -is [System.Collections.IDictionary]) {
            $itemPointer = "$($branch.Pointer)/items"
            $children.Add(@("$Path[*]", $arm['items'], $itemPointer, $branch.Definition, $false, $false, $null))
        }

        $values = [System.Collections.Generic.List[object]]::new()

        if ($arm.Contains('additionalProperties') -and
            $arm['additionalProperties'] -is [System.Collections.IDictionary]) {
            $values.Add(@($arm['additionalProperties'], "$($branch.Pointer)/additionalProperties"))
        }

        if ($arm.Contains('patternProperties')) {
            foreach ($pattern in $arm['patternProperties'].Keys) {
                $token = & $script:CatalogEntryToken -Name $pattern
                $values.Add(@($arm['patternProperties'][$pattern], "$($branch.Pointer)/patternProperties/$token"))
            }
        }

        foreach ($value in $values) {
            if ($null -ne $keySource) {
                foreach ($key in (& $script:CatalogEntryTableKey -Source $keySource -DataTable $State.DataTable)) {
                    $keySchema = $value[0]
                    $keyPointer = $value[1]

                    if ($arm.Contains('properties') -and $arm['properties'].Contains($key.Name)) {
                        $keySchema = $arm['properties'][$key.Name]
                        $keyToken = & $script:CatalogEntryToken -Name $key.Name
                        $keyPointer = "$($branch.Pointer)/properties/$keyToken"
                    }

                    $children.Add(@(
                            ($Path + (& $script:CatalogEntryMember -Name $key.Name)), $keySchema, $keyPointer,
                            $branch.Definition, $true, $false, $key))
                }
            } else {
                $children.Add(@("$Path.*", $value[0], $value[1], $branch.Definition, $true, $false, $null))
            }
        }
    }

    # A key a branch only annotates (a site describing a shared definition's key) is an overlay: its
    # facts come first, but the branch that defines the key keeps its place and pointer.
    $overlay = @{}
    $defined = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    # Required by any branch, an overlay's included, though only the defining branch is walked.
    $requiredId = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)

    foreach ($child in $children) {
        if ($child[5]) {
            $null = $requiredId.Add($child[0])
        }

        if ($child[1] -is [System.Collections.IDictionary] -and $child[4]) {
            if (& $script:CatalogEntryAnnotationOnly -Node $child[1]) {
                if (-not $overlay.ContainsKey($child[0])) {
                    $overlay[$child[0]] = [System.Collections.Generic.List[object]]::new()
                }

                $overlay[$child[0]].Add($child[1])
            } else {
                $null = $defined.Add($child[0])
            }
        }
    }

    foreach ($child in $children) {
        # A key a branch forbids (false) or allows as anything (true) adds no key of its own.
        if ($child[1] -isnot [System.Collections.IDictionary]) {
            continue
        }

        if ($child[4] -and $overlay.ContainsKey($child[0]) -and $defined.Contains($child[0]) -and
            $overlay[$child[0]].Contains($child[1])) {
            continue
        }

        $childArea = $Area
        $childAnnotation = $null

        if ($child[4]) {
            $childArgs = @{ Schema = $State.Schema; Node = $child[1]; Pointer = $child[2]; Definition = $child[3] }
            $childBranches = @(& $script:CatalogEntryBranch @childArgs)

            if ($overlay.ContainsKey($child[0]) -and $defined.Contains($child[0])) {
                $childBranches = @(
                    foreach ($annotation in $overlay[$child[0]]) {
                        [pscustomobject]@{
                            Node        = $annotation
                            Pointer     = ''
                            Definition  = ''
                            Conditional = $false
                        }
                    }
                    $childBranches
                )
                $childAnnotation = @($overlay[$child[0]])
                $overlay.Remove($child[0])
            }

            if (-not $State.Entry.Contains($child[0])) {
                $State.Entry[$child[0]] = [ordered]@{
                    Definition    = $child[3]
                    SchemaPointer = $child[2]
                    Type          = [System.Collections.Generic.List[string]]::new()
                    Required      = $false
                    Fact          = [ordered]@{
                        Limit  = [ordered]@{}
                        Choice = [System.Collections.Generic.List[object]]::new()
                    }
                }
            }

            $held = $State.Entry[$child[0]]
            $held.Required = $held.Required -or $requiredId.Contains($child[0])

            # A table row speaks first, then the schema; a key from a table is labelled by its name.
            if ($null -ne $child[6]) {
                $held['Table'] = $child[6].File

                if ($null -ne $child[6].Row) {
                    foreach ($column in $script:CatalogEntryRowWord.Keys) {
                        $name = $script:CatalogEntryRowWord[$column]

                        if ($child[6].Row.Contains($column) -and -not $held.Fact.Contains($name)) {
                            $held.Fact[$name] = $child[6].Row[$column]
                        }
                    }

                    # A row's minimum and maximum are limits the engine checks (decision 337).
                    foreach ($word in 'minimum', 'maximum') {
                        if ($child[6].Row.Contains($word) -and -not $held.Fact.Limit.Contains($word)) {
                            $held.Fact.Limit[$word] = $child[6].Row[$word]
                        }
                    }
                }

                if (-not $held.Fact.Contains('Label')) {
                    $held.Fact['Label'] = $child[6].Name
                }
            }

            foreach ($childBranch in $childBranches) {
                foreach ($word in @(& $script:CatalogEntryKind -Node $childBranch.Node)) {
                    if (-not $held.Type.Contains($word)) {
                        $held.Type.Add($word)
                    }
                }

                & $script:CatalogEntryFact -Fact $held.Fact -Node $childBranch.Node
            }

            # A row's type words stand for the schema's, where the one value schema serves keys of
            # several types (decision 335).
            if ($null -ne $child[6] -and $child[6].Row -is [System.Collections.IDictionary] -and
                $child[6].Row.Contains('type')) {
                $held.Type.Clear()
                $held.Type.AddRange([string[]]@($child[6].Row['type']))
            }

            if (-not $held.Fact.Contains('Node') -and $Area.Length -gt 0) {
                $held['Inherited'] = $Area
            }

            if ($held.Fact.Contains('Node')) {
                $childArea = [string]$held.Fact['Node']
            }
        }

        $walkArgs = @{
            State      = $State
            Node       = $child[1]
            Pointer    = $child[2]
            Definition = $child[3]
            Path       = $child[0]
            Depth      = $Depth + 1
            Only       = $null
            Area       = $childArea
            SiteNode   = $childAnnotation
            KeyRow     = $child[6]
        }
        & $script:CatalogEntryWalk @walkArgs
    }
}

# What an entry still lacks to be described (ADR-0021 rule 9; decisions 329, 331): each a short
# phrase, none when it is described.
$script:CatalogEntryMissing = {
    [CmdletBinding()]
    param ([string[]]$Type, [System.Collections.IDictionary]$Fact, [object[]]$Value, [object]$WhenLeftOut,
        [string]$Node)

    foreach ($name in 'Label', 'Description') {
        if ([string]::IsNullOrWhiteSpace([string]$Fact[$name])) {
            $name.ToLowerInvariant()
        }
    }

    if ($Node.Length -eq 0) {
        'node'
    }

    if ($null -eq $WhenLeftOut) {
        'whenLeftOut (required, or x-means)'
    }

    $container = @($Type | Where-Object -FilterScript { $_ -notin 'object', 'map' }).Count -eq 0

    $keywords = @($Fact['Keywords']).Where({ -not [string]::IsNullOrWhiteSpace([string]$_) })

    if (-not $container -and $keywords.Count -eq 0) {
        'keywords'
    }

    if ($Type -contains 'integer' -or $Type -contains 'number') {
        # A documented range nothing enforces counts as the limits (decision 333); a flag, 0 off and
        # any other value on, needs none (decision 335).
        $range = $Fact['Range']

        foreach ($word in 'minimum', 'maximum') {
            if ($Fact['Unit'] -cne 'flag' -and -not $Fact.Limit.Contains($word) -and
                -not ($range -is [System.Collections.IDictionary] -and $range.Contains($word))) {
                $word
            }
        }

        if ([string]::IsNullOrWhiteSpace([string]$Fact['Unit'])) {
            'unit'
        }
    }

    # An empty x-unique names no key, so it says nothing (decision 335 item 8).
    if ($Type -contains 'list' -and -not $Fact.Limit.Contains('uniqueItems') -and
        -not ($Fact.Contains('Unique') -and @($Fact['Unique']).Count -gt 0) -and
        $Fact['Duplicates'] -cnotin 'ignored', 'kept', 'refused') {
        'uniqueItems, x-unique or x-duplicates'
    }

    if ($Type -contains 'choice') {
        foreach ($one in $Value) {
            if ([string]::IsNullOrWhiteSpace([string]$one['label'])) {
                "a label for '$($one['value'])'"
            }
        }
    } elseif ($Type -contains 'string' -and -not $Fact.Limit.Contains('pattern') -and
        $Fact['FreeText'] -ne $true) {
        'pattern or x-free-text'
    }

    if ($Fact['Checkbox'] -eq $true -and -not (@($Type).Count -eq 1 -and $Type -contains 'boolean')) {
        'a boolean type for x-checkbox'
    }
}

# How the settings report shows an entry (decisions 358, 361-364, 368), from
# src/data/settings-report.json: label, true and false, values and leftOut (GPMC's report label, its
# word pair, its word for each choice, and what it shows when the field is left out), valuesBy (a
# choice's word by another field of its item), format (duration, icmp, addresses, certificate or
# permissions, the last with the permissions kind), fields and headings (an opaque object's labels and
# headings by key), unit (GPMC's phrase), heading (its items' heading templates) and join (a list
# shown as one row, each item through the template). An 'at'
# starting '#' names a schema pointer, a join's the definition its items are; any other is a path under
# computer and user, or, starting with one of them, under that side alone.
$script:CatalogEntryReport = {
    [CmdletBinding()]
    param ([string]$Id, [string]$SchemaPointer, [string[]]$ItemDefinition, [object]$Table)

    # Copied for the nested scriptblock, which the analyzer cannot see use a parameter.
    $reportId = $Id
    $reportPointer = $SchemaPointer
    $reportAt = {
        param ([object]$Row)

        $where = [string]$Row['at']

        if ($where.StartsWith('#')) {
            $reportPointer -ceq $where
        } else {
            $reportId -ceq "`$.computer.$where" -or $reportId -ceq "`$.user.$where" -or $reportId -ceq "`$.$where"
        }
    }
    $report = [ordered]@{}

    if ($Table -is [System.Collections.IDictionary]) {
        foreach ($row in @($Table['words'])) {
            if ($null -ne $row -and (& $reportAt -Row $row)) {
                $words = @(
                    'label', 'true', 'false', 'values', 'valuesBy', 'leftOut', 'format', 'permissions', 'fields',
                    'headings'
                )

                foreach ($word in $words) {
                    if ($row.Contains($word)) {
                        $report[$word] = $row[$word]
                    }
                }
            }
        }

        foreach ($row in @($Table['units'])) {
            if ($null -ne $row -and (& $reportAt -Row $row)) {
                $report.unit = $row['phrase']
            }
        }

        foreach ($row in @($Table['headings'])) {
            if ($null -ne $row -and (& $reportAt -Row $row)) {
                $heading = [ordered]@{}

                foreach ($word in $row.Keys) {
                    if ($word -cne 'at') {
                        $heading[$word] = $row[$word]
                    }
                }

                $report.heading = $heading
            }
        }

        foreach ($row in @($Table['joins'])) {
            if ($null -ne $row -and ([string]$row['at']) -match '^#/\$defs/([^/]+)$' -and
                $ItemDefinition -ccontains $Matches[1]) {
                $report.join = $row['item']
            }
        }
    }

    if ($report.Count -gt 0) {
        $report
    }
}

function Get-CatalogEntry {
    <#
        .SYNOPSIS
            Lists every key a declaration kind can hold, as catalog entries.

        .DESCRIPTION
            Walks a parsed JSON Schema from a root and emits one GpoHammer.CatalogEntry per key, in
            the schema's order: Kind, the declaration kind given; Id, the key's RFC 9535 JSONPath
            (decision 325); Definition, the $defs name whose schema declares the key, or '#' at the
            schema's root; SchemaPointer, the key's schema as a JSON Pointer fragment; Type, its type
            words joined with '|' (string, integer, boolean, number, choice, object, list, map), or
            'any'. A list item adds [*] to the ID and no entry of its own; a map adds .*, or, when
            the map's property carries x-keys, one entry per name the table holds there.

            Each entry also carries what describes it (ADR-0021 rules 5 and 9; decision 331), the
            schema branch nearest the key winning and a table row over the schema: Node (x-node,
            else the nearest enclosing entry's), Label (x-label, else a table key's name), Gpmc,
            Description, Unit, Limit (the JSON Schema limit keywords), Values (every allowed value
            of a choice as { value, label, meaning }, labelled by x-values), WhenLeftOut
            ({ required = true } when a parent outside if/then/else requires it, else x-means),
            Keywords, Examples, FreeText, Unique (x-unique), Range (x-range, a documented range
            nothing enforces) and Duplicates (x-duplicates; decision 333), CheckedAtPlan
            (x-checked-at-plan, what only plan checks; decision 339), Checkbox (x-checkbox, a
            check box left out when unticked; decision 567), TableFile (the data
            tables its facts come from), Report (how the settings report shows it, from the
            settings-report.json table: its own true and false words, unit phrase, item heading
            templates or join template; null when the table says nothing of it; decision 358),
            and Missing: what it still lacks to be described, empty when it is.

            Refuses a reference outside the file or to nothing, an x-keys or x-values naming no
            table, nothing in it or no names, an x-values value the schema does not allow, and
            nesting deeper than 64 levels.

        .PARAMETER Schema
            The schema, parsed with ConvertFrom-Json -AsHashtable, so its keys keep their order.

        .PARAMETER Kind
            The declaration kind the entries are for: gpo, wmi-filter, link-order, bindings or
            gpo-blueprint.

        .PARAMETER Root
            The JSON Pointer fragment of the schema the declaration is: '#' or '#/$defs/<name>'.

        .PARAMETER Property
            Only these keys at the root; every key when left out.

        .PARAMETER DataTable
            The src/data/ tables x-keys may name, by file name, each parsed with -AsHashtable.

        .EXAMPLE
            $schema = Get-Content -LiteralPath $schemaPath -Raw | ConvertFrom-Json -AsHashtable
            $entries = Get-CatalogEntry -Schema $schema -Kind 'gpo' -Root '#/$defs/gpoDefinition'

            Lists every key of a GPO definition, '$.computer.firewall.inboundRules[*].action' among
            them.

        .LINK
            docs/decisions/0325-catalog-ids-jsonpath-error-paths-json-pointer.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.CatalogEntry')]
    param (
        # The parsed schema.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Schema,

        # The declaration kind.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Kind,

        # The root's JSON Pointer fragment.
        [Parameter(Mandatory)]
        [ValidatePattern('^#')]
        [string]$Root,

        # Only these keys at the root.
        [Parameter()]
        [string[]]$Property,

        # The data tables, by file name.
        [Parameter()]
        [System.Collections.IDictionary]$DataTable
    )

    process {
        $rootNode = & $script:CatalogEntryAt -Root $Schema -Pointer $Root.Substring(1)

        if ($null -eq $rootNode) {
            & $script:SettingsCatalogRefuse -Message "'$Root' names nothing in the schema"
        }

        $rootDefinition = '#'

        if ($Root -match '^#/\$defs/([^/]+)$') {
            $rootDefinition = $Matches[1]
        }

        $state = @{
            Schema    = $Schema
            DataTable = $DataTable
            Entry     = [ordered]@{}
        }
        $walkArgs = @{
            State      = $state
            Node       = $rootNode
            Pointer    = $Root
            Definition = $rootDefinition
            Path       = '$'
            Depth      = 1
            Only       = if ($PSBoundParameters.ContainsKey('Property')) { $Property } else { $null }
            Area       = ''
        }
        & $script:CatalogEntryWalk @walkArgs

        # The definitions a list's item keys are declared in, by the list's ID, for the report's joins.
        $itemDefinition = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
        $reportTable = if ($null -ne $DataTable -and $DataTable.Contains('settings-report.json')) {
            $DataTable['settings-report.json']
        }

        foreach ($id in $state.Entry.Keys) {
            $last = $id.LastIndexOf('[*]')

            if ($last -gt 0 -and $id.Substring($last + 3) -match '^(\.[A-Za-z_][A-Za-z0-9_]*|\[''[^'']*''\])$') {
                $list = $id.Substring(0, $last)

                if (-not $itemDefinition.ContainsKey($list)) {
                    $itemDefinition[$list] = [System.Collections.Generic.List[string]]::new()
                }

                $itemDefinition[$list].Add($state.Entry[$id].Definition)
            }
        }

        foreach ($id in $state.Entry.Keys) {
            $held = $state.Entry[$id]
            $fact = $held.Fact
            $type = if ($held.Type.Count -gt 0) { $held.Type -join '|' } else { 'any' }
            $node = if ($fact.Contains('Node')) { [string]$fact['Node'] } elseif ($held.Contains('Inherited')) {
                [string]$held['Inherited']
            } else { '' }

            # A choice lists every allowed value, labelled where x-values labels it; x-values may not
            # name a value the schema does not allow.
            $given = @(if ($fact.Contains('Values')) {
                    & $script:CatalogEntryValue -Given $fact['Values'] -DataTable $DataTable
                })
            $values = @(if ($fact.Choice.Count -gt 0) {
                    foreach ($one in $given) {
                        if (-not $fact.Choice.Contains($one['value'])) {
                            & $script:SettingsCatalogRefuse -Message (
                                "x-values at '$id' names '$($one['value'])', which the schema does not allow")
                        }
                    }

                    foreach ($allowed in $fact.Choice) {
                        $labelled = @($given | Where-Object -FilterScript { $_['value'] -ceq $allowed })

                        if ($labelled.Count -gt 0) {
                            $labelled[0]
                        } else {
                            [ordered]@{ value = $allowed; label = $null; meaning = $null; with = $null }
                        }
                    }
                } else {
                    if ($fact.Limit.Contains('pattern')) {
                        foreach ($one in $given) {
                            $labelled = $one['value']

                            if ($labelled -isnot [string] -or $labelled -cnotmatch $fact.Limit['pattern']) {
                                & $script:SettingsCatalogRefuse -Message (
                                    "x-values at '$id' names '$($one['value'])', which the schema does not allow")
                            }
                        }
                    }

                    $given
                })
            & $script:CatalogEntryWith -Id $id -Value $values -Entry $state.Entry

            $whenLeftOut = if ($held.Required) {
                [ordered]@{ required = $true }
            } elseif (-not [string]::IsNullOrWhiteSpace([string]$fact['Means'])) {
                [ordered]@{ means = [string]$fact['Means'] }
            }

            # The data tables the entry's facts come from: its key's table, and any x-values names.
            $tableFile = @(
                if ($held.Contains('Table')) {
                    $held['Table']
                }

                foreach ($item in @($fact['Values'])) {
                    if ($item -is [string]) {
                        $item.Split('#', 2)[0]
                    }
                }
            ) | Select-Object -Unique

            $missingArgs = @{
                Type        = $held.Type
                Fact        = $fact
                Value       = $values
                WhenLeftOut = $whenLeftOut
                Node        = $node
            }
            $missing = @(& $script:CatalogEntryMissing @missingArgs)
            $reportArgs = @{
                Id             = $id
                SchemaPointer  = $held.SchemaPointer
                ItemDefinition = @(if ($itemDefinition.ContainsKey($id)) { $itemDefinition[$id] })
                Table          = $reportTable
            }
            $report = & $script:CatalogEntryReport @reportArgs

            [pscustomobject]@{
                PSTypeName    = 'GpoHammer.CatalogEntry'
                Kind          = $Kind
                Id            = $id
                Definition    = $held.Definition
                SchemaPointer = $held.SchemaPointer
                Type          = $type
                Node          = $node
                Label         = $fact['Label']
                Gpmc          = $fact['Gpmc']
                Description   = $fact['Description']
                Unit          = $fact['Unit']
                Limit         = $fact.Limit
                Values        = $values
                WhenLeftOut   = $whenLeftOut
                Keywords      = @($fact['Keywords'] | Where-Object -FilterScript { $null -ne $_ })
                Examples      = @($fact['Examples'] | Where-Object -FilterScript { $null -ne $_ })
                FreeText      = $fact['FreeText'] -eq $true
                Unique        = @($fact['Unique'] | Where-Object -FilterScript { $null -ne $_ })
                Range         = $fact['Range']
                Duplicates    = $fact['Duplicates']
                CheckedAtPlan = $fact['CheckedAtPlan']
                Checkbox      = $fact['Checkbox'] -eq $true
                TableFile     = @($tableFile)
                Report        = $report
                Missing       = $missing
            }
        }
    }
}


# The relation kinds a rules file may hold (ADR-0021 rule 7; decision 426); the rest are not built.
$script:DeclarationRuleKind = @('variant', 'excludes', 'requiresOneOf', 'requiresAll')

# How many items a field holds; a field left out holds none (@($null) would count one).
$script:DeclarationRuleCount = {
    [CmdletBinding()]
    param ([object]$Field)

    @($Field | Where-Object -FilterScript { $null -ne $_ }).Count
}

# Whether a value is one a catalog entry allows: one of its values, else its pattern, else its type.
$script:DeclarationRuleAllows = {
    [CmdletBinding()]
    param ([object]$Held, [object]$Given)

    $typeWord = @($Held.Type -split '\|')

    if (@($Held.Values).Count -gt 0) {
        @($Held.Values | Where-Object -FilterScript {
                $_['value'] -ceq $Given -and $_['value'] -is $Given.GetType()
            }).Count -gt 0
    } elseif ($Given -is [bool]) {
        $typeWord -contains 'boolean'
    } elseif ($Given -is [string]) {
        $typeWord -contains 'string' -and (
            -not $Held.Limit.Contains('pattern') -or $Given -cmatch $Held.Limit['pattern'])
    } else {
        ($typeWord -contains 'integer' -or $typeWord -contains 'number') -and
        ($Given -is [int] -or $Given -is [long])
    }
}

# Turns a dotted declared name into hyphenated lower-case words, for a rule ID's slug.
$script:DeclarationRuleSlug = {
    [CmdletBinding()]
    param ([string]$Name)

    ($Name -creplace '([a-z0-9])([A-Z])', '$1-$2' -replace '\.', '-').ToLowerInvariant()
}

# The rules preference-settings.json already holds (decisions 205, 206): per side, a variant on a
# multi-kind type's kind, and one per presentWhen group, on the field its 'when' names.
$script:DeclarationRulePreference = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Settings, [object]$Defaults, [object]$EntryById)

    $sideWord = [ordered]@{ Machine = 'computer'; User = 'user' }

    # A field is required in its case unless preference-defaults.json gives it a default.
    $defaultTable = $Defaults
    # The rows giving a field's default, none when it has none.
    $defaultRowOf = {
        param ([string]$TypeKey, [string]$KindWord, [string]$Field)

        @($defaultTable.types | Where-Object -FilterScript {
                $_['key'] -ceq $TypeKey -and ($_['kind'] -ceq $KindWord -or $_['kind'] -ceq '')
            } | ForEach-Object -Process { $_['fields'] } | Where-Object -FilterScript {
                $_['field'] -ceq $Field -and $_.Contains('default')
            })
    }
    $defaulted = {
        param ([string]$TypeKey, [string]$KindWord, [string]$Field)

        @(& $defaultRowOf -TypeKey $TypeKey -KindWord $KindWord -Field $Field).Count -gt 0
    }

    foreach ($typeRow in $Settings['types']) {
        $typeKey = [string]$typeRow['key']
        $kindWord = if (@($typeRow['kinds']).Count -gt 1) { 'kind' } else { '' }

        foreach ($side in $sideWord.Keys) {
            $at = '$.' + $sideWord[$side] + '.preferences.' + $typeKey + '[*]'

            if (-not $EntryById.ContainsKey("$at.kind")) {
                continue
            }

            $offered = @($typeRow['kinds'] | Where-Object -FilterScript {
                    -not $_.Contains('sides') -or @($_['sides']) -contains $side
                })

            if ($offered.Count -gt 1) {
                $cases = @(foreach ($kindRow in $offered) {
                        $kindDefault = if ($kindWord) { [string]$kindRow['declared'] } else { '' }
                        $actionRequired = (& $script:DeclarationRuleCount -Field $kindRow['actions']) -gt 0 -and
                        -not (& $defaulted -TypeKey $typeKey -KindWord $kindDefault -Field 'action')
                        $allowedKey = [System.Collections.Generic.List[string]]::new()

                        foreach ($property in $kindRow['properties']) {
                            if ($property.Contains('declared')) {
                                $field = 'properties.' + ([string]$property['declared']).Split('.')[0]

                                if (-not $allowedKey.Contains($field)) {
                                    $allowedKey.Add($field)
                                }
                            }
                        }

                        if ($kindRow.Contains('list')) {
                            $allowedKey.Add([string]$kindRow['list']['key'])
                        }

                        $hasAction = (& $script:DeclarationRuleCount -Field $kindRow['actions']) -gt 0

                        if ($hasAction -and -not $actionRequired) {
                            $allowedKey.Insert(0, 'action')
                        }

                        [ordered]@{
                            values   = @([string]$kindRow['declared'])
                            required = @(if ($actionRequired) { 'action' })
                            allowed  = @($allowedKey)
                        }
                    })

                [ordered]@{
                    id         = 'preference-settings.' + $sideWord[$side] + '-' +
                    (& $script:DeclarationRuleSlug -Name $typeKey) + '-kind'
                    kind       = 'variant'
                    at         = @($at)
                    key        = 'kind'
                    cases      = $cases
                    text       = "A $typeKey item's kind decides its action and which properties it may hold."
                    source     = 'preference-settings.json'
                    definition = @()
                }
            }

            foreach ($kindRow in $offered) {
                $byWhen = [ordered]@{}

                foreach ($group in @($kindRow['presentWhen'])) {
                    if ($null -eq $group) {
                        continue
                    }

                    $whenName = @($group['when'].Keys)

                    if ($whenName.Count -ne 1) {
                        & $script:SettingsCatalogRefuse -Message (
                            "preference-settings.json's $($kindRow['declared']) has a presentWhen" +
                            ' on more than one field')
                    }

                    $whenKey = $whenName[0] + '=' + $group['when'][$whenName[0]]

                    if (-not $byWhen.Contains($whenKey)) {
                        $byWhen[$whenKey] = [System.Collections.Generic.List[object]]::new()
                    }

                    $byWhen[$whenKey].Add($group)
                }

                foreach ($whenKey in $byWhen.Keys) {
                    $first = $byWhen[$whenKey][0]
                    $whenField = @($first['when'].Keys)[0]
                    $code = [string]$first['when'][$whenField]
                    $whenRow = @($kindRow['properties'] | Where-Object -FilterScript {
                            $_['name'] -ceq $whenField
                        })[0]
                    $whenValue = switch ([string]$whenRow['kind']) {
                        'flag' {
                            ($code -ceq '1') -ne ($whenRow['invert'] -eq $true)
                        }
                        'choice' {
                            [string]$whenRow['words'][$code]
                        }
                        default {
                            & $script:SettingsCatalogRefuse -Message (
                                "preference-settings.json's presentWhen on '$whenField' is not a flag or a choice")
                        }
                    }
                    $kindDefault = if ($kindWord) { [string]$kindRow['declared'] } else { '' }
                    $requiredKey = [System.Collections.Generic.List[string]]::new()
                    $allowedKey = [System.Collections.Generic.List[string]]::new()

                    foreach ($group in $byWhen[$whenKey]) {
                        $fieldRow = @($kindRow['properties'] | Where-Object -FilterScript {
                                $_['name'] -ceq $group['field']
                            })[0]
                        $field = 'properties.' + [string]$fieldRow['declared']

                        if (& $defaulted -TypeKey $typeKey -KindWord $kindDefault -Field $field) {
                            $allowedKey.Add($field)
                        } else {
                            $requiredKey.Add($field)
                        }
                    }

                    $whenDeclared = [string]$whenRow['declared']
                    $fieldWords = @($requiredKey) + @($allowedKey) -join ', '

                    # Left out, the key takes GPMC's default, and validate checks what is written, the
                    # default included (decision 480): the rule carries it.
                    $whenKeyPath = 'properties.' + $whenDeclared
                    $whenDefault = @(& $defaultRowOf -TypeKey $typeKey -KindWord $kindDefault -Field $whenKeyPath)
                    # A word as declared: true and false in lower case, a choice's word as spelled.
                    $declaredWord = {
                        param ([object]$Word)

                        if ($Word -is [bool]) { ([string]$Word).ToLowerInvariant() } else { [string]$Word }
                    }
                    $text = "For kind $($kindRow['declared']), $fieldWords may be given only when" +
                    " $whenKeyPath is $(& $declaredWord -Word $whenValue)."
                    $derived = [ordered]@{
                        id   = 'preference-settings.' + $sideWord[$side] + '-' +
                        (& $script:DeclarationRuleSlug -Name ([string]$kindRow['declared'])) + '-' +
                        (& $script:DeclarationRuleSlug -Name $whenDeclared)
                        kind = 'variant'
                        at   = @($at)
                        key  = $whenKeyPath
                    }

                    if ($whenDefault.Count -gt 0) {
                        $derived['default'] = $whenDefault[0]['default']
                        $text += " Left out, it is $(& $declaredWord -Word $whenDefault[0]['default'])."
                    }

                    $derived['cases'] = @([ordered]@{
                            values   = @($whenValue)
                            required = @($requiredKey)
                            allowed  = @($allowedKey)
                        })
                    $derived['text'] = $text
                    $derived['source'] = 'preference-settings.json'
                    $derived['definition'] = @()
                    $derived
                }
            }
        }
    }
}

# Where a rules file's rule applies: each place one of its definitions declares the rule's first key.
$script:DeclarationRuleAt = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Rule, [object[]]$Entry)

    $anchor = if ($Rule['kind'] -ceq 'variant') { [string]$Rule['key'] } else { [string]@($Rule['keys'])[0] }
    $segment = '.' + $anchor.Split('.')[0]
    $definitionName = @($Rule['definition'])

    foreach ($oneDefinition in $definitionName) {
        # The key the definition itself declares, not one of the same name nested inside it.
        $pointer = '#/$defs/' + $oneDefinition + '/properties/' + $segment.Substring(1)
        $found = @($Entry | Where-Object -FilterScript {
                $_.SchemaPointer -ceq $pointer -and $_.Id.EndsWith($segment, [StringComparison]::Ordinal)
            })

        if ($found.Count -eq 0) {
            & $script:SettingsCatalogRefuse -Message (
                "rule '$($Rule['id'])' finds no '$($anchor.Split('.')[0])' in definition '$oneDefinition'")
        }

        foreach ($held in $found) {
            $held.Id.Substring(0, $held.Id.Length - $segment.Length)
        }
    }
}

# Checks a rule's shape against the entries it applies at, then emits it as a declaration rule.
$script:DeclarationRuleCheck = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Rule, [object]$EntryById)

    $ruleId = [string]$Rule['id']
    $governed = [System.Collections.Generic.List[string]]::new()

    if ($Rule['kind'] -ceq 'variant') {
        $caseCount = & $script:DeclarationRuleCount -Field $Rule['cases']

        if ([string]::IsNullOrEmpty([string]$Rule['key']) -or $caseCount -eq 0) {
            & $script:SettingsCatalogRefuse -Message "rule '$ruleId' is a variant with no key or no cases"
        }

        $governed.Add([string]$Rule['key'])

        foreach ($case in $Rule['cases']) {
            if ((& $script:DeclarationRuleCount -Field $case['values']) -eq 0) {
                & $script:SettingsCatalogRefuse -Message "rule '$ruleId' has a case with no values"
            }

            foreach ($caseKey in @($case['required']) + @($case['allowed'])) {
                if ($null -ne $caseKey -and -not $governed.Contains([string]$caseKey)) {
                    $governed.Add([string]$caseKey)
                }
            }
        }
    } else {
        if ((& $script:DeclarationRuleCount -Field $Rule['keys']) -lt 2) {
            & $script:SettingsCatalogRefuse -Message "rule '$ruleId' names fewer than two keys"
        }

        foreach ($ruleKey in $Rule['keys']) {
            $governed.Add([string]$ruleKey)
        }
    }

    if ([string]::IsNullOrWhiteSpace([string]$Rule['text'])) {
        & $script:SettingsCatalogRefuse -Message "rule '$ruleId' has no text"
    }

    foreach ($place in $Rule['at']) {
        foreach ($ruleKey in $governed) {
            if (-not $EntryById.ContainsKey("$place.$ruleKey")) {
                & $script:SettingsCatalogRefuse -Message (
                    "rule '$ruleId' names '$ruleKey', which '$place' does not have")
            }
        }

        if ($Rule['kind'] -ceq 'variant') {
            $keyEntry = $EntryById["$place.$($Rule['key'])"]

            foreach ($case in $Rule['cases']) {
                foreach ($caseValue in $case['values']) {
                    if (-not (& $script:DeclarationRuleAllows -Held $keyEntry -Given $caseValue)) {
                        & $script:SettingsCatalogRefuse -Message (
                            "rule '$ruleId' names '$caseValue' for '$($keyEntry.Id)'," +
                            ' which the schema does not allow')
                    }
                }
            }

            if ($Rule.Contains('default') -and
                -not (& $script:DeclarationRuleAllows -Held $keyEntry -Given $Rule['default'])) {
                & $script:SettingsCatalogRefuse -Message (
                    "rule '$ruleId' has the default '$($Rule['default'])' for '$($keyEntry.Id)'," +
                    ' which the schema does not allow')
            }
        }
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.DeclarationRule'
        Id         = $ruleId
        HasDefault = $Rule['kind'] -ceq 'variant' -and $Rule.Contains('default')
        Default    = if ($Rule.Contains('default')) { $Rule['default'] } else { $null }
        Kind       = [string]$Rule['kind']
        At         = @($Rule['at'])
        Key        = if ($Rule['kind'] -ceq 'variant') { [string]$Rule['key'] } else { $null }
        Keys       = @(if ($Rule['kind'] -cne 'variant') { $Rule['keys'] })
        Cases      = @(foreach ($case in $Rule['cases']) {
                [ordered]@{
                    values   = @($case['values'])
                    required = @($case['required'] | Where-Object -FilterScript { $null -ne $_ })
                    allowed  = @($case['allowed'] | Where-Object -FilterScript { $null -ne $_ })
                }
            })
        Governed   = @($governed)
        Text       = [string]$Rule['text']
        Source     = [string]$Rule['source']
    }
}


function Get-DeclarationRule {
    <#
        .SYNOPSIS
            Lists the declaration rules the catalog holds, each checked against the catalog entries.

        .DESCRIPTION
            Reads every rules file (src/data/rules/<area>.json: { about, rules }) and derives the
            rules src/data/preference-settings.json already holds, then emits one
            GpoHammer.DeclarationRule per rule (ADR-0021 rule 7; decision 426): Id, Kind (variant,
            excludes, requiresOneOf or requiresAll), At (the entry IDs of each place it applies), Key
            (a variant's key) and Keys, Cases (a variant's { values, required, allowed }), Governed
            (every key it names, relative to At), Text, and Source (the file it comes from).

            A rules file's rule names its definitions; it applies wherever one of them declares its
            first key. Its keys are relative to that place, dotted where they nest.

            Refuses a rule ID that is not the file's area, a dot and hyphenated lower-case words, an
            ID given twice, another kind, a definition that never declares the rule's first key, a
            key a place does not have, a variant value its key does not allow, a variant with no key
            or no cases, a case with no values, fewer than two keys, and a rule with no text.

        .PARAMETER Entry
            The catalog entries, from Get-CatalogEntry.

        .PARAMETER RuleFile
            The rules files, by file name (firewall.json), each parsed with -AsHashtable.

        .PARAMETER DataTable
            The src/data/ tables by file name; preference-settings.json and preference-defaults.json
            give the derived rules, when both are there.

        .EXAMPLE
            $rules = Get-DeclarationRule -Entry $entries -RuleFile $ruleFiles -DataTable $tables

            Lists every declaration rule, 'firewall.protocol-ports' among them.

        .LINK
            docs/decisions/0426-declaration-rules-as-catalog-data.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.DeclarationRule')]
    param (
        # The catalog entries.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.CatalogEntry')]
        [object[]]$Entry,

        # The rules files, by file name.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$RuleFile,

        # The data tables, by file name.
        [Parameter()]
        [System.Collections.IDictionary]$DataTable
    )

    process {
        $entryById = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)

        foreach ($held in $Entry) {
            $entryById[$held.Id] = $held
        }

        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $planned = [System.Collections.Generic.List[object]]::new()

        foreach ($fileName in @($RuleFile.Keys | Sort-Object -CaseSensitive)) {
            $area = [System.IO.Path]::GetFileNameWithoutExtension([string]$fileName)

            foreach ($given in @($RuleFile[$fileName]['rules'])) {
                $ruleId = [string]$given['id']

                if ($ruleId -cnotmatch ('^' + [regex]::Escape($area) + '\.[a-z0-9]+(-[a-z0-9]+)*$')) {
                    & $script:SettingsCatalogRefuse -Message (
                        "rule ID '$ruleId' in '$fileName' is not '$area.' and hyphenated lower-case words")
                }

                if ($script:DeclarationRuleKind -cnotcontains [string]$given['kind']) {
                    & $script:SettingsCatalogRefuse -Message (
                        "rule '$ruleId' has kind '$($given['kind'])', which is not " +
                        ($script:DeclarationRuleKind -join ', '))
                }

                $rule = [ordered]@{}

                # A rule's own 'keys' field hides the dictionary's Keys property.
                foreach ($name in $given.get_Keys()) {
                    $rule[$name] = $given[$name]
                }

                $rule['at'] = @(& $script:DeclarationRuleAt -Rule $rule -Entry $Entry | Select-Object -Unique)
                $rule['source'] = 'rules/' + $fileName
                $planned.Add($rule)
            }
        }

        if ($null -ne $DataTable -and $DataTable.Contains('preference-settings.json') -and
            $DataTable.Contains('preference-defaults.json')) {
            $preferenceArgs = @{
                Settings  = $DataTable['preference-settings.json']
                Defaults  = $DataTable['preference-defaults.json']
                EntryById = $entryById
            }

            foreach ($rule in @(& $script:DeclarationRulePreference @preferenceArgs)) {
                $planned.Add($rule)
            }
        }

        foreach ($rule in $planned) {
            if (-not $seen.Add([string]$rule['id'])) {
                & $script:SettingsCatalogRefuse -Message "rule ID '$($rule['id'])' is given twice"
            }

            & $script:DeclarationRuleCheck -Rule $rule -EntryById $entryById
        }
    }
}


function Get-CatalogNode {
    <#
        .SYNOPSIS
            Orders catalog nodes as GPMC's tree, each with its GPMC path.

        .DESCRIPTION
            Emits one GpoHammer.CatalogNode per node, depth first, a node's children in the order
            given: Id, Parent (null at the top), Label, Gpmc, the labels from the top joined with
            ' > ', and, for a settings area (decision 328), Page (true when it gets a page of its
            own), Note (the area's note) and Example ({ at, value }: a minimal valid value and the
            entry ID it sits at). A node's id is its parent's id, a dot and a slug (ADR-0021 rule 4); a top node's
            holds no dot. Refuses a node with no id or label, an id given twice, a parent that is no
            node, and an id not under its parent.

        .PARAMETER Node
            The nodes, from src/data/nodes/*.json, each a map of id, parent and label, and page,
            note and example where it is a settings area.

        .EXAMPLE
            $tree = Get-Content -LiteralPath $treePath -Raw | ConvertFrom-Json -AsHashtable
            $nodes = Get-CatalogNode -Node $tree.nodes

            Orders the shared upper tree, 'Computer Configuration > Policies' among it.

        .LINK
            docs/adr/0021-settings-catalog.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.CatalogNode')]
    param (
        # The nodes.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.IDictionary[]]$Node
    )

    process {
        $byId = [ordered]@{}
        $childrenOf = @{}
        $tops = [System.Collections.Generic.List[string]]::new()

        foreach ($item in $Node) {
            $id = [string]$item['id']
            $parent = if ($null -ne $item['parent']) { [string]$item['parent'] } else { '' }

            if ($id.Length -eq 0) {
                & $script:SettingsCatalogRefuse -Message 'a catalog node has no id'
            }

            if ([string]::IsNullOrEmpty([string]$item['label'])) {
                & $script:SettingsCatalogRefuse -Message "catalog node '$id' has no label"
            }

            if ($byId.Contains($id)) {
                & $script:SettingsCatalogRefuse -Message "catalog node '$id' is given twice"
            }

            $byId[$id] = $item
        }

        foreach ($id in $byId.Keys) {
            $parent = [string]$byId[$id]['parent']

            if ($parent.Length -eq 0) {
                if ($id.Contains('.')) {
                    $message = "catalog node '$id' has no parent, so its id holds no dot"
                    & $script:SettingsCatalogRefuse -Message $message
                }

                $tops.Add($id)
                continue
            }

            if (-not $byId.Contains($parent)) {
                $message = "catalog node '$id' names parent '$parent', which is no node"
                & $script:SettingsCatalogRefuse -Message $message
            }

            if (-not $id.StartsWith("$parent.", [System.StringComparison]::Ordinal)) {
                $message = "catalog node '$id' does not start with its parent's id and a dot ('$parent.')"
                & $script:SettingsCatalogRefuse -Message $message
            }

            if (-not $childrenOf.ContainsKey($parent)) {
                $childrenOf[$parent] = [System.Collections.Generic.List[string]]::new()
            }

            $childrenOf[$parent].Add($id)
        }

        $pending = [System.Collections.Generic.Stack[object]]::new()

        for ($index = $tops.Count - 1; $index -ge 0; $index--) {
            $pending.Push(@($tops[$index], [string]$byId[$tops[$index]]['label']))
        }

        while ($pending.Count -gt 0) {
            $item = $pending.Pop()
            $id = $item[0]
            $parent = [string]$byId[$id]['parent']

            [pscustomobject]@{
                PSTypeName = 'GpoHammer.CatalogNode'
                Id         = $id
                Parent     = if ($parent.Length -gt 0) { $parent } else { $null }
                Label      = [string]$byId[$id]['label']
                Gpmc       = $item[1]
                Page       = $byId[$id]['page'] -eq $true
                Note       = if ($null -ne $byId[$id]['note']) { [string]$byId[$id]['note'] } else { $null }
                Example    = $byId[$id]['example']
            }

            if ($childrenOf.ContainsKey($id)) {
                $children = $childrenOf[$id]

                for ($index = $children.Count - 1; $index -ge 0; $index--) {
                    $child = $children[$index]
                    $pending.Push(@($child, "$($item[1]) > $([string]$byId[$child]['label'])"))
                }
            }
        }
    }
}
