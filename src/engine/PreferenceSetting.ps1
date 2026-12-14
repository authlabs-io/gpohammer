# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference settings - ADR-0011, project decisions 205 and 206.
#
# Eleven preference types read and written through one table (src/data/preference-settings.json)
# rather than a layer each: Data Sources, Devices, Environment Variables, Folder Options, INI Files,
# Network Options, Network Shares, Power Options, Printers, Regional Options and Services. An item
# held in one of their files and one declared in <side>.preferences.<key> both become one
# GpoHammer.PreferenceSetting, so the two compare directly. Each Properties attribute is declared in
# GPMC's dialog words, in properties: under its dialog name, a choice as its dialog word, a tick box
# true or false, a number in the dialog's unit (decision 206); an attribute GPMC writes only for
# some items is declared exactly when it is written, or as its word for none. Only what probe-random
# and probe-random-02 captured is accepted; anything else is refused by name
# (docs/reference/live-probes.md). Targets, apply once and the rest of the Common tab are shared
# with every type (the engine's PreferenceFile.ps1).

$script:PreferenceSettingAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceSettingData = Get-Content -Raw -LiteralPath (
    Join-Path -Path (Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data') -ChildPath (
        'preference-settings.json')) | ConvertFrom-Json
# Each action: the declared word, Properties' action, and the image GPMC gives it.
$script:PreferenceSettingAction = @(
    [pscustomobject]@{ Name = 'create'; Code = 'C'; Image = '0' }
    [pscustomobject]@{ Name = 'replace'; Code = 'R'; Image = '1' }
    [pscustomobject]@{ Name = 'update'; Code = 'U'; Image = '2' }
    [pscustomobject]@{ Name = 'delete'; Code = 'D'; Image = '3' }
)
# The item element's attributes: those captured, and the Common tab's, as every other type has.
$script:PreferenceSettingAttribute = @(
    'clsid', 'name', 'status', 'image', 'changed', 'uid', 'desc', 'userContext', 'removePolicy', 'bypassErrors',
    'disabled'
)
$script:PreferenceSettingNumberPattern = '^(0|[1-9][0-9]{0,17})$'
# The action an item without one is checked as, by the Common tab: never replace.
$script:PreferenceSettingNoAction = 'none'

# Whether a table row has a field.
$script:PreferenceSettingHas = {
    [CmdletBinding()]
    param ([object]$Row, [string]$Name)

    $null -ne $Row.PSObject.Properties[$Name]
}

# A number row's limits in the declared unit (decision 337): Minimum (0 when the row gives none),
# Maximum, and Text naming them; $null for a row with no maximum.
$script:PreferenceSettingLimit = {
    [CmdletBinding()]
    param ([object]$Property)

    if (& $script:PreferenceSettingHas -Row $Property -Name 'maximum') {
        $least = [long]0

        if (& $script:PreferenceSettingHas -Row $Property -Name 'minimum') {
            $least = [long]$Property.minimum
        }

        $unit = ''

        if (& $script:PreferenceSettingHas -Row $Property -Name 'unit') {
            $unit = " $($Property.unit)"
        }

        [pscustomobject]@{
            Minimum = $least
            Maximum = [long]$Property.maximum
            Text    = "$least to $($Property.maximum)$unit"
        }
    }
}

# The value at a declared name in a declaration's properties (a dotted name one map down), as Has
# and Value.
$script:PreferenceSettingAt = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Map, [string]$Name)

    $first, $rest = $Name.Split('.', 2)
    $found = [pscustomobject]@{ Has = $false; Value = $null }

    if ($Map.Contains($first)) {
        $value = $Map[$first]

        if ($null -eq $rest) {
            $found = [pscustomobject]@{ Has = $true; Value = $value }
        } elseif ($value -is [System.Collections.IDictionary] -and $value.Contains($rest)) {
            $found = [pscustomobject]@{ Has = $true; Value = $value[$rest] }
        }
    }

    $found
}

# Sets the value at a declared name, making the map one down for a dotted name.
$script:PreferenceSettingPut = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Map, [string]$Name, [object]$Value)

    $first, $rest = $Name.Split('.', 2)

    if ($null -eq $rest) {
        $Map[$first] = $Value
    } else {
        if (-not $Map.Contains($first)) {
            $Map[$first] = [ordered]@{}
        }

        $Map[$first][$rest] = $Value
    }
}

# A preference type's row in the table, or nothing.
$script:PreferenceSettingTypeRow = {
    [CmdletBinding()]
    param ([string]$Name)

    foreach ($row in $script:PreferenceSettingData.types) {
        if ($row.type -ceq $Name) {
            $row
        }
    }
}

# A kind's delete rule (decision 550), or nothing for a kind whose Delete holds every property.
$script:PreferenceSettingDeleteRule = {
    [CmdletBinding()]
    param ([object]$Kind)

    $found = $Kind.PSObject.Properties['delete']

    if ($null -ne $found) {
        $found.Value
    }
}

# Whether a Properties attribute is kept on a Delete: in the rule's keeps.
$script:PreferenceSettingDeleteKeeps = {
    [CmdletBinding()]
    param ([object]$Rule, [string]$Name)

    $Name -cin @($Rule.keeps)
}

# The value a Delete writes for a Properties attribute (text, empty included), or nothing.
$script:PreferenceSettingDeleteWrites = {
    [CmdletBinding()]
    param ([object]$Rule, [string]$Name)

    $found = $Rule.writes.PSObject.Properties[$Name]

    if ($null -ne $found) {
        $found.Value
    }
}

# The drift part of a type's items on a side.
$script:PreferenceSettingPart = {
    [CmdletBinding()]
    param ([string]$Side, [object]$Row)

    $block = if ($Side -ceq 'Machine') { 'computer' } else { 'user' }
    "$block.preferences.$($Row.key)"
}

# An attribute's value as written, or $null when the node has none.
$script:PreferenceSettingValue = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Name)

    $found = $null

    foreach ($attribute in $Node.Attribute) {
        if ($attribute.Name -ceq $Name) {
            $found = $attribute.Value
        }
    }

    $found
}

# A rule's text, each {attribute} replaced by its value as written, {attribute:leaf} by what
# follows its last backslash.
$script:PreferenceSettingTemplate = {
    [CmdletBinding()]
    param ([string]$Text, [System.Collections.IDictionary]$Written)

    $out = $Text

    foreach ($name in $Written.Keys) {
        $value = [string]$Written[$name]
        $out = $out.Replace('{' + $name + '}', $value)
        $out = $out.Replace('{' + $name + ':leaf}', $value.Substring($value.LastIndexOf('\') + 1))
    }

    $out
}

# The first rule whose when holds ('*' present, else the value written), or $null.
$script:PreferenceSettingRule = {
    [CmdletBinding()]
    param ([object[]]$Rule, [System.Collections.IDictionary]$Written)

    $found = $null

    foreach ($one in $Rule) {
        if ($null -ne $found) {
            continue
        }

        $holds = $true
        $when = $one.PSObject.Properties['when']

        if ($null -ne $when) {
            foreach ($condition in $when.Value.PSObject.Properties) {
                $has = $Written.Contains($condition.Name)

                if ($condition.Value -ceq '*') {
                    $holds = $holds -and $has
                } else {
                    $holds = $holds -and $has -and [string]$Written[$condition.Name] -ceq $condition.Value
                }
            }
        }

        if ($holds) {
            $found = & $script:PreferenceSettingTemplate -Text $one.text -Written $Written
        }
    }

    $found
}

# The older names the first rule that holds lists, which a client reads as the rule's own text.
$script:PreferenceSettingOlder = {
    [CmdletBinding()]
    param ([object[]]$Rule, [System.Collections.IDictionary]$Written)

    $text = & $script:PreferenceSettingRule -Rule $Rule -Written $Written

    foreach ($one in $Rule) {
        $older = $one.PSObject.Properties['older']

        if ($null -ne $older -and $one.text -ceq $text) {
            $older.Value
        }
    }
}

# A held item under another name, the name attribute and the item's Name replaced, everything else kept.
$script:PreferenceSettingRenamed = {
    [CmdletBinding()]
    param ([object]$Item, [string]$Name)

    $node = $Item.Node.PSObject.Copy()
    $node.Attribute = @(foreach ($attribute in $Item.Node.Attribute) {
            if ($attribute.Name -ceq 'name') {
                $copy = $attribute.PSObject.Copy()
                $copy.Value = $Name
                $copy
            } else {
                $attribute
            }
        })
    $renamed = $Item.PSObject.Copy()
    $renamed.Name = $Name
    $renamed.Node = $node
    $renamed
}

# The image GPMC writes for an item: by its action, or by an attribute's value; none for a kind
# GPMC writes none for.
$script:PreferenceSettingImage = {
    [CmdletBinding()]
    param ([object]$Kind, [System.Collections.IDictionary]$Written)

    if ($null -eq $Kind.image) {
        $null
    } elseif ($Kind.image.by -ceq 'action') {
        $code = $Written['action']
        @($script:PreferenceSettingAction | Where-Object -FilterScript { $_.Code -ceq $code })[0].Image
    } else {
        $Kind.image.map.($Written[$Kind.image.by])
    }
}

# A table node (name, attribute pairs, children) or a held node, as comparable text.
$script:PreferenceSettingNodeText = {
    [CmdletBinding()]
    param ([object]$Node, [bool]$Table)

    $shape = if ($Table) {
        [ordered]@{
            Name      = $Node.name
            Attribute = @(foreach ($pair in $Node.attribute) { , @($pair[0], $pair[1]) })
            Child     = @(foreach ($child in $Node.child) {
                    & $script:PreferenceSettingNodeText -Node $child -Table $true
                })
        }
    } else {
        [ordered]@{
            Name      = $Node.Name
            Attribute = @(foreach ($attribute in $Node.Attribute) { , @($attribute.Name, $attribute.Value) })
            Child     = @(foreach ($child in $Node.Child) {
                    & $script:PreferenceSettingNodeText -Node $child -Table $false
                })
        }
    }

    ConvertTo-Json -InputObject $shape -Compress -Depth 16
}

# A table node as a GpoHammer.PreferenceNode, as GPMC writes it.
$script:PreferenceSettingTableNode = {
    [CmdletBinding()]
    param ([object]$Node)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceNode'
        Name       = $Node.name
        Attribute  = @(foreach ($pair in $Node.attribute) {
                [pscustomobject]@{
                    PSTypeName = 'GpoHammer.PreferenceAttribute'
                    Name       = $pair[0]
                    Value      = $pair[1]
                }
            })
        Text       = $null
        Child      = @(foreach ($child in $Node.child) {
                & $script:PreferenceSettingTableNode -Node $child
            })
    }
}

# Whether Text is typed text a choice with an "other" option holds (tracker P3): non-empty, no brace
# (a GUID shape stays refused), and not a word's GUID or word in other case, which would not read back.
$script:PreferenceSettingTyped = {
    [CmdletBinding()]
    param ([object]$Property, [string]$Text)

    $typed = (& $script:PreferenceSettingHas -Row $Property -Name 'other') -and $Text.Length -gt 0 -and
    -not $Text.Contains('{')

    if ($typed) {
        $typed = @($Property.words.PSObject.Properties | Where-Object -FilterScript {
                $Text -ieq $_.Value
            }).Count -eq 0
    }

    $typed
}

# A Properties attribute's value as written, checked by its kind; Refuse names the item. Emits the
# value as declared: true or false for a flag, a number, or the text.
$script:PreferenceSettingRead = {
    [CmdletBinding()]
    param ([object]$Property, [string]$Text, [scriptblock]$Refuse)

    switch ($Property.kind) {
        'flag' {
            if ($Text -cnotin '0', '1') {
                & $Refuse -Code 'setting.not-flag' -Text "has $($Property.name) '$Text', which is not 0 or 1"
            }

            $Text -ceq '1'
        }
        'number' {
            if ($Text -cnotmatch $script:PreferenceSettingNumberPattern) {
                & $Refuse -Code 'setting.not-number' -Text "has $($Property.name) '$Text', which is not a number"
            }

            $limit = & $script:PreferenceSettingLimit -Property $Property

            if ($null -ne $limit) {
                $scale = [long]1

                if (& $script:PreferenceSettingHas -Row $Property -Name 'scale') {
                    $scale = [long]$Property.scale
                }

                if ([long]$Text -lt $limit.Minimum * $scale -or [long]$Text -gt $limit.Maximum * $scale) {
                    & $Refuse -Code 'setting.out-of-range' -Text (
                        "has $($Property.name) '$Text', which is not $($limit.Text)")
                }
            }

            [long]$Text
        }
        'choice' {
            $codes = @($Property.words.PSObject.Properties | ForEach-Object -Process { $_.Name })

            $typedText = & $script:PreferenceSettingTyped -Property $Property -Text $Text

            if ($Text -cnotin $codes -and -not $typedText) {
                & $Refuse -Code 'setting.not-captured' -Text (
                    "has $($Property.name) '$Text', which is not one captured ($($codes -join ', '))")
            }

            $Text
        }
        default {
            $Text
        }
    }
}

# A Properties attribute's value as written, checked by its kind, as it is declared (decision 206):
# its dialog word, a flag true or false (the dialog's opposite when inverted), a number in the
# dialog's unit, or the text; Refuse names the item.
$script:PreferenceSettingDeclared = {
    [CmdletBinding()]
    param ([object]$Property, [string]$Text, [scriptblock]$Refuse)

    $value = & $script:PreferenceSettingRead -Property $Property -Text $Text -Refuse $Refuse

    if (& $script:PreferenceSettingHas -Row $Property -Name 'words') {
        $word = $Property.words.PSObject.Properties[$Text]

        if ($null -ne $word) { $word.Value } else { $Text }
    } elseif (& $script:PreferenceSettingHas -Row $Property -Name 'invert') {
        -not $value
    } elseif (& $script:PreferenceSettingHas -Row $Property -Name 'scale') {
        if ($value % $Property.scale -ne 0) {
            & $Refuse -Code 'setting.not-whole-unit' -Text (
                "has $($Property.name) '$Text', which is not whole $($Property.unit)")
        }

        [long]($value / $Property.scale)
    } else {
        $value
    }
}

# A declared value as GPMC writes it: the code its word names, 1 or 0, the number in GPMC's unit,
# or the text. Refuse names the item when the value is not one its kind holds; Shown is its
# declared name.
$script:PreferenceSettingWrittenText = {
    [CmdletBinding()]
    param ([object]$Property, [object]$Value, [string]$Shown, [scriptblock]$Refuse)

    if (& $script:PreferenceSettingHas -Row $Property -Name 'words') {
        $typedText = $false
        $codes = @($Property.words.PSObject.Properties | Where-Object -FilterScript {
                $Value -is [string] -and $_.Value -ceq $Value
            })

        if ($codes.Count -eq 0 -and $Value -is [string]) {
            $codes = @($Property.words.PSObject.Properties | Where-Object -FilterScript {
                    $Value -ieq $_.Value
                })

            $typedText = $codes.Count -eq 0 -and
            (& $script:PreferenceSettingTyped -Property $Property -Text $Value)
        }

        if ($typedText) {
            $Value
        } elseif ($codes.Count -eq 0) {
            $words = @($Property.words.PSObject.Properties | ForEach-Object -Process { $_.Value })

            if (& $script:PreferenceSettingHas -Row $Property -Name 'absent') {
                $words += $Property.absent
            }

            & $Refuse -Code 'setting.written-value' -Text (
                "has property $Shown '$Value', which is not one of $($words -join ', ')")
        }

        if (-not $typedText) { $codes[0].Name }
    } elseif ($Property.kind -ceq 'flag') {
        if ($Value -isnot [bool]) {
            & $Refuse -Code 'setting.written-value' -Text (
                "has property $Shown '$Value', which is not true or false")
        }

        $on = $Value -xor (& $script:PreferenceSettingHas -Row $Property -Name 'invert')
        if ($on) { '1' } else { '0' }
    } elseif ($Property.kind -ceq 'number') {
        $scale = [long]1

        if (& $script:PreferenceSettingHas -Row $Property -Name 'scale') {
            $scale = [long]$Property.scale
        }

        if (-not ($Value -is [int] -or $Value -is [long]) -or $Value -lt 0 -or
            $Value -gt [long]::MaxValue / $scale) {
            & $Refuse -Code 'setting.written-value' -Text "has property $Shown '$Value', which is not a number"
        }

        $limit = & $script:PreferenceSettingLimit -Property $Property

        if ($null -ne $limit -and ($Value -lt $limit.Minimum -or $Value -gt $limit.Maximum)) {
            & $Refuse -Code 'setting.written-value' -Text (
                "has property $Shown '$Value', which is not $($limit.Text)")
        }

        [string]([long]$Value * $scale)
    } else {
        if ($Value -isnot [string]) {
            & $Refuse -Code 'setting.written-value' -Text "has property $Shown '$Value', which is not text"
        }

        $Value
    }
}

# Checks the attributes an item's Properties holds, as written, against its kind: each required
# one present, the action one captured, a fixed one as GPMC writes it, and the kind's together,
# oneOf and presentWhen; Refuse names the item. Declared names each attribute and code as a
# declaration does, by its dialog name and word; else as written.
$script:PreferenceSettingCheck = {
    [CmdletBinding()]
    param ([object]$Kind, [System.Collections.IDictionary]$Written, [scriptblock]$Refuse, [bool]$Declared)

    # The properties named by their dialog names and words, when Declared.
    $shownProperties = @($Kind.properties | Where-Object -FilterScript { $Declared })
    $label = {
        param ([string]$Name)

        $shown = $Name

        foreach ($one in @($shownProperties | Where-Object -FilterScript { $_.name -ceq $Name })) {
            if (& $script:PreferenceSettingHas -Row $one -Name 'declared') {
                $shown = $one.declared
            }
        }

        $shown
    }
    $wordOf = {
        param ([string]$Name, [string]$Code)

        $shown = $Code

        foreach ($one in @($shownProperties | Where-Object -FilterScript { $_.name -ceq $Name })) {
            if (& $script:PreferenceSettingHas -Row $one -Name 'words') {
                $word = $one.words.PSObject.Properties[$Code]
                $shown = if ($null -ne $word) { $word.Value } else { $Code }
            }

            if ($one.kind -ceq 'flag') {
                $shown = if ($Code -ceq '1') { 'true' } else { 'false' }
            }
        }

        $shown
    }

    $deleteRule = & $script:PreferenceSettingDeleteRule -Kind $Kind
    $deleting = $null -ne $deleteRule -and $Written.Contains('action') -and $Written['action'] -ceq 'D'

    foreach ($property in $Kind.properties) {
        $optional = $null -ne $property.PSObject.Properties['optional'] -and $property.optional

        if ($deleting) {
            continue
        }

        if (-not $optional -and -not $Written.Contains($property.name)) {
            & $Refuse -Code 'setting.missing-property' -Text (
                "has no $(& $label -Name $property.name); every $($Kind.element) captured has it")
        }

        if ($property.kind -ceq 'fixed' -and $Written.Contains($property.name) -and
            $Written[$property.name] -cne $property.value) {
            & $Refuse -Code 'setting.fixed-value' -Text (
                "has $($property.name) '$($Written[$property.name])'; GPMC writes '$($property.value)'")
        }
    }

    if ($deleting) {
        # A Delete holds the kept properties as any item does, each written one with GPMC's value, and
        # no other (decision 550).
        foreach ($property in $Kind.properties) {
            $name = $property.name
            $shown = & $label -Name $name
            $kept = & $script:PreferenceSettingDeleteKeeps -Rule $deleteRule -Name $name
            $fixedValue = @(& $script:PreferenceSettingDeleteWrites -Rule $deleteRule -Name $name)

            if ($property.kind -ceq 'action') {
                continue
            }

            if ($kept -and -not $Written.Contains($name)) {
                & $Refuse -Code 'setting.delete-missing' -Text (
                    "has no $shown; every $($Kind.element) Delete captured has it")
            } elseif ($fixedValue.Count -gt 0 -and -not $Written.Contains($name)) {
                & $Refuse -Code 'setting.delete-missing' -Text "has no $shown; GPMC writes it on every Delete"
            } elseif ($fixedValue.Count -gt 0 -and $Written[$name] -cne $fixedValue[0]) {
                $given = & $wordOf -Name $name -Code $Written[$name]
                & $Refuse -Code 'setting.delete-value' -Text (
                    "has $shown '$given'; GPMC writes '$($fixedValue[0])' on a Delete")
            } elseif (-not $kept -and $fixedValue.Count -eq 0 -and $Written.Contains($name)) {
                & $Refuse -Code 'setting.delete-extra' -Text "has $shown; GPMC writes none on a Delete"
            }
        }

        $typedNames = @()

        if ($null -ne $deleteRule.PSObject.Properties['typed']) {
            $typedNames = @($deleteRule.typed)
        }

        foreach ($name in $typedNames) {
            $property = @($Kind.properties | Where-Object -FilterScript { $_.name -ceq $name })[0]
            $builtIn = @($property.words.PSObject.Properties | Where-Object -FilterScript {
                    $Written.Contains($name) -and $_.Name -ceq $Written[$name]
                })

            if ($builtIn.Count -gt 0) {
                $given = & $wordOf -Name $name -Code $Written[$name]
                $text = "has $(& $label -Name $name) '$given', which a Delete cannot name; " +
                'GPMC cannot delete the built-in plans'
                & $Refuse -Code 'setting.delete-builtin' -Text $text
            }
        }
    }

    if ($Written.Contains('action')) {
        $codes = @(foreach ($name in $Kind.actions) {
                @($script:PreferenceSettingAction | Where-Object -FilterScript { $_.Name -ceq $name })[0].Code
            })

        if ($Written['action'] -cnotin $codes) {
            & $Refuse -Code 'setting.action' -Text (
                "has action '$($Written['action'])', which is not one captured ($($codes -join ', '))")
        }
    }

    if (-not $deleting -and $null -ne $Kind.PSObject.Properties['together']) {
        foreach ($group in $Kind.together) {
            $present = @($group | Where-Object -FilterScript { $Written.Contains($_) })

            if ($present.Count -ne 0 -and $present.Count -ne @($group).Count) {
                $presentText = @($present | ForEach-Object -Process { & $label -Name $_ }) -join ', '
                $groupText = @($group | ForEach-Object -Process { & $label -Name $_ }) -join ', '
                & $Refuse -Code 'setting.group-incomplete' -Text "has $presentText without the rest of $groupText"
            }
        }
    }

    if (-not $deleting -and $null -ne $Kind.PSObject.Properties['oneOf']) {
        foreach ($group in $Kind.oneOf) {
            $present = @($group | Where-Object -FilterScript { $Written.Contains($_) })

            if ($present.Count -ne 1) {
                $groupText = @($group | ForEach-Object -Process { & $label -Name $_ }) -join ', '
                & $Refuse -Code 'setting.group-count' -Text (
                    "has $($present.Count) of $groupText; GPMC writes exactly one")
            }
        }
    }

    if (-not $deleting -and $null -ne $Kind.PSObject.Properties['presentWhen']) {
        foreach ($rule in $Kind.presentWhen) {
            $holds = $true

            foreach ($condition in $rule.when.PSObject.Properties) {
                $holds = $holds -and [string]$Written[$condition.Name] -ceq $condition.Value
            }

            $conditionText = @($rule.when.PSObject.Properties | ForEach-Object -Process {
                    "$(& $label -Name $_.Name) $(& $wordOf -Name $_.Name -Code $_.Value)"
                }) -join ', '
            $field = & $label -Name $rule.field

            if ($holds -and -not $Written.Contains($rule.field)) {
                & $Refuse -Code 'setting.condition-missing' -Text (
                    "has no $field; GPMC writes it with $conditionText")
            }

            if (-not $holds -and $Written.Contains($rule.field)) {
                & $Refuse -Code 'setting.condition-extra' -Text (
                    "has $field; GPMC writes it only with $conditionText")
            }
        }
    }

    if ($null -eq (& $script:PreferenceSettingRule -Rule @($Kind.name) -Written $Written)) {
        & $Refuse -Code 'setting.no-name' -Text 'has no name GPMC would give it'
    }
}

# One preference setting, in the shape both reads give. Image is the one GPMC writes for it
# (decision 167).
$script:PreferenceSettingNew = {
    [CmdletBinding()]
    param ([int]$Position, [object]$Row, [object]$Kind, [System.Collections.IDictionary]$Written,
        [System.Collections.IDictionary]$Field, [object]$Item)

    $action = $null

    if ($Written.Contains('action')) {
        $action = @($script:PreferenceSettingAction | Where-Object -FilterScript {
                $_.Code -ceq $Written['action']
            })[0].Name
    }

    [pscustomobject]@{
        PSTypeName           = 'GpoHammer.PreferenceSetting'
        Position             = $Position
        Type                 = $Row.type
        Kind                 = $Kind.element
        Action               = $action
        Image                = & $script:PreferenceSettingImage -Kind $Kind -Written $Written
        Name                 = & $script:PreferenceSettingRule -Rule @($Kind.name) -Written $Written
        Property             = $Field['Property']
        List                 = $Field['List']
        Disabled             = [bool]$Field['Disabled']
        Description          = $Field['Description']
        StopOnError          = $Field['StopOnError']
        RunAsUser            = $Field['RunAsUser']
        RemoveWhenNotApplied = $Field['RemoveWhenNotApplied']
        ApplyOnce            = $Field['ApplyOnce']
        Target               = $Field['Target']
        Item                 = $Item
        Rewrite              = $Field['Rewrite']
    }
}

# What a preference setting means: its type, kind, action, every property and list entry, the
# Common tab and its targets by what they mean, so two are equal exactly when they mean the same.
# Image and name are not fields: they follow the rest.
$script:PreferenceSettingMeaning = {
    [CmdletBinding()]
    param ([object]$PreferenceSetting)

    $fields = [ordered]@{
        Type     = $PreferenceSetting.Type
        Kind     = $PreferenceSetting.Kind
        Action   = $PreferenceSetting.Action
        Property = $PreferenceSetting.Property
        List     = $PreferenceSetting.List
    }

    foreach ($name in 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce') {
        $fields[$name] = $PreferenceSetting.$name
    }

    $fields['Target'] = & $script:PreferenceTargetMeaning -ItemTarget $PreferenceSetting.Target

    ConvertTo-Json -InputObject $fields -Compress -Depth 8
}

# How a drift item names a preference setting: its kind, name and position.
$script:PreferenceSettingSubject = {
    [CmdletBinding()]
    param ([object]$PreferenceSetting)

    "$($PreferenceSetting.Kind) '$($PreferenceSetting.Name)' at $($PreferenceSetting.Position)"
}

# The attributes a declared setting's Properties holds, as GPMC writes them: its action's code, each
# property declared but one declared as its word for none, and each fixed one. Refuse names the
# item when a declared value is not one its kind holds.
$script:PreferenceSettingWritten = {
    [CmdletBinding()]
    param ([object]$Kind, [object]$PreferenceSetting, [scriptblock]$Refuse)

    $written = [ordered]@{}
    $deleteRule = & $script:PreferenceSettingDeleteRule -Kind $Kind
    $deleting = $null -ne $deleteRule -and $PreferenceSetting.Action -ceq 'delete'

    foreach ($property in $Kind.properties) {
        $name = $property.name
        $fixedValue = @()

        if ($deleting) {
            $fixedValue = @(& $script:PreferenceSettingDeleteWrites -Rule $deleteRule -Name $name)
        }

        if ($property.kind -ceq 'action') {
            $written[$name] = @($script:PreferenceSettingAction | Where-Object -FilterScript {
                    $_.Name -ceq $PreferenceSetting.Action
                })[0].Code
        } elseif ($fixedValue.Count -gt 0) {
            # A Delete's other attributes, as GPMC writes them (decision 550).
            $written[$name] = $fixedValue[0]
        } elseif ($deleting -and -not (& $script:PreferenceSettingDeleteKeeps -Rule $deleteRule -Name $name)) {
            # Not written on a Delete.
            continue
        } elseif ($property.kind -ceq 'fixed') {
            $written[$name] = $property.value
        } else {
            $at = & $script:PreferenceSettingAt -Map $PreferenceSetting.Property -Name $property.declared
            $none = (& $script:PreferenceSettingHas -Row $property -Name 'absent') -and
            $at.Value -is [string] -and $at.Value -ceq $property.absent

            if ($at.Has -and -not $none) {
                $textArgs = @{
                    Property = $property
                    Value    = $at.Value
                    Shown    = $property.declared
                    Refuse   = $Refuse
                }
                $written[$name] = & $script:PreferenceSettingWrittenText @textArgs
            }
        }
    }

    $written
}

# A new item for a declared preference setting, stamped as GPMC stamps an item it saves.
$script:PreferenceSettingNode = {
    [CmdletBinding()]
    param ([object]$PreferenceSetting, [string]$Uid, [string]$Changed)

    $row = & $script:PreferenceSettingTypeRow -Name $PreferenceSetting.Type
    $kind = @($row.kinds | Where-Object -FilterScript { $_.element -ceq $PreferenceSetting.Kind })[0]
    $typeRow = @($script:PreferenceFileData.types | Where-Object -FilterScript { $_.type -ceq $row.type })[0]
    $clsid = @($typeRow.items | Where-Object -FilterScript { $_.element -ceq $kind.element })[0].clsid
    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }
    # A declared setting's values were checked when it was built.
    $nodeRefuse = {
        # Code is the read path's reason; a declared check has the one code of its own.
        param ([string]$Code, [string]$Text)

        $null = $Code
        throw [GpoHammerException]::new("Preference setting $Text", 'Schema', $script:PreferenceSettingAdr,
            'setting.node', $null)
    }
    $writtenArgs = @{ Kind = $kind; PreferenceSetting = $PreferenceSetting; Refuse = $nodeRefuse }
    $written = & $script:PreferenceSettingWritten @writtenArgs
    $status = & $script:PreferenceSettingRule -Rule @($kind.status) -Written $written

    $itemAttributes = [System.Collections.Generic.List[object]]::new()
    $itemAttributes.Add((& $attribute -Name 'clsid' -Value $clsid))
    $itemAttributes.Add((& $attribute -Name 'name' -Value $PreferenceSetting.Name))

    if ($null -ne $status) {
        $itemAttributes.Add((& $attribute -Name 'status' -Value $status))
    }

    if ($null -ne $PreferenceSetting.Image) {
        $itemAttributes.Add((& $attribute -Name 'image' -Value $PreferenceSetting.Image))
    }
    $itemAttributes.Add((& $attribute -Name 'changed' -Value $Changed))
    $itemAttributes.Add((& $attribute -Name 'uid' -Value $Uid))

    foreach ($common in @(& $script:PreferenceFileEngineCommonAttribute -Item $PreferenceSetting)) {
        $itemAttributes.Add($common)
    }

    $listChild = @()

    # GPMC writes no list element for an empty list (probe-random-02's user data source).
    if ($null -ne $kind.PSObject.Properties['list'] -and @($PreferenceSetting.List).Count -gt 0) {
        $listChild = @([pscustomobject]@{
                PSTypeName = 'GpoHammer.PreferenceNode'
                Name       = $kind.list.element
                Attribute  = @()
                Text       = $null
                Child      = @(foreach ($entry in $PreferenceSetting.List) {
                        [pscustomobject]@{
                            PSTypeName = 'GpoHammer.PreferenceNode'
                            Name       = $kind.list.item
                            Attribute  = @(foreach ($field in $kind.list.fields) {
                                    $textArgs = @{
                                        Property = $field
                                        Value    = $entry[$field.declared]
                                        Shown    = $field.declared
                                        Refuse   = $nodeRefuse
                                    }
                                    & $attribute -Name $field.name -Value (
                                        & $script:PreferenceSettingWrittenText @textArgs)
                                })
                            Text       = $null
                            Child      = @()
                        }
                    })
            })
    }

    $properties = [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceNode'
        Name       = 'Properties'
        Attribute  = @(foreach ($name in $written.Keys) {
                & $attribute -Name $name -Value $written[$name]
            })
        Text       = $null
        Child      = $listChild
    }

    # Apply once gets a new id with the new item (decision 141), as GPMC gives one when it is ticked.
    $runOnceId = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
    $filters = & $script:PreferenceTargetFilters -ItemTarget $PreferenceSetting.Target -RunOnceId $runOnceId

    if ($null -ne $kind.PSObject.Properties['hidden']) {
        # The hidden targets GPMC writes on every item of the kind come first, then the item's own
        # (probe-random-02's power plans).
        $filters = [pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceNode'
            Name       = 'Filters'
            Attribute  = @()
            Text       = $null
            Child      = @(
                foreach ($hidden in $kind.hidden) {
                    & $script:PreferenceSettingTableNode -Node $hidden
                }
                if ($null -ne $filters) {
                    $filters.Child
                }
            )
        }
    }

    $filtersFirst = $null -ne $kind.PSObject.Properties['filtersFirst'] -and $kind.filtersFirst
    $children = @(
        if ($filtersFirst -and $null -ne $filters) { $filters }
        $properties
        if (-not $filtersFirst -and $null -ne $filters) { $filters }
    )

    $node = [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceNode'
        Name       = $kind.element
        Attribute  = $itemAttributes.ToArray()
        Text       = $null
        Child      = $children
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceItem'
        Position   = $PreferenceSetting.Position
        Kind       = $kind.element
        Clsid      = $clsid
        Name       = $PreferenceSetting.Name
        Uid        = $Uid
        Changed    = $Changed
        Comment    = @()
        Node       = $node
    }
}

# One preference setting as its declaration (decision 205), fields in the schema's order: kind for
# a type with more than one, action for a kind with one, properties, the list, the Common tab's
# description if it has one, options and targets.
$script:PreferenceSettingContent = {
    [CmdletBinding()]
    param ([object]$PreferenceSetting, [string]$Expression)

    $row = & $script:PreferenceSettingTypeRow -Name $PreferenceSetting.Type
    $kind = @($row.kinds | Where-Object -FilterScript { $_.element -ceq $PreferenceSetting.Kind })[0]
    $entry = [ordered]@{}

    if (@($row.kinds).Count -gt 1) {
        $entry.kind = $kind.declared
    }

    if ($null -ne $PreferenceSetting.Action) {
        $entry.action = $PreferenceSetting.Action
    }

    $entry.properties = $PreferenceSetting.Property
    $deleteRule = & $script:PreferenceSettingDeleteRule -Kind $kind
    $deleting = $null -ne $deleteRule -and $PreferenceSetting.Action -ceq 'delete'

    if ($null -ne $kind.PSObject.Properties['list'] -and -not $deleting) {
        $entry[$kind.list.key] = @($PreferenceSetting.List)
    }

    if ($null -ne $PreferenceSetting.Description) {
        $entry.description = $PreferenceSetting.Description
    }

    $entry.options = [ordered]@{
        stopOnError          = $PreferenceSetting.StopOnError
        runAsUser            = $PreferenceSetting.RunAsUser
        removeWhenNotApplied = $PreferenceSetting.RemoveWhenNotApplied
        applyOnce            = $PreferenceSetting.ApplyOnce
    }
    $entry.targets = $Expression
    $entry
}

# A side's held preference settings, every type in the table's order, each in file order: the
# decoded GPT's <Side><Type>Xml files (a GPT without one has none). NtAccountName as for
# Get-PreferenceSetting, or null.
$script:PreferenceSettingHeld = {
    [CmdletBinding()]
    param ([object]$Template, [string]$Side, [System.Collections.IDictionary]$NtAccountName)

    foreach ($row in $script:PreferenceSettingData.types) {
        $found = $Template.PSObject.Properties["$Side$($row.type)Xml"]

        if ($Side -cin @($row.sides) -and $null -ne $found -and $null -ne $found.Value) {
            $readArgs = @{ PreferenceFile = $found.Value }

            if ($null -ne $NtAccountName) {
                $readArgs['NtAccountName'] = $NtAccountName
            }

            Get-PreferenceSetting @readArgs
        }
    }
}

# A side's drift items for every preference setting type, in the table's order.
$script:PreferenceSettingDrift = {
    [CmdletBinding()]
    param ([string]$Gpo, [string]$Side, [object[]]$Current, [object[]]$Desired)

    foreach ($row in $script:PreferenceSettingData.types) {
        $held = @($Current | Where-Object -FilterScript { $null -ne $_ -and $_.Type -ceq $row.type })
        $wanted = @($Desired | Where-Object -FilterScript { $null -ne $_ -and $_.Type -ceq $row.type })

        if ($held.Count -gt 0 -or $wanted.Count -gt 0) {
            $compareArgs = @{ Gpo = $Gpo; Side = $Side; Type = $row.type; Current = $held; Desired = $wanted }
            Compare-PreferenceSetting @compareArgs
        }
    }
}


function Get-PreferenceSetting {
    <#
        .SYNOPSIS
            Reads the preference settings a preference file of a preference setting type holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceSetting per item, in file order: Position, Type, Kind (its
            element), Action (create, replace, update or delete, null for a kind GPMC writes none
            for), Image (the one GPMC writes for it, whatever the item holds, or null for a kind
            GPMC writes none for; decision 167), Name (the one GPMC gives it), Property (each
            Properties attribute held but action and those GPMC writes one value for, in the order
            GPMC writes them, as declared in GPMC's dialog words: under its dialog name, a Power
            Plan pair one map down, a choice as its word, a tick box true or false, a number in the
            dialog's unit, and the word for none where GPMC writes none; decision 206), List (the
            kind's list, each entry by its dialog names), Description, StopOnError, RunAsUser,
            RemoveWhenNotApplied, ApplyOnce, Target (from Get-PreferenceTarget, the kind's hidden
            targets set aside) and Item, the GpoHammer.PreferenceItem it was read from.

            Only what probe-random and probe-random-02 captured is read (project decisions 205,
            206). Refused, Category Codec, naming the file and item: a type with no row in the
            table; an attribute or child not captured; no image, or one on a kind GPMC writes none
            for; a name or status other than GPMC gives; a Properties attribute not captured,
            missing, holding a value its kind does not, or a number not whole in the dialog's
            unit; what the kind's together, oneOf and presentWhen rule out; hidden targets other
            than the kind's own; and what the Common tab refuses.

        .PARAMETER PreferenceFile
            A preference file of a preference setting type, from Get-PreferenceFile.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName, for import: given, each target's group is named as
            the directory names it, and a group whose SID resolves to no account is refused,
            Category Precondition (project decision 145). Left out, groups keep the names the file
            holds.

        .EXAMPLE
            $items = @(Get-PreferenceSetting -PreferenceFile $gpt.MachineServicesXml)

            Reads the services a GPO's Computer side holds, in the order a client applies them.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceSetting')]
    param (
        # The preference file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.PreferenceFile')]
        [pscustomobject]$PreferenceFile,

        # SID to name, from the adapter, for import.
        [Parameter()]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $file = if ([string]::IsNullOrEmpty($PreferenceFile.Path)) {
            'Preference file'
        } else {
            "Preference file '$($PreferenceFile.Path)'"
        }

        $row = & $script:PreferenceSettingTypeRow -Name $PreferenceFile.Type

        if ($null -eq $row) {
            $text = "$file is a $($PreferenceFile.Type) file, not one of a preference setting type"
            throw [GpoHammerException]::new($text, 'Codec', $script:PreferenceSettingAdr,
                'setting.wrong-file', $null)
        }

        foreach ($item in $PreferenceFile.Item) {
            $settingWhere = "$file $($item.Kind) $($item.Position)"
            $node = $item.Node
            $refuse = {
                param ([Parameter(Mandatory)][string]$Code, [string]$Text)

                throw [GpoHammerException]::new("$settingWhere $Text", 'Codec', $script:PreferenceSettingAdr,
                    $Code, $null)
            }
            $kind = @($row.kinds | Where-Object -FilterScript { $_.element -ceq $item.Kind })

            if ($kind.Count -eq 0) {
                & $refuse -Code 'setting.unknown-kind' -Text (
                    "is a $($item.Kind), which no $($row.type) item captured is")
            }

            $kind = $kind[0]

            foreach ($attribute in $node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceSettingAttribute) {
                    & $refuse -Code 'setting.unknown-attribute' -Text (
                        "has attribute '$($attribute.Name)', which no $($kind.element) captured has")
                }
            }

            $image = & $script:PreferenceSettingValue -Node $node -Name 'image'

            if ($null -eq $kind.image -and $null -ne $image) {
                & $refuse -Code 'setting.image' -Text "has image '$image'; GPMC writes none for a $($kind.element)"
            }

            if ($null -ne $kind.image -and $null -eq $image) {
                & $refuse -Code 'setting.no-image' -Text "has no image; every $($kind.element) captured has one"
            }

            foreach ($child in $node.Child) {
                if ($child.Name -cnotin 'Properties', 'Filters') {
                    & $refuse -Code 'setting.unknown-element' -Text (
                        "holds a '$($child.Name)', which no $($kind.element) captured has")
                }
            }

            $properties = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Properties' })

            if ($properties.Count -ne 1) {
                & $refuse -Code 'setting.properties-count' -Text (
                    "has $($properties.Count) Properties elements; every one captured has one")
            }

            $held = $properties[0]
            $names = @($kind.properties | ForEach-Object -Process { $_.name })
            $written = [ordered]@{}

            foreach ($attribute in $held.Attribute) {
                if ($attribute.Name -cnotin $names) {
                    & $refuse -Code 'setting.unknown-property' -Text (
                        "has Properties attribute '$($attribute.Name)', which no $($kind.element) captured has")
                }

                $written[$attribute.Name] = $attribute.Value
            }

            & $script:PreferenceSettingCheck -Kind $kind -Written $written -Refuse $refuse

            $list = $null
            $deleteRule = & $script:PreferenceSettingDeleteRule -Kind $kind
            $deleting = $null -ne $deleteRule -and $written.Contains('action') -and $written['action'] -ceq 'D'
            $hasList = $null -ne $kind.PSObject.Properties['list'] -and -not $deleting

            if ($deleting -and $null -ne $kind.PSObject.Properties['list']) {
                # A Delete has no list (decision 550).
                $list = @()
            }

            foreach ($child in $held.Child) {
                if (-not $hasList -or $child.Name -cne $kind.list.element) {
                    & $refuse -Code 'setting.properties-child' -Text (
                        "holds a Properties child '$($child.Name)' GPMC does not write")
                }
            }

            if ($hasList) {
                $lists = @($held.Child | Where-Object -FilterScript { $_.Name -ceq $kind.list.element })

                # GPMC writes no list element for an empty list (probe-random-02's user data source).
                if ($lists.Count -gt 1) {
                    $count = "$($lists.Count) $($kind.list.element)"
                    & $refuse -Code 'setting.list-count' -Text "has $count elements; GPMC writes one at most"
                }

                foreach ($one in $lists) {
                    if (@($one.Attribute).Count -gt 0) {
                        & $refuse -Code 'setting.list-attributes' -Text (
                            "has $($kind.list.element) with attributes, which none captured has")
                    }

                    if (@($one.Child).Count -eq 0) {
                        & $refuse -Code 'setting.list-empty' -Text (
                            "has an empty $($kind.list.element); GPMC writes none for an empty list")
                    }
                }

                $entries = @(foreach ($one in $lists) { $one.Child })
                $list = @(foreach ($entry in $entries) {
                        if ($entry.Name -cne $kind.list.item) {
                            $stray = "a '$($entry.Name)' in $($kind.list.element)"
                            & $refuse -Code 'setting.list-item' -Text "holds $stray, which GPMC does not write"
                        }

                        $pairs = [ordered]@{}
                        $fieldNames = @($kind.list.fields | ForEach-Object -Process { $_.name })

                        foreach ($attribute in $entry.Attribute) {
                            if ($attribute.Name -cnotin $fieldNames) {
                                $named = "$($kind.list.item) attribute '$($attribute.Name)'"
                                & $refuse -Code 'setting.list-attribute' -Text "has $named GPMC does not write"
                            }
                        }

                        foreach ($listField in $kind.list.fields) {
                            $one = & $script:PreferenceSettingValue -Node $entry -Name $listField.name

                            if ($null -eq $one) {
                                & $refuse -Code 'setting.list-field-missing' -Text (
                                    "has a $($kind.list.item) without $($listField.name)")
                            }

                            $fieldArgs = @{ Property = $listField; Text = $one; Refuse = $refuse }
                            $pairs[$listField.declared] = & $script:PreferenceSettingDeclared @fieldArgs
                        }

                        $pairs
                    })
            }

            $rewrite = $null

            foreach ($name in 'name', 'status') {
                $rules = if ($name -ceq 'name') { @($kind.name) } else { @($kind.status) }
                $wanted = & $script:PreferenceSettingRule -Rule $rules -Written $written
                $found = & $script:PreferenceSettingValue -Node $node -Name $name

                # An older name of the same element, which a client reads as GPMC's own: kept as
                # GPMC's name, with a cleanup reason (decision 565).
                if ($found -cne $wanted -and $name -ceq 'name' -and
                    $found -cin @(& $script:PreferenceSettingOlder -Rule $rules -Written $written)) {
                    $rewrite = "Name '$found', where GPMC writes '$wanted'; apply rewrites it"
                    $item = & $script:PreferenceSettingRenamed -Item $item -Name $wanted
                    $node = $item.Node
                    $found = $wanted
                }

                if ($found -cne $wanted) {
                    $shown = if ($null -eq $wanted) { 'none' } else { "'$wanted'" }
                    & $refuse -Code 'setting.name-value' -Text "has $name '$found'; GPMC writes $shown"
                }
            }

            $field = [ordered]@{}
            $property = [ordered]@{}

            foreach ($one in $kind.properties) {
                if ($one.kind -cin 'action', 'fixed') {
                    continue
                }

                $kept = $true

                if ($deleting) {
                    $kept = & $script:PreferenceSettingDeleteKeeps -Rule $deleteRule -Name $one.name
                }

                if (-not $kept) {
                    continue
                }

                if ($written.Contains($one.name)) {
                    $valueArgs = @{ Property = $one; Text = $written[$one.name]; Refuse = $refuse }
                    $declaredValue = & $script:PreferenceSettingDeclared @valueArgs
                    & $script:PreferenceSettingPut -Map $property -Name $one.declared -Value $declaredValue
                } elseif (& $script:PreferenceSettingHas -Row $one -Name 'absent') {
                    & $script:PreferenceSettingPut -Map $property -Name $one.declared -Value $one.absent
                }
            }

            $field['Property'] = $property
            $field['List'] = $list
            $field['Rewrite'] = $rewrite

            $action = $script:PreferenceSettingNoAction

            if ($written.Contains('action')) {
                $action = @($script:PreferenceSettingAction | Where-Object -FilterScript {
                        $_.Code -ceq $written['action']
                    })[0].Name
            }

            $commonNode = $node
            $hasHidden = $null -ne $kind.PSObject.Properties['hidden']

            if ($hasHidden) {
                # The hidden targets GPMC writes on every item of the kind: checked, then set aside.
                $target = Get-PreferenceTarget -Node $node -Where $settingWhere
                $heldText = @(foreach ($one in $target.Hidden) {
                        & $script:PreferenceSettingNodeText -Node $one -Table $false
                    }) -join "`n"
                $wantedText = @(foreach ($one in $kind.hidden) {
                        & $script:PreferenceSettingNodeText -Node $one -Table $true
                    }) -join "`n"

                if ($heldText -cne $wantedText) {
                    & $refuse -Code 'setting.hidden-targets' -Text (
                        "does not hold the hidden targets GPMC writes on every $($kind.element)")
                }

                $own = @(foreach ($child in $node.Child) {
                        if ($child.Name -cne 'Filters') {
                            $child
                        } else {
                            $kept = @($child.Child | Where-Object -FilterScript {
                                    $candidate = $_
                                    @($target.Hidden | Where-Object -FilterScript {
                                            [object]::ReferenceEquals($_, $candidate)
                                        }).Count -eq 0
                                })

                            if ($kept.Count -gt 0) {
                                $filtersCopy = $child.PSObject.Copy()
                                $filtersCopy.Child = $kept
                                $filtersCopy
                            }
                        }
                    })
                $commonNode = $node.PSObject.Copy()
                $commonNode.Child = $own
            }

            $commonArgs = @{
                Node   = $commonNode
                Action = $action
                Where  = $settingWhere
                Type   = $row.type
                Refuse = $refuse
            }

            if ($PSBoundParameters.ContainsKey('NtAccountName')) {
                $commonArgs['NtAccountName'] = $NtAccountName
            }

            $common = & $script:PreferenceFileEngineHeldCommon @commonArgs

            foreach ($key in $common.Keys) {
                $field[$key] = $common[$key]
            }

            $newArgs = @{ Position = $item.Position; Row = $row; Kind = $kind; Written = $written; Field = $field }
            & $script:PreferenceSettingNew @newArgs -Item $item
        }
    }
}


function New-PreferenceSetting {
    <#
        .SYNOPSIS
            Builds one preference setting from its declaration in <side>.preferences.<key>.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceSetting, in the shape Get-PreferenceSetting reads, Item
            null. The declaration (project decisions 205, 206), in GPMC's dialog words: kind, for a
            type with more than one, as its word (tcpIpPrinter, powerPlan, ...); action, for a kind
            GPMC writes one for; properties, each under its dialog name (a Power Plan pair as a map
            of pluggedIn and onBattery), a choice as its word, a tick box true or false as the
            dialog shows it, a number in the unit its name says, an optional one exactly when it is
            written and one GPMC writes only for some items as its word for none (noChange) when it
            is not; the kind's list, each entry by its dialog names; description if it has one;
            options and targets.

            Refused, Category Schema, naming its place: a type with no row in the table or not
            captured on the side, or a kind not captured on it; a field not listed, or missing; a
            kind or action not captured; a property not captured, missing, or not of its kind; what
            the kind's together, oneOf and presentWhen rule out; and what the Common tab refuses.

        .PARAMETER Content
            One preference setting's declaration, a map from the definition's content.

        .PARAMETER Position
            Its place in its type's list, from 1.

        .PARAMETER Side
            The side it is declared on, Machine or User.

        .PARAMETER Type
            Its preference type, a row of the table (Services, Printers, ...).

        .EXAMPLE
            $settingArgs = @{ Content = $items[0]; Position = 1; Side = 'Machine'; Type = 'Services' }
            $item = New-PreferenceSetting @settingArgs

            Builds the first service declared on the Computer side, to compare with the GPO's.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceSetting')]
    param (
        # One preference setting's declaration.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # Its place in its type's list, from 1.
        [Parameter(Mandatory)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$Position,

        # The side it is declared on.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # Its preference type.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Type
    )

    process {
        $row = & $script:PreferenceSettingTypeRow -Name $Type

        if ($null -eq $row) {
            $text = "Preference type '$Type' is not a preference setting type"
            throw [GpoHammerException]::new($text, 'Schema', $script:PreferenceSettingAdr,
                'setting.unknown-type', $null)
        }

        $part = & $script:PreferenceSettingPart -Side $Side -Row $row
        $declaredWhere = "$part[$Position]"
        $reject = {
            # Code is the read path's reason; a declared check has the one code of its own.
            param ([string]$Code, [string]$Text)

            $null = $Code
            throw [GpoHammerException]::new("$declaredWhere $Text", 'Schema', $script:PreferenceSettingAdr,
                'setting.declared', $null)
        }

        if ($Side -cnotin @($row.sides)) {
            & $reject -Text "is on a side GPMC has no $($row.type) for"
        }

        $many = @($row.kinds).Count -gt 1
        $kind = @($row.kinds)[0]

        if ($many) {
            $kinds = @($row.kinds | ForEach-Object -Process { $_.declared }) -join ', '

            if (-not $Content.Contains('kind')) {
                & $reject -Text "has no kind; a $($row.type) item states one ($kinds)"
            }

            $found = @($row.kinds | Where-Object -FilterScript {
                    $Content['kind'] -is [string] -and $_.declared -ceq $Content['kind']
                })

            if ($found.Count -eq 0) {
                & $reject -Text "has kind '$($Content['kind'])', which is not one captured ($kinds)"
            }

            $kind = $found[0]
        }

        if ((& $script:PreferenceSettingHas -Row $kind -Name 'sides') -and $Side -cnotin @($kind.sides)) {
            & $reject -Text "is a $($kind.declared) on a side GPMC has none for"
        }

        $hasAction = $null -ne $kind.actions
        $deleteRule = & $script:PreferenceSettingDeleteRule -Kind $kind
        $deleting = $hasAction -and $null -ne $deleteRule -and $Content.Contains('action') -and
        $Content['action'] -ceq 'delete'
        $hasList = $null -ne $kind.PSObject.Properties['list'] -and -not $deleting
        $allowed = [System.Collections.Generic.List[string]]::new()
        $allowed.AddRange([string[]]@(
                'properties', 'disabled', 'description', 'options', 'preferenceTargets', 'targets'))

        if ($many) {
            $allowed.Add('kind')
        }

        if ($hasAction) {
            $allowed.Add('action')
        }

        if ($hasList) {
            $allowed.Add($kind.list.key)
        }

        $itemName = if ($deleting) { "$($kind.declared) Delete" } else { $kind.declared }

        foreach ($key in $Content.Keys) {
            if (-not $allowed.Contains([string]$key)) {
                & $reject -Text "has field '$key', which a $itemName does not have"
            }
        }

        $required = @($allowed | Where-Object -FilterScript {
                $_ -cnotin 'disabled', 'description', 'preferenceTargets'
            })

        foreach ($name in $required) {
            if (-not $Content.Contains($name)) {
                & $reject -Text "has no $name; every $($kind.declared) states it"
            }
        }

        $action = $script:PreferenceSettingNoAction

        if ($hasAction) {
            $action = $Content['action']

            if ($action -cnotin @($kind.actions)) {
                & $reject -Text "has action '$action', which is not one captured ($(@($kind.actions) -join ', '))"
            }
        }

        $given = $Content['properties']

        if ($given -isnot [System.Collections.IDictionary]) {
            & $reject -Text 'has properties that are not a map'
        }

        $declarable = @($kind.properties | Where-Object -FilterScript { $_.kind -cnotin 'action', 'fixed' })
        $names = @($declarable | ForEach-Object -Process { $_.declared })
        $nested = @($names | Where-Object -FilterScript { $_.Contains('.') } | ForEach-Object -Process {
                $_.Split('.')[0]
            })
        $known = @($names) + @($nested)
        $keeps = ''

        if ($deleting) {
            # A Delete declares only what GPMC keeps on one (decision 550).
            $declarable = @($declarable | Where-Object -FilterScript {
                    & $script:PreferenceSettingDeleteKeeps -Rule $deleteRule -Name $_.name
                })
            $names = @($declarable | ForEach-Object -Process { $_.declared })
            $nested = @($names | Where-Object -FilterScript { $_.Contains('.') } | ForEach-Object -Process {
                    $_.Split('.')[0]
                })
            $keeps = $names -join ', '
        }

        foreach ($key in $given.Keys) {
            $top = [string]$key

            if ($top -cin $nested) {
                $inner = $given[$key]

                if ($inner -isnot [System.Collections.IDictionary]) {
                    & $reject -Text "has property $top that is not a map"
                }

                foreach ($innerKey in $inner.Keys) {
                    if ("$top.$innerKey" -cnotin $names) {
                        & $reject -Text "has property '$top.$innerKey', which no $($kind.declared) captured has"
                    }
                }
            } elseif ($top -cnotin $names) {
                if ($deleting -and $top -cin $known) {
                    & $reject -Text (
                        "has property '$top', which a $itemName does not keep (it keeps $keeps)")
                }

                & $reject -Text "has property '$top', which no $($kind.declared) captured has"
            }
        }

        $property = [ordered]@{}

        foreach ($one in $declarable) {
            $at = & $script:PreferenceSettingAt -Map $given -Name $one.declared
            # One GPMC writes only for some items is declared exactly when written, or as its word for none.
            $optional = (& $script:PreferenceSettingHas -Row $one -Name 'optional') -and $one.optional -and
            -not (& $script:PreferenceSettingHas -Row $one -Name 'absent')

            if (-not $at.Has) {
                if (-not $optional) {
                    & $reject -Text "has no property $($one.declared); every $($kind.declared) states it"
                }

                continue
            }

            $value = $at.Value
            $none = (& $script:PreferenceSettingHas -Row $one -Name 'absent') -and
            $value -is [string] -and $value -ceq $one.absent

            if (-not $none) {
                $textArgs = @{ Property = $one; Value = $value; Shown = $one.declared; Refuse = $reject }
                $text = & $script:PreferenceSettingWrittenText @textArgs
                $null = & $script:PreferenceSettingRead -Property $one -Text $text -Refuse $reject
            }

            if ($one.kind -ceq 'number') {
                $value = [long]$value
            }

            & $script:PreferenceSettingPut -Map $property -Name $one.declared -Value $value
        }

        $list = $null

        if ($deleting -and $null -ne $kind.PSObject.Properties['list']) {
            # A Delete has no list (decision 550).
            $list = @()
        }

        if ($hasList) {
            $entries = $Content[$kind.list.key]

            if ($entries -isnot [System.Collections.IList]) {
                & $reject -Text "has $($kind.list.key) that is not a list"
            }

            $list = @(foreach ($entry in $entries) {
                    if ($entry -isnot [System.Collections.IDictionary]) {
                        & $reject -Text "has an entry in $($kind.list.key) that is not a map"
                    }

                    $fieldNames = @($kind.list.fields | ForEach-Object -Process { $_.declared })

                    foreach ($key in $entry.Keys) {
                        if ([string]$key -cnotin $fieldNames) {
                            & $reject -Text "has field '$key' in $($kind.list.key), which GPMC does not write"
                        }
                    }

                    $pairs = [ordered]@{}

                    foreach ($listField in $kind.list.fields) {
                        $name = $listField.declared

                        if (-not $entry.Contains($name)) {
                            & $reject -Text "has an entry in $($kind.list.key) without $name"
                        }

                        $textArgs = @{
                            Property = $listField
                            Value    = $entry[$name]
                            Shown    = "$($kind.list.key) $name"
                            Refuse   = $reject
                        }
                        $null = & $script:PreferenceSettingWrittenText @textArgs
                        $pairs[$name] = $entry[$name]
                    }

                    $pairs
                })
        }

        $commonArgs = @{
            Content = $Content
            Action  = $action
            Where   = $declaredWhere
            Refuse  = $reject
        }
        $common = & $script:PreferenceFileEngineDeclaredCommon @commonArgs
        $field = [ordered]@{ Property = $property; List = $list }

        foreach ($key in $common.Keys) {
            $field[$key] = $common[$key]
        }

        $draft = [pscustomobject]@{
            Action   = if ($hasAction) { $action } else { $null }
            Property = $property
        }
        $written = & $script:PreferenceSettingWritten -Kind $kind -PreferenceSetting $draft -Refuse $reject
        & $script:PreferenceSettingCheck -Kind $kind -Written $written -Refuse $reject -Declared $true

        $newArgs = @{ Position = $Position; Row = $row; Kind = $kind; Written = $written; Field = $field }
        & $script:PreferenceSettingNew @newArgs -Item $null
    }
}


function Compare-PreferenceSetting {
    <#
        .SYNOPSIS
            Compares one side's preference settings of one type with its definition's, as drift
            items.

        .DESCRIPTION
            Pairs the two lists by meaning, in order (project decision 127), and emits a
            GpoHammer.DriftItem, Part <block>.preferences.<key> (computer.preferences.services), for
            each preference setting not paired, in the order of the merged list: Remove for a held
            one, Current the item, and Add for a declared one, Desired the item; and a Change for a
            pair whose held image GPMC would not write, with that cleanup (decision 167). Subject is
            the kind, the name GPMC gives it and its position in its own list. No item carries a
            note (decision 133).

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            The side compared, Machine or User.

        .PARAMETER Type
            The preference type compared.

        .PARAMETER Current
            The GPO's preference settings of that type on that side, from Get-PreferenceSetting.

        .PARAMETER Desired
            The definition's, from New-PreferenceSetting.

        .EXAMPLE
            Compare-PreferenceSetting -Gpo 'servers' -Side Machine -Type Services -Current $held -Desired $declared

            Emits the services apply adds and removes on the Computer side.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO definition's definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The side compared.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The preference type compared.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Type,

        # The GPO's preference settings of that type on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceSetting')]
        [object[]]$Current,

        # The definition's.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceSetting')]
        [object[]]$Desired
    )

    process {
        $meaning = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceSettingMeaning -PreferenceSetting $one
            }
        }
        $subject = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceSettingSubject -PreferenceSetting $one
            }
        }
        $row = & $script:PreferenceSettingTypeRow -Name $Type

        if ($null -eq $row) {
            $text = "Preference type '$Type' is not a preference setting type"
            throw [GpoHammerException]::new($text, 'Schema', $script:PreferenceSettingAdr,
                'setting.unknown-type', $null)
        }

        $part = & $script:PreferenceSettingPart -Side $Side -Row $row
        $driftArgs = @{
            Where          = @{ Kind = 'gpo'; Definition = $Gpo; Part = $part }
            Current        = $Current
            Desired        = $Desired
            CurrentMeaning = [string[]]@(& $meaning -Of $Current)
            DesiredMeaning = [string[]]@(& $meaning -Of $Desired)
            CurrentSubject = [string[]]@(& $subject -Of $Current)
            DesiredSubject = [string[]]@(& $subject -Of $Desired)
        }
        & $script:PreferenceFileEngineDrift @driftArgs
    }
}
