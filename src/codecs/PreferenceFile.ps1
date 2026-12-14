# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference file codec - ADR-0011 rules 1-5, project decision 125.
#
# One codec for every preference type: a preference file's bytes to a typed tree and back. Every
# captured file is a root naming its preference type, by element and clsid, then preference items,
# each one element with a clsid, a name, a uid and a changed time. What an item's attributes and
# children mean is each preference type's own layer; here every element, attribute and text value
# is kept exactly, and so are comments.
#
# Read and written with .NET's XML parser and writer, as GPMC does (decision 125): the file's
# meaning is kept, not its bytes. Whitespace between elements is layout and is dropped; the text of
# an element without child elements is kept as written. Set-PreferenceFile writes UTF-8 without a
# BOM, CRLF and tab indentation, then parses what it wrote, so encode is exactly as strict as decode.
#
# Refused by name, never guessed: a preference type or item kind not captured, a registry
# collection in a type without them (decisions 529, 531: in Registry they nest), and a cpassword
# (MS14-025) anywhere but the empty one GPMC writes on a local user's Properties (decision 191). The
# types captured are data, in preference-types.json.

$script:PreferenceFileAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceFileDataPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data'
$script:PreferenceFileData = Get-Content -Raw -LiteralPath (
    Join-Path -Path $script:PreferenceFileDataPath -ChildPath 'preference-types.json') | ConvertFrom-Json
$script:PreferenceFileGuidPattern = '^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$'
$script:PreferenceFileChangedPattern = '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{1,2}:[0-9]{2}:[0-9]{2}$'
# Throws on a byte that is not UTF-8, where the default decoder would put U+FFFD in its place.
$script:PreferenceFileUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
# The name a comment has in the tree, which no element can have.
$script:PreferenceFileComment = '#comment'
# Decisions 191 and 205: the elements that may hold a cpassword, and only an empty one. GPMC writes
# cpassword="" on every local user it saves, its password boxes greyed out (MS14-025), and on a data
# source saved with no password (probe-random).
$script:PreferenceFileEmptyPassword = @('Groups/User/Properties', 'DataSources/DataSource/Properties')

# Who a message is about: the file by path, when it was read from one.
$script:PreferenceFileWhere = {
    [CmdletBinding()]
    param ([string]$Path)

    if ([string]::IsNullOrEmpty($Path)) { 'Preference file' } else { "Preference file '$Path'" }
}

# An attribute's value as written, or $null when the node has no such attribute.
$script:PreferenceFileAttribute = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Name)

    $value = $null

    foreach ($attribute in $Node.Attribute) {
        if ($attribute.Name -ceq $Name) {
            $value = $attribute.Value
        }
    }

    $value
}

# Two clsids are the same when they are the same GUID; GPMC writes some hex digits in lower case.
$script:PreferenceFileSameClsid = {
    [CmdletBinding()]
    param ([object]$Written, [string]$Known)

    $Written -is [string] -and $Written -cmatch $script:PreferenceFileGuidPattern -and
    [guid]$Written -eq [guid]$Known
}

# One element, its attributes, text and children, as a GpoHammer.PreferenceNode. A comment is a node
# named '#comment' whose Text is the comment. XML nodes are read through get_ accessors: PowerShell
# shows an element's attributes and children as properties, so $element.Name is a drive's name="P:".
# Trail is the path of elements above it, from the root, '' for the root itself.
$script:PreferenceFileNode = {
    [CmdletBinding()]
    param ([System.Xml.XmlElement]$Element, [string]$Where, [string]$Trail)

    $tag = $Element.get_Name()
    $here = if ($Trail.Length -eq 0) { $tag } else { "$Trail/$tag" }

    if ($tag.Contains(':')) {
        $message = "$Where has element '$tag', with a namespace prefix, which no preference file captured has"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.namespace', $null)
    }

    $attributes = foreach ($attribute in $Element.get_Attributes()) {
        $empty = $attribute.get_Name() -ceq 'cpassword' -and $attribute.get_Value().Length -eq 0 -and
        $here -cin $script:PreferenceFileEmptyPassword

        if ($attribute.get_Name() -ieq 'cpassword' -and -not $empty) {
            $message = "$Where has a cpassword in element '$tag': a stored password is never" +
            ' read or written (MS14-025)'
            throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.cpassword', $null)
        }

        if ($attribute.get_Name().Contains(':') -or $attribute.get_Name() -ceq 'xmlns') {
            $message = "$Where has attribute '$($attribute.get_Name())' in element '$tag'," +
            ' a namespace, which no preference file captured has'
            throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.namespace', $null)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceAttribute'
            Name       = $attribute.get_Name()
            Value      = $attribute.get_Value()
        }
    }

    $children = [System.Collections.Generic.List[object]]::new()
    $text = [System.Text.StringBuilder]::new()
    $written = $false

    foreach ($child in $Element.get_ChildNodes()) {
        $kind = $child.get_NodeType()

        if ($kind -eq [System.Xml.XmlNodeType]::Element) {
            $children.Add((& $script:PreferenceFileNode -Element $child -Where $Where -Trail $here))
        } elseif ($kind -eq [System.Xml.XmlNodeType]::Comment) {
            $children.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.PreferenceNode'
                    Name       = $script:PreferenceFileComment
                    Attribute  = @()
                    Text       = $child.get_Value()
                    Child      = @()
                })
        } elseif ($kind -eq [System.Xml.XmlNodeType]::Text) {
            $null = $text.Append($child.get_Value())
            $written = $true
        } elseif ($kind -eq [System.Xml.XmlNodeType]::Whitespace -or
            $kind -eq [System.Xml.XmlNodeType]::SignificantWhitespace) {
            $null = $text.Append($child.get_Value())
        } else {
            $message = "$Where has a $kind in element '$tag', which no preference file captured has"
            throw [GpoHammerException]::new(
                $message, 'Codec', $script:PreferenceFileAdr, 'pref.xml-construct', $null)
        }
    }

    if ($written -and $children.Count -gt 0) {
        $message = "$Where has text beside child elements in element '$tag', which no preference" +
        ' file captured has'
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.xml-construct', $null)
    }

    # Whitespace beside child elements is layout; an element's own text is kept as written.
    $value = $null

    if ($children.Count -eq 0 -and $text.Length -gt 0) {
        $value = $text.ToString()
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceNode'
        Name       = $tag
        Attribute  = @($attributes)
        Text       = $value
        Child      = @($children.ToArray())
    }
}

# A file that holds no setting (decision 525): no bytes, or only blank space after an optional UTF-8
# byte order mark. Emits GPMC's empty file for the type its name gives (Drives.xml: Drives), or
# nothing when the bytes hold something or the name is no type's.
$script:PreferenceFileNoSetting = {
    [CmdletBinding()]
    param ([byte[]]$Byte, [string]$Path)

    $start = 0

    if ($Byte.Length -ge 3 -and $Byte[0] -eq 0xEF -and $Byte[1] -eq 0xBB -and $Byte[2] -eq 0xBF) {
        $start = 3
    }

    $blank = $true

    for ($index = $start; $index -lt $Byte.Length; $index++) {
        if ($Byte[$index] -notin 0x20, 0x09, 0x0D, 0x0A) {
            $blank = $false
            break
        }
    }

    $typeName = [System.IO.Path]::GetFileNameWithoutExtension($Path)
    $match = @($script:PreferenceFileData.types | Where-Object -FilterScript { $_.type -ceq $typeName })

    if ($blank -and $Path.Length -gt 0 -and $match.Count -eq 1) {
        $rootText = '<?xml version="1.0" encoding="utf-8"?>' +
        "<$($match[0].root) clsid=`"$($match[0].clsid)`"/>"
        [System.Text.Encoding]::UTF8.GetBytes($rootText)
    }
}

# One item element as a GpoHammer.PreferenceItem, or a refusal naming what is wrong with it.
# Collection is the key path of the collection it sits in, or an empty list at the top of the file.
# Unstamped says the item may have no uid or changed time: any in a Registry file may, in a
# collection or not, as the Registry Wizard writes neither (decisions 531, 537).
$script:PreferenceFileItem = {
    [CmdletBinding()]
    param (
        [object]$Child, [int]$Position, [string]$At, [object]$Kind, [string[]]$Before,
        [string[]]$InCollection, [bool]$Unstamped
    )

    $itemClsid = & $script:PreferenceFileAttribute -Node $Child -Name 'clsid'

    if (-not (& $script:PreferenceFileSameClsid -Written $itemClsid -Known $Kind.clsid)) {
        $message = "$At has clsid '$itemClsid', which is not the $($Child.Name) item kind's, $($Kind.clsid)"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.clsid', $null)
    }

    $name = & $script:PreferenceFileAttribute -Node $Child -Name 'name'

    if ($null -eq $name) {
        throw [GpoHammerException]::new(
            "$At has no name", 'Codec', $script:PreferenceFileAdr, 'pref.no-name', $null)
    }

    $uid = & $script:PreferenceFileAttribute -Node $Child -Name 'uid'

    if (-not ($Unstamped -and $null -eq $uid) -and $uid -cnotmatch $script:PreferenceFileGuidPattern) {
        $message = "$At has uid '$uid', which is not a GUID in braces"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.uid', $null)
    }

    $changed = & $script:PreferenceFileAttribute -Node $Child -Name 'changed'

    if (-not ($Unstamped -and $null -eq $changed) -and $changed -cnotmatch $script:PreferenceFileChangedPattern) {
        $message = "$At has changed '$changed', which is not a time written yyyy-MM-dd HH:mm:ss"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.changed', $null)
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceItem'
        Position   = $Position
        Kind       = $Child.Name
        Clsid      = $itemClsid
        Name       = $name
        Uid        = $uid
        Changed    = $changed
        Comment    = @($Before)
        Collection = [string[]]@($InCollection)
        Node       = $Child
    }
}

# The keys of one set of sibling collections, from their names in file order (decision 531): a
# collection's name, or for the second and later of one name '<name> (2)', '(3)' and on, skipping
# any name a sibling is written with and any key already given. One key per name, in order.
$script:PreferenceFileCollectionKey = {
    [CmdletBinding()]
    param ([object[]]$Name)

    $written = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $given = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

    foreach ($sibling in $Name) {
        $null = $written.Add([string]$sibling)
    }

    foreach ($sibling in $Name) {
        $text = [string]$sibling
        $key = $text

        if (-not $seen.Add($text)) {
            $count = 2
            $key = "$text ($count)"

            while ($written.Contains($key) -or $given.Contains($key)) {
                $count++
                $key = "$text ($count)"
            }
        }

        $null = $given.Add($key)
        $key
    }
}

# The names of an element's Collection children, in order, for keying them.
$script:PreferenceFileCollectionName = {
    [CmdletBinding()]
    param ([object]$Node)

    foreach ($inside in $Node.Child) {
        if ($inside.Name -ceq 'Collection') {
            [string](& $script:PreferenceFileAttribute -Node $inside -Name 'name')
        }
    }
}

# A key path as one text, for comparing paths: each key after a NUL, which XML cannot hold, so the
# top (no key) and a path of one empty key differ. Compare them ordinally: -ceq and a hashtable
# compare by culture, which skips a NUL, so 'ab' and 'a / b' would be one path.
$script:PreferenceFilePathText = {
    [CmdletBinding()]
    param ([object[]]$Part)

    -join @($Part | Where-Object -FilterScript { $null -ne $_ } | ForEach-Object -Process {
            [string][char]0 + $_
        })
}

# One Collection element (decisions 529, 531) and everything in it, or a refusal naming what is
# wrong. Adds its GpoHammer.PreferenceCollection to $State.Collection, then reads its children in
# order: Filters first, its items (added to $State.Item, numbered by $State.Position), then its
# sub-collections, each read the same way. Path is its parent's key path, Key its own key and
# Position its place among its siblings; it is numbered in messages by its place in the file.
$script:PreferenceFileCollection = {
    [CmdletBinding()]
    param (
        [object]$Child, [string]$Where, [object]$Type, [string[]]$Before, [string[]]$Path, [string]$Key,
        [int]$Position, [hashtable]$State
    )

    $at = "$Where collection $($State.Collection.Count + 1)"
    $collectionClsid = & $script:PreferenceFileAttribute -Node $Child -Name 'clsid'

    if (-not (& $script:PreferenceFileSameClsid -Written $collectionClsid -Known $Type.collection.clsid)) {
        $message = "$at has clsid '$collectionClsid', which is not the Collection's, $($Type.collection.clsid)"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.clsid', $null)
    }

    $name = & $script:PreferenceFileAttribute -Node $Child -Name 'name'

    if ($null -eq $name) {
        throw [GpoHammerException]::new(
            "$at has no name", 'Codec', $script:PreferenceFileAdr, 'pref.no-name', $null)
    }

    if ($name.Length -eq 0) {
        throw [GpoHammerException]::new(
            "$at has an empty name", 'Codec', $script:PreferenceFileAdr, 'pref.no-name', $null)
    }

    $uid = & $script:PreferenceFileAttribute -Node $Child -Name 'uid'

    if ($null -ne $uid -and $uid -cnotmatch $script:PreferenceFileGuidPattern) {
        $message = "$at has uid '$uid', which is not a GUID in braces"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.uid', $null)
    }

    $changed = & $script:PreferenceFileAttribute -Node $Child -Name 'changed'

    if ($null -ne $changed -and $changed -cnotmatch $script:PreferenceFileChangedPattern) {
        $message = "$at has changed '$changed', which is not a time written yyyy-MM-dd HH:mm:ss"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.changed', $null)
    }

    $node = [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceNode'
        Name       = $Child.Name
        Attribute  = $Child.Attribute
        Text       = $null
        Child      = @()
    }
    $State.Collection.Add([pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceCollection'
            Position   = $Position
            Name       = $name
            Key        = $Key
            Path       = [string[]]@($Path)
            Clsid      = $collectionClsid
            Uid        = $uid
            Changed    = $changed
            Comment    = @($Before)
            Node       = $node
        })

    $own = [string[]]@(@($Path) + @($Key))
    $keys = @(& $script:PreferenceFileCollectionKey -Name @(& $script:PreferenceFileCollectionName -Node $Child))
    $filters = [System.Collections.Generic.List[object]]::new()
    $sub = 0
    $firstChild = $true

    foreach ($inside in $Child.Child) {
        if ($inside.Name -ceq $script:PreferenceFileComment) {
            $message = "$at has a comment inside it, which no preference file captured has"
            throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.comment', $null)
        }

        $kind = @($Type.items | Where-Object -FilterScript { $_.element -ceq $inside.Name })

        if ($inside.Name -ceq 'Filters' -and $firstChild) {
            $filters.Add($inside)
        } elseif ($inside.Name -ceq 'Collection') {
            $sub++
            $subArgs = @{
                Child    = $inside
                Where    = $Where
                Type     = $Type
                Before   = @()
                Path     = $own
                Key      = $keys[$sub - 1]
                Position = $sub
                State    = $State
            }
            & $script:PreferenceFileCollection @subArgs
        } elseif ($kind.Count -eq 0) {
            $known = @($Type.items | ForEach-Object -Process { $_.element }) -join ', '
            $message = "$at has a '$($inside.Name)', which is not its first element Filters or a" +
            " $($Type.type) item kind captured ($known)"
            throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.item-kind', $null)
        } else {
            $State.Position++
            $itemAt = "$Where item $($State.Position)"

            # Decision 531: GPMC writes each collection's items before the collections in it.
            if ($sub -gt 0) {
                $message = "$itemAt is an item after a registry collection in collection '$($own -join ' / ')'," +
                ' which GPMC never writes: in GPMC, every item in a collection comes before the collections in it'
                throw [GpoHammerException]::new(
                    $message, 'Codec', $script:PreferenceFileAdr, 'pref.item-order', $null)
            }

            $itemArgs = @{
                Child        = $inside
                Position     = $State.Position
                At           = $itemAt
                Kind         = $kind[0]
                Before       = @()
                InCollection = $own
                Unstamped    = $true
            }
            $State.Item.Add((& $script:PreferenceFileItem @itemArgs))
        }

        $firstChild = $false
    }

    $node.Child = @($filters.ToArray())
}

# The file's bytes to a GpoHammer.PreferenceFile, or a refusal naming what is wrong.
$script:PreferenceFileParse = {
    [CmdletBinding()]
    param ([byte[]]$Byte, [string]$Path)

    $where = & $script:PreferenceFileWhere -Path $Path

    if ($Byte.Length -eq 0) {
        throw [GpoHammerException]::new("$where is empty", 'Codec', $script:PreferenceFileAdr, 'pref.empty', $null)
    }

    $start = 0

    if ($Byte.Length -ge 3 -and $Byte[0] -eq 0xEF -and $Byte[1] -eq 0xBB -and $Byte[2] -eq 0xBF) {
        $start = 3
    } elseif ($Byte.Length -ge 2 -and (($Byte[0] -eq 0xFF -and $Byte[1] -eq 0xFE) -or
            ($Byte[0] -eq 0xFE -and $Byte[1] -eq 0xFF))) {
        $message = "$where starts with a UTF-16 byte order mark; every preference file captured is UTF-8"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.encoding', $null)
    }

    try {
        $text = $script:PreferenceFileUtf8.GetString($Byte, $start, $Byte.Length - $start)
    } catch {
        $message = "$where is not UTF-8: $($_.Exception.GetBaseException().Message)"
        throw [GpoHammerException]::new(
            $message, 'Codec', $script:PreferenceFileAdr, 'pref.not-utf8', $_.Exception)
    }

    # No DTD and no resolver: a preference file has neither, and an entity could reach the network.
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $document = [System.Xml.XmlDocument]::new()
    $document.PreserveWhitespace = $true
    $document.XmlResolver = $null
    $reader = [System.Xml.XmlReader]::Create([System.IO.StringReader]::new($text), $settings)

    try {
        $document.Load($reader)
    } catch {
        $message = "$where is not well-formed XML: $($_.Exception.GetBaseException().Message)"
        throw [GpoHammerException]::new(
            $message, 'Codec', $script:PreferenceFileAdr, 'pref.xml-malformed', $_.Exception)
    } finally {
        $reader.Dispose()
    }

    $comments = [System.Collections.Generic.List[string]]::new()
    $root = $null

    foreach ($node in $document.get_ChildNodes()) {
        $kind = $node.get_NodeType()

        if ($kind -eq [System.Xml.XmlNodeType]::XmlDeclaration) {
            if ($node.Encoding.Length -gt 0 -and $node.Encoding -ine 'utf-8') {
                $message = "$where declares encoding '$($node.Encoding)'; every preference file captured is UTF-8"
                throw [GpoHammerException]::new(
                    $message, 'Codec', $script:PreferenceFileAdr, 'pref.xml-declaration', $null)
            }

            if ($node.Standalone.Length -gt 0) {
                $message = "$where declares standalone, which no preference file captured does"
                throw [GpoHammerException]::new(
                    $message, 'Codec', $script:PreferenceFileAdr, 'pref.xml-declaration', $null)
            }
        } elseif ($kind -eq [System.Xml.XmlNodeType]::Comment -and $null -eq $root) {
            $comments.Add($node.get_Value())
        } elseif ($kind -eq [System.Xml.XmlNodeType]::Comment) {
            $message = "$where has a comment after its root element, which no preference file captured has"
            throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.comment', $null)
        } elseif ($kind -eq [System.Xml.XmlNodeType]::Element) {
            $root = $node
        } elseif ($kind -ne [System.Xml.XmlNodeType]::Whitespace) {
            $message = "$where has a $kind, which no preference file captured has"
            throw [GpoHammerException]::new(
                $message, 'Codec', $script:PreferenceFileAdr, 'pref.xml-construct', $null)
        }
    }

    $rootName = $root.get_Name()
    $type = @($script:PreferenceFileData.types | Where-Object -FilterScript { $_.root -ceq $rootName })

    if ($type.Count -eq 0) {
        $known = @($script:PreferenceFileData.types | ForEach-Object -Process { $_.root }) -join ', '
        $message = "$where has root element '$rootName', which is not a preference type captured ($known)"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.root-type', $null)
    }

    $type = $type[0]
    $tree = & $script:PreferenceFileNode -Element $root -Where $where -Trail ''
    $clsid = & $script:PreferenceFileAttribute -Node $tree -Name 'clsid'

    if (-not (& $script:PreferenceFileSameClsid -Written $clsid -Known $type.clsid)) {
        $message = "$where has root element '$rootName' with clsid '$clsid', which is not the" +
        " $($type.type) preference type's, $($type.clsid)"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.clsid', $null)
    }

    if ($null -ne $tree.Text) {
        $message = "$where has text in its root element, which no preference file captured has"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.xml-construct', $null)
    }

    # Items and collections in document order (collections before what they hold), numbered as read.
    $state = @{
        Item       = [System.Collections.Generic.List[object]]::new()
        Collection = [System.Collections.Generic.List[object]]::new()
        Position   = 0
    }
    $before = [System.Collections.Generic.List[string]]::new()
    $reads = $null -ne $type.PSObject.Properties['collection']
    $topKeys = @(if ($reads) {
            & $script:PreferenceFileCollectionKey -Name @(& $script:PreferenceFileCollectionName -Node $tree)
        })
    $topCount = 0

    foreach ($child in $tree.Child) {
        if ($child.Name -ceq $script:PreferenceFileComment) {
            $before.Add($child.Text)
            continue
        }

        if ($reads -and $child.Name -ceq 'Collection') {
            $topCount++
            $collectionArgs = @{
                Child    = $child
                Where    = $where
                Type     = $type
                Before   = @($before.ToArray())
                Path     = @()
                Key      = $topKeys[$topCount - 1]
                Position = $topCount
                State    = $state
            }
            & $script:PreferenceFileCollection @collectionArgs
            $before.Clear()
            continue
        }

        $state.Position++
        $at = "$where item $($state.Position)"
        $kind = @($type.items | Where-Object -FilterScript { $_.element -ceq $child.Name })

        if ($kind.Count -eq 0) {
            $message = if ($child.Name -ceq 'Collection') {
                "$at is a registry collection, which is not supported: in GPMC," +
                ' move its items out of the collection and put its targets on each item'
            } else {
                $known = @($type.items | ForEach-Object -Process { $_.element }) -join ', '
                "$at is a '$($child.Name)', which is not a $($type.type) item kind captured ($known)"
            }
            throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.item-kind', $null)
        }

        if ($topCount -gt 0) {
            $message = "$at is an item after a registry collection, which GPMC never writes: in GPMC," +
            ' every item outside a collection comes before the first collection'
            throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.item-order', $null)
        }

        $itemArgs = @{
            Child        = $child
            Position     = $state.Position
            At           = $at
            Kind         = $kind[0]
            Before       = @($before.ToArray())
            InCollection = @()
            Unstamped    = $reads
        }
        $state.Item.Add((& $script:PreferenceFileItem @itemArgs))
        $before.Clear()
    }

    if ($before.Count -gt 0) {
        $message = "$where has a comment after its last preference item, which no preference file captured has"
        throw [GpoHammerException]::new($message, 'Codec', $script:PreferenceFileAdr, 'pref.comment', $null)
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceFile'
        Path       = $Path
        Type       = $type.type
        Clsid      = $clsid
        Attribute  = $tree.Attribute
        Comment    = @($comments.ToArray())
        Collection = @($state.Collection.ToArray())
        Item       = @($state.Item.ToArray())
    }
}

# One node and its children, through .NET's writer.
$script:PreferenceFileWriteNode = {
    [CmdletBinding()]
    param ([System.Xml.XmlWriter]$Writer, [object]$Node)

    if ($Node.Name -ceq $script:PreferenceFileComment) {
        $Writer.WriteComment($Node.Text)
    } else {
        $Writer.WriteStartElement($Node.Name)

        foreach ($attribute in $Node.Attribute) {
            $Writer.WriteAttributeString($attribute.Name, $attribute.Value)
        }

        if (-not [string]::IsNullOrEmpty($Node.Text)) {
            $Writer.WriteString($Node.Text)
        }

        foreach ($child in $Node.Child) {
            & $script:PreferenceFileWriteNode -Writer $Writer -Node $child
        }

        $Writer.WriteEndElement()
    }
}

# An item's collection key path, or an empty list at the top or for an item built without one.
$script:PreferenceFileItemPath = {
    [CmdletBinding()]
    param ([object]$Item)

    , [string[]]@($Item.PSObject.Properties['Collection']?.Value | Where-Object -FilterScript { $null -ne $_ })
}

# One collection to write, with its paths as texts (decision 531): Path is its parent's key path
# (none for one built without it), Key its own (its Name when built without one), Own and Parent
# those as path texts, Shown its key path for a message, and Number its place in the list given.
$script:PreferenceFileWriteEntry = {
    [CmdletBinding()]
    param ([object]$Collection, [int]$Number)

    $parentPath = [string[]]@($Collection.PSObject.Properties['Path']?.Value | Where-Object -FilterScript {
            $null -ne $_
        })
    $ownKey = $Collection.PSObject.Properties['Key']?.Value

    if ($null -eq $ownKey) {
        $ownKey = $Collection.Name
    }

    $ownPath = [string[]]@(@($parentPath) + @([string]$ownKey))

    [pscustomobject]@{
        Collection = $Collection
        Number     = $Number
        Path       = $parentPath
        Own        = & $script:PreferenceFilePathText -Part $ownPath
        Parent     = & $script:PreferenceFilePathText -Part $parentPath
        Shown      = $ownPath -join ' / '
    }
}

# One level of the tree: the items whose path is Parent, in the order given, then the collections
# whose parent is Parent, in the order given, each with its own level inside it. Each item and
# collection is added to $Written as written. A collection's name is its Node's, or its Name when
# its Node has none, written after the clsid.
$script:PreferenceFileWriteLevel = {
    [CmdletBinding()]
    param (
        [System.Xml.XmlWriter]$Writer, [string]$Parent, [object[]]$Entries, [object[]]$Items, [hashtable]$Written
    )

    foreach ($one in $Items) {
        if ([string]::Equals($one.In, $Parent, [System.StringComparison]::Ordinal)) {
            foreach ($comment in $one.Item.Comment) {
                $Writer.WriteComment($comment)
            }

            & $script:PreferenceFileWriteNode -Writer $Writer -Node $one.Item.Node
            $Written.Item.Add($one.Item)
        }
    }

    foreach ($entry in $Entries) {
        if ([string]::Equals($entry.Parent, $Parent, [System.StringComparison]::Ordinal)) {
            $collection = $entry.Collection
            $Written.Collection.Add($entry)

            foreach ($comment in $collection.Comment) {
                $Writer.WriteComment($comment)
            }

            $Writer.WriteStartElement($collection.Node.Name)
            $nameDue = @($collection.Node.Attribute | Where-Object -FilterScript {
                    $_.Name -ceq 'name'
                }).Count -eq 0

            foreach ($attribute in $collection.Node.Attribute) {
                $Writer.WriteAttributeString($attribute.Name, $attribute.Value)

                if ($nameDue -and $attribute.Name -ceq 'clsid') {
                    $Writer.WriteAttributeString('name', $collection.Name)
                    $nameDue = $false
                }
            }

            if ($nameDue) {
                $Writer.WriteAttributeString('name', $collection.Name)
            }

            foreach ($child in $collection.Node.Child) {
                & $script:PreferenceFileWriteNode -Writer $Writer -Node $child
            }

            $levelArgs = @{
                Writer  = $Writer
                Parent  = $entry.Own
                Entries = $Entries
                Items   = $Items
                Written = $Written
            }
            & $script:PreferenceFileWriteLevel @levelArgs
            $Writer.WriteEndElement()
        }
    }
}


function Get-PreferenceFile {
    <#
        .SYNOPSIS
            Decodes a preference file into its preference type and its ordered preference items.

        .DESCRIPTION
            Returns one GpoHammer.PreferenceFile: Path (empty when given bytes), Type (the
            preference type, as its folder is named: Drives, Registry, ScheduledTasks, Services),
            Clsid (the root's, as written), Attribute (the root's attributes, clsid included),
            Comment (the comments before the root element, as written) and Item, the
            GpoHammer.PreferenceItem items in file order, which is the order a client applies them.

            An item holds Position (1-based), Kind (its element's name), Clsid, Name, Uid and
            Changed (its attributes, as written), Comment (the comments just before it) and Node.
            Node is what is written; the other properties are read from it. A
            GpoHammer.PreferenceNode holds Name, Attribute (GpoHammer.PreferenceAttribute items,
            Name and Value, in order), Text (the element's text as written, or null) and Child (its
            child nodes in order). A comment inside an item is a node named '#comment' whose Text
            is the comment. Whitespace between elements is layout, and is not kept.

            A Registry file may hold collections, nested to any depth: Collection lists each as a
            GpoHammer.PreferenceCollection, in document order (a collection before what it holds):
            Name, Clsid, Uid and Changed as written or null, Key, Path, Position, Comment, and
            Node, the element's attributes and Filters, without its items or collections. Key
            tells apart siblings of one name: a collection's name, or for the second and later of
            one name in its parent "<name> (2)", "(3)" and on, skipping any name a sibling has
            and any key already given. Path is the key path of the collection it sits in, as a
            string array, empty at the top; Position is its place among its siblings. Their items
            are in Item, in document order, each with Collection, the key path of the collection
            it sits in, or an empty list at the top of the file. An item in a Registry file may
            have no uid or changed time, as the Registry Wizard writes it. Collection is empty in
            every other file.

            A file read by path that holds nothing but blank space (no bytes included) reads as
            its type's file with no item, the type taken from the file name (Drives.xml: Drives).

            Refused with a GpoHammerException, Category Codec, naming the file and item: empty
            bytes, a UTF-16 byte order mark, bytes that are not UTF-8, XML that is not well-formed
            (a DTD included), an encoding other than UTF-8 declared, standalone declared, a
            processing instruction or CDATA section, a comment after the last item or inside a
            collection, a namespace, a preference type or item kind not captured, a registry
            collection in a type without them, an item after a collection at any level, a
            collection without a name, a clsid that is not its type's or kind's, text in the root
            or beside child elements, an item without a name, a uid that is not a GUID in braces
            (or none, outside a Registry file), a changed time not written yyyy-MM-dd
            HH:mm:ss (or none, outside a Registry file), and a cpassword (MS14-025) anywhere but an
            empty one on a Groups file's User item's Properties, as GPMC writes it (project
            decision 191).

        .PARAMETER Byte
            The file's bytes, which is how the engine reads a file it fetched from SYSVOL.

        .PARAMETER Path
            Path to a preference file. Read with -AsByteStream; nothing is written.

        .EXAMPLE
            $file = Get-PreferenceFile -Path $drivesPath

            $file.Item | Format-Table Position, Kind, Name, Uid, Changed

            Decodes one Drives file and lists its drive maps in the order the client applies them.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding(DefaultParameterSetName = 'Byte')]
    [OutputType('GpoHammer.PreferenceFile')]
    param (
        # The preference file as a byte array.
        [Parameter(Mandatory, ParameterSetName = 'Byte')]
        [AllowEmptyCollection()]
        [byte[]]$Byte,

        # Path of the preference file to read.
        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $bytes = $Byte
        $sourcePath = ''

        if ($PSCmdlet.ParameterSetName -eq 'Path') {
            $bytes = [byte[]]@(Get-Content -LiteralPath $Path -AsByteStream)
            $sourcePath = (Resolve-Path -LiteralPath $Path).ProviderPath
        }

        $replacement = [byte[]]@(& $script:PreferenceFileNoSetting -Byte $bytes -Path $sourcePath)

        if ($replacement.Length -gt 0) {
            $bytes = $replacement
        }

        & $script:PreferenceFileParse -Byte $bytes -Path $sourcePath
    }
}


function Set-PreferenceFile {
    <#
        .SYNOPSIS
            Encodes a preference file as UTF-8 bytes in .NET's XML form.

        .DESCRIPTION
            Writes the whole file with .NET's XML writer, as GPMC rewrites a file it saves
            (decision 125): the declaration, then the comments before the root, the root element
            named for the preference type with its attributes, and each item's comments and node
            in order. UTF-8 without a byte order mark, CRLF line ends and a final CRLF, one tab per
            level; an empty element is written with " />", where GPMC writes "/>".

            Each item's node is what is written. Nothing is added or changed: a new or edited
            item's uid and changed time are its preference type's to set. The bytes are then
            parsed, so encode is exactly as strict as decode, and refused when the file's Type or
            Clsid, or an item's Kind, Clsid, Name, Uid or Changed, is not what its node says.

            Registry collections are written as a tree from each one's Path and Key (one built
            without them sits at the top, keyed by its Name): at each level the items whose Collection is
            that path, in Item order, then the collections whose Path is it, in Collection order,
            each holding its own. A collection's name attribute is its Node's, or its Name when
            the Node has none. Refused: an item or collection whose path no collection has, two
            collections with one key path, and keys, paths or item paths that the written nodes
            do not read back as.

        .PARAMETER PreferenceFile
            A GpoHammer.PreferenceFile from Get-PreferenceFile, or one built in its shape.

        .EXAMPLE
            [byte[]]$bytes = Set-PreferenceFile -PreferenceFile $file

            Returns the file's bytes, ready for the adapter that writes SYSVOL.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        # The preference file to encode.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.PreferenceFile')]
        [pscustomobject]$PreferenceFile
    )

    process {
        $type = @($script:PreferenceFileData.types | Where-Object -FilterScript {
                $_.type -ceq $PreferenceFile.Type
            })

        if ($type.Count -eq 0) {
            $message = "Preference type '$($PreferenceFile.Type)' is not one captured"
            throw [GpoHammerException]::new(
                $message, 'Codec', $script:PreferenceFileAdr, 'pref.guard-write', $null)
        }

        $settings = [System.Xml.XmlWriterSettings]::new()
        $settings.Encoding = [System.Text.UTF8Encoding]::new($false)
        $settings.Indent = $true
        $settings.IndentChars = "`t"
        $settings.NewLineChars = "`r`n"
        $settings.NewLineHandling = [System.Xml.NewLineHandling]::Replace
        $stream = [System.IO.MemoryStream]::new()
        $writer = [System.Xml.XmlWriter]::Create($stream, $settings)

        try {
            $writer.WriteStartDocument()

            foreach ($comment in $PreferenceFile.Comment) {
                $writer.WriteComment($comment)
            }

            $writer.WriteStartElement($type[0].root)

            foreach ($attribute in $PreferenceFile.Attribute) {
                $writer.WriteAttributeString($attribute.Name, $attribute.Value)
            }

            # Decisions 529, 531: each level's items first, then its collections, each holding its own.
            # A file built without a Collection property has none.
            $held = @($PreferenceFile.PSObject.Properties['Collection']?.Value | Where-Object -FilterScript {
                    $null -ne $_
                })
            $entries = @(for ($index = 0; $index -lt $held.Count; $index++) {
                    & $script:PreferenceFileWriteEntry -Collection $held[$index] -Number ($index + 1)
                })
            # Ordinal: a hashtable ignores case, and a culture comparison ignores the NULs in a path text.
            $paths = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)

            foreach ($entry in $entries) {
                if ($paths.ContainsKey($entry.Own)) {
                    $message = "Preference file collection $($entry.Number) has path '$($entry.Shown)', which" +
                    " collection $($paths[$entry.Own]) has"
                    throw [GpoHammerException]::new(
                        $message, 'Codec', $script:PreferenceFileAdr, 'pref.guard-write', $null)
                }

                $paths[$entry.Own] = $entry.Number
            }

            foreach ($entry in $entries) {
                if ($entry.Parent.Length -gt 0 -and -not $paths.ContainsKey($entry.Parent)) {
                    $message = "Preference file collection $($entry.Number) ('$($entry.Shown)') is in collection" +
                    " '$($entry.Path -join ' / ')', which the file does not hold"
                    throw [GpoHammerException]::new(
                        $message, 'Codec', $script:PreferenceFileAdr, 'pref.guard-write', $null)
                }
            }

            $items = @(foreach ($item in $PreferenceFile.Item) {
                    $in = & $script:PreferenceFileItemPath -Item $item
                    $inText = & $script:PreferenceFilePathText -Part $in

                    if ($inText.Length -gt 0 -and -not $paths.ContainsKey($inText)) {
                        $message = "Preference file item $($item.Position) names collection" +
                        " '$($in -join ' / ')', which the file does not hold"
                        throw [GpoHammerException]::new(
                            $message, 'Codec', $script:PreferenceFileAdr, 'pref.guard-write', $null)
                    }

                    [pscustomobject]@{ Item = $item; In = $inText }
                })
            $written = @{
                Collection = [System.Collections.Generic.List[object]]::new()
                Item       = [System.Collections.Generic.List[object]]::new()
            }
            $levelArgs = @{
                Writer  = $writer
                Parent  = ''
                Entries = $entries
                Items   = $items
                Written = $written
            }
            & $script:PreferenceFileWriteLevel @levelArgs
            $writer.WriteEndElement()
            $writer.WriteEndDocument()
            $writer.Flush()
        } catch {
            $message = "Preference file cannot be written: $($_.Exception.GetBaseException().Message)"
            throw [GpoHammerException]::new(
                $message, 'Codec', $script:PreferenceFileAdr, 'pref.guard-write-io', $_.Exception)
        } finally {
            $writer.Dispose()
        }

        # GPMC ends the file with a line break; .NET's writer does not.
        $stream.Write([byte[]](13, 10), 0, 2)
        [byte[]]$bytes = $stream.ToArray()
        $built = & $script:PreferenceFileParse -Byte $bytes -Path ''

        # The root is named for Type, so only Clsid can disagree with what was written.
        if ($built.Clsid -cne $PreferenceFile.Clsid) {
            $message = "Preference file's Clsid '$($PreferenceFile.Clsid)' is not its root's, '$($built.Clsid)'"
            throw [GpoHammerException]::new(
                $message, 'Codec', $script:PreferenceFileAdr, 'pref.guard-write', $null)
        }

        # Compared in the order written: each level's items before its collections, whatever the
        # Item order given.
        $given = @($written.Item.ToArray())

        if ($built.Item.Count -ne $given.Count) {
            $message = "Preference file has $($given.Count) items, but its nodes hold $($built.Item.Count)"
            throw [GpoHammerException]::new(
                $message, 'Codec', $script:PreferenceFileAdr, 'pref.guard-write', $null)
        }

        # Item paths first: a collection whose node reads back as another key moves its items too, and
        # the item names it. The collection check then sees a collection that holds no item.
        for ($index = 0; $index -lt $given.Count; $index++) {
            $heldIn = & $script:PreferenceFileItemPath -Item $given[$index]
            $builtIn = & $script:PreferenceFileItemPath -Item $built.Item[$index]
            $builtInText = & $script:PreferenceFilePathText -Part $builtIn

            $heldInText = & $script:PreferenceFilePathText -Part $heldIn

            if (-not [string]::Equals($builtInText, $heldInText, [System.StringComparison]::Ordinal)) {
                $message = "Preference file item $($index + 1)'s collection '$($heldIn -join ' / ')' is not its" +
                " node's, '$($builtIn -join ' / ')'"
                throw [GpoHammerException]::new(
                    $message, 'Codec', $script:PreferenceFileAdr, 'pref.guard-write', $null)
            }
        }

        $heldKeys = @($written.Collection | ForEach-Object -Process { $_.Shown })
        $builtKeys = @($built.Collection | ForEach-Object -Process { (@($_.Path) + @($_.Key)) -join ' / ' })
        $heldText = @($written.Collection | ForEach-Object -Process { $_.Own }) -join "`n"
        $builtText = @($built.Collection | ForEach-Object -Process {
                & $script:PreferenceFilePathText -Part (@($_.Path) + @($_.Key))
            }) -join "`n"

        if (-not [string]::Equals($builtText, $heldText, [System.StringComparison]::Ordinal)) {
            $message = "Preference file's collections '$($heldKeys -join "', '")' are not its nodes'," +
            " '$($builtKeys -join "', '")'"
            throw [GpoHammerException]::new(
                $message, 'Codec', $script:PreferenceFileAdr, 'pref.guard-write', $null)
        }

        for ($index = 0; $index -lt $given.Count; $index++) {
            foreach ($name in 'Kind', 'Clsid', 'Name', 'Uid', 'Changed') {
                $held = $built.Item[$index].$name

                if ($held -cne $given[$index].$name) {
                    $message = "Preference file item $($index + 1)'s $name '$($given[$index].$name)' is not its" +
                    " node's, '$held'"
                    throw [GpoHammerException]::new(
                        $message, 'Codec', $script:PreferenceFileAdr, 'pref.guard-write', $null)
                }
            }
        }

        Write-Output -InputObject $bytes -NoEnumerate
    }
}
