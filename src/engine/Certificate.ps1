# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Certificates - project decision 118, ADR-0008 rules 15 to 18.
#
# A certificate in Public Key Policies is a set of Registry.pol records the public key editor writes:
# a Blob under SystemCertificates\<store>\Certificates\<thumbprint>, EFS's EFSBlob, WIP's
# RecoveryAgent, and the editor's key-only records. This file reads a side's records into
# certificates (the claim), builds those records from certificates, and compares the two. Pure: the
# certificate files are read by src/adapters/DeclarationSet.ps1.
#
# Formats: MS-GPEF 2.2.1.1.1.1 (certificate blob properties, KEY_PROV_INFO), 2.2.1.2.1 (EfsBlob) and
# 2.2.1.2.2 (EfsKey); where MS-GPEF and GPMC differ (properties 15, 20 and 92), GPMC's captures
# (tests/fixtures/certificates/, docs/reference/live-probes.md section Certificate probe) decide.

$script:CertificateAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:CertificateRoot = 'Software\Policies\Microsoft\SystemCertificates'
$script:CertificateAgentKey = 'Software\Policies\Microsoft\Cryptography\NProtect'
$script:CertificateAgentValue = 'RecoveryAgent'
$script:CertificateAgentPrefix = 'DRACERTIFICATE=KeyId:'
$script:CertificateEfsValue = 'EFSBlob'
$script:CertificateBlobValue = 'Blob'
$script:CertificateKeyKind = @('Certificates', 'CRLs', 'CTLs')
$script:CertificateKeyOnlyReason = 'some of the public key editor''s key-only records are missing; apply adds ' +
'them, as GPMC writes on any edit of Public Key Policies'
$script:CertificateEmptyAgentReason = 'an empty RecoveryAgent is what GPMC leaves when its Windows Information ' +
'Protection recovery agent is removed; apply deletes it'

# Per side (decision 118 items 2 and 12): the stores a certificate may be in, in the order a
# definition lists them, and the stores whose Certificates, CRLs and CTLs keys the editor writes.
$script:CertificateSide = @{
    Machine = [pscustomobject]@{
        Store    = @('Root', 'CA', 'TrustedPublisher', 'Disallowed', 'TrustedPeople', 'FVE', 'FVE_NKP', 'DPNGRA',
            'EFS')
        KeyStore = @('ACRS', 'CA', 'Disallowed', 'DPNGRA', 'FVE', 'FVE_NKP', 'Root', 'Trust', 'TrustedPeople',
            'TrustedPublisher')
    }
    User    = [pscustomobject]@{
        Store    = @('TrustedPeople')
        KeyStore = @('Trust', 'TrustedPeople')
    }
}

# The properties GPMC writes when it imports a certificate into each store, in its order
# (decision 118 build choice 5). EFS takes 2 first when the agent has a key provider. A trust store
# takes 107, SHA-256 of the certificate, where GPMC once wrote 4, its MD5 (decision 608 item 1).
$script:CertificateTrustProperty = @(107, 15, 20, 25, 3, 92, 32)
$script:CertificateProperty = @{
    Root             = $script:CertificateTrustProperty
    CA               = $script:CertificateTrustProperty
    TrustedPublisher = $script:CertificateTrustProperty
    Disallowed       = $script:CertificateTrustProperty
    TrustedPeople    = $script:CertificateTrustProperty
    FVE              = @(3, 32)
    FVE_NKP          = @(3, 32)
    EFS              = @(3, 32)
    DPNGRA           = @(20, 3, 32)
}
$script:CertificateKeyProviderId = 2
$script:CertificateDerId = 32
# The properties derived from the certificate, which a blob may hold in any order and subset
# (decision 118 item 9).
# Property 4 (MD5) and 107 (SHA-256) are each read; either is the certificate hash (decision 608).
$script:CertificateDerivedId = @(3, 4, 15, 20, 25, 92, 107)
# The properties GPMC's Properties dialog sets (decision 608 item 3), in the order apply writes them,
# before the derived ones. Only the five trust stores take them. Field is the name on the certificate
# object; What names the property in a refusal.
$script:CertificateDialog = @(
    [pscustomobject]@{ Id = 11; Field = 'FriendlyName'; What = 'friendly name' }
    [pscustomobject]@{ Id = 13; Field = 'Description'; What = 'description' }
    [pscustomobject]@{ Id = 9; Field = 'Purposes'; What = 'list of purposes' }
    [pscustomobject]@{ Id = 83; Field = 'EvPolicies'; What = 'list of extended validation policies' }
    [pscustomobject]@{ Id = 23; Field = 'CrossCertificateUrls'; What = 'list of cross-certificate URLs' }
    [pscustomobject]@{ Id = 81; Field = 'OcspUrls'; What = 'list of OCSP URLs' }
    [pscustomobject]@{ Id = 82; Field = 'DisableCrl'; What = 'empty flag' }
)
$script:CertificateDialogStore = @('Root', 'CA', 'TrustedPublisher', 'Disallowed', 'TrustedPeople')
# GPMC's fixed parts: the sync time of the cross-certificate URLs, in seconds, as a DER INTEGER, and
# the qualifier of each extended validation policy, an OID with the BIT STRING 00 C0.
$script:CertificateSyncTime = [byte[]](0x02, 0x02, 0x70, 0x80)
$script:CertificateEvQualifier = '1.3.6.1.4.1.311.60.1.1'
$script:CertificateOcspMethod = '1.3.6.1.5.5.7.48.1'
$script:CertificateOidPattern = '^(?:[01]\.(?:[0-9]|[1-3][0-9])|2\.(?:0|[1-9][0-9]{0,17}))' +
'(?:\.(?:0|[1-9][0-9]{0,17}))*$'
$script:CertificateUrlPattern = '^[!-~]+$'
# Per key algorithm, the signature algorithms supported in a trust store and the hash property 15
# takes for each: RSA with SHA-1 and SHA-256 are seen in GPOs (decisions 118, 538), the others
# measured from crypt32.dll alone (decision 539).
$script:CertificateRsa = '1.2.840.113549.1.1.1'
$script:CertificateEc = '1.2.840.10045.2.1'
$script:CertificateSignatureHash = @{
    $script:CertificateRsa = @{
        '1.2.840.113549.1.1.5'  = 'SHA1'
        '1.2.840.113549.1.1.11' = 'SHA256'
        '1.2.840.113549.1.1.12' = 'SHA384'
        '1.2.840.113549.1.1.13' = 'SHA512'
    }
    $script:CertificateEc  = @{
        '1.2.840.10045.4.3.2' = 'SHA256'
        '1.2.840.10045.4.3.3' = 'SHA384'
        '1.2.840.10045.4.3.4' = 'SHA512'
    }
}
# The key length of each curve supported (decision 539), by the key's parameters, in hex: the DER
# of the curve's name. P-256, P-384 and P-521.
$script:CertificateCurveBit = @{
    '06082A8648CE3D030107' = 256
    '06052B81040022'       = 384
    '06052B81040023'       = 521
}
$script:CertificateSupported = 'an RSA key signed with SHA-1, SHA-256, SHA-384 or SHA-512, or a P-256, ' +
'P-384 or P-521 key signed with ECDSA and SHA-256, SHA-384 or SHA-512'

# A store's name as the definition spells it, from any case; null for a store not on the side.
$script:CertificateStoreName = {
    [CmdletBinding()]
    param ([string]$Side, [string]$Store)

    foreach ($name in $script:CertificateSide[$Side].Store) {
        if ($name -eq $Store) {
            $name
        }
    }
}

# A record's key and value name as one string, ignoring case.
$script:CertificateRecordName = {
    [CmdletBinding()]
    param ([object]$Record)

    $Record.Key.ToUpperInvariant() + "`n" + $Record.Value.ToUpperInvariant()
}

# The certificate in exactly these bytes, one DER element; refused with the text given, Category as
# given, when they are not one, or hold more after it (whose thumbprint would not be the file's).
$script:CertificateX509 = {
    [CmdletBinding()]
    param ([byte[]]$Der, [string]$Refusal, [string]$Category, [Parameter(Mandatory)][string]$Code)

    try {
        $reader = [System.Formats.Asn1.AsnReader]::new($Der, [System.Formats.Asn1.AsnEncodingRules]::DER)
        $null = $reader.ReadEncodedValue()
        $x509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Der)
    } catch [System.Security.Cryptography.CryptographicException], [System.Formats.Asn1.AsnContentException] {
        throw [GpoHammerException]::new($Refusal, $Category, $script:CertificateAdr, $Code, $_.Exception)
    }

    if ($reader.HasData) {
        throw [GpoHammerException]::new($Refusal, $Category, $script:CertificateAdr, $Code, $null)
    }

    $x509
}

# The values of the derived properties (decision 118 items 1 and 9), by ID: 3 SHA-1 of the
# certificate, 4 MD5 of it, 15 its signed part under its signature's hash, 20 its subject key
# identifier or else the SHA-1 of its SubjectPublicKeyInfo, 25 MD5 of the public key's bits, 92 the
# key length in bits, 107 SHA-256 of the certificate (decision 608). Both 15 and 92 are $null for a key
# that is neither RSA nor on a supported curve, and 15 also for a signature not in
# CertificateSignatureHash for the key (decision 539).
$script:CertificateDerived = {
    [CmdletBinding()]
    param ([byte[]]$Der)

    $x509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Der)
    $values = [Dictionary[int, byte[]]]::new()
    $values[3] = [System.Security.Cryptography.SHA1]::HashData($Der)
    $values[4] = [System.Security.Cryptography.MD5]::HashData($Der)
    $values[107] = [System.Security.Cryptography.SHA256]::HashData($Der)
    $values[15] = $null
    $values[92] = $null
    $reader = [System.Formats.Asn1.AsnReader]::new($Der, [System.Formats.Asn1.AsnEncodingRules]::DER)
    $signed = $reader.ReadSequence().ReadEncodedValue().ToArray()
    $keyOid = $x509.PublicKey.Oid.Value
    $bits = $null

    if ($keyOid -eq $script:CertificateRsa) {
        $bits = $x509.PublicKey.GetRSAPublicKey().KeySize
    } elseif ($keyOid -eq $script:CertificateEc) {
        $curve = [System.Convert]::ToHexString($x509.PublicKey.EncodedParameters.RawData)
        $bits = $script:CertificateCurveBit[$curve]
    }

    if ($null -ne $bits) {
        $values[92] = [System.BitConverter]::GetBytes([uint32]$bits)
        $hash = $script:CertificateSignatureHash[$keyOid][$x509.SignatureAlgorithm.Value]

        if ($null -ne $hash) {
            $hasher = [System.Security.Cryptography.IncrementalHash]::CreateHash($hash)
            $hasher.AppendData($signed)
            $values[15] = $hasher.GetHashAndReset()
        }
    }

    $identifier = $null

    foreach ($extension in $x509.Extensions) {
        if ($extension.Oid.Value -eq '2.5.29.14') {
            $subjectKey = [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new(
                $extension, $false)
            $identifier = [System.Convert]::FromHexString($subjectKey.SubjectKeyIdentifier)
        }
    }

    if ($null -eq $identifier) {
        $identifier = [System.Security.Cryptography.SHA1]::HashData($x509.PublicKey.ExportSubjectPublicKeyInfo())
    }

    $values[20] = $identifier
    $values[25] = [System.Security.Cryptography.MD5]::HashData($x509.PublicKey.EncodedKeyValue.RawData)
    Write-Output -InputObject $values -NoEnumerate
}

# Little-endian 32-bit integers and byte runs, as one byte array.
$script:CertificateBytes = {
    [CmdletBinding()]
    param ([object[]]$Part)

    $stream = [System.IO.MemoryStream]::new()

    foreach ($piece in $Part) {
        # Assigned in each branch: an if expression would unroll an empty array to $null.
        if ($piece -is [byte[]]) {
            $bytes = $piece
        } else {
            $bytes = [System.BitConverter]::GetBytes([uint32]$piece)
        }

        $stream.Write($bytes, 0, $bytes.Length)
    }

    Write-Output -InputObject $stream.ToArray() -NoEnumerate
}

# A certificate blob from its properties, each { Id, Data }: (ID, 1, length, data) in turn
# (MS-GPEF 2.2.1.1.1.1).
$script:CertificateBlobBytes = {
    [CmdletBinding()]
    param ([object[]]$Property)

    $parts = foreach ($item in $Property) {
        $item.Id
        1
        $item.Data.Length
        , [byte[]]$item.Data
    }

    & $script:CertificateBytes -Part @($parts)
}

# A certificate blob's properties, each { Id, Reserved, Data }, in order; $null when the bytes are
# not a run of whole properties.
$script:CertificateBlobRead = {
    [CmdletBinding()]
    param ([byte[]]$Data)

    $found = [List[object]]::new()
    $at = 0
    $whole = $true

    while ($at -lt $Data.Length) {
        if ($at + 12 -gt $Data.Length) {
            $whole = $false
            break
        }

        $length = [System.BitConverter]::ToUInt32($Data, $at + 8)

        if ($at + 12 + [long]$length -gt $Data.Length) {
            $whole = $false
            break
        }

        $value = [byte[]]::new($length)
        [System.Array]::Copy($Data, $at + 12, $value, 0, $length)
        $found.Add([pscustomobject]@{
                Id       = [int][System.BitConverter]::ToUInt32($Data, $at)
                Reserved = [System.BitConverter]::ToUInt32($Data, $at + 4)
                Data     = $value
            })
        $at += 12 + $length
    }

    if ($whole) {
        Write-Output -InputObject $found.ToArray() -NoEnumerate
    }
}

# One DER element: its tag, its length (short form below 128, else the fewest bytes that hold it) and
# its content.
$script:CertificateDerElement = {
    [CmdletBinding()]
    param ([byte]$Tag, [byte[]]$Content)

    $head = [List[byte]]::new()
    $head.Add($Tag)

    if ($Content.Length -lt 128) {
        $head.Add([byte]$Content.Length)
    } else {
        $size = [List[byte]]::new()

        for ($rest = $Content.Length; $rest -gt 0; $rest = $rest -shr 8) {
            $size.Insert(0, [byte]($rest -band 255))
        }

        $head.Add([byte](128 + $size.Count))
        $head.AddRange($size)
    }

    $head.AddRange($Content)
    Write-Output -InputObject $head.ToArray() -NoEnumerate
}

# A DER sequence, tag 0x30, of these elements in order.
$script:CertificateDerSequence = {
    [CmdletBinding()]
    param ([List[byte[]]]$Item)

    $body = [List[byte]]::new()

    foreach ($one in $Item) {
        $body.AddRange($one)
    }

    & $script:CertificateDerElement -Tag 0x30 -Content $body.ToArray()
}

# An object identifier, from its dotted text, as a DER element.
$script:CertificateDerOid = {
    [CmdletBinding()]
    param ([string]$Oid)

    $arc = [List[uint64]]::new()

    foreach ($part in $Oid.Split('.')) {
        $arc.Add([uint64]::Parse($part, [System.Globalization.CultureInfo]::InvariantCulture))
    }

    $values = [List[uint64]]::new()
    $values.Add([uint64]($arc[0] * 40 + $arc[1]))

    for ($index = 2; $index -lt $arc.Count; $index++) {
        $values.Add($arc[$index])
    }

    $content = [List[byte]]::new()

    foreach ($value in $values) {
        $groups = [List[byte]]::new()
        $groups.Add([byte]($value -band 127))

        for ($rest = $value -shr 7; $rest -gt 0; $rest = $rest -shr 7) {
            $groups.Insert(0, [byte](($rest -band 127) -bor 128))
        }

        $content.AddRange($groups)
    }

    & $script:CertificateDerElement -Tag 6 -Content $content.ToArray()
}

# An object identifier's dotted text, from its DER content; nothing when the content is not one.
$script:CertificateDerOidText = {
    [CmdletBinding()]
    param ([byte[]]$Content)

    $values = [List[uint64]]::new()
    $current = [uint64]0
    $width = 0
    $good = $Content.Length -gt 0

    foreach ($octet in $Content) {
        $current = ($current -shl 7) -bor ($octet -band 127)
        $width++

        if ($octet -lt 128) {
            $values.Add($current)
            $current = [uint64]0
            $width = 0
        } elseif ($width -ge 9) {
            $good = $false
            break
        }
    }

    if ($good -and $width -eq 0) {
        $first = $values[0]
        $text = if ($first -lt 40) {
            "0.$first"
        } elseif ($first -lt 80) {
            '1.' + ($first - 40)
        } else {
            '2.' + ($first - 80)
        }

        for ($index = 1; $index -lt $values.Count; $index++) {
            $text += '.' + $values[$index]
        }

        $text
    }
}

# A uniform resource identifier's text from a [6] element's content: printable ASCII with no space;
# nothing otherwise.
$script:CertificateDerUrlText = {
    [CmdletBinding()]
    param ([byte[]]$Content)

    $text = [System.Text.Encoding]::Latin1.GetString($Content)

    if ($text -cmatch $script:CertificateUrlPattern) {
        $text
    }
}

# One DER element read from Data between At and End: { Tag, Content, Child, Next }, Child the
# elements inside a sequence (tag 0x30) and Next the offset after it. Nothing when the bytes are not
# one whole element, or nest more than eight deep. Lengths of up to three bytes.
$script:CertificateDerNode = {
    [CmdletBinding()]
    param ([byte[]]$Data, [int]$At, [int]$End, [int]$Depth)

    $node = $null

    if ($At + 2 -le $End -and $Depth -lt 8) {
        $tag = $Data[$At]
        $first = $Data[$At + 1]
        $start = $At + 2
        $length = [long]$first
        $good = $true

        if ($first -ge 128) {
            $count = $first - 128
            $length = 0L

            if ($count -eq 0 -or $count -gt 3 -or $start + $count -gt $End) {
                $good = $false
            } else {
                for ($index = 0; $index -lt $count; $index++) {
                    $length = $length * 256 + $Data[$start + $index]
                }

                $start += $count
            }
        }

        if ($good -and $start + $length -le $End) {
            $content = [byte[]]::new($length)
            [System.Array]::Copy($Data, [int]$start, $content, 0, [int]$length)
            $list = [List[object]]::new()
            $inner = $start

            while ($tag -eq 0x30 -and $good -and $inner -lt $start + $length) {
                $nodeArgs = @{ Data = $Data; At = $inner; End = $start + $length; Depth = $Depth + 1 }
                $part = & $script:CertificateDerNode @nodeArgs

                if ($null -eq $part) {
                    $good = $false
                } else {
                    $list.Add($part)
                    $inner = $part.Next
                }
            }

            if ($good) {
                $node = [pscustomobject]@{
                    Tag     = [int]$tag
                    Content = $content
                    Child   = $list.ToArray()
                    Next    = [int]($start + $length)
                }
            }
        }
    }

    $node
}

# The one DER element these bytes are, as CertificateDerNode gives it; nothing when they hold more or
# less than one.
$script:CertificateDerRead = {
    [CmdletBinding()]
    param ([byte[]]$Data)

    $node = & $script:CertificateDerNode -Data $Data -At 0 -End $Data.Length -Depth 0

    if ($null -ne $node -and $node.Next -eq $Data.Length) {
        $node
    }
}

# A dialog property's bytes (decision 608 item 3) for its value: 11 and 13 the text as UTF-16 LE with
# a terminator; 9 'none' as an empty sequence, else a sequence of OIDs; 83 a sequence of policies,
# each (OID, ((qualifier OID, BIT STRING 00 C0))); 23 (sync time 28800, (a (URL) per URL)); 81 a
# sequence of (OCSP method OID, URL); 82 empty.
$script:CertificateDialogBytes = {
    [CmdletBinding()]
    param ([int]$Id, [object]$Value)

    $items = [List[byte[]]]::new()
    $data = [byte[]]::new(0)

    switch ($Id) {
        { $_ -in 11, 13 } {
            $data = [System.Text.Encoding]::Unicode.GetBytes([string]$Value + [char]0)
        }
        9 {
            if ($Value -isnot [string]) {
                foreach ($oid in $Value) {
                    $element = & $script:CertificateDerOid -Oid $oid
                    $items.Add($element)
                }
            }

            $data = & $script:CertificateDerSequence -Item $items
        }
        83 {
            $qualifier = & $script:CertificateDerOid -Oid $script:CertificateEvQualifier
            $bits = [byte[]](3, 2, 0, 0xC0)
            $pair = [List[byte[]]]::new()
            $pair.Add($qualifier)
            $pair.Add($bits)
            $pairSequence = & $script:CertificateDerSequence -Item $pair
            $qualifiers = [List[byte[]]]::new()
            $qualifiers.Add($pairSequence)
            $qualifierSequence = & $script:CertificateDerSequence -Item $qualifiers

            foreach ($oid in $Value) {
                $policy = [List[byte[]]]::new()
                $element = & $script:CertificateDerOid -Oid $oid
                $policy.Add($element)
                $policy.Add($qualifierSequence)
                $element = & $script:CertificateDerSequence -Item $policy
                $items.Add($element)
            }

            $data = & $script:CertificateDerSequence -Item $items
        }
        23 {
            foreach ($url in $Value) {
                $inner = [List[byte[]]]::new()
                $bytes = [System.Text.Encoding]::ASCII.GetBytes($url)
                $element = & $script:CertificateDerElement -Tag 0x86 -Content $bytes
                $inner.Add($element)
                $element = & $script:CertificateDerSequence -Item $inner
                $items.Add($element)
            }

            $urls = & $script:CertificateDerSequence -Item $items
            $outer = [List[byte[]]]::new()
            $outer.Add($script:CertificateSyncTime)
            $outer.Add($urls)
            $data = & $script:CertificateDerSequence -Item $outer
        }
        81 {
            foreach ($url in $Value) {
                $inner = [List[byte[]]]::new()
                $element = & $script:CertificateDerOid -Oid $script:CertificateOcspMethod
                $inner.Add($element)
                $bytes = [System.Text.Encoding]::ASCII.GetBytes($url)
                $element = & $script:CertificateDerElement -Tag 0x86 -Content $bytes
                $inner.Add($element)
                $element = & $script:CertificateDerSequence -Item $inner
                $items.Add($element)
            }

            $data = & $script:CertificateDerSequence -Item $items
        }
    }

    Write-Output -InputObject $data -NoEnumerate
}

# A dialog property's value from its bytes: { Value } for what CertificateDialogBytes writes for it
# (so a sync time or qualifier other than GPMC's, a list with no entry or one twice, or a text with
# no terminator is not one); nothing otherwise. Value is the text, $true for 82, 'none' or a list of
# strings.
$script:CertificateDialogRead = {
    [CmdletBinding()]
    param ([int]$Id, [byte[]]$Data)

    $value = $null
    $found = $false
    $list = [List[string]]::new()
    $node = $null

    if ($Id -in 9, 83, 23, 81) {
        $node = & $script:CertificateDerRead -Data $Data
    }

    $isSequence = $null -ne $node -and $node.Tag -eq 0x30

    switch ($Id) {
        { $_ -in 11, 13 } {
            if ($Data.Length -ge 4 -and $Data.Length % 2 -eq 0 -and $Data[-1] -eq 0 -and $Data[-2] -eq 0) {
                $text = [System.Text.Encoding]::Unicode.GetString($Data, 0, $Data.Length - 2)
                $found = $text.IndexOf([char]0) -lt 0
                $value = $text
            }
        }
        9 {
            $found = $isSequence

            foreach ($part in @(if ($isSequence) { $node.Child })) {
                $oid = $null

                if ($part.Tag -eq 6) {
                    $oid = & $script:CertificateDerOidText -Content $part.Content
                }

                if ($null -eq $oid) {
                    $found = $false
                } else {
                    $list.Add($oid)
                }
            }

            if ($found -and $list.Count -eq 0) {
                $value = 'none'
            } else {
                $value = $list.ToArray()
            }
        }
        83 {
            $found = $isSequence

            foreach ($part in @(if ($isSequence) { $node.Child })) {
                $oid = $null

                if ($part.Tag -eq 0x30 -and @($part.Child).Count -eq 2 -and $part.Child[0].Tag -eq 6) {
                    $oid = & $script:CertificateDerOidText -Content $part.Child[0].Content
                }

                if ($null -eq $oid) {
                    $found = $false
                } else {
                    $list.Add($oid)
                }
            }

            $value = $list.ToArray()
        }
        23 {
            $found = $isSequence -and @($node.Child).Count -eq 2 -and $node.Child[1].Tag -eq 0x30

            foreach ($part in @(if ($found) { $node.Child[1].Child })) {
                $url = $null

                if ($part.Tag -eq 0x30 -and @($part.Child).Count -eq 1 -and $part.Child[0].Tag -eq 0x86) {
                    $url = & $script:CertificateDerUrlText -Content $part.Child[0].Content
                }

                if ($null -eq $url) {
                    $found = $false
                } else {
                    $list.Add($url)
                }
            }

            $value = $list.ToArray()
        }
        81 {
            $found = $isSequence

            foreach ($part in @(if ($isSequence) { $node.Child })) {
                $url = $null

                if ($part.Tag -eq 0x30 -and @($part.Child).Count -eq 2 -and $part.Child[1].Tag -eq 0x86) {
                    $url = & $script:CertificateDerUrlText -Content $part.Child[1].Content
                }

                if ($null -eq $url) {
                    $found = $false
                } else {
                    $list.Add($url)
                }
            }

            $value = $list.ToArray()
        }
        82 {
            $found = $Data.Length -eq 0
            $value = $true
        }
    }

    if ($found -and $Id -in 83, 23, 81) {
        $found = $list.Count -gt 0
    }

    if ($found -and $Id -in 9, 83, 23, 81) {
        $found = [HashSet[string]]::new($list, [StringComparer]::Ordinal).Count -eq $list.Count
    }

    if ($found) {
        $again = & $script:CertificateDialogBytes -Id $Id -Value $value
        $found = [System.Linq.Enumerable]::SequenceEqual($again, $Data)
    }

    if ($found) {
        [pscustomobject]@{ Value = $value }
    }
}

# A Unicode string with its terminator, zero-padded to a multiple of 8 bytes (KEY_PROV_INFO's Name
# Data, as the Default Domain Policy's agent holds it).
$script:CertificatePaddedName = {
    [CmdletBinding()]
    param ([string]$Text)

    $bytes = [System.Text.Encoding]::Unicode.GetBytes($Text + [char]0)
    $padded = [byte[]]::new([int]([System.Math]::Ceiling($bytes.Length / 8) * 8))
    [System.Array]::Copy($bytes, $padded, $bytes.Length)
    Write-Output -InputObject $padded -NoEnumerate
}

# Property 2, KEY_PROV_INFO (MS-GPEF 2.2.1.1.1.1): the container name at offset 28, the provider
# name after it, provider type 1, flags 0, reserved zero, key specification 1.
$script:CertificateKeyProviderBytes = {
    [CmdletBinding()]
    param ([string]$Container, [string]$Provider)

    $containerName = & $script:CertificatePaddedName -Text $Container
    $providerName = & $script:CertificatePaddedName -Text $Provider
    $parts = @(28, (28 + $containerName.Length), 1, 0, 0, 0, 1, $containerName, $providerName)
    & $script:CertificateBytes -Part $parts
}

# Property 2's container and provider names; $null unless the bytes are exactly what
# CertificateKeyProviderBytes writes for them.
$script:CertificateKeyProviderRead = {
    [CmdletBinding()]
    param ([byte[]]$Data)

    if ($Data.Length -ge 28) {
        $read = {
            param ([int]$At)

            if ($At -ge 28 -and $At -lt $Data.Length) {
                $text = [System.Text.Encoding]::Unicode.GetString($Data, $At, $Data.Length - $At)
                $end = $text.IndexOf([char]0)

                if ($end -ge 0) {
                    $text.Substring(0, $end)
                }
            }
        }
        $container = & $read -At ([int][System.BitConverter]::ToUInt32($Data, 0))
        $provider = & $read -At ([int][System.BitConverter]::ToUInt32($Data, 4))

        if ($null -ne $container -and $null -ne $provider) {
            $again = & $script:CertificateKeyProviderBytes -Container $container -Provider $provider

            if ([System.Linq.Enumerable]::SequenceEqual($again, $Data)) {
                [pscustomobject]@{ Container = $container; Provider = $provider }
            }
        }
    }
}

# EFSBlob (MS-GPEF 2.2.1.2.1): 01 00 01 00, the key count, then each agent's EfsKey (2.2.1.2.2):
# Length1, Length2, the SID's offset (28, or 0 for none), 2, the certificate's length and offset,
# eight zero bytes, the SID, the certificate. Offsets count from Length2. Each agent is { Der, Sid }.
$script:CertificateEfsBytes = {
    [CmdletBinding()]
    param ([object[]]$Agent)

    $parts = [List[object]]::new()
    $parts.Add([byte[]](1, 0, 1, 0))
    $parts.Add($Agent.Count)

    foreach ($one in $Agent) {
        $sid = [byte[]]@()

        if (-not [string]::IsNullOrEmpty($one.Sid)) {
            $identifier = [System.Security.Principal.SecurityIdentifier]::new([string]$one.Sid)
            $sid = [byte[]]::new($identifier.BinaryLength)
            $identifier.GetBinaryForm($sid, 0)
        }

        $der = [byte[]]$one.Der
        $parts.Add(32 + $sid.Length + $der.Length)
        $parts.Add(28 + $sid.Length + $der.Length)
        $parts.Add($(if ($sid.Length -gt 0) { 28 } else { 0 }))
        $parts.Add(2)
        $parts.Add($der.Length)
        $parts.Add(28 + $sid.Length)
        $parts.Add([byte[]]::new(8))
        $parts.Add($sid)
        $parts.Add($der)
    }

    & $script:CertificateBytes -Part $parts.ToArray()
}

# EFSBlob's agents, each { Der, Sid } in order; $null unless the bytes are exactly what
# CertificateEfsBytes writes for them.
$script:CertificateEfsRead = {
    [CmdletBinding()]
    param ([byte[]]$Data)

    $agents = [List[object]]::new()
    $good = $Data.Length -ge 8

    if ($good) {
        $count = [System.BitConverter]::ToUInt32($Data, 4)
        $at = 8

        for ($index = 0; $good -and $index -lt $count; $index++) {
            if ($at + 32 -gt $Data.Length) {
                $good = $false
                break
            }

            $base = $at + 4
            $sidAt = [System.BitConverter]::ToUInt32($Data, $base + 4)
            $length = [System.BitConverter]::ToUInt32($Data, $base + 12)
            $offset = [System.BitConverter]::ToUInt32($Data, $base + 16)

            if ($base + [long]$offset + $length -gt $Data.Length -or $offset -lt 28) {
                $good = $false
                break
            }

            $sid = $null

            if ($sidAt -ne 0) {
                # A SID is revision 1, a count of at most 15 sub-authorities, 8 + 4 per count bytes.
                $sidStart = $base + [long]$sidAt
                $fits = $sidStart + 8 -le $Data.Length -and $Data[$sidStart] -eq 1 -and
                $Data[$sidStart + 1] -le 15 -and $sidStart + 8 + 4 * [long]$Data[$sidStart + 1] -le $Data.Length

                if (-not $fits) {
                    $good = $false
                    break
                }

                $sid = [System.Security.Principal.SecurityIdentifier]::new($Data, [int]$sidStart).Value
            }

            $der = [byte[]]::new($length)
            [System.Array]::Copy($Data, $base + $offset, $der, 0, $length)
            $agents.Add([pscustomobject]@{ Der = $der; Sid = $sid })
            $at = $base + $offset + $length
        }
    }

    if ($good) {
        $again = & $script:CertificateEfsBytes -Agent $agents.ToArray()

        if ([System.Linq.Enumerable]::SequenceEqual($again, $Data)) {
            Write-Output -InputObject $agents.ToArray() -NoEnumerate
        }
    }
}

# WIP's RecoveryAgent text for its one agent: the key identifier, property 20, in lower-case hex.
$script:CertificateAgentText = {
    [CmdletBinding()]
    param ([byte[]]$Der)

    $identifier = (& $script:CertificateDerived -Der $Der)[20]
    $script:CertificateAgentPrefix + [System.Convert]::ToHexString($identifier).ToLowerInvariant()
}

# The editor's key-only records a side with these certificates holds (decision 118 item 7): each
# key store's Certificates, CRLs and CTLs, EFS's CRLs and CTLs with an EFS certificate, but the
# Certificates key of a store holding one. Full key paths, in no particular order.
$script:CertificateKeyName = {
    [CmdletBinding()]
    param ([string]$Side, [object[]]$Certificate)

    $holding = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($one in $Certificate) {
        $null = $holding.Add($one.Store)
    }

    $stores = [List[string]]::new()
    $stores.AddRange([string[]]$script:CertificateSide[$Side].KeyStore)

    if ($holding.Contains('EFS')) {
        $stores.Add('EFS')
    }

    foreach ($store in $stores) {
        foreach ($kind in $script:CertificateKeyKind) {
            if ($kind -ne 'Certificates' -or -not $holding.Contains($store)) {
                "$script:CertificateRoot\$store\$kind"
            }
        }
    }
}

# One record as the codec builds it.
$script:CertificateRegistryRecord = {
    [CmdletBinding()]
    param ([string]$Key, [string]$Value, [int]$Type, [byte[]]$Data)

    Get-RegistryPolRecord -Position 1 -Key $Key -Value $Value -Type $Type -Data $Data
}

# The records a side's certificates are written as (decision 118 build choices 5 and 6): each
# certificate's Blob in GPMC's import order for its store, the EFS agents' EFSBlob in their order,
# WIP's RecoveryAgent, and the editor's key-only records. Nothing for no certificates.
$script:CertificateRecordOf = {
    [CmdletBinding()]
    param ([string]$Side, [object[]]$Certificate)

    $efs = [List[object]]::new()

    foreach ($one in $Certificate) {
        $derived = & $script:CertificateDerived -Der $one.Der
        $ids = [List[int]]::new()

        if ($null -ne $one.KeyProvider) {
            $ids.Add($script:CertificateKeyProviderId)
        }

        $dialog = @{}

        foreach ($setting in $script:CertificateDialog) {
            $held = $one.($setting.Field)

            if ($null -ne $held) {
                $ids.Add($setting.Id)
                $dialog[$setting.Id] = $held
            }
        }

        $ids.AddRange([int[]]$script:CertificateProperty[$one.Store])
        $properties = foreach ($id in $ids) {
            $data = switch ($id) {
                $script:CertificateDerId {
                    , [byte[]]$one.Der
                }
                { $dialog.ContainsKey($_) } {
                    , (& $script:CertificateDialogBytes -Id $id -Value $dialog[$id])
                }
                $script:CertificateKeyProviderId {
                    $providerArgs = @{
                        Container = $one.KeyProvider.Container
                        Provider  = $one.KeyProvider.Provider
                    }
                    , (& $script:CertificateKeyProviderBytes @providerArgs)
                }
                default {
                    , $derived[$id]
                }
            }
            [pscustomobject]@{ Id = $id; Data = $data }
        }

        $key = "$script:CertificateRoot\$($one.Store)\Certificates\$($one.Thumbprint)"
        $blob = & $script:CertificateBlobBytes -Property @($properties)
        & $script:CertificateRegistryRecord -Key $key -Value $script:CertificateBlobValue -Type 3 -Data $blob

        if ($one.Store -eq 'EFS') {
            $efs.Add($one)
        }

        if ($one.Store -eq 'DPNGRA') {
            $text = & $script:CertificateAgentText -Der $one.Der
            $data = [System.Text.Encoding]::Unicode.GetBytes($text + [char]0)
            $agentArgs = @{ Key = $script:CertificateAgentKey; Value = $script:CertificateAgentValue; Type = 1 }
            & $script:CertificateRegistryRecord @agentArgs -Data $data
        }
    }

    if ($efs.Count -gt 0) {
        $agents = @($efs | Sort-Object -Property Order -Stable | ForEach-Object -Process {
                $sid = if ($null -ne $_.Owner) { $_.Owner.Sid } else { $null }
                [pscustomobject]@{ Der = $_.Der; Sid = $sid }
            })
        $bytes = & $script:CertificateEfsBytes -Agent $agents
        $efsArgs = @{ Key = "$script:CertificateRoot\EFS"; Value = $script:CertificateEfsValue; Type = 3 }
        & $script:CertificateRegistryRecord @efsArgs -Data $bytes
    }

    if (@($Certificate).Count -gt 0) {
        foreach ($name in (& $script:CertificateKeyName -Side $Side -Certificate $Certificate)) {
            & $script:CertificateRegistryRecord -Key $name -Value '' -Type 0 -Data ([byte[]]@())
        }
    }
}

# A side's records to write, each declared certificate's Blob replaced by the one the GPO holds
# when that is the same certificate by meaning (decision 118 item 9: apply leaves a matching
# certificate alone, whatever properties and order GPMC gave it). Held is the side's current
# records; Certificate the side's declared certificates.
$script:CertificateKept = {
    [CmdletBinding()]
    param ([string]$Side, [object[]]$Record, [object[]]$Held, [object[]]$Certificate)

    $keep = [Dictionary[string, object]]::new([StringComparer]::Ordinal)

    if (@($Held).Count -gt 0 -and @($Certificate).Count -gt 0) {
        $wanted = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($one in $Certificate) {
            $wanted["$($one.Store) $($one.Thumbprint)"] = & $script:CertificateMeaning -Certificate $one
        }

        $claim = & $script:CertificateClaim -Side $Side -Record $Held

        foreach ($item in $claim.Claimed) {
            if ($item.Value -ne $script:CertificateBlobValue) {
                continue
            }

            foreach ($one in $claim.Certificate) {
                $blobKey = "$script:CertificateRoot\$($one.Store)\Certificates\$($one.Thumbprint)"
                $meaning = $null
                $found = $wanted.TryGetValue("$($one.Store) $($one.Thumbprint)", [ref]$meaning)

                $same = $found -and [string]::Equals($meaning, (& $script:CertificateMeaning -Certificate $one),
                    'Ordinal')

                if ($item.Key -eq $blobKey -and $same) {
                    $keep[(& $script:CertificateRecordName -Record $item)] = $item
                }
            }
        }
    }

    foreach ($item in $Record) {
        $kept = $null

        if ($keep.TryGetValue((& $script:CertificateRecordName -Record $item), [ref]$kept)) {
            $recordArgs = @{ Position = $item.Position; Key = $item.Key; Value = $item.Value }
            Get-RegistryPolRecord @recordArgs -Type $kept.Type -Data $kept.Data
        } else {
            $item
        }
    }
}

# Refuses a record the certificate reader cannot take (decision 118 build choice 9).
$script:CertificateRefuse = {
    [CmdletBinding()]
    param ([string]$Side, [object]$Record, [string]$Problem, [Parameter(Mandatory)][string]$Code)

    $where = "$Side Registry.pol record $($Record.Position) '$($Record.Key)\$($Record.Value)'"
    throw [GpoHammerException]::new("$where $Problem", 'Precondition', $script:CertificateAdr, $Code, $null)
}

# One certificate Blob record read and checked against its certificate: every property a derived
# one with the value GPMC derives (any order, any subset), or 2 in EFS, or in a trust store one of
# the Properties dialog's settings in the form GPMC writes (decision 608), and 32 the certificate
# the key's thumbprint names. Emits the certificate, Owner and Order unset.
$script:CertificateBlobCheck = {
    [CmdletBinding()]
    param ([string]$Side, [string]$Store, [string]$Thumbprint, [object]$Record)

    $refuse = {
        param ([string]$Problem, [Parameter(Mandatory)][string]$Code)
        & $script:CertificateRefuse -Side $Side -Record $Record -Problem $Problem -Code $Code
    }

    if ($Record.Value -ne $script:CertificateBlobValue -or $Record.Type -ne 3) {
        & $refuse 'is under a certificate''s key, which holds only its Blob, REG_BINARY' -Code 'cert.blob-key'
    }

    if ($Thumbprint -notmatch '^[0-9A-Fa-f]{40}$') {
        & $refuse -Code 'cert.blob-key' (
            'is under a key that is not a certificate thumbprint (40 hexadecimal digits)')
    }

    $properties = & $script:CertificateBlobRead -Data $Record.Data

    if ($null -eq $properties -or @($properties | Where-Object -Property Reserved -NE -Value 1).Count -gt 0) {
        & $refuse 'is not a run of certificate properties (MS-GPEF 2.2.1.1.1.1)' -Code 'cert.properties'
    }

    $byId = [Dictionary[int, byte[]]]::new()

    foreach ($item in $properties) {
        if ($byId.ContainsKey($item.Id)) {
            & $refuse "holds property $($item.Id) twice" -Code 'cert.properties'
        }

        $byId[$item.Id] = $item.Data
    }

    if (-not $byId.ContainsKey($script:CertificateDerId)) {
        & $refuse 'holds no certificate (property 32)' -Code 'cert.properties'
    }

    $der = $byId[$script:CertificateDerId]
    $where = "$Side Registry.pol record $($Record.Position) '$($Record.Key)\$($Record.Value)'"
    $x509Args = @{ Der = $der; Category = 'Precondition' }
    $x509Args.Refusal = "$where holds a property 32 that is not an X.509 certificate"
    $null = & $script:CertificateX509 @x509Args -Code 'cert.not-x509'

    $derived = & $script:CertificateDerived -Der $der
    $actual = [System.Convert]::ToHexString($derived[3])

    if ($actual -ne $Thumbprint.ToUpperInvariant()) {
        & $refuse -Code 'cert.thumbprint-mismatch' (
            "is under the thumbprint $($Thumbprint.ToUpperInvariant()), but its certificate's is $actual")
    }

    $keyProvider = $null
    $dialog = @{}

    foreach ($id in $byId.Keys) {
        if ($id -eq $script:CertificateDerId) {
            continue
        }

        $setting = @($script:CertificateDialog | Where-Object -Property Id -EQ -Value $id)

        if ($setting.Count -eq 1) {
            if ($script:CertificateDialogStore -cnotcontains $Store) {
                & $refuse -Code 'cert.property-store' (
                    "holds property $id, which GPMC is not seen writing in $Store")
            }

            $read = & $script:CertificateDialogRead -Id $id -Data $byId[$id]

            if ($null -eq $read) {
                & $refuse -Code 'cert.property-value' (
                    "holds a property $id that is not the $($setting[0].What) in the form GPMC writes")
            }

            $dialog[$setting[0].Field] = $read.Value
            continue
        }

        if ($id -eq $script:CertificateKeyProviderId -and $Store -eq 'EFS') {
            $keyProvider = & $script:CertificateKeyProviderRead -Data $byId[$id]

            if ($null -eq $keyProvider) {
                & $refuse -Code 'cert.property-value' (
                    'holds a property 2 that is not a key provider in the form MS-GPEF gives')
            }

            continue
        }

        if ($script:CertificateDerivedId -notcontains $id) {
            & $refuse "holds property $id, which GPMC is not seen writing in $Store" -Code 'cert.property-store'
        }

        if ($null -eq $derived[$id]) {
            & $refuse -Code 'cert.property-store' (
                "holds property $id, which is supported only for $($script:CertificateSupported)")
        }

        if (-not [System.Linq.Enumerable]::SequenceEqual($derived[$id], $byId[$id])) {
            & $refuse -Code 'cert.property-value' (
                "holds a property $id that is not the value derived from its certificate")
        }
    }

    [pscustomobject]@{
        PSTypeName           = 'GpoHammer.Certificate'
        Side                 = $Side
        Store                = $Store
        Thumbprint           = $actual
        Der                  = $der
        File                 = $null
        Owner                = $null
        KeyProvider          = $keyProvider
        Order                = 0
        FriendlyName         = $dialog['FriendlyName']
        Description          = $dialog['Description']
        Purposes             = $dialog['Purposes']
        EvPolicies           = $dialog['EvPolicies']
        CrossCertificateUrls = $dialog['CrossCertificateUrls']
        OcspUrls             = $dialog['OcspUrls']
        DisableCrl           = $dialog['DisableCrl']
    }
}

# A side's records as certificates (decision 118): Certificate, the certificates in store order
# (EFS by EFSBlob's order, the rest by thumbprint), each Owner a bare SID or $null; Claimed, the
# records they own, the empty RecoveryAgent included; Missing, the editor's key-only records a side
# with certificates lacks; EmptyAgent, GPMC's empty RecoveryAgent or $null. Records in other stores
# are not claimed: they stay raw registry settings. A record under any store's CTLs key, a
# certificate trust list, is refused for good (decision 307); the key-only CTLs record is not.
$script:CertificateClaim = {
    [CmdletBinding()]
    param ([string]$Side, [object[]]$Record)

    $about = $script:CertificateSide[$Side]
    $pattern = '^' + [regex]::Escape($script:CertificateRoot) + '\\([^\\]+)\\Certificates\\([^\\]+)$'
    $listPattern = '^' + [regex]::Escape($script:CertificateRoot) + '\\[^\\]+\\CTLs\\'
    $certificates = [List[object]]::new()
    $claimed = [List[object]]::new()
    $efsRecord = $null
    $agentRecord = $null
    $hasEfs = $about.Store -contains 'EFS'
    $hasAgent = $about.Store -contains 'DPNGRA'
    $efsKey = "$script:CertificateRoot\EFS"

    foreach ($item in $Record) {
        if ($item.Key -match $listPattern) {
            & $script:CertificateRefuse -Side $Side -Record $item -Problem ('is a certificate trust list, which ' +
                'is refused for good: Enterprise Trust is not managed') -Code 'cert.trust-list'
        }

        if ($item.Key -match $pattern) {
            $store = & $script:CertificateStoreName -Side $Side -Store $Matches[1]
            $thumbprint = $Matches[2]

            if ($null -ne $store) {
                $checkArgs = @{ Side = $Side; Store = $store; Thumbprint = $thumbprint; Record = $item }
                $certificates.Add((& $script:CertificateBlobCheck @checkArgs))
                $claimed.Add($item)
            }
        } elseif ($hasEfs -and $item.Key -eq $efsKey -and $item.Value -eq $script:CertificateEfsValue) {
            $efsRecord = $item
        } elseif ($hasAgent -and $item.Key -eq $script:CertificateAgentKey -and
            $item.Value -eq $script:CertificateAgentValue) {
            $agentRecord = $item
        }
    }

    $duplicate = @($certificates | Group-Object -Property Store, Thumbprint |
            Where-Object -Property Count -GT -Value 1)

    if ($duplicate.Count -gt 0) {
        $text = "$Side Registry.pol holds the certificate $($duplicate[0].Name -replace ', ', ' ') twice"
        throw [GpoHammerException]::new($text, 'Precondition', $script:CertificateAdr, 'cert.duplicate', $null)
    }

    $agents = @($certificates | Where-Object -Property Store -EQ -Value 'DPNGRA')

    if ($agents.Count -gt 1) {
        $text = "$Side Registry.pol holds $($agents.Count) Windows Information Protection recovery agents; GPMC " +
        'allows one'
        throw [GpoHammerException]::new($text, 'Precondition', $script:CertificateAdr, 'cert.wip-agents', $null)
    }

    $efs = @($certificates | Where-Object -Property Store -EQ -Value 'EFS')

    if ($efs.Count -gt 0 -and $null -eq $efsRecord) {
        $text = "$Side Registry.pol holds EFS recovery agents but no EFSBlob listing them"
        throw [GpoHammerException]::new($text, 'Precondition', $script:CertificateAdr, 'cert.pairing', $null)
    }

    if ($null -ne $efsRecord) {
        $refuseEfs = {
            param ([string]$Problem, [Parameter(Mandatory)][string]$Code)
            & $script:CertificateRefuse -Side $Side -Record $efsRecord -Problem $Problem -Code $Code
        }
        $listed = $null

        if ($efsRecord.Type -eq 3) {
            $listed = & $script:CertificateEfsRead -Data $efsRecord.Data
        }

        if ($null -eq $listed) {
            & $refuseEfs 'is not an EFSBlob in the form MS-GPEF gives (2.2.1.2.1, 2.2.1.2.2)' -Code 'cert.efs-blob'
        }

        $left = [List[object]]::new()
        $left.AddRange([object[]]$efs)
        $order = 0

        foreach ($agent in $listed) {
            $match = $null

            foreach ($candidate in $left) {
                if ([System.Linq.Enumerable]::SequenceEqual([byte[]]$candidate.Der, [byte[]]$agent.Der)) {
                    $match = $candidate
                    break
                }
            }

            if ($null -eq $match) {
                & $refuseEfs -Code 'cert.pairing' (
                    'lists an agent that is not one of the EFS certificates beside it')
            }

            $null = $left.Remove($match)
            $match.Order = $order
            $order++

            if ($null -ne $agent.Sid) {
                $match.Owner = & $script:SettingPrincipal -Sid $agent.Sid.ToUpperInvariant() -Name $null
            }
        }

        if ($left.Count -gt 0) {
            & $refuseEfs "does not list the EFS certificate $($left[0].Thumbprint) beside it" -Code 'cert.pairing'
        }

        $claimed.Add($efsRecord)
    }

    $emptyAgent = $null

    if ($null -ne $agentRecord) {
        if ($agents.Count -eq 1) {
            $text = & $script:CertificateAgentText -Der $agents[0].Der
            $expected = [System.Text.Encoding]::Unicode.GetBytes($text + [char]0)
            $same = [System.Linq.Enumerable]::SequenceEqual($expected, [byte[]]$agentRecord.Data)

            if ($agentRecord.Type -ne 1 -or -not $same) {
                & $script:CertificateRefuse -Side $Side -Record $agentRecord -Code 'cert.pairing' -Problem (
                    "does not name the key identifier of the recovery agent $($agents[0].Thumbprint)")
            }
        } elseif ($agentRecord.Type -eq 1 -and $agentRecord.Data.Length -eq 0) {
            $emptyAgent = $agentRecord
        } else {
            & $script:CertificateRefuse -Side $Side -Record $agentRecord -Code 'cert.pairing' -Problem (
                'names a recovery agent, but no Windows Information Protection certificate is beside it')
        }

        $claimed.Add($agentRecord)
    } elseif ($agents.Count -eq 1) {
        $text = "$Side Registry.pol holds the Windows Information Protection recovery agent " +
        "$($agents[0].Thumbprint) but no RecoveryAgent naming it"
        throw [GpoHammerException]::new($text, 'Precondition', $script:CertificateAdr, 'cert.pairing', $null)
    }

    $missing = [List[string]]::new()

    if ($certificates.Count -gt 0) {
        $keyOnly = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($item in $Record) {
            if ($item.Value -eq '' -and $item.Type -eq 0 -and $item.Data.Length -eq 0) {
                $keyOnly[$item.Key] = $item
            }
        }

        $names = [string[]]@(& $script:CertificateKeyName -Side $Side -Certificate $certificates.ToArray())
        [array]::Sort($names, [StringComparer]::OrdinalIgnoreCase)

        foreach ($name in $names) {
            if ($keyOnly.ContainsKey($name)) {
                $claimed.Add($keyOnly[$name])
            } else {
                $missing.Add($name)
            }
        }
    }

    $storeOrder = $about.Store
    $sorted = @($certificates | Sort-Object -Stable -Property @(
            @{ Expression = { [array]::IndexOf($storeOrder, $_.Store) } }
            @{ Expression = { $_.Order } }
            @{ Expression = { $_.Thumbprint } }
        ))

    [pscustomobject]@{
        Certificate = $sorted
        Claimed     = $claimed.ToArray()
        Missing     = $missing.ToArray()
        EmptyAgent  = $emptyAgent
    }
}


function Get-Certificate {
    <#
        .SYNOPSIS
            Reads the certificates one side of a GPO's Registry.pol holds.

        .DESCRIPTION
            Emits one GpoHammer.Certificate per certificate in a store the side takes (project
            decision 118: Root, CA, TrustedPublisher, Disallowed, TrustedPeople, FVE, FVE_NKP,
            DPNGRA and EFS on the Machine side, TrustedPeople on the User side), in the order a
            definition lists them: by store, EFS agents in EFSBlob's order, the rest by thumbprint.
            Each has Side, Store, Thumbprint (upper case), Der, File ($null: import names it), Owner
            (an EFS agent's SID hint, as a GpoHammer.Principal named from NtAccountName, Name $null
            for a dead SID; else $null), KeyProvider (an EFS agent's { Container, Provider }, else
            $null) and Order (an EFS agent's place in EFSBlob). A trust store certificate also has the
            Properties dialog's settings, each $null when the blob holds none: FriendlyName,
            Description, Purposes ('none', or the OIDs), EvPolicies (OIDs), CrossCertificateUrls,
            OcspUrls and DisableCrl ($true).

            A blob is read by meaning (decision 118 item 9): its properties may be any derived ones,
            in any order, each holding the value derived from the certificate. Refused, Category
            Precondition, naming the record: a Blob that is not a run of properties, holds no
            certificate, holds one under another thumbprint, a property GPMC is not seen writing, a
            derived one with another value or a dialog setting not in the form GPMC writes (or in a
            store that is not a trust store); an EFSBlob or key provider not in MS-GPEF's form, or
            listing other agents than the EFS certificates; two WIP agents; a RecoveryAgent not
            naming its agent, or naming one when there is none (an empty one is GPMC's leftover).

        .PARAMETER Side
            Machine or User.

        .PARAMETER Record
            The side's decoded Registry.pol records.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName: an owner's name, or $null for a dead SID.

        .EXAMPLE
            $certificates = Get-Certificate -Side Machine -Record $pol.Record -NtAccountName $names

            Returns the Machine side's certificates.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.Certificate')]
    param (
        # Machine or User.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The side's records.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record,

        # SID to name.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $names = & $script:SettingNameMap -Names $NtAccountName

        foreach ($one in (& $script:CertificateClaim -Side $Side -Record $Record).Certificate) {
            if ($null -ne $one.Owner) {
                $name = $null
                $null = $names.TryGetValue($one.Owner.Sid, [ref]$name)
                $one.Owner = & $script:SettingPrincipal -Sid $one.Owner.Sid -Name $name
            }

            $one
        }
    }
}


function New-Certificate {
    <#
        .SYNOPSIS
            Builds one declared certificate, checked against its certificate file.

        .DESCRIPTION
            Emits one GpoHammer.Certificate (see Get-Certificate) for a definition's entry. Refused,
            Category Schema (ADR-0008 rule 15, project decision 118): a store the side does not
            take; a file that is not one X.509 certificate; a thumbprint that is not the file's;
            owner or keyProvider outside EFS; and, in a store whose blob holds property 15 or 92, a
            certificate whose key or signature is not supported (project decision 539).

        .PARAMETER Side
            Machine or User.

        .PARAMETER Store
            The store, by its registry name.

        .PARAMETER Thumbprint
            The thumbprint the definition states.

        .PARAMETER Der
            The certificate file's certificate, in DER.

        .PARAMETER File
            The certificate file's name, as the definition names it.

        .PARAMETER Owner
            An EFS agent's SID hint, a GpoHammer.Principal from New-Principal; $null for none.

        .PARAMETER KeyProvider
            An EFS agent's key provider, { Container, Provider }; $null for none.

        .PARAMETER Order
            An EFS agent's place in EFSBlob: its place among the definition's EFS entries.

        .PARAMETER FriendlyName
            The friendly name of GPMC's General tab; $null leaves it out.

        .PARAMETER Description
            The description of GPMC's General tab; $null leaves it out.

        .PARAMETER Purposes
            'none' (Disable all purposes for this certificate) or a list of purpose OIDs (Enable only
            the following purposes); $null leaves it out, which enables all purposes.

        .PARAMETER EvPolicies
            The certificate policy OIDs of GPMC's Extended Validation tab; $null leaves them out.

        .PARAMETER CrossCertificateUrls
            The URLs of GPMC's Cross-Certificates tab; $null leaves them out.

        .PARAMETER OcspUrls
            The URLs of GPMC's OCSP tab; $null leaves them out.

        .PARAMETER DisableCrl
            $true for Disable Certificate Revocation Lists; $null leaves it out.

        .EXAMPLE
            $one = New-Certificate -Side Machine -Store Root -Thumbprint $t -Der $der -File 'nr-root-ca.cer'

            Returns the certificate the entry declares.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>

    # No SupportsShouldProcess: builds a value, changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.Certificate')]
    param (
        # Machine or User.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The store.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Store,

        # The declared thumbprint.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Thumbprint,

        # The certificate, in DER.
        [Parameter(Mandatory)]
        [byte[]]$Der,

        # The certificate file's name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$File,

        # An EFS agent's owner.
        [Parameter()]
        [AllowNull()]
        [object]$Owner = $null,

        # An EFS agent's key provider.
        [Parameter()]
        [AllowNull()]
        [object]$KeyProvider = $null,

        # An EFS agent's place.
        [Parameter()]
        [int]$Order = 0,

        # The friendly name.
        [Parameter()]
        [AllowNull()]
        [object]$FriendlyName = $null,

        # The description.
        [Parameter()]
        [AllowNull()]
        [object]$Description = $null,

        # 'none' or the purposes' OIDs.
        [Parameter()]
        [AllowNull()]
        [object]$Purposes = $null,

        # The extended validation policies' OIDs.
        [Parameter()]
        [AllowNull()]
        [object]$EvPolicies = $null,

        # The cross-certificate URLs.
        [Parameter()]
        [AllowNull()]
        [object]$CrossCertificateUrls = $null,

        # The OCSP URLs.
        [Parameter()]
        [AllowNull()]
        [object]$OcspUrls = $null,

        # True for Disable Certificate Revocation Lists.
        [Parameter()]
        [AllowNull()]
        [object]$DisableCrl = $null
    )

    process {
        $where = "Certificate $Store '$File'"
        $declaredRefuse = {
            param ([string]$Problem)
            throw [GpoHammerException]::new(
                "$where $Problem", 'Schema', $script:CertificateAdr, 'cert.guard-declare', $null)
        }
        $name = & $script:CertificateStoreName -Side $Side -Store $Store

        if ($null -eq $name -or $name -cne $Store) {
            $stores = $script:CertificateSide[$Side].Store -join ', '
            & $declaredRefuse "is in a store the $Side side does not take; it takes $stores"
        }

        $x509Args = @{
            Der      = $Der
            Refusal  = "$where is not an X.509 certificate"
            Category = 'Schema'
        }
        $null = & $script:CertificateX509 @x509Args -Code 'cert.guard-x509'
        $derived = & $script:CertificateDerived -Der $Der
        $actual = [System.Convert]::ToHexString($derived[3])

        if ($actual -cne $Thumbprint) {
            & $declaredRefuse "has the thumbprint $actual; the definition says $Thumbprint"
        }

        if ($Store -ne 'EFS' -and ($null -ne $Owner -or $null -ne $KeyProvider)) {
            & $declaredRefuse 'has an owner or keyProvider, which only an EFS recovery agent carries'
        }

        foreach ($id in $script:CertificateProperty[$Store]) {
            if ($script:CertificateDerivedId -contains $id -and $null -eq $derived[$id]) {
                & $declaredRefuse ("is not supported in $Store, which takes only " + $script:CertificateSupported)
            }
        }

        $provider = $null

        if ($null -ne $KeyProvider) {
            $provider = [pscustomobject]@{
                Container = [string]$KeyProvider.Container
                Provider  = [string]$KeyProvider.Provider
            }
        }

        $dialogGiven = @{
            FriendlyName         = $FriendlyName
            Description          = $Description
            Purposes             = $Purposes
            EvPolicies           = $EvPolicies
            CrossCertificateUrls = $CrossCertificateUrls
            OcspUrls             = $OcspUrls
            DisableCrl           = $DisableCrl
        }

        foreach ($setting in $script:CertificateDialog) {
            $field = $setting.Field
            $held = $dialogGiven[$field]

            if ($null -eq $held) {
                continue
            }

            $word = $field.Substring(0, 1).ToLowerInvariant() + $field.Substring(1)

            if ($script:CertificateDialogStore -cnotcontains $Store) {
                & $declaredRefuse ("has $word, which only a certificate in the Root, CA, TrustedPublisher, " +
                    'Disallowed or TrustedPeople store carries')
            }

            $problem = & $script:CertificateDialogProblem -Field $field -Value $held

            if ($null -ne $problem) {
                & $declaredRefuse "has a value for $word that $problem"
            }
        }

        [pscustomobject]@{
            PSTypeName           = 'GpoHammer.Certificate'
            Side                 = $Side
            Store                = $Store
            Thumbprint           = $actual
            Der                  = $Der
            File                 = $File
            Owner                = $Owner
            KeyProvider          = $provider
            Order                = $Order
            FriendlyName         = $FriendlyName
            Description          = $Description
            Purposes             = $Purposes
            EvPolicies           = $EvPolicies
            CrossCertificateUrls = $CrossCertificateUrls
            OcspUrls             = $OcspUrls
            DisableCrl           = $DisableCrl
        }
    }
}


# Why a dialog setting's value is not one GPMC writes (decision 608 item 3), as the end of a sentence
# "has a friendlyName that ..."; nothing when it is one.
$script:CertificateDialogProblem = {
    [CmdletBinding()]
    param ([string]$Field, [object]$Value)

    $problem = $null
    $isText = $Value -is [string]
    $pattern = $script:CertificateOidPattern
    $noun = 'an OID'

    if ($Field -in 'CrossCertificateUrls', 'OcspUrls') {
        $pattern = $script:CertificateUrlPattern
        $noun = 'a URL with printable ASCII characters only'
    }

    if ($Field -in 'FriendlyName', 'Description') {
        if (-not $isText -or $Value.Length -eq 0 -or $Value.IndexOf([char]0) -ge 0) {
            $problem = 'is not text with at least one character and no NUL'
        }
    } elseif ($Field -eq 'DisableCrl') {
        if ($Value -isnot [bool] -or -not $Value) {
            $problem = 'is not true, the only value that writes the setting'
        }
    } elseif ($Field -eq 'Purposes' -and $isText) {
        if ($Value -cne 'none') {
            $problem = 'is a text other than none; it is none or a list of OIDs'
        }
    } else {
        $items = @($Value)
        $bad = @($items | Where-Object -FilterScript { $_ -isnot [string] -or $_ -cnotmatch $pattern })

        if ($isText -or $items.Count -eq 0) {
            $problem = 'is not a list of at least one entry'
        } elseif ($bad.Count -gt 0) {
            $problem = "holds an entry that is not $noun"
        } elseif ([HashSet[string]]::new([string[]]$items, [StringComparer]::Ordinal).Count -ne $items.Count) {
            $problem = 'holds an entry twice'
        }
    }

    $problem
}

# What decides whether a held certificate is the declared one: its owner's SID and key provider and
# the dialog's settings (the blob itself is checked by meaning when read).
$script:CertificateMeaning = {
    [CmdletBinding()]
    param ([object]$Certificate)

    $owner = if ($null -ne $Certificate.Owner) { [string]$Certificate.Owner.Sid } else { '' }
    $provider = if ($null -ne $Certificate.KeyProvider) {
        $Certificate.KeyProvider.Container + "`n" + $Certificate.KeyProvider.Provider
    } else {
        ''
    }

    $settings = [ordered]@{}

    foreach ($setting in $script:CertificateDialog) {
        $settings[$setting.Field] = $Certificate.($setting.Field)
    }

    # JSON keeps a text's own characters from running into the next field.
    $owner.ToUpperInvariant() + "`r" + $provider + "`r" + (ConvertTo-Json -InputObject $settings -Compress)
}


function Compare-Certificate {
    <#
        .SYNOPSIS
            Compares one side's certificates with its definition, as drift items.

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects (project decision 49), Part computer.certificates or
            user.certificates (project decision 118 build choice 4), in this order:
              - one per certificate that differs, Subject '<store> <thumbprint>': Add, Remove, or
                Change when an EFS agent's owner or key provider differs. Current and Desired are
                GpoHammer.Certificate values. A blob is the same certificate however GPMC ordered or
                chose its derived properties (item 9);
              - Subject 'EFS agent order', Change, when the same EFS agents are listed in another
                order; Current and Desired are their thumbprints in order;
              - Subject 'key-only records', when the editor's key-only records differ: Add, Remove
                or Change, Current and Desired the key paths held and written, sorted; a Change
                adding only missing records to a side holding certificates is a cleanup (item 8);
              - Subject the empty RecoveryAgent, Remove, a cleanup (item 10).
            The records this compares are the certificates' records on both sides, but those the
            definition declares as raw registry settings, which Compare-RegistryPolFile compares:
            a held certificate whose Blob is declared raw is not compared here.

            Refused, Category Schema (ADR-0009 rule 4): an owner whose SID the GPO holds under
            another name than the definition's. What Get-Certificate refuses passes through.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Side
            Machine or User.

        .PARAMETER Current
            The side's Registry.pol, from Get-GroupPolicyTemplate; null when the GPO has none.

        .PARAMETER Desired
            The GPO's definition, from ConvertFrom-GpoDefinition.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName.

        .EXAMPLE
            Compare-Certificate -Gpo 'trust-root-ca' -Side Machine -Current $pol -Desired $def -NtAccountName $n

            Returns the Machine side's certificate drift; nothing when it matches.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # Machine or User.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The side's Registry.pol. Mandatory, and null for a GPO without one.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.RegistryPolFile')]
        [object]$Current,

        # The GPO's definition.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.GpoDefinition')]
        [object]$Desired,

        # SID to name.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $part = $script:RegistryPolFileBlock[$Side] + '.certificates'
        $records = @(if ($null -ne $Current) { $Current.Record })
        $held = & $script:CertificateClaim -Side $Side -Record $records
        $declared = @($Desired."${Side}Certificate")
        $declaredRecords = @($Desired."${Side}CertificateRecord")
        $rawNames = [HashSet[string]]::new([StringComparer]::Ordinal)

        foreach ($item in @($Desired."${Side}RawRegistrySetting")) {
            $null = $rawNames.Add((& $script:CertificateRecordName -Record $item))
        }

        $names = & $script:SettingNameMap -Names $NtAccountName
        $itemArgs = @{ Kind = 'gpo'; Definition = $Gpo; Part = $part }
        # A certificate whose Blob the definition declares raw is the raw compare's, as before
        # certificates were declared.
        $heldCertificates = @($held.Certificate | Where-Object -FilterScript {
                $blobKey = "$script:CertificateRoot\$($_.Store)\Certificates\$($_.Thumbprint)"
                -not $rawNames.Contains(($blobKey + "`n" + $script:CertificateBlobValue).ToUpperInvariant())
            })
        $keyOf = { param ($One) $One.Store + ' ' + $One.Thumbprint }
        $heldBy = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        $declaredBy = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($one in $heldCertificates) {
            $heldBy[(& $keyOf $one)] = $one
        }

        foreach ($one in $declared) {
            $declaredBy[(& $keyOf $one)] = $one
        }

        $storeOrder = $script:CertificateSide[$Side].Store
        $only = @($declared | Where-Object -FilterScript { -not $heldBy.ContainsKey((& $keyOf $_)) })
        $all = @($heldCertificates + $only |
                Sort-Object -Stable -Property @(
                    @{ Expression = { [array]::IndexOf($storeOrder, $_.Store) } }
                    @{ Expression = { $_.Thumbprint } }
                ))

        foreach ($one in $all) {
            $key = & $keyOf $one
            $now = $null
            $want = $null
            $null = $heldBy.TryGetValue($key, [ref]$now)
            $null = $declaredBy.TryGetValue($key, [ref]$want)

            if ($null -ne $now -and $null -ne $now.Owner) {
                $name = $null
                $null = $names.TryGetValue($now.Owner.Sid, [ref]$name)
                $now.Owner = & $script:SettingPrincipal -Sid $now.Owner.Sid -Name $name
            }

            if ($null -ne $now -and $null -ne $want -and $null -ne $now.Owner -and $null -ne $want.Owner -and
                $now.Owner.Sid -eq $want.Owner.Sid -and $null -ne $now.Owner.Name -and
                $now.Owner.Name -cne $want.Owner.Name) {
                $text = "Principal $($now.Owner.Sid) is named '$($now.Owner.Name)', the declaration says " +
                "'$($want.Owner.Name)'"
                throw [GpoHammerException]::new(
                    $text, 'Schema', 'docs/adr/0009-security-template-settings.md', 'cert.guard-owner', $null)
            }

            $diffArgs = $itemArgs + @{ Subject = $key; Current = $now; Desired = $want }

            if ($null -eq $now) {
                New-DriftItem @diffArgs -Action 'Add'
            } elseif ($null -eq $want) {
                New-DriftItem @diffArgs -Action 'Remove'
            } elseif (-not [string]::Equals((& $script:CertificateMeaning -Certificate $now),
                    (& $script:CertificateMeaning -Certificate $want), 'Ordinal')) {
                New-DriftItem @diffArgs -Action 'Change'
            }
        }

        $heldOrder = @($heldCertificates | Where-Object -Property Store -EQ -Value 'EFS' |
                Sort-Object -Property Order -Stable | ForEach-Object -Process { $_.Thumbprint })
        $wantOrder = @($declared | Where-Object -Property Store -EQ -Value 'EFS' |
                Sort-Object -Property Order -Stable | ForEach-Object -Process { $_.Thumbprint })
        $sameSet = $heldOrder.Count -eq $wantOrder.Count -and
        @($heldOrder | Where-Object -FilterScript { $wantOrder -notcontains $_ }).Count -eq 0

        if ($heldOrder.Count -gt 1 -and $sameSet -and ($heldOrder -join ',') -ne ($wantOrder -join ',')) {
            $orderArgs = $itemArgs + @{ Subject = 'EFS agent order'; Current = $heldOrder; Desired = $wantOrder }
            New-DriftItem @orderArgs -Action 'Change'
        }

        # The editor's key-only records: those either side's certificates own, but declared raw ones.
        $heldKeys = [SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $wantKeys = [SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($item in $held.Claimed) {
            if ($item.Value -eq '' -and -not $rawNames.Contains((& $script:CertificateRecordName -Record $item))) {
                $null = $heldKeys.Add($item.Key)
            }
        }

        $declaredKeyNames = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($item in $declaredRecords) {
            if ($item.Value -eq '') {
                $null = $declaredKeyNames.Add($item.Key)
                $null = $wantKeys.Add($item.Key)
            }
        }

        foreach ($item in $records) {
            $name = & $script:CertificateRecordName -Record $item

            $declaredKey = $item.Value -eq '' -and $declaredKeyNames.Contains($item.Key)

            if ($declaredKey -and -not $rawNames.Contains($name)) {
                $null = $heldKeys.Add($item.Key)
            }
        }

        if (-not $heldKeys.SetEquals($wantKeys)) {
            $now = [string[]]@($heldKeys)
            $want = [string[]]@($wantKeys)
            $keyArgs = $itemArgs + @{ Subject = 'key-only records' }

            if ($now.Count -eq 0) {
                New-DriftItem @keyArgs -Action 'Add' -Current $null -Desired $want
            } elseif ($want.Count -eq 0) {
                New-DriftItem @keyArgs -Action 'Remove' -Current $now -Desired $null
            } else {
                $onlyAdds = $heldKeys.IsSubsetOf($wantKeys) -and $heldCertificates.Count -gt 0
                $cleanup = if ($onlyAdds) { $script:CertificateKeyOnlyReason } else { $null }
                New-DriftItem @keyArgs -Action 'Change' -Current $now -Desired $want -Cleanup $cleanup
            }
        }

        if ($null -ne $held.EmptyAgent) {
            $subject = "$($held.EmptyAgent.Key) : $($held.EmptyAgent.Value)"
            $emptyArgs = $itemArgs + @{ Subject = $subject; Current = $held.EmptyAgent; Desired = $null }
            New-DriftItem @emptyArgs -Action 'Remove' -Cleanup $script:CertificateEmptyAgentReason
        }
    }
}
