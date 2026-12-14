# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The single exception type of the error model (ADR-0006 rule 4). Every failure this tool raises is
# a GpoHammerException carrying a Category, the ADR that the failure enforces, and - where the
# failure came from a cmdlet we do not own - the original exception as InnerException.
#
# The message is for the admin running the tool, so it names no ADR (project decision 388): the
# ADR is on the Adr property, for a maintainer tracing a refusal to its design.
#
# Category is the vocabulary of the run, not a stack trace:
#   Binding, Precondition, Schema, Sysvol, Replication, Codec, Write.
#
# A class, not a function: PowerShell exceptions are types, and ADR-0001 rule 1 (one public
# function per file) is about functions. This file is dot-sourced before anything that throws.
#
# RuleId, Path, Given and Allowed (project decisions 260, 386) say which rule a declaration broke,
# where (an RFC 6901 JSON Pointer into the definition), the value given and what is allowed. Each
# is null until a throw site knows it: a rule ID comes with its area's rules.

class GpoHammerException : System.Exception {
    [string] $Category
    [string] $Adr
    [object] $RuleId
    [object] $Path
    [object] $Given
    [object] $Allowed

    GpoHammerException(
        [string]$Message,
        [string]$Category,
        [string]$Adr
    ) : base($Message) {
        $this.Category = $Category
        $this.Adr = $Adr
    }

    GpoHammerException(
        [string]$Message,
        [string]$Category,
        [string]$Adr,
        [System.Exception]$InnerException
    ) : base($Message, $InnerException) {
        $this.Category = $Category
        $this.Adr = $Adr
    }

    # A refusal on the import read path carries its reason code (decision 579) as RuleId; Path, Given
    # and Allowed stay null.
    GpoHammerException(
        [string]$Message,
        [string]$Category,
        [string]$Adr,
        [string]$RuleId,
        [System.Exception]$InnerException
    ) : base($Message, $InnerException) {
        $this.Category = $Category
        $this.Adr = $Adr
        $this.RuleId = $RuleId
    }

    GpoHammerException(
        [string]$Message,
        [string]$Category,
        [string]$Adr,
        [object]$RuleId,
        [object]$Path,
        [object]$Given,
        [object]$Allowed
    ) : base($Message) {
        $this.Category = $Category
        $this.Adr = $Adr
        $this.RuleId = $RuleId
        $this.Path = $Path
        $this.Given = $Given
        $this.Allowed = $Allowed
    }
}
