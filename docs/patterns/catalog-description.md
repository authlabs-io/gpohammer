# Pattern: describing a settings area for the catalog

Implements ADR-0021 rules 1, 5 and 9 and decisions 328, 329 and 331. The first area we described this
way is advanced audit policy. Copy it. Sources: `src/schema/gpohammer.schema.json`
(`advancedAuditPolicy`, `auditSetting`, `globalAuditEntry`), `src/data/advanced-audit-policy.json`,
`src/data/nodes/advanced-audit-policy.json`.

## Steps

1. Add the area's nodes in `src/data/nodes/<area>.json`: GPMC's labels, and `page: true`, a
   `note` and a synthetic `example` on each node that gets a page.
2. Annotate the schema (or the data table's rows) until `Get-CatalogEntry` reports nothing
   missing for the area's entries.
3. Run `./tooling/catalog.ps1 -Prune`, read the pages it writes in `docs/catalog/`, and fix the
   words at their source. Never edit the generated files.
4. **Check every label against the strings the editor ships** (decision 334), never from memory:
   `docs/reference/scripts/Test-CatalogLabel.ps1 -Resource <files> -Path <schema> -DefPattern
   <your defs>`, and again with `-Path src/data/nodes/<area>.json`. The files per editor are in
   `docs/reference/live-probes.md` § GPMC's own strings. Preferences need both `gppref.dll.mui`
   and `propshts.dll.mui`. Take GPMC's casing on a `case:` line. Keep a `MISSING` label only
   where GPMC has no field of that name, and list it with the reason. The Targeting Editor ships
   no strings, so its labels need a GPMC probe.

## A choice, labelled once and shared

From `gpohammer.schema.json`:

```json
"auditSetting": {
  "x-values": [
    { "value": "success", "label": "Success", "meaning": "Logs attempts that succeed." },
    { "value": "failure", "label": "Failure", "meaning": "Logs attempts that fail." },
    { "value": "successAndFailure", "label": "Success and Failure", "meaning": "Logs every attempt." }
  ],
  "enum": ["success", "failure", "successAndFailure"]
},
```

## A list, with other words for a shared definition

The file system and registry SACLs share `globalAuditEntry`, but their rights differ. The
`allOf` wrapper adds only annotations, so the entry's order and pointer stay those of the
definition (decision 331 item 2). The rights' labels come from the data table's rows.

```json
"fileSystem": {
  "x-label": "File system",
  "description": "The global file system SACL's entries: what is audited on every file and folder. Logged while Audit File System is configured.",
  "x-means": "No global file system SACL.",
  "x-keywords": ["global SACL", "audit all files", "file system auditing"],
  "x-unique": ["principal", "audit"],
  "type": "array",
  "items": {
    "allOf": [{ "$ref": "#/$defs/globalAuditEntry" }],
    "properties": {
      "rights": {
        "x-values": [
          { "value": "fullControl", "label": "Full control", "meaning": "Every right; written alone." },
          "advanced-audit-policy.json#/globalObjectAccess/fileSystem/bundles",
          "advanced-audit-policy.json#/globalObjectAccess/fileSystem/rights"
        ]
      }
    }
  }
},
```

## A table key, described in its row

A map that `x-keys` names gets one entry per row. The row's columns are the annotations without
`x-`. From `advanced-audit-policy.json`:

```json
{ "name": "Audit Credential Validation", "guid": "{0cce923f-69ae-11d9-bed3-505054503030}", "node": "computer.policies.windows.security.advanced-audit.audit-policies.account-logon", "description": "Logs each check of an account's credentials (a logon's user name and password), on the computer that holds the account: a domain controller for domain accounts.", "keywords": ["credential validation", "NTLM authentication", "failed password", "event 4776"] },
```

## Watch for

- **Keywords are the words an admin types,** including event IDs (`event 4776`), not the label
  again.
- **A pattern's `description` is refusal text** ("is not a SID such as S-1-5-32-544"): keep it a
  lowercase noun phrase.
- **Move ADR and decision citations to `$comment`.** The catalog shows `description` to admins.
- **Examples are synthetic.** The repo's fixtures hold real domain data. Examples never do.
- **An empty `x-unique` says nothing** and does not count: name the keys, or say what a repeat
  does with `x-duplicates` (`ignored`, `kept` or `refused`), checked against the engine.
- **A key that plan checks against Active Directory** (a principal's name, an OU, a site, a GUID)
  gets `x-checked-at-plan`. It says what plan checks, because validate never does (decision 339).
- **Order the schema's properties as import writes them.** Otherwise the key-order spec in
  `tests/engine/gpodefinition.Tests.ps1` fails (decision 339).
