# Cleanup items in a plan

A plan item with a line starting `cleanup:` is not a problem GPOHammer found, and nothing is
broken. The GPO holds something in a form GPMC no longer writes, a leftover from an earlier edit,
or an account that no longer exists. Apply rewrites it the way GPMC writes it today, so the next
plan of that GPO is clean.

The first plan after setup imports a domain usually lists only cleanups. Setup says so when it
ends.

**Does it change what computers and users get?** Most cleanups do not. The column below says so
for each kind:

- **No:** clients ignore what GPOHammer removes or rewrites, or get the same thing.
- **No (believed):** the same, but read from Microsoft's behaviour, not measured on a client.
- **Can:** the change can reach a client. Read the item before you apply it.

You can leave a cleanup alone. Only apply writes it, and a plan reports it again
until then.

## Link order

| Cleanup text (after `cleanup:`) | What apply does | Client effect |
|---|---|---|
| links a GPO that no longer exists in the domain. The link is omitted | removes the link to the deleted GPO | No |
| holds a single space, GPMC's form for no links. Apply clears it | clears `gPLink` | No |
| holds 0, GPMC's form for not blocked. Apply clears it | clears `gPOptions` | No |

## Permissions

| Cleanup text | What apply does | Client effect |
|---|---|---|
| `<SID>` resolves to no account. Apply removes it | removes the dead SID's entries from the GPO | No: the SID is no account. If it belongs to a domain this computer cannot reach, check first. |
| its allow-apply entry has no CI, a form GPMC does not write. Apply rewrites it through Set-GPPermission | rewrites the entry in GPMC's form, same principal and level | No (believed) |
| the apply group in gpohammer.yaml, held at `<level>` …. Apply sets it to EditDeleteModifySecurity | sets the apply group's level on the GPO | No for clients, unless the group also held Apply or a deny-apply, which apply removes |

## Windows Firewall and IPsec

| Cleanup text | What apply does | Client effect |
|---|---|---|
| is below 545, the version GPMC writes now. Apply raises it | raises `PolicyVersion` | No (believed): a format version, not a setting |
| is missing beside firewall settings. Apply writes 545 | writes `PolicyVersion` | No (believed) |
| is held with no firewall profile or rule. Apply removes it | removes `PolicyVersion` | No |
| is a key-only record, which GPMC leaves when you delete the last rule. Apply removes it | removes the empty rules key | No |
| carries a Platform condition, which GPMC drops on any edit. Apply rewrites the rule under the same ID without it | rewrites the rule without its Windows-version condition | **Can:** the rule then applies on every Windows version |
| `<SID>` resolves to no account. Apply removes it (in a rule's users or computers) | removes the dead SID from the rule | No while other accounts stay in the list. Import refuses a rule whose list is only dead SIDs |
| is an identical copy of rule `<ID>`. Apply removes it | removes the duplicate rule | No |
| is a key-only record, which GPMC leaves when you set a default back. Apply removes it | removes the empty IPsec key | No |
| is an authentication set no connection security rule names. Apply removes it | removes the unused set | No |

## AppLocker

| Cleanup text | What apply does | Client effect |
|---|---|---|
| are not in the shape GPMC writes (a collection without AllowWindows, or a key alone). Apply rewrites them in GPMC's form | rewrites the `SrpV2` records | No |
| hold no AppLocker rule, enforcement mode or extension, the leftovers an editor writes on removal. Apply removes them | removes the empty records | No |

## Wired (802.3) and wireless (802.11) policies

These show only when the policy matches its definition in everything else. GPOHammer joins several reasons for one
policy with `;`.

| Cleanup text | What apply does | Client effect |
|---|---|---|
| hold settings under useWindowsWiredAutoConfig (or useWindowsWlanAutoConfig) false …, which clients ignore. Apply removes them | removes settings under a switched-off service | No |
| hold server names, trusted roots or a notification under verifyServerCertificate false, which clients ignore. Apply removes them | removes them | No |
| hold singleSignOn under authenticationMode computerOnly or guest, which GPMC drops. Apply removes it | removes it | No (believed) |
| hold issuer hashes under certificateIssuers none …. Apply removes them | removes them | No |
| hold enableExplicitCreds true, which GPMC leaves when you untick Don't allow shared user credentials. Apply removes it | removes it: absent and true mean the same | No |
| hold a description attribute and a `<description>` that differ. Apply writes the attribute's to both | makes the two descriptions match | No |
| hold a `<name>` other than the object's name. Apply writes the object's name | makes the names match | No (believed) |
| hold PMK caching or pre-authentication values GPMC greys out. Apply writes its defaults | writes the defaults (720, 128, 3) under a switch that is off | No (believed) |
| are not in the form GPMC writes. Apply rewrites them in GPMC's form | rewrites the policy | No |

## Certificates

| Cleanup text | What apply does | Client effect |
|---|---|---|
| some of the public key editor's key-only records are missing. Apply adds them … | adds the empty store keys GPMC writes | No |
| an empty RecoveryAgent is what GPMC leaves …. Apply deletes it | deletes the empty value | No |
| `<SID>` resolves to no account. Apply removes it (a certificate's owner) | drops the owner | No |

## Accounts that no longer exist, elsewhere

The same text, `<SID>` resolves to no account. Apply removes it. This text appears in a security
template (user rights, restricted groups), advanced audit, a preference's local group, or folder
redirection. Apply removes the SID. **Client effect:** No, since the SID is no account. In a
security template it is a change to the policy's text. Check first if the SID belongs to a domain
this computer cannot reach.

## Preferences, scripts, redirection and files

| Cleanup text | What apply does | Client effect |
|---|---|---|
| Image `<held>`, where GPMC writes `<wanted>`. Apply rewrites it | fixes the item's icon number | No (believed) |
| A path starts or ends with whitespace. Apply writes it trimmed | trims the path | **Can:** a client looked for the path with the space in it |
| no script entry names it. Apply removes it | removes a script file nothing runs | No |
| the ini names it `<spelling>`. Apply stores it under that name | renames the file to the case the list uses | No |
| GPMC leaves a folder set back to Not configured as Flags=4 in fdeploy1.ini, or =4 in a Windows 2000 fdeploy.ini. Apply removes it | removes the line | No |
| fdeploy.ini with no redirected folder. Apply deletes it | deletes the empty file | No |
| holds the empty PushedPrinterConnections container …. Apply deletes the container and drops the pair | deletes the empty container | No (believed) |
| Entries a later entry cancels; apply rewrites the file | writes `Registry.pol` without them | No |
| The file holds no settings. Apply deletes it | deletes the empty file | No |

## Bindings

| Cleanup text | What apply does | Client effect |
|---|---|---|
| its definition is deleted and the domain no longer holds the GPO (or filter). Apply drops its binding | removes the line in `bindings.yaml`. Nothing changes in the domain | No |
