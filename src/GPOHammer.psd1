# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

@{
    # The module manifest. ADR-0002: PowerShell 7.4 Core on Windows only.
    RootModule           = 'GPOHammer.psm1'
    ModuleVersion        = '0.9.14'
    GUID                 = 'e40b013c-82a1-4200-b37d-3f0c99537b9b'
    Author               = 'Matthew Shortland'
    Description          = 'Makes AD and SYSVOL match YAML declarations of GPOs and their link order.'
    PowerShellVersion    = '7.4'
    CompatiblePSEditions = @('Core')

    # Empty on purpose. ADR-0002 rule 3: a missing ActiveDirectory, GroupPolicy or powershell-yaml is
    # a named refusal (exit 4) from the prerequisite check, not a generic import failure. Rule 2a:
    # listing GroupPolicy here would import it plainly, into the Windows PowerShell compat session.
    RequiredModules      = @()

    # Exactly these commands (ADR-0006 rule 3): the ones that return results, and the two renderers
    # the shipped script calls (project decisions 96 item 2 and 161). Everything else is library,
    # reachable only inside the module.
    FunctionsToExport    = @(
        'Invoke-GpoHammer', 'Import-DeclarationSet', 'Import-ScopesFile', 'Export-GpoBlueprint',
        'Import-GpoBlueprint', 'Get-GpoBlueprint', 'Set-DefinitionForm', 'Set-ReferenceDefinition',
        'ConvertTo-ResultTable',
        'ConvertTo-ResultJson', 'Export-AdmxCatalog', 'Get-SettingsCatalogEntry', 'Get-SettingsReport',
        'Export-SettingsReport', 'ConvertTo-SettingsReportMarkdown', 'Export-CentralStore',
        'ConvertTo-ModelingReportMarkdown',
        'Get-ModelingReport',
        'ConvertTo-ResultMarkdown',
        'ConvertTo-DeclarationText', 'ConvertFrom-DeclarationText', 'Set-SettingsFile',
        'Invoke-Watcher', 'Invoke-Studio', 'Invoke-Proposal', 'Invoke-Mirror',
        'Export-CodeOwnersFile',
        'Get-Requirement',
        'Invoke-Seed',
        'New-SeedFile',
        'Set-ExtraAdmx',
        'Set-CentralStore'
    )
    CmdletsToExport      = @()

    # The results' default views at a prompt (ADR-0001 rule 17).
    FormatsToProcess     = @('GPOHammer.Format.ps1xml')
    VariablesToExport    = @()
    AliasesToExport      = @()

    # GPL-3.0-or-later (project decision 498); the public home is authlabs-io/GPOHammer (decision 484).
    PrivateData          = @{
        PSData = @{
            LicenseUri = 'https://github.com/authlabs-io/GPOHammer/blob/main/LICENSE'
            ProjectUri = 'https://github.com/authlabs-io/GPOHammer'
        }
    }
}
