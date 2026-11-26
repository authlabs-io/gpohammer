# What is a blueprint?

A blueprint is a copy of a GPO without the parts that belong to one domain. You can use it again
in a different domain, or as a template for new GPOs in the same domain.

## What a blueprint keeps

- The settings
- The WMI filter
- The permissions
- Scripts and certificate files

## What a blueprint takes out

A GPO names the groups, users, computers and certificates of one domain. A blueprint changes each
of these names to a placeholder, for example `group01` or `user01`. When you import the
blueprint, you give each placeholder a value from the target domain.

Well-known groups, for example Domain Admins, do not need a placeholder. GPOHammer identifies them
by their RID, so they become the Domain Admins group of the target domain.

## What you can do with a blueprint

- **Make GPOs that start the same.** Export a good GPO one time. Then import it with a new name
  each time that you need a new GPO.
- **Copy production's policy into a test or lab domain,** and keep the copy up to date.
- **Share a baseline** with another team or organisation. Use `-Redact` to hide the real names.

## How to use one

1. Export the GPO. `Export-GpoBlueprint` writes the blueprint to `blueprints/`. It only reads
   the domain.
2. Import the blueprint. `Import-GpoBlueprint` makes a new GPO definition and gives a value to
   each placeholder.
3. Plan, then apply. Apply creates the GPO.

A blueprint does not include links. Add the new GPO to the link order of its OU.

You can also do this in the Studio. On the menu of a GPO, select **Convert to blueprint…**. On the
menu of a blueprint, select **Import…**. The Studio gives you the command to run. In a git mode, it
can save a request instead, and a workflow runs the request when you propose it. For more, read
[Blueprints in the Studio](studio.md#blueprints-in-the-studio).

## Why it is safe

Import checks each placeholder against the target domain. Each account must exist there, and it
must be the correct type. If a check fails, import stops and writes nothing. So a production
group cannot get into a lab, and a lab group cannot get into production.

For all the commands and parameters, read [GPO blueprints](blueprints.md).
