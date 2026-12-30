// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// examples/ is laid out by what each file is, not as a policy repo. This maps a policy repo path
// to the examples file that stands in for it, so the examples can be read like a clone.
//   policy/...                    → examples/policy/...
//   blueprints/...                → examples/blueprints/...
//   reports/gpos/<definition>.json → examples/settings-report/<definition>.rows.json  (F6)
//   reports/blueprints/<name>.json → examples/settings-report/blueprints/<name>.rows.json  (R11)
export function examplesPath(repoPath: string): string | null {
  if (repoPath.startsWith('policy/') || repoPath.startsWith('blueprints/')) return `examples/${repoPath}`
  const report = /^reports\/gpos\/([^/]+)\.json$/.exec(repoPath)
  if (report) return `examples/settings-report/${report[1]}.rows.json`
  const blueprint = /^reports\/blueprints\/([^/]+)\.json$/.exec(repoPath)
  if (blueprint) return `examples/settings-report/blueprints/${blueprint[1]}.rows.json`
  return null
}

/** The repo path an examples file stands for, or null when it stands for none. */
export function repoPath(examplesFile: string): string | null {
  if (examplesFile.startsWith('examples/policy/') || examplesFile.startsWith('examples/blueprints/'))
    return examplesFile.slice('examples/'.length)
  const report = /^examples\/settings-report\/([^/]+)\.rows\.json$/.exec(examplesFile)
  if (report) return `reports/gpos/${report[1]}.json`
  const blueprint = /^examples\/settings-report\/blueprints\/([^/]+)\.rows\.json$/.exec(examplesFile)
  if (blueprint) return `reports/blueprints/${blueprint[1]}.json`
  return null
}

/** A source's list(), given every examples file. */
export function listExamples(files: string[], dir: string): string[] {
  const prefix = dir.replace(/\/?$/, '/')
  return files
    .map(repoPath)
    .filter((p): p is string => p !== null && p.startsWith(prefix) && !p.slice(prefix.length).includes('/'))
    .map((p) => p.slice(prefix.length))
    .sort()
}

/** A source's folders(), given every examples file: the folders directly in dir. */
export function listExampleFolders(files: string[], dir: string): string[] {
  const prefix = dir.replace(/\/?$/, '/')
  const names = new Set<string>()
  for (const p of files.map(repoPath))
    if (p !== null && p.startsWith(prefix) && p.slice(prefix.length).includes('/'))
      names.add(p.slice(prefix.length).split('/')[0])
  return [...names].sort()
}
