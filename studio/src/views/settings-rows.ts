// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The rows the Settings tab shows (D34): GPOHammer's report while the draft is the file it was made
// from; otherwise the draft, laid out on GPOHammer's last rows for the GPO where they still hold.
import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { parse } from 'yaml'
import { loadAdmxCatalog } from '@/policy/admx-catalog'
import { withAdmxWords } from '@/policy/admx-words'
import { loadCatalog } from '@/policy/catalog'
import { draftRows, type ReportBase } from '@/policy/draft-rows'
import type { LoadedGpo } from '@/policy/load'
import { usableRows, type ReportRow } from '@/policy/report'
import type { PolicySource } from '@/policy/source'

/** Each ADMX policy's options are named as its dialog names them, when the clone has the catalog (D50). */
export function useSettingsRows(
  g: LoadedGpo | undefined,
  text: string | undefined,
  base: ReportBase | undefined,
  source: { source: PolicySource; key: string },
) {
  const catalog = useQuery({ queryKey: ['catalog'], queryFn: loadCatalog, staleTime: Infinity }).data
  // The certificate files the draft names, read from the clone so their details show (R18).
  const files = useMemo(() => certificateFiles(text), [text])
  const certificates = useQuery({
    queryKey: ['certificates', source.key, files],
    queryFn: () => readCertificates(source.source, files),
    staleTime: Infinity,
    enabled: files.length > 0,
  }).data
  const rows = useMemo(() => {
    if (!g || text === undefined) return undefined
    // The report holds for the file unless it cannot say what it was made from and the file has
    // been saved since it was read: then it holds for the text it was read with (`base`).
    const report = usableRows(g)
    const holds = !!report && (g.report?.freshness.state === 'current' || !base || base.text === g.text)
    if (holds && text === g.text) return report
    if (!catalog) return undefined
    try {
      // The file's rows, then the draft's on them: what the draft changes is Unsaved as well as Draft.
      const saved = holds ? report! : draftRows(catalog, g.definition, base, g.text, undefined, certificates)
      if (text === g.text) return saved
      const unsaved = { Draft: true, Unsaved: true } as const
      return draftRows(catalog, g.definition, { rows: saved, text: g.text }, text, unsaved, certificates)
    } catch {
      // A draft that is not YAML yet: the Definition tab says why.
      return undefined
    }
  }, [catalog, g, text, base, certificates])
  return useAdmxWords(rows, source)
}

/** The certificate files a definition names, on either side; none while it is not YAML. */
export function certificateFiles(text: string | undefined): string[] {
  if (!text) return []
  try {
    const d = parse(text) as Record<string, { certificates?: { file?: unknown }[] } | undefined> | null
    const files = ['computer', 'user'].flatMap((side) => d?.[side]?.certificates?.map((c) => c?.file) ?? [])
    return [...new Set(files.filter((f): f is string => typeof f === 'string'))].sort()
  } catch {
    return []
  }
}

/** Each named file's bytes from `policy/certificates/`; a file the clone does not hold is left out. */
async function readCertificates(source: PolicySource, files: string[]) {
  const read = await Promise.all(files.map(async (f) => [f, await source.read(`policy/certificates/${f}`)] as const))
  return Object.fromEntries(read.filter((r): r is readonly [string, Uint8Array] => r[1] !== null))
}

/** Rows with each ADMX option named as the clone's ADMX catalog names it (D50, D65). */
export function useAdmxWords(rows: ReportRow[] | undefined, source: { source: PolicySource; key: string }) {
  // The same query as Add GPO setting's, so the catalog is read once per folder read.
  const admx = useQuery({
    queryKey: ['admx-catalog', source.key],
    queryFn: () => loadAdmxCatalog(source.source),
    staleTime: Infinity,
  }).data
  return useMemo(() => rows && withAdmxWords(rows, admx), [rows, admx])
}
