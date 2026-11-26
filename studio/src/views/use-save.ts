// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A draft, checked as GPOHammer would read its file, and its Save into the opened folder (D32): a
// GPO's definition, or a scope's link order (D44).
import { useMemo, useState } from 'react'
import { checkGpoText } from '@/policy/draft'
import type { LoadedGpo } from '@/policy/load'
import { asFileText, saveFile, type TextCheck } from '@/policy/save'
import type { PolicySource } from '@/policy/source'
import { savedWords } from '@/policy/working-mode'
import { useWorkingMode } from './working-mode-context'

/** The draft's check and Save, for a file as read (`read` null when the draft makes it). */
export function useFileSave<C extends ReturnType<TextCheck>>(
  file: { path: string; read: string | null },
  text: string,
  setText: (t: string) => void,
  source: PolicySource,
  saved: () => Promise<unknown>,
  checkText: (text: string) => C,
) {
  const changed = text !== file.read
  const check = useMemo(() => (changed ? checkText(text) : undefined), [changed, text, checkText])
  const [saving, setSaving] = useState(false)
  // The last save's outcome, kept until the next edit.
  const [result, setResult] = useState<{ ok: boolean; message: string }>()
  const canSave = changed && !!check?.ok && !!source.write && !saving
  const mode = useWorkingMode()

  async function save() {
    if (!canSave) return
    setSaving(true)
    const r = await saveFile(source, file.path, file.read, text, checkText)
    if (r.ok) {
      setText(asFileText(text))
      await saved()
      setResult({ ok: true, message: savedWords(file.path, source.name, mode) })
    } else setResult(r)
    setSaving(false)
  }
  const edit = (t: string) => {
    setText(t)
    setResult(undefined)
  }
  return { changed, check, saving, result, canSave, save, edit, discard: () => edit(file.read ?? '') }
}

/** A GPO's draft: shared by its Settings, Details and Definition tabs. */
export const useSave = (
  g: LoadedGpo,
  text: string,
  setText: (t: string) => void,
  source: PolicySource,
  saved: () => Promise<unknown>,
) => useFileSave({ path: g.path, read: g.text }, text, setText, source, saved, checkGpoText)

export type Save = ReturnType<typeof useSave>
/** What Save and Discard need, of any file's draft. */
export type SaveDraft = Pick<Save, 'changed' | 'canSave' | 'saving' | 'save' | 'discard'>
