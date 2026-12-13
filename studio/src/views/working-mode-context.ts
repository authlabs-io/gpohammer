// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The opened folder's working mode, for words that differ by mode, such as what a Save does next.
import { createContext, useContext, useState } from 'react'
import type { WorkingMode } from '@/policy/working-mode'

/** Undefined when the folder has no readable settings file. */
export const WorkingModeContext = createContext<WorkingMode | 'mirror' | undefined>(undefined)

export const useWorkingMode = () => useContext(WorkingModeContext)

/**
 * The full path of the opened folder (the one that holds policy/), for commands to paste anywhere
 * (GPOHammer decision 576). A browser never knows it: it is what the admin typed for this folder,
 * else the folder the watcher's last apply ran on, else ''.
 */
export type FolderPath = { path: string; setPath: (path: string) => void }
export const FolderPathContext = createContext<FolderPath>({ path: '', setPath: () => {} })
export const useFolderPath = () => useContext(FolderPathContext)

/** The FolderPath for one opened folder, kept in this browser by the folder's key. */
export function useFolderPathState(key: string, known: string): FolderPath {
  const storeKey = `gpohammer-studio:folder-path:${key}`
  const [typed, setTyped] = useState<{ key: string; path: string | null }>(() => ({ key, path: stored(storeKey) }))
  const current = typed.key === key ? typed.path : stored(storeKey)
  return {
    path: current?.trim() ? current : known,
    setPath: (path: string) => {
      setTyped({ key, path })
      try {
        localStorage.setItem(storeKey, path)
      } catch {
        // A browser that keeps nothing still uses the path until the page is closed.
      }
    },
  }
}

function stored(storeKey: string): string | null {
  try {
    return localStorage.getItem(storeKey)
  } catch {
    return null
  }
}
