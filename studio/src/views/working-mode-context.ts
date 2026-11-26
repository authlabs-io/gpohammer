// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The opened folder's working mode, for words that differ by mode, such as what a Save does next.
import { createContext, useContext } from 'react'
import type { WorkingMode } from '@/policy/working-mode'

/** Undefined when the folder has no readable settings file. */
export const WorkingModeContext = createContext<WorkingMode | 'mirror' | undefined>(undefined)

export const useWorkingMode = () => useContext(WorkingModeContext)
