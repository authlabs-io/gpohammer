// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Development only: the real plans in examples/plan-*/ for the drift view's Example buttons.
// Loaded only when import.meta.env.DEV, so examples/ (real domain data) never reaches a production
// build. Each plan's bytes are fetched from the dev server unchanged, when its button is pressed.
import type { ExamplePlan } from '@/views/drift-view'

const files = Object.keys(import.meta.glob('/examples/plan-*/plan.json', { query: '?url' }))

const modelings = Object.keys(import.meta.glob('/examples/modeling-*/modeling.json', { query: '?url' }))

export const exampleModelings: ExamplePlan[] = modelings.sort().map((f) => ({
  name: /\/examples\/(modeling-[^/]+)\//.exec(f)![1],
  load: () => fetch(f).then((r) => r.text()),
}))

export const examplePlans: ExamplePlan[] = files.sort().map((f) => ({
  name: /\/examples\/(plan-[^/]+)\//.exec(f)![1],
  load: () => fetch(f).then((r) => r.text()),
}))
