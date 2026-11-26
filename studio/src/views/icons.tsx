// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

import { Folder20Regular, Globe20Regular } from '@fluentui/react-icons'

// Icons Fluent does not have, drawn as Fluent's Regular icons are: a 20px grid, thin outlines in
// the text colour, so they dim, highlight and switch theme with the icons beside them.

type Dot = { x: number; y: number; r: number }

/** The line between two dots, stopping at their edges so it does not cross the hollow inside. */
function join(a: Dot, b: Dot) {
  const dx = b.x - a.x
  const dy = b.y - a.y
  const d = Math.hypot(dx, dy)
  return { x1: a.x + (dx * a.r) / d, y1: a.y + (dy * a.r) / d, x2: b.x - (dx * b.r) / d, y2: b.y - (dy * b.r) / d }
}

const TOP = { x: 10, y: 4.6, r: 3 }
const LEFT = { x: 3.4, y: 11.2, r: 2.3 }
const RIGHT = { x: 16.6, y: 11.2, r: 2.3 }
const BOTTOM = { x: 10, y: 16.4, r: 2.3 }
const LINES = [join(TOP, LEFT), join(TOP, RIGHT), join(TOP, BOTTOM), join(LEFT, BOTTOM), join(RIGHT, BOTTOM)]

/** Active Directory: four nodes joined as a diamond with a spine. */
export const DomainIcon = ({ className }: { className?: string }) => (
  <svg viewBox="0 0 20 20" width="20" height="20" className={className} aria-hidden="true">
    <g fill="none" stroke="currentColor" strokeWidth="1" strokeLinecap="round">
      {LINES.map((l, i) => (
        <line key={i} {...l} />
      ))}
      {[TOP, LEFT, RIGHT, BOTTOM].map((c, i) => (
        <circle key={i} cx={c.x} cy={c.y} r={c.r} />
      ))}
    </g>
  </svg>
)

/** A scope's icon: the domain's, a site's globe, or an OU's folder. */
export const ScopeIcon = ({ node }: { node: { isDomain: boolean; isSite: boolean } }) =>
  node.isDomain ? <DomainIcon /> : node.isSite ? <Globe20Regular /> : <Folder20Regular />
