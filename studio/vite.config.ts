// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

import { readdirSync, readFileSync } from 'node:fs'
import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

/**
 * Development only: serves the folder named by STUDIO_DEV_FOLDER at /__dev-folder, read and
 * written as a clone would be, so saving can be tried and screenshot without Edge's folder picker
 * (which a script cannot drive). `/?folder` opens it. Never part of a build.
 */
function devFolder(): Plugin {
  const root = process.env.STUDIO_DEV_FOLDER
  return {
    name: 'studio-dev-folder',
    apply: 'serve',
    configureServer(server) {
      if (!root) return
      server.middlewares.use('/__dev-folder', (req, res) => {
        void (async () => {
          const url = new URL(req.url ?? '/', 'http://x')
          const rel = url.searchParams.get('path') ?? ''
          const file = path.resolve(root, rel)
          if (file !== path.resolve(root) && !file.startsWith(path.resolve(root) + path.sep)) {
            res.statusCode = 400
            return res.end('outside the folder')
          }
          try {
            if (url.pathname === '/list') {
              const entries = await readdir(file, { withFileTypes: true }).catch(() => [])
              res.setHeader('content-type', 'application/json')
              return res.end(JSON.stringify(entries.filter((e) => e.isFile()).map((e) => e.name)))
            }
            if (url.pathname === '/folders') {
              const entries = await readdir(file, { withFileTypes: true }).catch(() => [])
              res.setHeader('content-type', 'application/json')
              return res.end(JSON.stringify(entries.filter((e) => e.isDirectory()).map((e) => e.name)))
            }
            if (url.pathname === '/read' && req.method === 'GET') return res.end(await readFile(file))
            if (url.pathname === '/write' && req.method === 'PUT') {
              const chunks: Buffer[] = []
              for await (const c of req) chunks.push(c as Buffer)
              await mkdir(path.dirname(file), { recursive: true })
              await writeFile(file, Buffer.concat(chunks))
              return res.end('ok')
            }
            res.statusCode = 404
            res.end()
          } catch {
            res.statusCode = 404
            res.end()
          }
        })()
      })
    },
  }
}

/**
 * `vite build --mode single` (B4): the whole Studio as one HTML file an admin can open from disk,
 * for when a link to a site is not wanted. A file:// page cannot load a module script from beside
 * it, so every script, stylesheet and image is put inside the page: one script (the settings
 * catalog included, not split off), one stylesheet, images as data. No manifest and no service
 * worker, which do not run from disk.
 */
function singleFile(): Plugin {
  return {
    name: 'studio-single-file',
    apply: 'build',
    enforce: 'post',
    generateBundle(_, bundle) {
      const licences = licenceText(
        Object.values(bundle).flatMap((file) => (file.type === 'chunk' ? file.moduleIds : [])),
      )
      const page = bundle['index.html']
      if (!page || page.type !== 'asset') return this.error('no index.html in the bundle')
      const take = (name: string) => {
        const file = bundle[name]
        if (!file) this.error(`index.html names ${name}, which is not in the bundle`)
        delete bundle[name]
        return file.type === 'chunk' ? file.code.replace(/__VITE_PRELOAD__/g, 'void 0') : String(file.source)
      }
      const publicFile = (name: string) => readFileSync(path.resolve(import.meta.dirname, 'public', name))
      const html = String(page.source)
        .replace(
          /<script type="module" crossorigin src="\.\/([^"]+)"><\/script>/g,
          // "</script" inside the code would end the element early; "<\/script" means the same in script.
          (_m, name: string) => `<script type="module">${take(name).replace(/<\/(script)/gi, '<\\/$1')}</script>`,
        )
        .replace(
          /<link rel="stylesheet" crossorigin href="\.\/([^"]+)">/g,
          (_m, name: string) => `<style>${take(name)}</style>`,
        )
        .replace(/\s*<link rel="manifest"[^>]*>/, '')
        .replace(
          /href="\.\/favicon\.png"/,
          () => `href="data:image/png;base64,${publicFile('favicon.png').toString('base64')}"`,
        )
      delete bundle['index.html']
      const left = Object.keys(bundle)
      if (left.length) this.error(`not inlined into the page: ${left.join(', ')}`)
      // With no chunks there is nothing to preload, but Vite leaves its placeholder in each lazy
      // import(), and the catalog's then fails at run time (decision 444).
      if (/__VITE_PRELOAD__/.test(html)) this.error('the page still names __VITE_PRELOAD__')
      this.emitFile({ type: 'asset', fileName: 'gpohammer-studio.html', source: html })
      this.emitFile({ type: 'asset', fileName: 'gpohammer-studio-licences.txt', source: licences })
    },
  }
}

/**
 * The licences of the npm packages bundled into the page, which ships without their comments: each
 * package that a bundled module comes from, with its licence file as published. The release carries
 * it beside the page (decisions 455 item 3, 498).
 */
function licenceText(moduleIds: string[]): string {
  const roots = new Set<string>()
  for (const id of moduleIds) {
    const at = id.replace(/\\/g, '/').match(/^(.*\/node_modules\/(?:@[^/]+\/)?[^/]+)\//)
    if (at) roots.add(at[1])
  }
  const parts = [...roots].map((root) => {
    const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      name: string
      version: string
      license?: string
    }
    const files = readdirSync(root).filter((name) => /^(licen[cs]e|copying|notice)(\.|-|$)/i.test(name))
    const texts = files.sort().map((name) => readFileSync(path.join(root, name), 'utf8').trim())
    const body = texts.length ? texts.join('\n\n') : `The package holds no licence file; it names ${pkg.license}.`
    return { key: `${pkg.name}@${pkg.version}`, text: `${pkg.name} ${pkg.version} (${pkg.license})\n\n${body}` }
  })
  const unique = [...new Map(parts.map((part) => [part.key, part.text])).entries()].sort(([a], [b]) =>
    a.localeCompare(b, 'en'),
  )
  return (
    'GPOHammer Studio (gpohammer-studio.html) bundles these npm packages, each under its own licence.\n\n' +
    unique.map(([, text]) => `${'='.repeat(78)}\n${text}\n`).join('\n')
  )
}

export default defineConfig(({ mode }) => {
  const single = mode === 'single'
  return {
    // Relative, so the built site works from any folder of a web server, and the single file from disk.
    base: './',
    plugins: [react(), tailwindcss(), devFolder(), single && singleFile()],
    resolve: { alias: { '@': path.resolve(import.meta.dirname, 'src') } },
    // The contracts are read from GPOHammer's own src/, docs/patterns/ and tests/fixtures/ (decision 456).
    server: { fs: { allow: [path.resolve(import.meta.dirname, '..')] } },
    build: single
      ? {
          outDir: 'dist-single',
          copyPublicDir: false,
          assetsInlineLimit: Number.MAX_SAFE_INTEGER,
          cssCodeSplit: false,
          rolldownOptions: { output: { codeSplitting: false } },
        }
      : undefined,
  }
})
