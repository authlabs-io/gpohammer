// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The parts of the File System Access API that Edge and Chrome have and TypeScript's DOM types lack.
export {}

type Mode = { mode?: 'read' | 'readwrite' }

declare global {
  interface FileSystemHandle {
    queryPermission(descriptor?: Mode): Promise<PermissionState>
    requestPermission(descriptor?: Mode): Promise<PermissionState>
  }
  interface FileSystemDirectoryHandle {
    entries(): AsyncIterableIterator<[string, FileSystemDirectoryHandle | FileSystemFileHandle]>
  }
  interface Window {
    showDirectoryPicker?(options?: Mode & { id?: string }): Promise<FileSystemDirectoryHandle>
  }
}
