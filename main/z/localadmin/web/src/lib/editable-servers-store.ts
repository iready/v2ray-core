import { useEffect, useSyncExternalStore } from 'react'
import { fetchMyEditableServers, type StatusSnapshot } from '@/api/client'

type Listener = () => void

let editableCount: number | null = null
let probedKey = ''
let lastAddr = ''
let retryAfterMs = 0
let inFlight = false
let probeEpoch = 0
let subscriberCount = 0
let listenerAttached = false

const listeners = new Set<Listener>()

function emit(): void {
  for (const l of listeners) l()
}

function resetEditableServersProbe(): void {
  editableCount = null
  probedKey = ''
  retryAfterMs = 0
  inFlight = false
  probeEpoch++
  emit()
}

function onConfigUpdated(): void {
  resetEditableServersProbe()
}

function ensureGlobalListener(): void {
  if (listenerAttached || typeof window === 'undefined') return
  listenerAttached = true
  window.addEventListener('rocket-config-updated', onConfigUpdated)
}

function teardownGlobalListenerIfIdle(): void {
  if (!listenerAttached || listeners.size > 0 || subscriberCount > 0) return
  if (typeof window === 'undefined') return
  listenerAttached = false
  window.removeEventListener('rocket-config-updated', onConfigUpdated)
}

function subscribe(listener: Listener): () => void {
  ensureGlobalListener()
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
    teardownGlobalListenerIfIdle()
  }
}

function getSnapshot(): number | null {
  return editableCount
}

export function syncEditableServersCount(count: number, identityKey?: string): void {
  const nextCount = Math.max(0, count)
  const changed =
    editableCount !== nextCount || (identityKey !== undefined && probedKey !== identityKey)
  editableCount = nextCount
  if (identityKey !== undefined) {
    probedKey = identityKey
    retryAfterMs = 0
  }
  if (changed) emit()
}

export function useHasEditableServers(status: StatusSnapshot | null): boolean {
  const count = useSyncExternalStore(subscribe, getSnapshot, getSnapshot)
  const mode = status?.mode
  const wireConnected = status?.wire_connected
  const addr = status?.addr ?? ''
  const tokenVersion = status?.token_version ?? 0

  useEffect(() => {
    ensureGlobalListener()
    subscriberCount++
    return () => {
      subscriberCount--
      teardownGlobalListenerIfIdle()
    }
  }, [])

  useEffect(() => {
    if (!status) return
    if (mode === 'local') {
      lastAddr = ''
      if (editableCount !== 0 || probedKey !== 'local') {
        syncEditableServersCount(0, 'local')
      }
      return
    }
    if (lastAddr && lastAddr !== addr) {
      resetEditableServersProbe()
    }
    lastAddr = addr
    if (!wireConnected) return

    const key = `${addr}|${tokenVersion}`
    if (probedKey === key || inFlight || Date.now() < retryAfterMs) return

    inFlight = true
    const epoch = probeEpoch
    void fetchMyEditableServers()
      .then((res) => {
        if (epoch !== probeEpoch) return
        probedKey = key
        retryAfterMs = 0
        editableCount = Array.isArray(res.rows) ? res.rows.length : 0
        inFlight = false
        emit()
      })
      .catch(() => {
        if (epoch !== probeEpoch) return
        retryAfterMs = Date.now() + 15000
        inFlight = false
      })
  }, [status, mode, wireConnected, addr, tokenVersion])

  return !!status && status.mode !== 'local' && (count ?? 0) > 0
}
