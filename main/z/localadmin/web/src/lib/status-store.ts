import { useCallback, useEffect, useRef, useSyncExternalStore } from 'react'
import { fetchStatus, type StatusSnapshot } from '@/api/client'

type Listener = () => void
type Subscriber = {
  intervalMs: number
  paused: boolean
}

let currentStatus: StatusSnapshot | null = null
let inFlight: Promise<StatusSnapshot | null> | null = null
let timer: ReturnType<typeof setInterval> | null = null
let activeIntervalMs: number | null = null
let listenersAttached = false

const listeners = new Set<Listener>()
const subscribers = new Set<Subscriber>()

function emit(): void {
  for (const l of listeners) l()
}

export function refreshSharedStatus(): Promise<StatusSnapshot | null> {
  if (inFlight) return inFlight
  inFlight = fetchStatus()
    .then((next) => {
      currentStatus = next
      emit()
      return next
    })
    .catch(() => currentStatus)
    .finally(() => {
      inFlight = null
    })
  return inFlight
}

function desiredIntervalMs(): number | null {
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
    return null
  }
  let minMs: number | null = null
  for (const sub of subscribers) {
    if (sub.paused) continue
    if (minMs === null || sub.intervalMs < minMs) {
      minMs = sub.intervalMs
    }
  }
  return minMs
}

function syncTimer(): void {
  const next = desiredIntervalMs()
  if (next === activeIntervalMs) return
  if (timer !== null) {
    clearInterval(timer)
    timer = null
  }
  activeIntervalMs = next
  if (next !== null) {
    timer = setInterval(() => {
      void refreshSharedStatus()
    }, next)
  }
}

function onVisibilityChange(): void {
  if (document.visibilityState === 'hidden') {
    syncTimer()
    return
  }
  if (subscribers.size > 0) {
    void refreshSharedStatus()
  }
  syncTimer()
}

function onExternalStatusEvent(): void {
  void refreshSharedStatus()
}

function ensureGlobalListeners(): void {
  if (listenersAttached || typeof window === 'undefined') return
  listenersAttached = true
  document.addEventListener('visibilitychange', onVisibilityChange)
  window.addEventListener('rocket-status-changed', onExternalStatusEvent)
  window.addEventListener('rocket-config-updated', onExternalStatusEvent)
}

function teardownGlobalListenersIfIdle(): void {
  if (!listenersAttached || listeners.size > 0 || subscribers.size > 0) return
  if (typeof window === 'undefined') return
  listenersAttached = false
  document.removeEventListener('visibilitychange', onVisibilityChange)
  window.removeEventListener('rocket-status-changed', onExternalStatusEvent)
  window.removeEventListener('rocket-config-updated', onExternalStatusEvent)
}

function subscribe(listener: Listener): () => void {
  ensureGlobalListeners()
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
    teardownGlobalListenersIfIdle()
  }
}

function getSnapshot(): StatusSnapshot | null {
  return currentStatus
}

export function useSharedStatus(options?: { intervalMs?: number; paused?: boolean }): {
  status: StatusSnapshot | null
  refresh: () => Promise<StatusSnapshot | null>
} {
  const intervalMs = options?.intervalMs ?? 5000
  const paused = !!options?.paused
  const status = useSyncExternalStore(subscribe, getSnapshot, getSnapshot)
  const subRef = useRef<Subscriber>({ intervalMs, paused })

  useEffect(() => {
    ensureGlobalListeners()
    const sub = subRef.current
    sub.intervalMs = intervalMs
    sub.paused = paused
    subscribers.add(sub)
    if (!paused && (typeof document === 'undefined' || document.visibilityState !== 'hidden')) {
      void refreshSharedStatus()
    }
    syncTimer()
    return () => {
      subscribers.delete(sub)
      syncTimer()
      teardownGlobalListenersIfIdle()
    }
  }, [intervalMs, paused])

  const refresh = useCallback(() => refreshSharedStatus(), [])
  return { status, refresh }
}
