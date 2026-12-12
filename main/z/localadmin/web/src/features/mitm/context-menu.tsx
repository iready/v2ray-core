import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { cn } from '@/lib/utils'

export type ContextMenuEntry =
  | { type: 'separator' }
  | { type: 'label'; text: string }
  | {
      type: 'item'
      label: string
      hint?: string
      icon?: React.ReactNode
      danger?: boolean
      disabled?: boolean
      onSelect: () => void
    }

export function ContextMenu({
  x,
  y,
  entries,
  onClose,
}: {
  x: number
  y: number
  entries: ContextMenuEntry[]
  onClose: () => void
}) {
  const ref = useRef<HTMLDivElement | null>(null)
  const [pos, setPos] = useState({ left: x, top: y })

  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const rect = el.getBoundingClientRect()
    const pad = 8
    const left = Math.max(pad, Math.min(x, window.innerWidth - rect.width - pad))
    const top = Math.max(pad, Math.min(y, window.innerHeight - rect.height - pad))
    setPos({ left, top })
  }, [x, y, entries.length])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        onClose()
      }
    }
    const onScroll = () => onClose()
    window.addEventListener('keydown', onKey)
    window.addEventListener('mousedown', onDown, true)
    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', onClose)
    return () => {
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('mousedown', onDown, true)
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', onClose)
    }
  }, [onClose])

  return (
    <div
      ref={ref}
      role="menu"
      style={{ left: pos.left, top: pos.top }}
      className="bg-card text-card-foreground border-input fixed z-50 min-w-[14.5rem] rounded-lg border p-1 text-xs shadow-2xl ring-1 ring-black/15 dark:ring-white/10"
      onContextMenu={(e) => e.preventDefault()}
    >
      {entries.map((entry, idx) => {
        if (entry.type === 'separator') {
          return <div key={`sep-${idx}`} className="bg-border mx-1 my-1 h-px" />
        }
        if (entry.type === 'label') {
          return (
            <div
              key={`lbl-${idx}`}
              className="text-muted-foreground px-2 py-1 font-mono text-[10px] tracking-wider uppercase"
            >
              {entry.text}
            </div>
          )
        }
        return (
          <button
            key={`item-${idx}-${entry.label}`}
            type="button"
            role="menuitem"
            disabled={entry.disabled}
            onClick={() => {
              onClose()
              entry.onSelect()
            }}
            className={cn(
              'flex w-full items-center gap-2 rounded-sm px-2 py-1.5 text-left transition-colors',
              entry.disabled
                ? 'text-muted-foreground/50 cursor-not-allowed'
                : entry.danger
                  ? 'text-destructive hover:bg-destructive/15'
                  : 'hover:bg-accent hover:text-accent-foreground',
            )}
          >
            <span className="text-muted-foreground flex size-3.5 shrink-0 items-center justify-center">
              {entry.icon}
            </span>
            <span className="min-w-0 flex-1 truncate">{entry.label}</span>
            {entry.hint ? (
              <span className="text-muted-foreground ml-2 shrink-0 font-mono text-[10px]">{entry.hint}</span>
            ) : null}
          </button>
        )
      })}
    </div>
  )
}
