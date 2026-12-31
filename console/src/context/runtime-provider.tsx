import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import {
  getConsoleToken,
  kestrelApi,
  type JobRunRow,
  type LogEntry,
  type RegistrySnapshot,
  type RuntimeSnapshot,
  type SequencedEvent,
  type TaskItemRow,
  type VersionStatusResponse,
} from '@/lib/kestrel-api'

const MAX_CLIENT_LOGS = 2000
const DISMISSED_UPDATE_KEY = 'kestrel_dismissed_update_version'

type RuntimeContextValue = {
  connected: boolean
  registry: RegistrySnapshot | null
  versionInfo: VersionStatusResponse | null
  checkingVersion: boolean
  dismissedVersion: string
  hasVisibleUpdate: boolean
  activeRun: JobRunRow | null
  activeRuns: JobRunRow[]
  activeTasks: TaskItemRow[]
  logs: LogEntry[]
  droppedLogs: number
  pollerDepths: Record<string, number>
  globalGateRemainingSecs: number
  lastUpdateSeq: number
  offerRevision: number
  clearLocalLogs: () => void
  refreshRegistry: () => Promise<void>
  checkVersion: (refresh?: boolean) => Promise<VersionStatusResponse | null>
  dismissUpdate: (version: string) => void
  reconnect: () => void
}

const RuntimeContext = createContext<RuntimeContextValue | null>(null)

export function RuntimeProvider({ children }: { children: React.ReactNode }) {
  const [connected, setConnected] = useState(false)
  const [registry, setRegistry] = useState<RegistrySnapshot | null>(null)
  const [versionInfo, setVersionInfo] = useState<VersionStatusResponse | null>(null)
  const [checkingVersion, setCheckingVersion] = useState(false)
  const [dismissedVersion, setDismissedVersion] = useState<string>(() => {
    try {
      return window.localStorage.getItem(DISMISSED_UPDATE_KEY) || ''
    } catch {
      return ''
    }
  })
  const [activeRuns, setActiveRuns] = useState<JobRunRow[]>([])
  const [activeTasks, setActiveTasks] = useState<TaskItemRow[]>([])
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [droppedLogs, setDroppedLogs] = useState(0)
  const [pollerDepths, setPollerDepths] = useState<Record<string, number>>({})
  const [globalGateRemainingSecs, setGlobalGateRemainingSecs] = useState(0)
  const [lastUpdateSeq, setLastUpdateSeq] = useState(0)
  const [offerRevision, setOfferRevision] = useState(0)
  const [reconnectTick, setReconnectTick] = useState(0)
  const reconnectTimer = useRef<number | null>(null)

  const reconnect = useCallback(() => {
    setReconnectTick((n) => n + 1)
  }, [])

  const refreshRegistry = useCallback(async () => {
    try {
      const snap = await kestrelApi.registry()
      setRegistry(snap)
    } catch {
      // handled cleanly in UI empty/offline state
    }
  }, [])

  const checkVersion = useCallback(async (refresh = false): Promise<VersionStatusResponse | null> => {
    setCheckingVersion(true)
    try {
      const info = await kestrelApi.version(refresh)
      setVersionInfo(info)
      return info
    } catch {
      return null
    } finally {
      setCheckingVersion(false)
    }
  }, [])

  const dismissUpdate = useCallback((version: string) => {
    const clean = version.trim()
    setDismissedVersion(clean)
    try {
      if (clean) window.localStorage.setItem(DISMISSED_UPDATE_KEY, clean)
      else window.localStorage.removeItem(DISMISSED_UPDATE_KEY)
    } catch {
      // ignore storage quota errors
    }
  }, [])

  useEffect(() => {
    void refreshRegistry()
    void checkVersion(false)
  }, [refreshRegistry, checkVersion, reconnectTick])

  useEffect(() => {
    let closed = false
    let source: EventSource | null = null

    const connect = () => {
      if (closed) return
      const token = getConsoleToken()
      const url = token
        ? `/api/events?token=${encodeURIComponent(token)}`
        : '/api/events'
      source = new EventSource(url)

      source.addEventListener('snapshot', (evt) => {
        try {
          const snap = JSON.parse((evt as MessageEvent).data) as RuntimeSnapshot
          setConnected(true)
          const runs =
            snap.active_runs && snap.active_runs.length > 0
              ? snap.active_runs
              : snap.active_run
                ? [snap.active_run]
                : []
          setActiveRuns(runs)
          setActiveTasks(snap.active_tasks || [])
          setLogs((snap.recent_logs || []).slice(-MAX_CLIENT_LOGS))
          setDroppedLogs(snap.dropped_logs || 0)
          setPollerDepths(snap.poller_depths || {})
          setGlobalGateRemainingSecs(snap.global_gate_remaining_secs || 0)
          setLastUpdateSeq(snap.seq || 0)
        } catch {
          // ignore malformed frame
        }
      })

      source.addEventListener('update', (evt) => {
        try {
          const ev = JSON.parse((evt as MessageEvent).data) as SequencedEvent
          setLastUpdateSeq(ev.seq)
          const p = ev.payload
          if (p.type === 'run_updated') {
            if (p.run.status === 'completed' || p.run.status === 'failed' || p.run.status === 'stopped') {
              setActiveRuns((prev) => prev.filter((r) => r.id !== p.run.id))
              setActiveTasks((prev) => prev.filter((item) => item.run_id !== p.run.id))
            } else {
              setActiveRuns((prev) => {
                const rest = prev.filter((r) => r.id !== p.run.id)
                return [p.run, ...rest].sort((a, b) => b.started_at - a.started_at)
              })
            }
          } else if (p.type === 'task_updated') {
            setActiveTasks((prev) => {
              const filtered = prev.filter((item) => item.id !== p.task.id)
              if (p.removed) return filtered
              return [p.task, ...filtered].slice(0, 500)
            })
          } else if (p.type === 'log') {
            setLogs((prev) => {
              const next = [...prev, p.entry]
              if (next.length > MAX_CLIENT_LOGS) {
                setDroppedLogs((d) => d + (next.length - MAX_CLIENT_LOGS))
                return next.slice(-MAX_CLIENT_LOGS)
              }
              return next
            })
          } else if (p.type === 'metrics') {
            setPollerDepths(p.poller_depths || {})
            setGlobalGateRemainingSecs(p.global_gate_remaining_secs || 0)
          } else if (p.type === 'offer_updated') {
            setOfferRevision((r) => r + 1)
          }
        } catch {
          // ignore malformed frame
        }
      })

      source.onopen = () => {
        setConnected(true)
      }

      source.onerror = () => {
        setConnected(false)
        source?.close()
        if (!closed) {
          reconnectTimer.current = window.setTimeout(connect, 2000)
        }
      }
    }

    connect()
    return () => {
      closed = true
      source?.close()
      if (reconnectTimer.current !== null) {
        window.clearTimeout(reconnectTimer.current)
      }
    }
  }, [reconnectTick])

  const clearLocalLogs = useCallback(() => {
    setLogs([])
    setDroppedLogs(0)
  }, [])

  const activeRun = activeRuns[0] ?? null
  const hasVisibleUpdate = Boolean(
    versionInfo?.has_update &&
      versionInfo.latest_version &&
      dismissedVersion !== versionInfo.latest_version
  )

  return (
    <RuntimeContext.Provider
      value={{
        connected,
        registry,
        versionInfo,
        checkingVersion,
        dismissedVersion,
        hasVisibleUpdate,
        activeRun,
        activeRuns,
        activeTasks,
        logs,
        droppedLogs,
        pollerDepths,
        globalGateRemainingSecs,
        lastUpdateSeq,
        offerRevision,
        clearLocalLogs,
        refreshRegistry,
        checkVersion,
        dismissUpdate,
        reconnect,
      }}
    >
      {children}
    </RuntimeContext.Provider>
  )
}

export function useRuntime() {
  const ctx = useContext(RuntimeContext)
  if (!ctx) throw new Error('useRuntime must be used inside RuntimeProvider')
  return ctx
}
