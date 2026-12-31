import { useEffect, useMemo, useRef, useState } from 'react'
import { Pause, Play, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useRuntime } from '@/context/runtime-provider'
import { formatUnixTime } from '@/lib/kestrel-api'

const LEVEL_COLORS: Record<string, string> = {
  error: 'text-rose-700 dark:text-rose-400',
  warn: 'text-amber-700 dark:text-amber-400',
  info: 'text-foreground/85',
  debug: 'text-muted-foreground',
}

export function LogViewer({ heightClass = 'h-80' }: { heightClass?: string }) {
  const { logs, droppedLogs, clearLocalLogs } = useRuntime()
  const [level, setLevel] = useState<'all' | 'info' | 'warn' | 'error'>('all')
  const [keyword, setKeyword] = useState('')
  const [follow, setFollow] = useState(true)
  const containerRef = useRef<HTMLDivElement | null>(null)

  const filtered = useMemo(() => {
    const q = keyword.trim().toLowerCase()
    return logs.filter((entry) => {
      if (level !== 'all' && entry.level !== level) return false
      if (q && !entry.message.toLowerCase().includes(q) && !entry.target.toLowerCase().includes(q)) {
        return false
      }
      return true
    })
  }, [logs, level, keyword])

  useEffect(() => {
    const el = containerRef.current
    if (follow && el) {
      el.scrollTop = el.scrollHeight
    }
  }, [filtered.length, follow])

  // 仅渲染末尾 400 条，防止长时间挂机导致 DOM 膨大卡顿。
  const visible = filtered.slice(-400)

  return (
    <div className='space-y-3'>
      <div className='flex flex-wrap items-center justify-between gap-2'>
        <div className='flex items-center gap-1'>
          {(['all', 'info', 'warn', 'error'] as const).map((lv) => (
            <Button
              key={lv}
              size='sm'
              variant={level === lv ? 'default' : 'outline'}
              className='h-7 px-2.5 text-xs'
              onClick={() => setLevel(lv)}
            >
              {lv === 'all' ? '全部' : lv.toUpperCase()}
            </Button>
          ))}
        </div>
        <div className='flex items-center gap-2'>
          <Input
            placeholder='筛选关键词 / 邮箱 / 供应商...'
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            className='h-7 w-56 text-xs'
          />
          <Button
            size='sm'
            variant='outline'
            className='h-7 px-2 text-xs'
            onClick={() => setFollow((f) => !f)}
          >
            {follow ? <Pause className='mr-1 size-3' /> : <Play className='mr-1 size-3' />}
            {follow ? '暂停滚动' : '跟随最新'}
          </Button>
          <Button
            size='sm'
            variant='outline'
            className='h-7 px-2 text-xs'
            onClick={clearLocalLogs}
          >
            <Trash2 className='mr-1 size-3' />
            清空
          </Button>
        </div>
      </div>

      <div
        ref={containerRef}
        role='log'
        aria-live='polite'
        aria-label='实时运行日志'
        className={`${heightClass} overflow-y-auto rounded-md border bg-muted/30 p-3 font-mono text-xs leading-relaxed`}
      >
        {droppedLogs > 0 && (
          <div className='mb-2 text-muted-foreground'>
            已丢弃早期 {droppedLogs} 行日志（环形缓冲上限 2,000 行）
          </div>
        )}
        {filtered.length > visible.length && (
          <div className='mb-2 text-muted-foreground'>
            当前显示最近 {visible.length} / {filtered.length} 条匹配日志
          </div>
        )}
        {visible.length === 0 ? (
          <div className='py-10 text-center text-muted-foreground'>
            暂无匹配日志（运行任务后 SSE 会实时推送脱敏日志）
          </div>
        ) : (
          visible.map((entry) => (
            <div key={entry.seq} className='flex gap-2 py-0.5 break-all'>
              <span className='shrink-0 tabular-nums text-muted-foreground'>
                {formatUnixTime(entry.ts)}
              </span>
              <span
                className={`w-11 shrink-0 uppercase ${LEVEL_COLORS[entry.level] || 'text-foreground'}`}
              >
                {entry.level}
              </span>
              {entry.target && (
                <span className='shrink-0 text-muted-foreground'>
                  [{entry.target.split('::').pop()}]
                </span>
              )}
              <span className={LEVEL_COLORS[entry.level] || 'text-foreground'}>
                {entry.message}
              </span>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
