import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ArrowUpCircle, ChevronDown, ExternalLink, Loader2, Square } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@/components/ui/popover'
import { Header } from '@/components/layout/header'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Search } from '@/components/search'
import { ThemeSwitch } from '@/components/theme-switch'
import { useRuntime } from '@/context/runtime-provider'
import { formatRunSummary, formatTaskKind, kestrelApi } from '@/lib/kestrel-api'
import { StatusBadge } from './status-badge'
import { VersionDialog } from './version-dialog'

export function ConsoleHeader() {
  const {
    connected,
    activeRun,
    activeRuns,
    activeTasks,
    globalGateRemainingSecs,
    versionInfo,
    hasVisibleUpdate,
  } = useRuntime()
  const [runsOpen, setRunsOpen] = useState(false)
  const [versionOpen, setVersionOpen] = useState(false)
  const [stoppingId, setStoppingId] = useState<string | null>(null)
  const [confirmStopAllOpen, setConfirmStopAllOpen] = useState(false)

  const handleDrainStop = async (runId?: string) => {
    setStoppingId(runId ?? '__all__')
    try {
      const res = await kestrelApi.stopTask(runId)
      toast.success(
        res.draining
          ? runId
            ? `已向任务 ${runId.slice(0, 8)} 发送优雅停机信号`
            : `已向 ${res.stopped_count ?? 1} 个运行中任务发送优雅停机信号（等待在途收尾）`
          : '当前无运行中任务'
      )
    } catch (err) {
      toast.error(`停止失败：${(err as Error).message}`)
    } finally {
      setStoppingId(null)
    }
  }

  const allDraining = activeRuns.length > 0 && activeRuns.every((r) => r.status === 'draining')

  return (
    <Header fixed>
      <div className='flex flex-1 items-center gap-3'>
        <Search placeholder='搜索页面或命令...' />
        <div
          role='status'
          aria-live='polite'
          className='hidden items-center gap-1.5 text-xs text-muted-foreground sm:flex'
        >
          <span
            aria-hidden='true'
            className={`inline-block size-2 rounded-full ${
              connected ? 'bg-emerald-500' : 'bg-rose-500'
            }`}
          />
          <span>{connected ? '实时连接' : '重连中'}</span>
        </div>
        {globalGateRemainingSecs > 0 && (
          <span
            role='status'
            aria-live='polite'
            className='inline-flex rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-xs tabular-nums text-amber-700 dark:text-amber-300'
          >
            限流冷却 {globalGateRemainingSecs}s
          </span>
        )}
      </div>

      <div className='flex items-center gap-2'>
        {activeRun && (
          <Popover open={runsOpen} onOpenChange={setRunsOpen}>
            <PopoverTrigger asChild>
              <Button
                variant='outline'
                size='sm'
                className='h-8 gap-2 px-2.5 text-xs font-normal'
              >
                <Loader2 className='size-3.5 animate-spin text-blue-600 dark:text-blue-400' />
                <span className='font-medium'>
                  {activeRuns.length > 1
                    ? `${activeRuns.length} 个任务并行`
                    : formatTaskKind(activeRun.kind)}
                </span>
                {activeRuns.length === 1 && (
                  <span className='hidden max-w-[200px] truncate tabular-nums text-muted-foreground xl:inline'>
                    {formatRunSummary(activeRun.kind, activeRun.summary_json)}
                  </span>
                )}
                <span className='hidden rounded bg-muted px-1.5 py-0.5 text-[11px] tabular-nums text-muted-foreground md:inline'>
                  在途 {activeTasks.length}
                </span>
                <ChevronDown className='size-3.5 text-muted-foreground' />
              </Button>
            </PopoverTrigger>
            <PopoverContent align='end' className='w-[calc(100vw-2rem)] max-w-96 p-0'>
              <div className='flex items-center justify-between border-b px-3.5 py-2.5'>
                <div className='text-xs font-medium'>
                  运行中任务（{activeRuns.length}）
                </div>
                <span className='text-xs tabular-nums text-muted-foreground'>
                  在途 {activeTasks.length} 条
                </span>
              </div>
              <div className='max-h-72 divide-y overflow-y-auto'>
                {activeRuns.map((run) => {
                  const isDraining = run.status === 'draining'
                  return (
                    <div
                      key={run.id}
                      className='flex items-start justify-between gap-3 px-3.5 py-2.5 text-xs'
                    >
                      <div className='min-w-0 flex-1 space-y-1'>
                        <div className='flex items-center gap-1.5'>
                          <span className='truncate font-medium'>
                            {formatTaskKind(run.kind)}
                          </span>
                          <StatusBadge value={run.status} />
                        </div>
                        <div className='truncate text-[11px] tabular-nums text-muted-foreground'>
                          {formatRunSummary(run.kind, run.summary_json)}
                        </div>
                        <div className='font-mono text-[10px] text-muted-foreground'>
                          #{run.id.slice(0, 8)}
                          {run.mode === 'dry_run' ? ' · Dry-run' : ''}
                        </div>
                      </div>
                      <Button
                        size='sm'
                        variant='ghost'
                        className='h-7 shrink-0 px-2 text-xs text-rose-600 hover:bg-rose-500/10 hover:text-rose-700 dark:text-rose-400'
                        disabled={isDraining || stoppingId === run.id}
                        onClick={() => void handleDrainStop(run.id)}
                      >
                        <Square className='mr-1 size-3 fill-current' />
                        {isDraining ? '停机中' : '停止'}
                      </Button>
                    </div>
                  )
                })}
              </div>
              <div className='flex items-center justify-between border-t bg-muted/30 px-3.5 py-2'>
                <Button
                  size='sm'
                  variant='ghost'
                  className='h-7 gap-1 px-2 text-xs'
                  asChild
                  onClick={() => setRunsOpen(false)}
                >
                  <Link to='/tasks'>
                    任务中心
                    <ExternalLink className='size-3' />
                  </Link>
                </Button>
                <Button
                  size='sm'
                  variant='outline'
                  className='h-7 gap-1 px-2.5 text-xs'
                  disabled={allDraining || stoppingId === '__all__'}
                  onClick={() => {
                    if (activeRuns.length > 1) {
                      setConfirmStopAllOpen(true)
                    } else {
                      void handleDrainStop()
                    }
                  }}
                >
                  <Square className='size-3 fill-current' />
                  {activeRuns.length > 1 ? '全部停止' : '优雅停止'}
                </Button>
              </div>
            </PopoverContent>
          </Popover>
        )}
        {hasVisibleUpdate && versionInfo?.latest_version && (
          <Button
            type='button'
            variant='outline'
            size='sm'
            className='h-8 gap-1.5 border-amber-500/35 bg-amber-500/10 px-2.5 text-xs font-medium text-amber-800 hover:bg-amber-500/15 dark:text-amber-300'
            onClick={() => setVersionOpen(true)}
            title={`发现新版本 v${versionInfo.latest_version}，点击查看详情`}
          >
            <ArrowUpCircle className='size-3.5 shrink-0' />
            <span className='font-mono'>v{versionInfo.latest_version}</span>
          </Button>
        )}
        <ThemeSwitch />
      </div>
      <VersionDialog open={versionOpen} onOpenChange={setVersionOpen} />
      <ConfirmDialog
        open={confirmStopAllOpen}
        onOpenChange={setConfirmStopAllOpen}
        title='确认停止全部运行中任务'
        desc={`当前共有 ${activeRuns.length} 个并行任务正在执行（在途 ${activeTasks.length} 条）。确认向全部任务发送优雅停机信号吗？`}
        confirmText='确认全部停止'
        destructive
        isLoading={stoppingId === '__all__'}
        handleConfirm={() => {
          setConfirmStopAllOpen(false)
          void handleDrainStop()
        }}
      />
    </Header>
  )
}
