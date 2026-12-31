import { useCallback, useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { ArrowRight, ArrowUpRight, RefreshCw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { Main } from '@/components/layout/main'
import { ConsoleHeader } from '@/components/kestrel/console-header'
import { StatusBadge } from '@/components/kestrel/status-badge'
import { useRuntime } from '@/context/runtime-provider'
import {
  formatDuration,
  formatRunSummary,
  formatTaskKind,
  kestrelApi,
  type OverviewResponse,
} from '@/lib/kestrel-api'

export function OverviewPage() {
  const { activeRun, activeRuns, activeTasks, pollerDepths, registry, offerRevision } =
    useRuntime()
  const [data, setData] = useState<OverviewResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000))

  const load = useCallback(async () => {
    try {
      setError(null)
      const res = await kestrelApi.overview()
      setData(res)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load, activeRun?.id, activeRun?.status, offerRevision])

  useEffect(() => {
    if (activeTasks.length === 0) return
    setNowSec(Math.floor(Date.now() / 1000))
    const timer = window.setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000))
    }, 1000)
    return () => window.clearInterval(timer)
  }, [activeTasks.length])

  const stageLabel = (stageId: string) =>
    registry?.stages.find((s) => s.id === stageId)?.label || stageId

  const counts = data?.counts
  const totalPollerDepth = Object.values(pollerDepths).reduce((a, b) => a + b, 0)

  const chartData = (data?.offers_top || []).map((o) => ({
    name: `${o.provider}:${o.country}`,
    rate: Number((o.smoothed_arrival_rate * 100).toFixed(1)),
    codes: o.codes_received,
    timeouts: o.timeouts,
  }))

  return (
    <>
      <ConsoleHeader />
      <Main className='space-y-6'>
        <div className='flex flex-wrap items-end justify-between gap-4'>
          <div>
            <h1 className='text-2xl font-semibold tracking-tight'>总览</h1>
            <p className='text-sm text-muted-foreground'>
              流水线运行状态、账号资产与通道健康度
            </p>
          </div>
          <div className='flex items-center gap-2'>
            <Button
              variant='outline'
              size='icon'
              className='size-8'
              aria-label='刷新总览'
              title='刷新总览'
              onClick={() => void load()}
            >
              <RefreshCw className='size-3.5' />
            </Button>
            <Button size='sm' asChild>
              <Link to='/tasks'>
                进入任务中心
                <ArrowRight className='ml-1.5 size-3.5' />
              </Link>
            </Button>
          </div>
        </div>

        {error && (
          <div
            role='alert'
            className='flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-700 dark:text-rose-300'
          >
            <span>读取总览失败：{error}（确认 kestrel serve 已启动）</span>
            <Button size='sm' variant='outline' className='h-7 text-xs' onClick={() => void load()}>
              重试
            </Button>
          </div>
        )}

        <div className='grid gap-3 sm:grid-cols-2 lg:grid-cols-5'>
          <MetricLinkTile
            to='/accounts'
            label='账号总数'
            value={loading ? '—' : String(counts?.total_accounts ?? 0)}
            detail={`历史运行 ${counts?.runs_total ?? 0} 次`}
          />
          <MetricLinkTile
            to='/accounts'
            search={{ status: 'registered' }}
            label='完整 2FA 账号'
            value={loading ? '—' : String(counts?.registered_2fa ?? 0)}
            detail='可参与接码与 OAuth'
          />
          <MetricLinkTile
            to='/accounts'
            search={{ phone: 'bound' }}
            label='手机+OAuth 成品'
            value={loading ? '—' : String(counts?.phone_oauth_complete ?? 0)}
            detail='AT / RT 齐全'
          />
          <MetricLinkTile
            to='/tasks'
            label='待恢复中间态'
            value={loading ? '—' : String(counts?.pending_recovery ?? 0)}
            detail={`MFA 需核实 ${counts?.mfa_needs_recovery ?? 0}`}
            highlight={(counts?.pending_recovery ?? 0) > 0}
          />
          <MetricLinkTile
            to='/sms'
            search={{ tab: 'orders' }}
            label='待对账订单'
            value={loading ? '—' : String(counts?.orders_pending ?? 0)}
            detail={`需人工核实 ${counts?.orders_needs_review ?? 0}`}
            highlight={(counts?.orders_pending ?? 0) > 0 || (counts?.orders_needs_review ?? 0) > 0}
          />
        </div>

        <div className='grid gap-4 lg:grid-cols-3'>
          <Card className='lg:col-span-2'>
            <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-3'>
              <div className='min-w-0'>
                <CardTitle className='text-base'>活跃任务</CardTitle>
                <CardDescription className='truncate'>
                  {activeRuns.length > 1
                    ? `${activeRuns.length} 个任务并行：${activeRuns.map((r) => formatTaskKind(r.kind)).join(' / ')}`
                    : activeRun
                      ? `${formatTaskKind(activeRun.kind)}（${activeRun.mode === 'dry_run' ? 'Dry-run' : '真实执行'}）· ${formatRunSummary(activeRun.kind, activeRun.summary_json)}`
                      : '当前无运行中流水线'}
                </CardDescription>
              </div>
              {activeRun && <StatusBadge value={activeRun.status} />}
            </CardHeader>
            <CardContent>
              {activeTasks.length === 0 ? (
                <div className='rounded-md border border-dashed py-10 text-center text-sm text-muted-foreground'>
                  当前没有在途账号任务，前往「任务中心」可启动注册或接码流水线。
                </div>
              ) : (
                <div className='max-h-72 divide-y overflow-y-auto rounded-md border'>
                  {activeTasks.slice(0, 12).map((task) => {
                    const elapsed = Math.max(0, nowSec - task.stage_updated_at)
                    return (
                      <div
                        key={task.id}
                        className='flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm'
                      >
                        <div className='min-w-0 flex-1'>
                          <div className='truncate font-mono text-xs font-medium'>{task.subject}</div>
                          <div className='text-xs text-muted-foreground'>
                            {formatTaskKind(task.kind)}
                            {task.vendor_id ? ` · ${task.vendor_id}` : ''}
                            {task.country ? ` · 国家 ${task.country}` : ''}
                            {` · 第 ${task.attempt} 轮`}
                          </div>
                        </div>
                        <div className='flex items-center gap-2'>
                          <span className='text-xs tabular-nums text-muted-foreground'>
                            {stageLabel(task.stage)} ({formatDuration(elapsed)})
                          </span>
                          <StatusBadge value={task.status} />
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className='pb-3'>
              <CardTitle className='text-base'>Poller 与 SMS 通道</CardTitle>
              <CardDescription>
                已启用 {data?.enabled_sms_providers ?? 0} / {data?.provider_count ?? 0} 个配置
              </CardDescription>
            </CardHeader>
            <CardContent className='space-y-3 text-sm'>
              <div className='flex items-center justify-between border-b pb-2.5'>
                <span className='text-muted-foreground'>集中轮询在途总数</span>
                <span className='font-medium tabular-nums'>{totalPollerDepth}</span>
              </div>
              {Object.entries(pollerDepths).length === 0 ? (
                <p className='text-xs text-muted-foreground'>
                  当前无正在等码的订单。
                </p>
              ) : (
                <div className='divide-y rounded-md border'>
                  {Object.entries(pollerDepths).map(([key, depth]) => (
                    <div
                      key={key}
                      className='flex items-center justify-between gap-2 px-2.5 py-1.5 text-xs'
                    >
                      <span className='truncate font-mono'>{key}</span>
                      <span className='shrink-0 font-medium tabular-nums'>{depth}</span>
                    </div>
                  ))}
                </div>
              )}
              <Button variant='outline' size='sm' className='w-full' asChild>
                <Link to='/sms'>管理供应商与评分榜</Link>
              </Button>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader className='pb-3'>
            <CardTitle className='text-base'>Top 候选国家平滑到码率 (%)</CardTitle>
            <CardDescription>
              来自 sms_offer_stats 的在线评分（拉普拉斯平滑）
            </CardDescription>
          </CardHeader>
          <CardContent>
            {chartData.length === 0 ? (
              <div className='rounded-md border border-dashed py-10 text-center text-sm text-muted-foreground'>
                暂无接码样本数据。完成真实接码轮次后这里会自动显示各国家到码率对比。
              </div>
            ) : (
              <div className='h-60 w-full'>
                <ResponsiveContainer width='100%' height='100%'>
                  <BarChart data={chartData} margin={{ top: 8, right: 16, left: 0, bottom: 8 }}>
                    <CartesianGrid strokeDasharray='3 3' stroke='var(--color-border)' />
                    <XAxis
                      dataKey='name'
                      tick={{ fontSize: 12, fill: 'var(--color-muted-foreground)' }}
                      axisLine={{ stroke: 'var(--color-border)' }}
                      tickLine={{ stroke: 'var(--color-border)' }}
                    />
                    <YAxis
                      domain={[0, 100]}
                      tick={{ fontSize: 12, fill: 'var(--color-muted-foreground)' }}
                      axisLine={{ stroke: 'var(--color-border)' }}
                      tickLine={{ stroke: 'var(--color-border)' }}
                      unit='%'
                    />
                    <Tooltip
                      cursor={{ fill: 'var(--color-muted)', opacity: 0.45 }}
                      contentStyle={{
                        backgroundColor: 'var(--color-popover)',
                        borderColor: 'var(--color-border)',
                        borderRadius: 'var(--radius-md)',
                        color: 'var(--color-popover-foreground)',
                        fontSize: '12px',
                      }}
                      labelStyle={{ color: 'var(--color-popover-foreground)', fontWeight: 500 }}
                      itemStyle={{ color: 'var(--color-muted-foreground)' }}
                      formatter={(value) => [`${String(value)}%`, '平滑到码率']}
                    />
                    <Bar dataKey='rate' fill='var(--color-primary)' radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </CardContent>
        </Card>
      </Main>
    </>
  )
}

function MetricLinkTile({
  to,
  search,
  label,
  value,
  detail,
  highlight = false,
}: {
  to: '/accounts' | '/tasks' | '/sms'
  search?: Record<string, string>
  label: string
  value: string
  detail: string
  highlight?: boolean
}) {
  return (
    <Link
      to={to}
      search={search}
      className={`group flex flex-col justify-between rounded-lg border bg-card p-4 text-card-foreground transition-colors hover:border-foreground/25 hover:bg-muted/30 ${
        highlight ? 'border-amber-500/40' : ''
      }`}
    >
      <div className='flex items-center justify-between gap-2'>
        <span className='text-xs text-muted-foreground'>{label}</span>
        <ArrowUpRight className='size-3.5 text-muted-foreground/60 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-foreground' />
      </div>
      <div className='mt-2 text-2xl font-semibold tracking-tight tabular-nums'>{value}</div>
      <div className='mt-1 text-xs text-muted-foreground'>{detail}</div>
    </Link>
  )
}
