import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ChevronDown,
  Download,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  Square,
  Wrench,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/collapsible'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Main } from '@/components/layout/main'
import { ConsoleHeader } from '@/components/kestrel/console-header'
import {
  CountryPoolPicker,
  describeCountrySelection,
  resolveCountrySelectionPayload,
  validateCountrySelection,
  type CountryPoolSelection,
} from '@/components/kestrel/country-pool-picker'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { LogViewer } from '@/components/kestrel/log-viewer'
import { StatusBadge } from '@/components/kestrel/status-badge'
import { useRuntime } from '@/context/runtime-provider'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import {
  formatDuration,
  formatRunSummary,
  formatTaskKind,
  formatUnixTime,
  kestrelApi,
  parseCountryList,
  type EmailPoolGroupCount,
  type JobRunRow,
  type ProviderConfigView,
  type RetryFailedResponse,
  type StartTaskPayload,
  type TaskItemRow,
} from '@/lib/kestrel-api'

const ALL_POOL_GROUPS = '__all__'

export function TasksPage() {
  const { activeRuns, activeTasks, registry } = useRuntime()
  const [kind, setKind] = useState<'auto_run' | 'register' | 'phone_bind'>('auto_run')
  const [dryRun, setDryRun] = useState(true)
  const [registerWorkers, setRegisterWorkers] = useState('2')
  const [phoneWorkers, setPhoneWorkers] = useState('2')
  const [maxRegister, setMaxRegister] = useState('1')
  const [pollerSpacingMs, setPollerSpacingMs] = useState('200')
  const [pollerInFlight, setPollerInFlight] = useState('16')
  const [exportDebounceSecs, setExportDebounceSecs] = useState('15')
  const [enable2fa, setEnable2fa] = useState(true)
  const [emailSource, setEmailSource] = useState<'db_pool' | 'smsbower_gmail' | 'cloudflare_temp'>('db_pool')
  const [emailPoolGroup, setEmailPoolGroup] = useState(ALL_POOL_GROUPS)
  const [poolGroupCounts, setPoolGroupCounts] = useState<EmailPoolGroupCount[]>([])
  const [gmailProviders, setGmailProviders] = useState<ProviderConfigView[]>([])
  const [gmailProviderId, setGmailProviderId] = useState('')
  const [gmailFissionCapacity, setGmailFissionCapacity] = useState('2')
  const [cftempProviders, setCftempProviders] = useState<ProviderConfigView[]>([])
  const [cftempProviderId, setCftempProviderId] = useState('')
  const [icloudFission, setIcloudFission] = useState(false)
  const [countrySelection, setCountrySelection] = useState<CountryPoolSelection>({ mode: 'inherit' })
  const [globalProxyRandom, setGlobalProxyRandom] = useState(false)
  const [globalProxyCountries, setGlobalProxyCountries] = useState<string[]>([])
  const [defaultProxyCountries, setDefaultProxyCountries] = useState<string[]>([])
  const [proxySupportsCountry, setProxySupportsCountry] = useState(true)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [confirmLiveOpen, setConfirmLiveOpen] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [recovering, setRecovering] = useState(false)

  const [runs, setRuns] = useState<JobRunRow[]>([])
  const [taskItems, setTaskItems] = useState<TaskItemRow[]>([])
  const [loadError, setLoadError] = useState<string | null>(null)
  const [statusFilter, setStatusFilter] = useState('all')
  const [search, setSearch] = useState('')
  const debouncedSearch = useDebouncedValue(search, 200)
  const [selectedTask, setSelectedTask] = useState<TaskItemRow | null>(null)
  const [confirmStopAllOpen, setConfirmStopAllOpen] = useState(false)
  const dryRunTouchedRef = useRef(false)
  const [retryDialogOpen, setRetryDialogOpen] = useState(false)
  const [retryTargetRun, setRetryTargetRun] = useState<JobRunRow | null>(null)
  const [retryPreview, setRetryPreview] = useState<RetryFailedResponse | null>(null)
  const [retryLoading, setRetryLoading] = useState(false)
  const [retrySubmitting, setRetrySubmitting] = useState(false)
  const [defaultRecoverConc, setDefaultRecoverConc] = useState('50')
  const [retryRecoverConc, setRetryRecoverConc] = useState('50')

  // 初始化默认运行参数（与系统配置对齐）
  useEffect(() => {
    void kestrelApi
      .config()
      .then((res) => {
        const s = res.settings
        const d = res.defaults
        setRegisterWorkers(String(s.register_workers ?? d.register_workers ?? 2))
        setPhoneWorkers(String(s.phone_workers ?? d.phone_workers ?? 2))
        const recConc = String(s.recover_concurrency ?? d.recover_concurrency ?? 50)
        setDefaultRecoverConc(recConc)
        setRetryRecoverConc(recConc)
        setPollerSpacingMs(String(s.poller_min_spacing_ms ?? d.poller_min_spacing_ms ?? 200))
        setPollerInFlight(String(s.poller_max_in_flight ?? d.poller_max_in_flight ?? 16))
        setExportDebounceSecs(String(s.export_debounce_secs ?? d.export_debounce_secs ?? 15))
        if (!dryRunTouchedRef.current) {
          setDryRun(Boolean(s.default_dry_run ?? d.default_dry_run ?? true))
        }
        setEnable2fa(Boolean(s.enable_2fa ?? d.enable_2fa ?? true))
        const defPool = parseCountryList(d.default_proxy_countries, [])
        const effPool = parseCountryList(s.proxy_countries ?? d.proxy_countries, defPool)
        const mainHasCountry = Boolean(
          d.proxy_supports_country ?? res.proxy_status?.main?.has_country ?? false
        )
        const effRandom =
          s.proxy_random_country !== undefined
            ? Boolean(s.proxy_random_country)
            : Boolean(d.proxy_random_country ?? mainHasCountry)
        setDefaultProxyCountries(defPool)
        setGlobalProxyCountries(effPool)
        setGlobalProxyRandom(effRandom)
        setProxySupportsCountry(mainHasCountry)
      })
      .catch((err) => {
        setLoadError((prev) => prev || `读取默认运行配置失败：${(err as Error).message}`)
      })
  }, [])

  const loadMeta = useCallback(async () => {
    try {
      const [emailsRes, emailProvidersRes] = await Promise.all([
        kestrelApi.emails({ limit: 1 }),
        kestrelApi.providerConfigs('email').catch(() => [] as ProviderConfigView[]),
      ])
      setPoolGroupCounts(emailsRes.group_counts || [])
      const enabledGmail = emailProvidersRes.filter(
        (p) => p.vendor_id === 'smsbower_gmail' && p.enabled
      )
      setGmailProviders(enabledGmail)
      setGmailProviderId((prev) => {
        if (prev && enabledGmail.some((g) => g.id === prev)) return prev
        const first = enabledGmail[0]
        if (first && first.settings?.fission_capacity !== undefined) {
          setGmailFissionCapacity(String(first.settings.fission_capacity))
        }
        return first?.id || ''
      })
      const enabledCftemp = emailProvidersRes.filter(
        (p) => p.vendor_id === 'cloudflare_temp' && p.enabled
      )
      setCftempProviders(enabledCftemp)
      setCftempProviderId((prev) => {
        if (prev && enabledCftemp.some((c) => c.id === prev)) return prev
        return enabledCftemp[0]?.id || ''
      })
    } catch {
      // ignore transient error
    }
  }, [])

  const loadTables = useCallback(async () => {
    try {
      const [runsRes, itemsRes] = await Promise.all([
        kestrelApi.runs({ limit: 30 }),
        kestrelApi.taskItems({
          status: statusFilter === 'all' ? undefined : statusFilter,
          search: debouncedSearch.trim() || undefined,
          limit: 80,
        }),
      ])
      setLoadError(null)
      setRuns(runsRes.items)
      setTaskItems(itemsRes.items)
    } catch (err) {
      setLoadError(`读取任务列表失败：${(err as Error).message}`)
    }
  }, [statusFilter, debouncedSearch])

  useEffect(() => {
    void loadMeta()
  }, [loadMeta])

  const activeRunsKey = activeRuns.map((r) => `${r.id}:${r.status}`).join(',')
  useEffect(() => {
    void loadTables()
  }, [loadTables, activeRunsKey])

  // 仅当有运行中任务时按低频刷新历史表，避免每条 SSE 日志触发全量跨洋轮询。
  useEffect(() => {
    if (activeRuns.length === 0) return
    const timer = window.setInterval(() => {
      void loadTables()
    }, 5000)
    return () => window.clearInterval(timer)
  }, [activeRuns.length, loadTables])

  const canShowRetryFailed = (r: JobRunRow): boolean => {
    if (r.kind !== 'register' && r.kind !== 'auto_run') return false
    if (r.status === 'running' || r.status === 'draining') return false
    const refTs = r.finished_at > 0 ? r.finished_at : r.started_at
    const nowSec = Math.floor(Date.now() / 1000)
    if (refTs <= 0 || nowSec - refTs > 24 * 3600) return false
    try {
      const s = JSON.parse(r.summary_json || '{}')
      return Number(s.register_failed || 0) > 0 || r.status === 'failed' || r.status === 'stopped'
    } catch {
      return false
    }
  }

  const openRetryPreview = async (run: JobRunRow) => {
    setRetryTargetRun(run)
    setRetryPreview(null)
    setRetryRecoverConc(defaultRecoverConc)
    setRetryDialogOpen(true)
    setRetryLoading(true)
    try {
      const preview = await kestrelApi.retryRunFailed(run.id, { dry_run: true })
      setRetryPreview(preview)
      if (preview.recover_concurrency) {
        setRetryRecoverConc(String(preview.recover_concurrency))
      }
    } catch (err) {
      toast.error(`预览失败项失败：${(err as Error).message}`)
      setRetryDialogOpen(false)
    } finally {
      setRetryLoading(false)
    }
  }

  const confirmRetryFailed = async () => {
    if (!retryTargetRun) return
    setRetrySubmitting(true)
    try {
      const conc = Math.max(1, Math.min(500, Number(retryRecoverConc) || 50))
      const res = await kestrelApi.retryRunFailed(retryTargetRun.id, {
        dry_run: false,
        recover_concurrency: conc,
      })
      const spawned = res.spawned || []
      if (spawned.length === 0) {
        toast.info('当前没有符合安全护栏条件的可重试失败项')
      } else {
        const desc = spawned.map((s) => `${s.role === 'recover_intermediate' ? '恢复' : s.role === 'split_roots' ? '补分裂' : '重注册'} ${s.queued}`).join(' · ')
        toast.success(`已受控派发重试任务（${desc}）`)
      }
      setRetryDialogOpen(false)
      void loadTables()
      void loadMeta()
    } catch (err) {
      toast.error(`启动重试失败：${(err as Error).message}`)
    } finally {
      setRetrySubmitting(false)
    }
  }

  const mergedTasks = useMemo(() => {
    const map = new Map<string, TaskItemRow>()
    for (const t of taskItems) map.set(t.id, t)
    for (const t of activeTasks) {
      if (statusFilter !== 'all' && t.status !== statusFilter) continue
      const q = search.trim().toLowerCase()
      if (
        q &&
        !t.subject.toLowerCase().includes(q) &&
        !t.country.toLowerCase().includes(q) &&
        !t.vendor_id.toLowerCase().includes(q)
      ) {
        continue
      }
      map.set(t.id, t)
    }
    return Array.from(map.values()).sort((a, b) => b.updated_at - a.updated_at)
  }, [taskItems, activeTasks, statusFilter, search])

  const stageLabel = (id: string) =>
    registry?.stages.find((s) => s.id === id)?.label || id
  const errorLabel = (id: string) =>
    registry?.error_kinds.find((e) => e.value === id)?.label || id

  const doStart = async () => {
    setSubmitting(true)
    try {
      const payload: StartTaskPayload = {
        kind,
        dry_run: dryRun,
        register_workers: Math.max(1, Number(registerWorkers) || 2),
        phone_workers: Math.max(1, Number(phoneWorkers) || 2),
        max_register: maxRegister.trim() ? Math.max(1, Number(maxRegister)) : undefined,
        enable_2fa: enable2fa,
        poller_min_spacing_ms: Math.max(0, Number(pollerSpacingMs) || 200),
        poller_max_in_flight: Math.max(1, Number(pollerInFlight) || 16),
        export_debounce_secs: Math.max(1, Number(exportDebounceSecs) || 15),
        email_pool_group:
          kind !== 'phone_bind' &&
          emailSource === 'db_pool' &&
          emailPoolGroup !== ALL_POOL_GROUPS
            ? emailPoolGroup
            : undefined,
        email_source: kind !== 'phone_bind' ? emailSource : undefined,
        email_provider_id:
          kind !== 'phone_bind' && emailSource === 'cloudflare_temp' && cftempProviderId
            ? cftempProviderId
            : undefined,
        gmail_provider_id:
          kind !== 'phone_bind' && emailSource === 'smsbower_gmail' && gmailProviderId
            ? gmailProviderId
            : undefined,
        gmail_fission_capacity:
          kind !== 'phone_bind' && emailSource === 'smsbower_gmail'
            ? Number(gmailFissionCapacity)
            : undefined,
        icloud_fission:
          kind !== 'phone_bind' && emailSource === 'db_pool'
            ? icloudFission
            : undefined,
        ...(kind !== 'phone_bind' ? resolveCountrySelectionPayload(countrySelection) : {}),
      }
      const res = await kestrelApi.startTask(payload)
      if (res.mode === 'idle') {
        toast.info(res.message || '当前没有可执行的待处理账号')
      } else if (res.mode === 'enqueued') {
        toast.success(`已追加至运行中任务（入队 ${res.enqueued ?? 0}，跳过 ${res.skipped ?? 0}）`)
      } else {
        const poolNote =
          res.country_pool && res.country_pool.length > 0
            ? res.country_pool.length === 1
              ? ` · 出口 ${res.country_pool[0]}`
              : ` · 随机 ${res.country_pool.length} 国`
            : ''
        toast.success(`任务已启动（${res.run_id.slice(0, 8)}${poolNote}）`)
      }
      void loadTables()
    } catch (err) {
      toast.error(`启动失败：${(err as Error).message}`)
    } finally {
      setSubmitting(false)
      setConfirmLiveOpen(false)
    }
  }

  const handleStartClick = () => {
    if (kind !== 'phone_bind') {
      const countryErr = validateCountrySelection(countrySelection)
      if (countryErr) {
        toast.error(countryErr)
        return
      }
    }
    if (!dryRun) {
      setConfirmLiveOpen(true)
      return
    }
    void doStart()
  }

  const handleStop = async (runId?: string) => {
    try {
      const res = await kestrelApi.stopTask(runId)
      toast.success(
        res.draining
          ? runId
            ? `已停止任务 ${runId.slice(0, 8)}（等待在途收尾）`
            : `已向 ${res.stopped_count ?? 1} 个任务发送优雅停机`
          : '当前无运行中任务'
      )
    } catch (err) {
      toast.error(`停止失败：${(err as Error).message}`)
    }
  }

  const handleRecover = async () => {
    if (recovering) return
    setRecovering(true)
    toast.info('正在恢复中间态账号（含重登/取码/绑 2FA，请稍候）...')
    try {
      const res = await kestrelApi.recoverPending({ limit: 5, force: true })
      if (res.attempted === 0) {
        toast.info('当前没有需要恢复的中间态账号')
      } else {
        toast.success(`恢复完成：尝试 ${res.attempted}，成功 ${res.registered}，未完成 ${res.failed}`)
      }
      void loadTables()
    } catch (err) {
      toast.error(`恢复失败：${(err as Error).message}`)
    } finally {
      setRecovering(false)
    }
  }

  const handleReconcile = async () => {
    try {
      const res = await kestrelApi.reconcileOrders()
      const g = res.gmail_reconcile
      const gmailNote =
        g && (g.checked > 0 || g.expired > 0 || g.refunded > 0)
          ? `；Gmail 检查 ${g.checked}（过期 ${g.expired}，退单 ${g.refunded}）`
          : ''
      toast.success(
        `对账完成：短信接管 ${res.discovered}，确认 ${res.confirmed}，未决 ${res.unresolved}${gmailNote}`
      )
    } catch (err) {
      toast.error(`对账失败：${(err as Error).message}`)
    }
  }

  const handleExport = async () => {
    try {
      const res = await kestrelApi.exportArtifacts()
      toast.success(`导出完成：2FA ${res.exported}，手机+OAuth ${res.phone_exported}`)
    } catch (err) {
      toast.error(`导出失败：${(err as Error).message}`)
    }
  }

  const totalPoolAvailable = useMemo(
    () => poolGroupCounts.reduce((s, g) => s + g.available, 0),
    [poolGroupCounts]
  )

  return (
    <>
      <ConsoleHeader />
      <Main className='space-y-4'>
        <div className='flex flex-wrap items-end justify-between gap-4'>
          <div>
            <h1 className='text-2xl font-semibold tracking-tight'>任务中心</h1>
            <p className='text-sm text-muted-foreground'>
              启动或停止流水线，实时监控阶段进度与日志
            </p>
          </div>
          <div className='flex items-center gap-2'>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant='outline' size='sm' className='h-8 text-xs'>
                  运维工具
                  <ChevronDown className='ml-1.5 size-3.5 text-muted-foreground' />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align='end' className='w-44'>
                <DropdownMenuItem disabled={recovering} onClick={() => void handleRecover()}>
                  <Wrench className='mr-2 size-3.5' />
                  {recovering ? '恢复中...' : '恢复中间态'}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => void handleReconcile()}>
                  <ShieldAlert className='mr-2 size-3.5' />
                  订单对账
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => void handleExport()}>
                  <Download className='mr-2 size-3.5' />
                  立即导出成品
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>

        <Collapsible
          open={advancedOpen}
          onOpenChange={setAdvancedOpen}
          className='rounded-lg border bg-card text-card-foreground'
        >
          <div className='flex flex-wrap items-end gap-3 p-3.5'>
            <div className='w-44 space-y-1'>
              <Label htmlFor='task-kind' className='text-xs text-muted-foreground'>任务模式</Label>
              <Select
                value={kind}
                onValueChange={(v) => setKind(v as 'auto_run' | 'register' | 'phone_bind')}
              >
                <SelectTrigger id='task-kind' className='h-8 text-xs'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='auto_run'>实时流水线 (注册+接码)</SelectItem>
                  <SelectItem value='register'>仅注册 + 2FA</SelectItem>
                  <SelectItem value='phone_bind'>仅待绑账号接码</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {kind !== 'phone_bind' && (
              <>
                <div className='w-44 space-y-1'>
                  <Label className='text-[11px] text-muted-foreground'>邮箱来源</Label>
                  <Select
                    value={emailSource}
                    onValueChange={(v) =>
                      setEmailSource(v as 'db_pool' | 'smsbower_gmail' | 'cloudflare_temp')
                    }
                  >
                    <SelectTrigger className='h-8 text-xs'>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value='db_pool'>数据库邮箱池</SelectItem>
                      <SelectItem value='cloudflare_temp'>
                        Cloudflare Temp ({cftempProviders.length})
                      </SelectItem>
                      <SelectItem value='smsbower_gmail'>
                        SMSBower Gmail ({gmailProviders.length})
                      </SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {emailSource === 'db_pool' ? (
                  <div className='w-44 space-y-1'>
                    <Label className='text-[11px] text-muted-foreground'>来源分组</Label>
                    <Select value={emailPoolGroup} onValueChange={setEmailPoolGroup}>
                      <SelectTrigger className='h-8 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={ALL_POOL_GROUPS}>
                          全部可用 ({totalPoolAvailable})
                        </SelectItem>
                        {poolGroupCounts
                          .filter((g) => g.group_name.trim() !== '')
                          .map((g) => (
                            <SelectItem key={g.group_name} value={g.group_name}>
                              {g.group_name} ({g.available}/{g.total})
                            </SelectItem>
                          ))}
                      </SelectContent>
                    </Select>
                  </div>
                ) : emailSource === 'cloudflare_temp' ? (
                  <div className='w-52 space-y-1'>
                    <Label className='text-[11px] text-muted-foreground'>Cloudflare Temp 通道</Label>
                    <Select value={cftempProviderId} onValueChange={setCftempProviderId}>
                      <SelectTrigger className='h-8 text-xs'>
                        <SelectValue placeholder='未配置通道' />
                      </SelectTrigger>
                      <SelectContent>
                        {cftempProviders.map((c) => (
                          <SelectItem key={c.id} value={c.id}>
                            {c.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                ) : (
                  <>
                    <div className='w-40 space-y-1'>
                      <Label className='text-[11px] text-muted-foreground'>Gmail 通道</Label>
                      <Select
                        value={gmailProviderId}
                        onValueChange={(id) => {
                          setGmailProviderId(id)
                          const picked = gmailProviders.find((g) => g.id === id)
                          if (picked && picked.settings?.fission_capacity !== undefined) {
                            setGmailFissionCapacity(String(picked.settings.fission_capacity))
                          }
                        }}
                      >
                        <SelectTrigger className='h-8 text-xs'>
                          <SelectValue placeholder='未配置通道' />
                        </SelectTrigger>
                        <SelectContent>
                          {gmailProviders.map((g) => (
                            <SelectItem key={g.id} value={g.id}>
                              {g.name}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className='w-32 space-y-1'>
                      <Label className='text-[11px] text-muted-foreground'>裂变策略</Label>
                      <Select value={gmailFissionCapacity} onValueChange={setGmailFissionCapacity}>
                        <SelectTrigger className='h-8 text-xs'>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value='0'>独立 1:1</SelectItem>
                          <SelectItem value='1'>一拖二 1:2</SelectItem>
                          <SelectItem value='2'>一拖三 1:3</SelectItem>
                          <SelectItem value='3'>一拖四 1:4</SelectItem>
                          <SelectItem value='4'>一拖五 1:5</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </>
                )}

                <div className='w-24 space-y-1'>
                  <Label htmlFor='task-max-register' className='text-xs text-muted-foreground'>注册上限</Label>
                  <Input
                    id='task-max-register'
                    type='number'
                    min={1}
                    placeholder={emailSource === 'db_pool' ? '全部' : '必填/不限'}
                    value={maxRegister}
                    onChange={(e) => setMaxRegister(e.target.value)}
                    className='h-8 text-xs tabular-nums'
                  />
                </div>

                <div className='space-y-1'>
                  <Label htmlFor='task-country-pool' className='text-xs text-muted-foreground'>
                    出口国家库
                  </Label>
                  <CountryPoolPicker
                    id='task-country-pool'
                    value={countrySelection}
                    onChange={setCountrySelection}
                    globalRandom={globalProxyRandom}
                    globalCountries={globalProxyCountries}
                    defaultCountries={defaultProxyCountries}
                    proxySupportsCountry={proxySupportsCountry}
                  />
                </div>
              </>
            )}

            {kind !== 'phone_bind' && emailSource === 'db_pool' && (
              <div
                className='flex h-8 items-center gap-2'
                title='遇到 @icloud.com 母号注册成功后，自动冷却并串行分裂 1 个 +alias 子号（独立国家出口与设备指纹）'
              >
                <Switch
                  id='icloud-fission-mode'
                  checked={icloudFission}
                  onCheckedChange={setIcloudFission}
                />
                <Label
                  htmlFor='icloud-fission-mode'
                  className='cursor-pointer text-xs whitespace-nowrap'
                >
                  iCloud 1:2
                </Label>
              </div>
            )}

            <div className='flex h-8 items-center gap-2'>
              <Switch
                id='dry-run-mode'
                checked={dryRun}
                onCheckedChange={(v) => {
                  dryRunTouchedRef.current = true
                  setDryRun(v)
                }}
              />
              <Label htmlFor='dry-run-mode' className='cursor-pointer text-xs whitespace-nowrap'>
                Dry-run
              </Label>
            </div>

            <div className='ml-auto flex flex-wrap items-center gap-2'>
              <CollapsibleTrigger asChild>
                <Button variant='ghost' size='sm' className='h-8 gap-1.5 px-2.5 text-xs text-muted-foreground'>
                  <SlidersHorizontal className='size-3.5' />
                  高级参数
                  <ChevronDown
                    className={`size-3.5 transition-transform ${advancedOpen ? 'rotate-180' : ''}`}
                  />
                </Button>
              </CollapsibleTrigger>

              {activeRuns.length > 0 && (
                <Button
                  size='sm'
                  variant='outline'
                  className='h-8 text-xs'
                  onClick={() => {
                    if (activeRuns.length > 1) {
                      setConfirmStopAllOpen(true)
                    } else {
                      void handleStop()
                    }
                  }}
                  disabled={activeRuns.every((r) => r.status === 'draining')}
                >
                  <Square className='mr-1.5 size-3 fill-current' />
                  {activeRuns.length > 1 ? `全部停止 (${activeRuns.length})` : '停止'}
                </Button>
              )}

              <Button
                size='sm'
                className='h-8 text-xs'
                onClick={handleStartClick}
                disabled={submitting}
              >
                <Play className='mr-1.5 size-3.5' />
                {dryRun
                  ? '启动 Dry-run'
                  : activeRuns.length > 0
                    ? '追加任务'
                    : '启动真实任务'}
              </Button>
            </div>
          </div>

          <CollapsibleContent>
            <div className='grid gap-3 border-t bg-muted/20 px-3.5 py-3 sm:grid-cols-3 lg:grid-cols-6'>
              <div className='space-y-1'>
                <Label htmlFor='task-reg-workers' className='text-xs text-muted-foreground'>注册并发</Label>
                <Input
                  id='task-reg-workers'
                  type='number'
                  min={1}
                  max={1000}
                  value={registerWorkers}
                  onChange={(e) => setRegisterWorkers(e.target.value)}
                  className='h-8 bg-background text-xs tabular-nums'
                />
              </div>
              <div className='space-y-1'>
                <Label htmlFor='task-phone-workers' className='text-xs text-muted-foreground'>接码并发</Label>
                <Input
                  id='task-phone-workers'
                  type='number'
                  min={1}
                  max={500}
                  value={phoneWorkers}
                  onChange={(e) => setPhoneWorkers(e.target.value)}
                  className='h-8 bg-background text-xs tabular-nums'
                />
              </div>
              <div className='space-y-1'>
                <Label htmlFor='task-poller-spacing' className='text-xs text-muted-foreground'>Poller 间距 (ms)</Label>
                <Input
                  id='task-poller-spacing'
                  type='number'
                  min={0}
                  value={pollerSpacingMs}
                  onChange={(e) => setPollerSpacingMs(e.target.value)}
                  className='h-8 bg-background text-xs tabular-nums'
                />
              </div>
              <div className='space-y-1'>
                <Label htmlFor='task-poller-inflight' className='text-xs text-muted-foreground'>Poller 并发上限</Label>
                <Input
                  id='task-poller-inflight'
                  type='number'
                  min={1}
                  value={pollerInFlight}
                  onChange={(e) => setPollerInFlight(e.target.value)}
                  className='h-8 bg-background text-xs tabular-nums'
                />
              </div>
              <div className='space-y-1'>
                <Label htmlFor='task-export-debounce' className='text-xs text-muted-foreground'>导出防抖 (秒)</Label>
                <Input
                  id='task-export-debounce'
                  type='number'
                  min={1}
                  value={exportDebounceSecs}
                  onChange={(e) => setExportDebounceSecs(e.target.value)}
                  className='h-8 bg-background text-xs tabular-nums'
                />
              </div>
              <div className='flex items-end pb-1'>
                <div className='flex items-center gap-2'>
                  <Switch id='enable-2fa' checked={enable2fa} onCheckedChange={setEnable2fa} />
                  <Label htmlFor='enable-2fa' className='cursor-pointer text-xs'>
                    内联绑定 2FA
                  </Label>
                </div>
              </div>
            </div>
          </CollapsibleContent>

          {activeRuns.length > 0 && (
            <div className='divide-y border-t bg-muted/25 text-xs'>
              {activeRuns.map((run) => (
                <div
                  key={run.id}
                  className='flex flex-wrap items-center justify-between gap-2 px-3.5 py-2'
                >
                  <div className='flex flex-wrap items-center gap-2'>
                    <StatusBadge value={run.status} />
                    <span className='font-medium'>{formatTaskKind(run.kind)}</span>
                    <code className='font-mono text-[11px] text-muted-foreground'>
                      #{run.id.slice(0, 8)}
                    </code>
                    <span className='tabular-nums text-muted-foreground'>
                      {formatRunSummary(run.kind, run.summary_json)}
                    </span>
                  </div>
                  <Button
                    variant='ghost'
                    size='sm'
                    className='h-6 gap-1 px-2 text-[11px] text-rose-600 hover:bg-rose-500/10 hover:text-rose-700 dark:text-rose-400'
                    disabled={run.status === 'draining'}
                    onClick={() => void handleStop(run.id)}
                  >
                    <Square className='size-2.5 fill-current' />
                    停止
                  </Button>
                </div>
              ))}
            </div>
          )}
        </Collapsible>

        {loadError && (
          <div
            role='alert'
            className='flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300'
          >
            <span>{loadError}</span>
            <Button
              size='sm'
              variant='outline'
              className='h-7 text-xs'
              onClick={() => {
                void loadTables()
                void loadMeta()
              }}
            >
              重试
            </Button>
          </div>
        )}

        <Tabs defaultValue='items' className='space-y-3'>
          <div className='flex flex-wrap items-center justify-between gap-2'>
            <TabsList className='h-8'>
              <TabsTrigger value='items' className='px-3 text-xs'>
                任务明细 ({mergedTasks.length})
              </TabsTrigger>
              <TabsTrigger value='runs' className='px-3 text-xs'>
                运行历史 ({runs.length})
              </TabsTrigger>
              <TabsTrigger value='logs' className='px-3 text-xs'>
                实时日志
              </TabsTrigger>
            </TabsList>

            <Button
              variant='outline'
              size='icon'
              className='size-8'
              aria-label='刷新任务'
              title='刷新任务'
              onClick={() => {
                void loadTables()
                void loadMeta()
              }}
            >
              <RefreshCw className='size-3.5' />
            </Button>
          </div>

          <TabsContent value='items' className='mt-0 space-y-3'>
            <div className='flex flex-wrap items-center gap-2'>
              <div className='relative'>
                <Search className='pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
                <Input
                  placeholder='搜索邮箱 / 供应商 / 国家...'
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  className='h-8 w-60 pl-8 pr-7 text-xs'
                />
                {search && (
                  <button
                    type='button'
                    aria-label='清空搜索'
                    className='absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground'
                    onClick={() => setSearch('')}
                  >
                    <X className='size-3.5' />
                  </button>
                )}
              </div>
              <Select value={statusFilter} onValueChange={setStatusFilter}>
                <SelectTrigger className='h-8 w-32 text-xs'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='all'>全部状态</SelectItem>
                  <SelectItem value='running'>运行中</SelectItem>
                  <SelectItem value='waiting_io'>等待回执</SelectItem>
                  <SelectItem value='succeeded'>成功</SelectItem>
                  <SelectItem value='failed'>失败</SelectItem>
                  <SelectItem value='cancelled'>已取消</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className='rounded-md border'>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>对象</TableHead>
                    <TableHead>类型</TableHead>
                    <TableHead>供应商 / 国家</TableHead>
                    <TableHead>当前阶段</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead className='text-right'>轮次</TableHead>
                    <TableHead>错误归因</TableHead>
                    <TableHead className='text-right'>更新时间</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {mergedTasks.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={8} className='py-10 text-center text-muted-foreground'>
                        暂无任务明细，启动一次任务后这里会实时更新每个账号的阶段与耗时。
                      </TableCell>
                    </TableRow>
                  ) : (
                    mergedTasks.map((t) => (
                      <TableRow
                        key={t.id}
                        tabIndex={0}
                        className='cursor-pointer focus-visible:bg-accent/60 focus-visible:outline-none'
                        onClick={() => setSelectedTask(t)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault()
                            setSelectedTask(t)
                          }
                        }}
                      >
                        <TableCell className='max-w-52 truncate font-medium'>
                          {t.subject}
                        </TableCell>
                        <TableCell className='text-xs text-muted-foreground'>
                          {formatTaskKind(t.kind)}
                        </TableCell>
                        <TableCell className='text-xs'>
                          {t.vendor_id || '—'}
                          {t.country ? ` / ${t.country}` : ''}
                        </TableCell>
                        <TableCell className='text-xs'>{stageLabel(t.stage)}</TableCell>
                        <TableCell>
                          <StatusBadge value={t.status} />
                        </TableCell>
                        <TableCell className='text-right tabular-nums text-xs'>
                          {t.attempt}
                        </TableCell>
                        <TableCell className='max-w-44 truncate text-xs text-muted-foreground'>
                          {t.error_kind ? errorLabel(t.error_kind) : '—'}
                        </TableCell>
                        <TableCell className='text-right tabular-nums text-xs text-muted-foreground'>
                          {formatUnixTime(t.updated_at)}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>

          <TabsContent value='runs' className='mt-0'>
            <div className='rounded-md border'>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>运行 ID</TableHead>
                    <TableHead>类型</TableHead>
                    <TableHead>模式</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead>汇总</TableHead>
                    <TableHead className='text-right'>开始时间</TableHead>
                    <TableHead className='text-right'>耗时</TableHead>
                    <TableHead className='text-right'>操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {runs.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={8} className='py-10 text-center text-muted-foreground'>
                        暂无历史运行记录
                      </TableCell>
                    </TableRow>
                  ) : (
                    runs.map((r) => {
                      const end = r.finished_at > 0 ? r.finished_at : Math.floor(Date.now() / 1000)
                      const showRetry = canShowRetryFailed(r)
                      const countryMeta = formatRunCountryPool(r.params_json)
                      return (
                        <TableRow key={r.id}>
                          <TableCell className='font-mono text-xs'>{r.id.slice(0, 10)}</TableCell>
                          <TableCell className='text-xs'>
                            <div>{formatTaskKind(r.kind)}</div>
                            {countryMeta && (
                              <div
                                className='mt-0.5 font-mono text-[11px] text-muted-foreground'
                                title={countryMeta.title}
                              >
                                {countryMeta.label}
                              </div>
                            )}
                          </TableCell>
                          <TableCell>
                            <StatusBadge value={r.mode} />
                          </TableCell>
                          <TableCell>
                            <StatusBadge value={r.status} />
                          </TableCell>
                          <TableCell className='tabular-nums text-xs'>
                            {formatRunSummary(r.kind, r.summary_json)}
                          </TableCell>
                          <TableCell className='text-right tabular-nums text-xs text-muted-foreground'>
                            {formatUnixTime(r.started_at)}
                          </TableCell>
                          <TableCell className='text-right tabular-nums text-xs'>
                            {formatDuration(end - r.started_at)}
                          </TableCell>
                          <TableCell className='text-right'>
                            {showRetry ? (
                              <Button
                                size='sm'
                                variant='outline'
                                className='h-7 px-2 text-xs'
                                onClick={() => void openRetryPreview(r)}
                              >
                                <RotateCcw className='mr-1 size-3' />
                                重试失败
                              </Button>
                            ) : (
                              <span className='text-xs text-muted-foreground'>—</span>
                            )}
                          </TableCell>
                        </TableRow>
                      )
                    })
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>

          <TabsContent value='logs' className='mt-0'>
            <div className='rounded-lg border bg-card p-4'>
              <LogViewer heightClass='h-[30rem]' />
            </div>
          </TabsContent>
        </Tabs>
      </Main>

      <Sheet open={Boolean(selectedTask)} onOpenChange={(o) => !o && setSelectedTask(null)}>
        <SheetContent className='sm:max-w-lg'>
          <SheetHeader>
            <SheetTitle>{selectedTask?.subject}</SheetTitle>
            <SheetDescription>
              {selectedTask ? formatTaskKind(selectedTask.kind) : '—'} · #{selectedTask?.id.slice(0, 12)}
            </SheetDescription>
          </SheetHeader>
          {selectedTask && (
            <div className='mt-6 space-y-3 px-4 text-sm'>
              <DetailRow label='状态'>
                <StatusBadge value={selectedTask.status} />
              </DetailRow>
              <DetailRow label='当前阶段'>{stageLabel(selectedTask.stage)}</DetailRow>
              <DetailRow label='供应商 / 国家'>
                {selectedTask.vendor_id || '—'} / {selectedTask.country || '—'}
              </DetailRow>
              <DetailRow label='尝试轮次'>{selectedTask.attempt}</DetailRow>
              <DetailRow label='开始时间'>{formatUnixTime(selectedTask.started_at)}</DetailRow>
              <DetailRow label='阶段更新'>{formatUnixTime(selectedTask.stage_updated_at)}</DetailRow>
              <DetailRow label='结束时间'>{formatUnixTime(selectedTask.finished_at)}</DetailRow>
              {selectedTask.error_kind && (
                <div className='rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-xs'>
                  <div className='font-medium text-rose-700 dark:text-rose-300'>
                    {errorLabel(selectedTask.error_kind)}
                  </div>
                  <p className='mt-1 break-all text-rose-900/80 dark:text-rose-200/80'>
                    {selectedTask.error_detail || '无详情'}
                  </p>
                </div>
              )}
            </div>
          )}
        </SheetContent>
      </Sheet>

      <AlertDialog open={retryDialogOpen} onOpenChange={setRetryDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>受控重试失败项</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className='space-y-3 text-xs'>
                <p>
                  仅对最近 24 小时内的已结束任务开放；单邮箱/账号累计最多重试 2 次，自动跳过终态错误、在途运行项与已成功账号，未完成邮箱验证（pending_otp）的账号支持立即一键并发恢复（保留原密码，不重复建号）。
                </p>
                {retryLoading ? (
                  <p className='text-muted-foreground'>正在扫描可重试失败项…</p>
                ) : retryPreview?.buckets ? (
                  <div className='space-y-2 rounded-md border bg-muted/30 p-3'>
                    <div className='font-medium text-foreground'>
                      可安全处理共 <span className='tabular-nums'>{retryPreview.total_actionable ?? 0}</span> 项
                      {retryPreview.email_pool_group ? `（分组 ${retryPreview.email_pool_group}）` : ''}
                      {retryPreview.had_icloud_fission ? ' · 含 iCloud 1:2' : ''}
                    </div>
                    <div className='grid grid-cols-2 gap-1.5 tabular-nums text-muted-foreground'>
                      <div>未建号失败母号：{retryPreview.buckets.retry_failed_roots}</div>
                      <div>未分裂 iCloud 母号：{retryPreview.buckets.split_unsplit_roots}</div>
                      <div>待重裂变 pending_otp 子号：{retryPreview.buckets.expired_pending_children}</div>
                      <div className='col-span-2 font-medium text-foreground'>
                        并发恢复中间态（pending_otp / 缺 AT·2FA）：{retryPreview.buckets.recover_intermediate}
                      </div>
                    </div>
                    {retryPreview.buckets.recover_intermediate > 0 && (
                      <div className='flex items-center justify-between gap-3 border-t pt-2'>
                        <Label htmlFor='retry-recover-conc' className='text-xs text-foreground'>
                          中间态恢复并发（1–500）
                        </Label>
                        <Input
                          id='retry-recover-conc'
                          type='number'
                          min={1}
                          max={500}
                          value={retryRecoverConc}
                          onChange={(e) => setRetryRecoverConc(e.target.value)}
                          className='h-7 w-24 bg-background text-right text-xs tabular-nums'
                        />
                      </div>
                    )}
                    {retryPreview.skipped && (
                      <div className='border-t pt-2 tabular-nums text-muted-foreground'>
                        自动跳过：超重试上限 {retryPreview.skipped.max_retries} · 终态错误 {retryPreview.skipped.terminal_error} · 已成功 {retryPreview.skipped.already_succeeded} · 在途/未到期占位 {retryPreview.skipped.fresh_pending_otp}
                      </div>
                    )}
                  </div>
                ) : null}
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={retrySubmitting}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={retryLoading || retrySubmitting || !retryPreview || (retryPreview.total_actionable ?? 0) === 0}
              onClick={(e) => {
                e.preventDefault()
                void confirmRetryFailed()
              }}
            >
              {retrySubmitting ? '派发中…' : '确认受控重试'}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={confirmLiveOpen} onOpenChange={setConfirmLiveOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>确认启动真实任务？</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className='space-y-2.5 text-sm text-muted-foreground'>
                <p>
                  当前已关闭 Dry-run 模式：将真实消耗邮箱池并向接码供应商付费租号（受 .env
                  与价格上限约束）。确定继续执行吗？
                </p>
                {kind !== 'phone_bind' && (
                  <div className='flex items-center justify-between gap-2 rounded-md border bg-muted/30 px-3 py-2 text-xs'>
                    <span className='text-muted-foreground'>本次出口国家库</span>
                    <span className='font-medium text-foreground'>
                      {describeCountrySelection(
                        countrySelection,
                        globalProxyRandom,
                        globalProxyCountries
                      )}
                    </span>
                  </div>
                )}
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void doStart()}>确认执行</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <ConfirmDialog
        open={confirmStopAllOpen}
        onOpenChange={setConfirmStopAllOpen}
        title='确认停止全部运行中任务'
        desc={`当前共有 ${activeRuns.length} 个并行任务正在运行。确认向全部任务发送优雅停机信号吗？`}
        confirmText='确认全部停止'
        destructive
        handleConfirm={() => {
          setConfirmStopAllOpen(false)
          void handleStop()
        }}
      />
    </>
  )
}

function formatRunCountryPool(
  paramsJson: string
): { label: string; title: string } | null {
  try {
    const p = JSON.parse(paramsJson || '{}') as {
      proxy_random_country?: boolean
      proxy_countries?: string[]
      fp_country?: string | null
    }
    if (p.proxy_random_country && Array.isArray(p.proxy_countries) && p.proxy_countries.length > 0) {
      const codes = p.proxy_countries.map((c) => String(c).toUpperCase())
      if (codes.length === 1) {
        return { label: `出口 ${codes[0]}`, title: `固定出口国家：${codes[0]}` }
      }
      const preview = codes.slice(0, 3).join(',')
      const suffix = codes.length > 3 ? '…' : ''
      return {
        label: `随机 ${codes.length} 国 (${preview}${suffix})`,
        title: `出口国家库（${codes.length} 国）：${codes.join(', ')}`,
      }
    }
    if (p.fp_country) {
      const code = String(p.fp_country).toUpperCase()
      return { label: `指纹 ${code}`, title: `目标指纹国家：${code}` }
    }
    return null
  } catch {
    return null
  }
}

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className='flex items-center justify-between gap-4 border-b pb-2'>
      <span className='text-muted-foreground'>{label}</span>
      <span className='text-right'>{children}</span>
    </div>
  )
}
