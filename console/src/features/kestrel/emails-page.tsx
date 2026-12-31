import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  Download,
  GitBranch,
  Phone,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  SlidersHorizontal,
  Tag,
  Trash2,
  Upload,
  Wallet,
  X,
  XCircle,
} from 'lucide-react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PasswordInput } from '@/components/password-input'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@/components/ui/popover'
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
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { Skeleton } from '@/components/ui/skeleton'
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
  resolveCountrySelectionPayload,
  validateCountrySelection,
  type CountryPoolSelection,
} from '@/components/kestrel/country-pool-picker'
import { DynamicProviderForm } from '@/components/kestrel/dynamic-provider-form'
import { StatusBadge } from '@/components/kestrel/status-badge'
import { EmailImportDialog } from './email-import-dialog'
import { useRuntime } from '@/context/runtime-provider'
import {
  formatUnixTime,
  kestrelApi,
  parseCountryList,
  type EmailPoolDbRow,
  type EmailPoolGroupCount,
  type EmailPoolStats,
  type ProviderConfigView,
} from '@/lib/kestrel-api'

const PAGE_SIZE = 50

const KIND_BADGE: Record<string, { label: string; className: string }> = {
  url: {
    label: '链接',
    className: 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300',
  },
  graph: {
    label: 'Graph',
    className: 'border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300',
  },
  imap: {
    label: 'IMAP',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  mail_api: {
    label: 'API',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
}

const EMPTY_STATS: EmailPoolStats = {
  total: 0,
  available: 0,
  leased: 0,
  registered: 0,
  failed: 0,
  oauth_done: 0,
  url_count: 0,
  graph_count: 0,
  imap_count: 0,
  api_count: 0,
  icloud_splittable: 0,
}

export function EmailsPage() {
  const { registry, activeRuns } = useRuntime()
  const [activeTab, setActiveTab] = useState<'pool' | 'gmail' | 'cftemp'>('pool')
  const [items, setItems] = useState<EmailPoolDbRow[]>([])
  const [total, setTotal] = useState(0)
  const [stats, setStats] = useState<EmailPoolStats>(EMPTY_STATS)
  const [groups, setGroups] = useState<string[]>([])
  const [groupCounts, setGroupCounts] = useState<EmailPoolGroupCount[]>([])
  const [batchGroup, setBatchGroup] = useState('')
  const [groupPopoverOpen, setGroupPopoverOpen] = useState(false)
  const [filtersOpen, setFiltersOpen] = useState(false)
  const [registering, setRegistering] = useState(false)
  const [splitting, setSplitting] = useState(false)
  const [offset, setOffset] = useState(0)

  const [statusFilter, setStatusFilter] = useState('all')
  const [kindFilter, setKindFilter] = useState('all')
  const [oauthFilter, setOauthFilter] = useState('all')
  const [fissionFilter, setFissionFilter] = useState('all')
  const [groupFilter, setGroupFilter] = useState('all')
  const [search, setSearch] = useState('')
  const debouncedSearch = useDebouncedValue(search.trim(), 200)
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [importOpen, setImportOpen] = useState(false)
  const [deleteConfirmOpen, setDeleteConfirmOpen] = useState(false)
  const [dispatchConfirm, setDispatchConfirm] = useState<{
    open: boolean
    action: 'register' | 'auto_run' | 'split_register' | 'split_auto_run'
  }>({ open: false, action: 'register' })
  const [dispatchCountry, setDispatchCountry] = useState<CountryPoolSelection>({ mode: 'inherit' })
  const [globalProxyRandom, setGlobalProxyRandom] = useState(false)
  const [globalProxyCountries, setGlobalProxyCountries] = useState<string[]>([])
  const [defaultProxyCountries, setDefaultProxyCountries] = useState<string[]>([])
  const [proxySupportsCountry, setProxySupportsCountry] = useState(true)

  // 动态邮箱通道配置（SMSBower Gmail / Cloudflare Temp 共用同一编辑抽屉）
  const [gmailConfigs, setGmailConfigs] = useState<ProviderConfigView[]>([])
  const [cftempConfigs, setCftempConfigs] = useState<ProviderConfigView[]>([])
  const [configLoadError, setConfigLoadError] = useState<string | null>(null)
  const [savingConfig, setSavingConfig] = useState(false)
  const [deleteConfigTarget, setDeleteConfigTarget] = useState<ProviderConfigView | null>(null)
  const [gmailBalances, setGmailBalances] = useState<Record<string, string>>({})
  const [gmailEditorOpen, setGmailEditorOpen] = useState(false)
  const [editingVendorId, setEditingVendorId] = useState<'smsbower_gmail' | 'cloudflare_temp'>('smsbower_gmail')
  const [editingGmailId, setEditingGmailId] = useState<string | undefined>(undefined)
  const [gmailName, setGmailName] = useState('')
  const [gmailPriority, setGmailPriority] = useState('100')
  const [gmailEnabled, setGmailEnabled] = useState(true)
  const [gmailSecretInput, setGmailSecretInput] = useState('')
  const [gmailSettings, setGmailSettings] = useState<Record<string, unknown>>({})

  const activeEmailDescriptor = useMemo(
    () => registry?.email_sources.find((s) => s.id === editingVendorId),
    [registry, editingVendorId]
  )

  const loadGmailConfigs = useCallback(async () => {
    try {
      const rows = await kestrelApi.providerConfigs('email')
      setGmailConfigs(rows.filter((r) => r.vendor_id === 'smsbower_gmail'))
      setCftempConfigs(rows.filter((r) => r.vendor_id === 'cloudflare_temp'))
      setConfigLoadError(null)
    } catch (err) {
      setConfigLoadError((err as Error).message || '读取邮箱通道配置失败')
    }
  }, [])

  useEffect(() => {
    void loadGmailConfigs()
  }, [loadGmailConfigs])

  const openNewEmailConfig = (vendorId: 'smsbower_gmail' | 'cloudflare_temp') => {
    const desc = registry?.email_sources.find((s) => s.id === vendorId)
    setEditingVendorId(vendorId)
    setEditingGmailId(undefined)
    if (vendorId === 'cloudflare_temp') {
      setGmailName('Cloudflare Temp 主通道')
      setGmailSecretInput('env:KESTREL_CFTEMP_CUSTOM_AUTH')
    } else {
      setGmailName('SMSBower Gmail 主通道')
      setGmailSecretInput('env:SMSBOWER_GMAIL_API_KEY')
    }
    setGmailPriority('100')
    setGmailEnabled(true)
    const defaults: Record<string, unknown> = {}
    for (const f of desc?.config_fields || []) {
      defaults[f.key] = f.default_value
    }
    setGmailSettings(defaults)
    setGmailEditorOpen(true)
  }

  const openEditGmailConfig = (row: ProviderConfigView) => {
    setEditingVendorId(row.vendor_id === 'cloudflare_temp' ? 'cloudflare_temp' : 'smsbower_gmail')
    setEditingGmailId(row.id)
    setGmailName(row.name)
    setGmailPriority(String(row.priority))
    setGmailEnabled(row.enabled)
    setGmailSecretInput('')
    setGmailSettings({ ...row.settings })
    setGmailEditorOpen(true)
  }

  const handleSaveGmailConfig = async () => {
    if (!gmailName.trim()) {
      toast.error('请填写通道名称')
      return
    }
    if (savingConfig) return
    setSavingConfig(true)
    try {
      await kestrelApi.upsertProviderConfig({
        id: editingGmailId,
        kind: 'email',
        vendor_id: editingVendorId,
        name: gmailName.trim(),
        enabled: gmailEnabled,
        priority: Number(gmailPriority) || 100,
        settings: gmailSettings,
        secret_input: gmailSecretInput.trim() || undefined,
      })
      toast.success(
        editingVendorId === 'cloudflare_temp'
          ? 'Cloudflare Temp 通道已保存（任务中心与邮箱换绑可立即选用）'
          : 'SMSBower Gmail 通道已保存（任务中心可立即选用）'
      )
      setGmailEditorOpen(false)
      void loadGmailConfigs()
    } catch (err) {
      toast.error(`保存失败：${(err as Error).message}`)
    } finally {
      setSavingConfig(false)
    }
  }

  const handleDeleteGmailConfig = async (id: string) => {
    try {
      await kestrelApi.deleteProviderConfig(id)
      toast.success('已删除通道配置')
      setDeleteConfigTarget(null)
      void loadGmailConfigs()
    } catch (err) {
      toast.error(`删除失败：${(err as Error).message}`)
    }
  }

  const handleCheckGmailBalance = async (id: string, isCftemp = false) => {
    setGmailBalances((m) => ({ ...m, [id]: isCftemp ? '探测中...' : '查询中...' }))
    try {
      const res = await kestrelApi.checkProviderBalance(id)
      if (isCftemp || res.provider === 'cloudflare_temp') {
        const domainNote = res.domains?.length ? ` · ${res.domains.join(', ')}` : ''
        const expiryNote = res.enable_address_expiry ? ' · 有过期' : ' · 永不过期'
        setGmailBalances((m) => ({
          ...m,
          [id]: `连通 ${res.version || 'OK'}${domainNote}${expiryNote}`,
        }))
        return
      }
      const bal = res.balance ?? 0
      const priceNote =
        res.price !== null && res.price !== undefined
          ? ` · 单价 $${res.price.toFixed(4)}`
          : ''
      setGmailBalances((m) => ({
        ...m,
        [id]: `余额 $${bal.toFixed(4)}${priceNote}`,
      }))
    } catch (err) {
      setGmailBalances((m) => ({ ...m, [id]: isCftemp ? '探测失败' : '查询失败' }))
      toast.error(`${isCftemp ? '探测连通' : '查询余额'}失败：${(err as Error).message}`)
    }
  }

  const loadDb = useCallback(async () => {
    setLoading(true)
    try {
      const res = await kestrelApi.emails({
        status: statusFilter === 'all' ? undefined : statusFilter,
        mailbox_kind: kindFilter === 'all' ? undefined : kindFilter,
        oauth_done: oauthFilter === 'all' ? undefined : oauthFilter,
        fission: fissionFilter === 'all' ? undefined : fissionFilter,
        group: groupFilter === 'all' ? undefined : groupFilter,
        search: debouncedSearch || undefined,
        limit: PAGE_SIZE,
        offset,
      })
      setItems(res.items)
      setTotal(res.total)
      setStats(res.stats || EMPTY_STATS)
      setGroups(res.groups || [])
      setGroupCounts(res.group_counts || [])
      setLoadError(null)
    } catch (err) {
      const msg = (err as Error).message || '读取数据库邮箱池失败'
      setLoadError(msg)
      toast.error(`读取数据库邮箱池失败：${msg}`)
    } finally {
      setLoading(false)
    }
  }, [statusFilter, kindFilter, oauthFilter, fissionFilter, groupFilter, debouncedSearch, offset])

  useEffect(() => {
    void loadDb()
  }, [loadDb])

  const activeRunsKey = activeRuns.map((r) => `${r.id}:${r.status}`).join(',')
  const prevActiveRunsKeyRef = useRef<string | null>(null)
  useEffect(() => {
    if (prevActiveRunsKeyRef.current !== null && prevActiveRunsKeyRef.current !== activeRunsKey) {
      void loadDb()
    }
    prevActiveRunsKeyRef.current = activeRunsKey
  }, [activeRunsKey, loadDb])

  const selectionScopeKey = [
    activeTab,
    statusFilter,
    kindFilter,
    oauthFilter,
    fissionFilter,
    groupFilter,
    debouncedSearch,
    offset,
  ].join('|')
  useEffect(() => {
    setSelected(new Set())
  }, [selectionScopeKey])

  useEffect(() => {
    void kestrelApi
      .config()
      .then((res) => {
        const s = res.settings
        const d = res.defaults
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
      .catch(() => {
        // 静默兜底，不阻断邮箱池主列表
      })
  }, [])

  const extraFilterCount =
    (kindFilter !== 'all' ? 1 : 0) +
    (oauthFilter !== 'all' ? 1 : 0) +
    (fissionFilter !== 'all' ? 1 : 0)
  const hasFilters =
    statusFilter !== 'all' ||
    extraFilterCount > 0 ||
    groupFilter !== 'all' ||
    search.trim() !== ''

  const clearFilters = () => {
    setStatusFilter('all')
    setKindFilter('all')
    setOauthFilter('all')
    setFissionFilter('all')
    setGroupFilter('all')
    setSearch('')
    setOffset(0)
  }

  const pageIds = useMemo(() => items.map((r) => r.id), [items])
  const allPageSelected = pageIds.length > 0 && pageIds.every((id) => selected.has(id))
  const selectedIds = useMemo(() => Array.from(selected), [selected])
  const selectedSplittableCount = useMemo(
    () => items.filter((r) => selected.has(r.id) && r.can_icloud_split).length,
    [items, selected]
  )

  const toggleOne = (id: number) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const toggleAllPage = () => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (allPageSelected) pageIds.forEach((id) => next.delete(id))
      else pageIds.forEach((id) => next.add(id))
      return next
    })
  }

  const handleRegisterSelected = async (mode: 'register' | 'auto_run') => {
    if (selectedIds.length === 0) return
    const countryErr = validateCountrySelection(dispatchCountry)
    if (countryErr) {
      toast.error(countryErr)
      return
    }
    setRegistering(true)
    try {
      const res = await kestrelApi.startTask({
        kind: mode,
        dry_run: false,
        enable_2fa: true,
        email_pool_ids: selectedIds,
        ...resolveCountrySelectionPayload(dispatchCountry),
      })
      if (res.mode === 'idle') {
        toast.info(res.message || '所选邮箱均不可用于注册')
      } else {
        const queued = res.queued ?? selectedIds.length
        const skipNote = res.skipped ? `，跳过不可用 ${res.skipped} 条` : ''
        const poolNote =
          res.country_pool && res.country_pool.length > 0
            ? res.country_pool.length === 1
              ? `，出口 ${res.country_pool[0]}`
              : `，随机 ${res.country_pool.length} 国`
            : ''
        const label = mode === 'auto_run' ? '注册 + OAuth' : '仅注册（+2FA）'
        toast.success(`已启动「${label}」（${res.run_id.slice(0, 8)}，共 ${queued} 条${skipNote}${poolNote}）`)
        setSelected(new Set())
        void loadDb()
      }
    } catch (err) {
      toast.error(`启动注册失败：${(err as Error).message}`)
    } finally {
      setRegistering(false)
    }
  }

  const handleSplitSelected = async (mode: 'register' | 'auto_run') => {
    if (selectedIds.length === 0) return
    const countryErr = validateCountrySelection(dispatchCountry)
    if (countryErr) {
      toast.error(countryErr)
      return
    }
    setSplitting(true)
    try {
      const res = await kestrelApi.startTask({
        kind: mode,
        dry_run: false,
        enable_2fa: true,
        icloud_fission_root_pool_ids: selectedIds,
        ...resolveCountrySelectionPayload(dispatchCountry),
      })
      if (res.mode === 'idle') {
        toast.info(res.message || '所选邮箱中无可分裂的 iCloud 母号')
      } else {
        const queued = res.queued ?? selectedIds.length
        const skipNote = res.skipped ? `，跳过不可分裂 ${res.skipped} 条` : ''
        const poolNote =
          res.country_pool && res.country_pool.length > 0
            ? res.country_pool.length === 1
              ? `，出口 ${res.country_pool[0]}`
              : `，随机 ${res.country_pool.length} 国`
            : ''
        const label = mode === 'auto_run' ? 'iCloud 1:2 分裂 + OAuth' : 'iCloud 1:2 分裂 (+2FA)'
        toast.success(`已启动「${label}」（${res.run_id.slice(0, 8)}，共 ${queued} 条${skipNote}${poolNote}）`)
        setSelected(new Set())
        void loadDb()
      }
    } catch (err) {
      toast.error(`启动 iCloud 分裂失败：${(err as Error).message}`)
    } finally {
      setSplitting(false)
    }
  }

  const handleBatchStatus = async (
    action: 'available' | 'registered' | 'oauth_done' | 'oauth_undone' | 'failed',
    label: string
  ) => {
    if (selectedIds.length === 0) return
    try {
      const res = await kestrelApi.batchEmailStatus(selectedIds, action)
      toast.success(`已${label} ${res.updated} 条邮箱`)
      setSelected(new Set())
      void loadDb()
    } catch (err) {
      toast.error(`操作失败：${(err as Error).message}`)
    }
  }

  const handleBatchSetGroup = async () => {
    if (selectedIds.length === 0) return
    const targetGroup = batchGroup.trim()
    try {
      const res = await kestrelApi.batchEmailStatus(selectedIds, 'set_group', targetGroup)
      toast.success(
        targetGroup
          ? `已将 ${res.updated} 条邮箱划入分组「${targetGroup}」`
          : `已清空 ${res.updated} 条邮箱的分组`
      )
      setGroupPopoverOpen(false)
      setSelected(new Set())
      void loadDb()
    } catch (err) {
      toast.error(`设置分组失败：${(err as Error).message}`)
    }
  }

  const groupCountMap = useMemo(() => {
    const m = new Map<string, EmailPoolGroupCount>()
    for (const gc of groupCounts) {
      m.set(gc.group_name, gc)
    }
    return m
  }, [groupCounts])

  const handleDelete = async () => {
    setDeleteConfirmOpen(false)
    if (selectedIds.length === 0) return
    try {
      const res = await kestrelApi.batchDeleteEmails(selectedIds)
      toast.success(`已删除 ${res.deleted} 条邮箱`)
      const remainingOnPage = items.filter((r) => !selected.has(r.id)).length
      setSelected(new Set())
      if (remainingOnPage === 0 && offset > 0) {
        setOffset(Math.max(0, offset - PAGE_SIZE))
      } else {
        void loadDb()
      }
    } catch (err) {
      toast.error(`删除失败：${(err as Error).message}`)
    }
  }

  const handleSync = async () => {
    try {
      const res = await kestrelApi.syncEmailsFromAccounts()
      toast.success(
        `已对齐账号台账：新标已注册 ${res.registered_updated}，新标 OAuth ${res.oauth_updated}`
      )
      void loadDb()
    } catch (err) {
      toast.error(`对齐失败：${(err as Error).message}`)
    }
  }

  const handleExport = async (onlyAvailable: boolean, format: 'txt' | 'json') => {
    try {
      const res = await kestrelApi.batchExportEmails({
        ids: onlyAvailable ? [] : selectedIds,
        only_available: onlyAvailable,
        format,
      })
      if (res.exported === 0) {
        toast.info('没有可导出的邮箱')
        return
      }
      const blob = new Blob([res.content], {
        type: format === 'json' ? 'application/json;charset=utf-8' : 'text/plain;charset=utf-8',
      })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = res.filename
      a.click()
      URL.revokeObjectURL(url)
      toast.success(`已导出 ${res.exported} 条邮箱（${res.filename}）`)
    } catch (err) {
      toast.error(`导出失败：${(err as Error).message}`)
    }
  }

  const selectStatFilter = (nextStatus: string, nextOauth = 'all', nextFission = 'all') => {
    setOffset(0)
    setStatusFilter(nextStatus)
    setOauthFilter(nextOauth)
    setFissionFilter(nextFission)
  }

  return (
    <>
      <ConsoleHeader />
      <Main className='space-y-4'>
        <div className='flex flex-wrap items-end justify-between gap-4'>
          <div>
            <h1 className='text-2xl font-semibold tracking-tight'>邮箱池</h1>
            <p className='text-sm text-muted-foreground'>
              URL / Graph / IMAP (GMX) 静态池、Cloudflare Temp 动态邮箱与 SMSBower Gmail 采购通道
            </p>
          </div>
          <div className='flex items-center gap-2'>
            {activeTab === 'pool' ? (
              <>
                <Button
                  variant='outline'
                  size='icon'
                  className='size-8'
                  aria-label='刷新邮箱池'
                  title='刷新邮箱池'
                  onClick={() => void loadDb()}
                >
                  <RefreshCw className={`size-3.5 ${loading ? 'animate-spin' : ''}`} />
                </Button>
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button variant='outline' size='sm' className='h-8 text-xs'>
                      更多
                      <ChevronDown className='ml-1.5 size-3.5 text-muted-foreground' />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align='end' className='w-44'>
                    <DropdownMenuItem onClick={() => void handleSync()}>
                      <RefreshCw className='mr-2 size-3.5' />
                      对齐账号台账
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem onClick={() => void handleExport(true, 'txt')}>
                      <Download className='mr-2 size-3.5' />
                      导出未用 (TXT)
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => void handleExport(true, 'json')}>
                      <Download className='mr-2 size-3.5' />
                      导出未用 (JSON)
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
                <Button size='sm' className='h-8 text-xs' onClick={() => setImportOpen(true)}>
                  <Upload className='mr-1.5 size-3.5' />
                  导入邮箱
                </Button>
              </>
            ) : activeTab === 'cftemp' ? (
              <Button
                size='sm'
                className='h-8 text-xs'
                onClick={() => openNewEmailConfig('cloudflare_temp')}
              >
                <Plus className='mr-1.5 size-3.5' />
                新增 Cloudflare Temp 通道
              </Button>
            ) : (
              <Button
                size='sm'
                className='h-8 text-xs'
                onClick={() => openNewEmailConfig('smsbower_gmail')}
              >
                <Plus className='mr-1.5 size-3.5' />
                新增 Gmail 通道
              </Button>
            )}
          </div>
        </div>

        <Tabs
          value={activeTab}
          onValueChange={(v) => setActiveTab(v as 'pool' | 'gmail' | 'cftemp')}
          className='space-y-4'
        >
          <div className='max-w-full overflow-x-auto pb-1'>
            <TabsList className='h-8 w-max'>
              <TabsTrigger value='pool' className='px-3 text-xs'>
                数据库邮箱池 ({stats.total})
              </TabsTrigger>
              <TabsTrigger value='cftemp' className='px-3 text-xs'>
                Cloudflare Temp ({cftempConfigs.length})
              </TabsTrigger>
              <TabsTrigger value='gmail' className='px-3 text-xs'>
                SMSBower Gmail ({gmailConfigs.length})
              </TabsTrigger>
            </TabsList>
          </div>

          <TabsContent value='pool' className='mt-0 space-y-3'>
            {loadError && (
              <div
                role='alert'
                className='flex items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive'
              >
                <span className='flex items-center gap-2'>
                  <AlertCircle className='size-4 shrink-0' />
                  读取邮箱池失败：{loadError}
                </span>
                <Button
                  size='sm'
                  variant='outline'
                  className='h-7 shrink-0 text-xs'
                  onClick={() => void loadDb()}
                >
                  重试
                </Button>
              </div>
            )}
            <div className='flex flex-wrap items-center gap-1.5 rounded-lg border bg-card px-2 py-1.5 text-xs'>
              <SummaryPill
                label='总数'
                value={stats.total}
                sub={`链 ${stats.url_count} / G ${stats.graph_count} / IMAP ${stats.imap_count ?? 0}`}
                active={statusFilter === 'all' && oauthFilter === 'all' && fissionFilter === 'all'}
                onClick={() => selectStatFilter('all', 'all', 'all')}
              />
              <SummaryPill
                label='可用'
                value={stats.available}
                active={statusFilter === 'available' && fissionFilter === 'all'}
                onClick={() => selectStatFilter('available', 'all', 'all')}
              />
              <SummaryPill
                label='注册中'
                value={stats.leased}
                active={statusFilter === 'leased' && fissionFilter === 'all'}
                onClick={() => selectStatFilter('leased', 'all', 'all')}
              />
              <SummaryPill
                label='已注册'
                value={stats.registered}
                active={statusFilter === 'registered' && fissionFilter === 'all'}
                onClick={() => selectStatFilter('registered', 'all', 'all')}
              />
              <SummaryPill
                label='可分裂 iCloud'
                value={stats.icloud_splittable ?? 0}
                active={fissionFilter === 'splittable'}
                onClick={() => selectStatFilter('all', 'all', 'splittable')}
              />
              <SummaryPill
                label='已完成 OAuth'
                value={stats.oauth_done}
                active={oauthFilter === '1' && fissionFilter === 'all'}
                onClick={() => selectStatFilter('all', '1', 'all')}
              />
              <SummaryPill
                label='失败'
                value={stats.failed}
                active={statusFilter === 'failed' && fissionFilter === 'all'}
                onClick={() => selectStatFilter('failed', 'all', 'all')}
              />
            </div>

            <div className='flex flex-wrap items-center gap-2'>
              <div className='relative'>
                <Search className='pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
                <Input
                  placeholder='搜索邮箱 / 分组 / 备注...'
                  value={search}
                  onChange={(e) => {
                    setOffset(0)
                    setSearch(e.target.value)
                  }}
                  className='h-8 w-56 pl-8 pr-7 text-xs sm:w-64'
                />
                {search && (
                  <button
                    type='button'
                    aria-label='清空搜索'
                    className='absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground'
                    onClick={() => {
                      setOffset(0)
                      setSearch('')
                    }}
                  >
                    <X className='size-3.5' />
                  </button>
                )}
              </div>

              {groups.length > 0 && (
                <Select value={groupFilter} onValueChange={(v) => { setOffset(0); setGroupFilter(v) }}>
                  <SelectTrigger className='h-8 w-44 text-xs'>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='all'>全部分组（{stats.available}/{stats.total}）</SelectItem>
                    {groups.map((g) => {
                      const gc = groupCountMap.get(g)
                      return (
                        <SelectItem key={g} value={g}>
                          {g}{gc ? `（${gc.available}/${gc.total}）` : ''}
                        </SelectItem>
                      )
                    })}
                  </SelectContent>
                </Select>
              )}

              <Popover open={filtersOpen} onOpenChange={setFiltersOpen}>
                <PopoverTrigger asChild>
                  <Button
                    variant={extraFilterCount > 0 ? 'secondary' : 'outline'}
                    size='sm'
                    className='h-8 gap-1.5 text-xs'
                  >
                    <SlidersHorizontal className='size-3.5' />
                    筛选
                    {extraFilterCount > 0 && (
                      <span className='rounded-full bg-primary px-1.5 text-[10px] font-medium text-primary-foreground tabular-nums'>
                        {extraFilterCount}
                      </span>
                    )}
                  </Button>
                </PopoverTrigger>
                <PopoverContent align='start' className='w-64 space-y-3 p-3.5'>
                  <div className='space-y-1'>
                    <Label htmlFor='email-filter-kind' className='text-[11px] text-muted-foreground'>
                      收件方式
                    </Label>
                    <Select value={kindFilter} onValueChange={(v) => { setOffset(0); setKindFilter(v) }}>
                      <SelectTrigger id='email-filter-kind' className='h-8 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='all'>全部方式</SelectItem>
                        <SelectItem value='url'>取码链接</SelectItem>
                        <SelectItem value='graph'>Graph</SelectItem>
                        <SelectItem value='imap'>IMAP (GMX)</SelectItem>
                        <SelectItem value='mail_api'>API</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className='space-y-1'>
                    <Label htmlFor='email-filter-oauth' className='text-[11px] text-muted-foreground'>
                      OAuth 状态
                    </Label>
                    <Select value={oauthFilter} onValueChange={(v) => { setOffset(0); setOauthFilter(v) }}>
                      <SelectTrigger id='email-filter-oauth' className='h-8 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='all'>全部</SelectItem>
                        <SelectItem value='1'>已完成 OAuth</SelectItem>
                        <SelectItem value='0'>未完成 OAuth</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className='space-y-1'>
                    <Label htmlFor='email-filter-fission' className='text-[11px] text-muted-foreground'>
                      iCloud 1:2 分裂
                    </Label>
                    <Select value={fissionFilter} onValueChange={(v) => { setOffset(0); setFissionFilter(v) }}>
                      <SelectTrigger id='email-filter-fission' className='h-8 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='all'>全部</SelectItem>
                        <SelectItem value='splittable'>可分裂母号</SelectItem>
                        <SelectItem value='split_done'>已分裂母号</SelectItem>
                        <SelectItem value='children'>分裂子号 (+alias)</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </PopoverContent>
              </Popover>

              {hasFilters && (
                <Button variant='ghost' size='sm' className='h-8 px-2 text-xs text-muted-foreground' onClick={clearFilters}>
                  <X className='mr-1 size-3.5' />
                  重置
                </Button>
              )}
            </div>

            {selectedIds.length > 0 && (
              <div className='flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/50 px-3 py-2 text-xs'>
                <div className='flex items-center gap-2'>
                  <span className='font-medium tabular-nums'>已选 {selectedIds.length} 条</span>
                  <Button variant='ghost' size='sm' className='h-7 px-2 text-xs text-muted-foreground' onClick={() => setSelected(new Set())}>
                    取消
                  </Button>
                </div>
                <div className='flex flex-wrap items-center gap-1.5'>
                  <Button
                    size='sm'
                    className='h-7 text-xs'
                    disabled={registering}
                    title='仅使用已勾选的可用邮箱执行注册并绑定 2FA'
                    onClick={() => setDispatchConfirm({ open: true, action: 'register' })}
                  >
                    <Play className='mr-1 size-3' />
                    {registering ? '启动中...' : '注册 (+2FA)'}
                  </Button>
                  <Button
                    size='sm'
                    variant='outline'
                    className='h-7 text-xs'
                    disabled={registering}
                    title='使用已勾选的可用邮箱注册并自动衔接 OAuth/接码'
                    onClick={() => setDispatchConfirm({ open: true, action: 'auto_run' })}
                  >
                    <Phone className='mr-1 size-3' />
                    注册 + OAuth
                  </Button>

                  {(selectedSplittableCount > 0 || fissionFilter === 'splittable') && (
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button
                          size='sm'
                          variant='secondary'
                          className='h-7 text-xs'
                          disabled={splitting}
                          title='为已注册的 @icloud.com 母号分裂 1 个 +alias 子号（不同国家出口 + 独立指纹）'
                        >
                          <GitBranch className='mr-1 size-3' />
                          {splitting ? '分裂中...' : '分裂 iCloud 1:2'}
                          <ChevronDown className='ml-1 size-3 text-muted-foreground' />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align='end' className='w-44'>
                        <DropdownMenuItem
                          onClick={() => setDispatchConfirm({ open: true, action: 'split_register' })}
                        >
                          <Play className='mr-2 size-3.5' />
                          分裂子号 (+2FA)
                        </DropdownMenuItem>
                        <DropdownMenuItem
                          onClick={() => setDispatchConfirm({ open: true, action: 'split_auto_run' })}
                        >
                          <Phone className='mr-2 size-3.5' />
                          分裂子号 + OAuth
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  )}

                  <Popover open={groupPopoverOpen} onOpenChange={setGroupPopoverOpen}>
                    <PopoverTrigger asChild>
                      <Button size='sm' variant='outline' className='h-7 text-xs'>
                        <Tag className='mr-1 size-3' />
                        分组
                      </Button>
                    </PopoverTrigger>
                    <PopoverContent align='end' className='w-64 space-y-2 p-3'>
                      <Label htmlFor='email-batch-group' className='text-xs'>
                        设为分组（留空即清空分组）
                      </Label>
                      <div className='flex gap-1.5'>
                        <Input
                          id='email-batch-group'
                          value={batchGroup}
                          onChange={(e) => setBatchGroup(e.target.value)}
                          placeholder='例如：batch-us-01'
                          className='h-8 text-xs'
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') void handleBatchSetGroup()
                          }}
                        />
                        <Button size='sm' className='h-8 shrink-0 text-xs' onClick={() => void handleBatchSetGroup()}>
                          应用
                        </Button>
                      </div>
                    </PopoverContent>
                  </Popover>

                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button size='sm' variant='outline' className='h-7 text-xs'>
                        状态
                        <ChevronDown className='ml-1 size-3 text-muted-foreground' />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align='end' className='w-40'>
                      <DropdownMenuItem onClick={() => void handleBatchStatus('available', '释放为可用')}>
                        <RotateCcw className='mr-2 size-3.5' />
                        释放可用
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => void handleBatchStatus('registered', '标记已注册')}>
                        <CheckCircle2 className='mr-2 size-3.5' />
                        标记已注册
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => void handleBatchStatus('oauth_done', '标记已完成 OAuth')}>
                        <Phone className='mr-2 size-3.5' />
                        标记 OAuth 完成
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem onClick={() => void handleBatchStatus('failed', '标记失败')}>
                        <XCircle className='mr-2 size-3.5' />
                        标记失败
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>

                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button size='sm' variant='outline' className='h-7 text-xs'>
                        <Download className='mr-1 size-3' />
                        导出
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align='end' className='w-32'>
                      <DropdownMenuItem onClick={() => void handleExport(false, 'txt')}>
                        导出 TXT
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => void handleExport(false, 'json')}>
                        导出 JSON
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>

                  <Button
                    size='sm'
                    variant='outline'
                    className='h-7 px-2 text-xs text-rose-600 hover:text-rose-700'
                    aria-label='删除所选邮箱'
                    onClick={() => setDeleteConfirmOpen(true)}
                  >
                    <Trash2 className='size-3.5' />
                  </Button>
                </div>
              </div>
            )}

            <div className='rounded-md border'>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className='w-10'>
                      <Checkbox
                        aria-label='全选本页'
                        checked={allPageSelected}
                        onCheckedChange={toggleAllPage}
                      />
                    </TableHead>
                    <TableHead>邮箱</TableHead>
                    <TableHead className='w-20'>方式</TableHead>
                    <TableHead>脱敏凭证</TableHead>
                    <TableHead className='w-24'>状态</TableHead>
                    <TableHead className='w-24'>OAuth</TableHead>
                    <TableHead>分组 / 备注</TableHead>
                    <TableHead className='text-right'>最近使用</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {loading && items.length === 0 ? (
                    Array.from({ length: 5 }).map((_, i) => (
                      <TableRow key={`sk-${i}`}>
                        <TableCell colSpan={8} className='py-3'>
                          <Skeleton className='h-5 w-full' />
                        </TableCell>
                      </TableRow>
                    ))
                  ) : items.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={8} className='py-12 text-center text-muted-foreground'>
                        <div className='flex flex-col items-center gap-2'>
                          <span>
                            {hasFilters
                              ? '没有符合当前筛选条件的邮箱'
                              : '数据库邮箱池为空，导入 URL、GMX 账号:授权码 (IMAP) 或 Microsoft Graph 邮箱即可用于注册与二验。'}
                          </span>
                          {hasFilters ? (
                            <Button variant='outline' size='sm' onClick={clearFilters}>
                              清空筛选
                            </Button>
                          ) : (
                            <Button size='sm' onClick={() => setImportOpen(true)}>
                              <Upload className='mr-1.5 size-3.5' />
                              导入邮箱
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  ) : (
                    items.map((row) => {
                      const kb = KIND_BADGE[row.mailbox_kind] || KIND_BADGE.url
                      return (
                        <TableRow key={row.id} data-state={selected.has(row.id) ? 'selected' : undefined}>
                          <TableCell>
                            <Checkbox
                              aria-label={`选择 ${row.email}`}
                              checked={selected.has(row.id)}
                              onCheckedChange={() => toggleOne(row.id)}
                            />
                          </TableCell>
                          <TableCell className='font-mono text-xs'>
                            <span>{row.email}</span>
                            {row.account_id > 0 && (
                              <span className='ml-1.5 text-[10px] text-muted-foreground'>
                                #{row.account_id}
                              </span>
                            )}
                            {row.parent_email_id && row.parent_email_id > 0 ? (
                              <Badge
                                variant='outline'
                                className='ml-1.5 px-1 py-0 font-sans text-[10px] font-normal'
                              >
                                1:2 子号
                              </Badge>
                            ) : row.fission_children && row.fission_children > 0 ? (
                              <Badge
                                variant='outline'
                                className='ml-1.5 border-emerald-500/30 bg-emerald-500/10 px-1 py-0 font-sans text-[10px] font-normal text-emerald-700 dark:text-emerald-300'
                              >
                                已分裂
                              </Badge>
                            ) : row.can_icloud_split ? (
                              <Badge
                                variant='outline'
                                className='ml-1.5 border-sky-500/30 bg-sky-500/10 px-1 py-0 font-sans text-[10px] font-normal text-sky-700 dark:text-sky-300'
                              >
                                可 1:2
                              </Badge>
                            ) : null}
                          </TableCell>
                          <TableCell>
                            <Badge variant='outline' className={`text-[11px] font-normal ${kb.className}`}>
                              {kb.label}
                            </Badge>
                          </TableCell>
                          <TableCell className='max-w-[180px] truncate font-mono text-[11px] text-muted-foreground' title={row.mailbox_preview}>
                            {row.mailbox_preview || '—'}
                          </TableCell>
                          <TableCell>
                            <StatusBadge value={row.status} />
                          </TableCell>
                          <TableCell>
                            {row.oauth_done ? (
                              <Badge variant='outline' className='border-emerald-500/30 bg-emerald-500/10 text-[11px] text-emerald-700 dark:text-emerald-300'>
                                已完成
                              </Badge>
                            ) : (
                              <span className='text-xs text-muted-foreground'>未完成</span>
                            )}
                          </TableCell>
                          <TableCell className='max-w-[160px] truncate text-xs text-muted-foreground' title={row.note}>
                            {row.group_name ? `[${row.group_name}] ` : ''}
                            {row.note || '—'}
                          </TableCell>
                          <TableCell className='text-right tabular-nums text-xs text-muted-foreground'>
                            {formatUnixTime(row.last_used_at || row.updated_at)}
                          </TableCell>
                        </TableRow>
                      )
                    })
                  )}
                </TableBody>
              </Table>
            </div>

            <div className='flex items-center justify-between text-xs text-muted-foreground'>
              <span className='tabular-nums'>
                第 {total === 0 ? 0 : offset + 1}–{Math.min(offset + PAGE_SIZE, total)} / {total} 条
              </span>
              <div className='flex gap-2'>
                <Button size='sm' variant='outline' className='h-8 text-xs' disabled={offset === 0} onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}>
                  上一页
                </Button>
                <Button size='sm' variant='outline' className='h-8 text-xs' disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset((o) => o + PAGE_SIZE)}>
                  下一页
                </Button>
              </div>
            </div>
          </TabsContent>

          <TabsContent value='cftemp' className='mt-0 space-y-4'>
            {configLoadError && (
              <div
                role='alert'
                className='flex items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive'
              >
                <span className='flex items-center gap-2'>
                  <AlertCircle className='size-4 shrink-0' />
                  读取邮箱通道失败：{configLoadError}
                </span>
                <Button
                  size='sm'
                  variant='outline'
                  className='h-7 shrink-0 text-xs'
                  onClick={() => void loadGmailConfigs()}
                >
                  重试
                </Button>
              </div>
            )}
            <div className='rounded-lg border bg-card p-4 text-xs text-muted-foreground'>
              对接 Cloudflare Temp Email Worker（如 <code className='font-mono'>temp-mail-api.example.com</code>），按需创建临时邮箱并持久化写入「数据库邮箱池」（<code className='font-mono'>mailbox_kind=url</code>），注册、OAuth、找回与邮箱换绑全程可复用且自动附带 <code className='font-mono'>x-custom-auth</code>。
            </div>

            {cftempConfigs.length === 0 ? (
              <div className='flex flex-col items-center gap-3 rounded-lg border border-dashed py-12 text-center text-sm text-muted-foreground'>
                <span>尚未配置 Cloudflare Temp 动态邮箱通道</span>
                <Button
                  size='sm'
                  variant='outline'
                  onClick={() => openNewEmailConfig('cloudflare_temp')}
                >
                  <Plus className='mr-1.5 size-3.5' />
                  立即配置
                </Button>
              </div>
            ) : (
              <div className='divide-y rounded-lg border bg-card'>
                {cftempConfigs.map((cfg) => (
                  <div
                    key={cfg.id}
                    className='flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs'
                  >
                    <div className='flex flex-wrap items-center gap-2'>
                      <span className='text-sm font-medium'>{cfg.name}</span>
                      <Badge variant={cfg.enabled ? 'default' : 'secondary'} className='text-[11px]'>
                        {cfg.enabled ? '已启用' : '已停用'}
                      </Badge>
                      {cfg.settings?.domain ? (
                        <Badge variant='outline' className='font-mono text-[11px]'>
                          @{String(cfg.settings.domain)}
                        </Badge>
                      ) : null}
                      {cfg.settings?.group_name ? (
                        <Badge variant='outline' className='text-[11px]'>
                          分组: {String(cfg.settings.group_name)}
                        </Badge>
                      ) : null}
                      <Badge variant='outline' className='font-mono text-[11px]'>
                        {cfg.secret_configured ? cfg.secret_hint || '站密已配置' : '无站密'}
                      </Badge>
                      {gmailBalances[cfg.id] && (
                        <span className='font-mono text-emerald-700 dark:text-emerald-300'>
                          {gmailBalances[cfg.id]}
                        </span>
                      )}
                    </div>
                    <div className='flex items-center gap-1.5'>
                      <Button
                        size='sm'
                        variant='outline'
                        className='h-7 px-2.5 text-xs'
                        onClick={() => void handleCheckGmailBalance(cfg.id, true)}
                      >
                        <RefreshCw className='mr-1 size-3' />
                        测连通
                      </Button>
                      <Button
                        size='sm'
                        variant='outline'
                        className='h-7 px-2.5 text-xs'
                        onClick={() => openEditGmailConfig(cfg)}
                      >
                        编辑
                      </Button>
                      <Button
                        size='sm'
                        variant='ghost'
                        className='h-7 px-2 text-xs text-destructive hover:text-destructive'
                        aria-label={`删除 ${cfg.name}`}
                        title={`删除 ${cfg.name}`}
                        onClick={() => setDeleteConfigTarget(cfg)}
                      >
                        <Trash2 className='size-3.5' />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </TabsContent>

          <TabsContent value='gmail' className='mt-0 space-y-4'>
            {configLoadError && (
              <div
                role='alert'
                className='flex items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive'
              >
                <span className='flex items-center gap-2'>
                  <AlertCircle className='size-4 shrink-0' />
                  读取邮箱通道失败：{configLoadError}
                </span>
                <Button
                  size='sm'
                  variant='outline'
                  className='h-7 shrink-0 text-xs'
                  onClick={() => void loadGmailConfigs()}
                >
                  重试
                </Button>
              </div>
            )}
            <div className='rounded-lg border bg-card p-4 text-xs text-muted-foreground'>
              按需采购 25 分钟临时 Gmail（支持 1:1 至 1:5 串行 +alias 裂变），母子号隔离 IP 与设备指纹；独立走接码/邮箱代理，配置后可在「任务中心」直接选用。
            </div>

            {gmailConfigs.length === 0 ? (
              <div className='flex flex-col items-center gap-3 rounded-lg border border-dashed py-12 text-center text-sm text-muted-foreground'>
                <span>尚未配置 SMSBower Gmail 动态通道</span>
                <Button
                  size='sm'
                  variant='outline'
                  onClick={() => openNewEmailConfig('smsbower_gmail')}
                >
                  <Plus className='mr-1.5 size-3.5' />
                  立即配置
                </Button>
              </div>
            ) : (
              <div className='divide-y rounded-lg border bg-card'>
                {gmailConfigs.map((cfg) => {
                  const fission = Math.max(0, Math.min(4, Number(cfg.settings?.fission_capacity ?? 0) || 0))
                  const ratioLabels = ['独立 1:1', '一拖二 1:2', '一拖三 1:3', '一拖四 1:4', '一拖五 1:5']
                  const ratioLabel = ratioLabels[fission] || `1:${fission + 1}`
                  return (
                    <div
                      key={cfg.id}
                      className='flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs'
                    >
                      <div className='flex flex-wrap items-center gap-2'>
                        <span className='text-sm font-medium'>{cfg.name}</span>
                        <Badge variant={cfg.enabled ? 'default' : 'secondary'} className='text-[11px]'>
                          {cfg.enabled ? '已启用' : '已停用'}
                        </Badge>
                        <Badge variant='outline' className='border-rose-500/30 bg-rose-500/10 text-[11px] text-rose-700 dark:text-rose-300'>
                          {ratioLabel}
                        </Badge>
                        <Badge variant='outline' className='font-mono text-[11px]'>
                          {cfg.secret_configured ? cfg.secret_hint || '密钥已配置' : '未配置密钥'}
                        </Badge>
                        {gmailBalances[cfg.id] && (
                          <span className='font-mono text-emerald-700 dark:text-emerald-300'>
                            {gmailBalances[cfg.id]}
                          </span>
                        )}
                      </div>
                      <div className='flex items-center gap-1.5'>
                        <Button
                          size='sm'
                          variant='outline'
                          className='h-7 px-2.5 text-xs'
                          onClick={() => void handleCheckGmailBalance(cfg.id)}
                        >
                          <Wallet className='mr-1 size-3' />
                          查余额
                        </Button>
                        <Button
                          size='sm'
                          variant='outline'
                          className='h-7 px-2.5 text-xs'
                          onClick={() => openEditGmailConfig(cfg)}
                        >
                          编辑
                        </Button>
                        <Button
                          size='sm'
                          variant='ghost'
                          className='h-7 px-2 text-xs text-destructive hover:text-destructive'
                          aria-label={`删除 ${cfg.name}`}
                          title={`删除 ${cfg.name}`}
                          onClick={() => setDeleteConfigTarget(cfg)}
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </TabsContent>
        </Tabs>
      </Main>

      <EmailImportDialog
        open={importOpen}
        onOpenChange={setImportOpen}
        onImported={() => void loadDb()}
      />
      <ConfirmDialog
        open={deleteConfirmOpen}
        onOpenChange={setDeleteConfirmOpen}
        title='删除邮箱池记录'
        desc={`确定删除选中的 ${selectedIds.length} 条邮箱池记录吗？不会影响已注册到「账号台账」里的账号。`}
        confirmText='确认删除'
        destructive
        handleConfirm={() => void handleDelete()}
      />
      <ConfirmDialog
        open={dispatchConfirm.open}
        onOpenChange={(open) => setDispatchConfirm((prev) => ({ ...prev, open }))}
        title={
          dispatchConfirm.action === 'register'
            ? '确认启动真实注册 (+2FA)'
            : dispatchConfirm.action === 'auto_run'
              ? '确认启动真实注册 + OAuth'
              : dispatchConfirm.action === 'split_register'
                ? '确认启动 iCloud 1:2 分裂 (+2FA)'
                : '确认启动 iCloud 1:2 分裂 + OAuth'
        }
        desc={
          dispatchConfirm.action === 'auto_run' || dispatchConfirm.action === 'split_auto_run'
            ? `将以真实执行模式（非演练）处理选中的 ${selectedIds.length} 条邮箱，过程中会消耗邮箱配额与短信接码余额。确认立即启动？`
            : `将以真实执行模式（非演练）处理选中的 ${selectedIds.length} 条邮箱，过程中会消耗可用邮箱配额并写入账号台账。确认立即启动？`
        }
        confirmText={`确认启动 (${selectedIds.length})`}
        disabled={Boolean(validateCountrySelection(dispatchCountry))}
        handleConfirm={() => {
          const action = dispatchConfirm.action
          setDispatchConfirm((prev) => ({ ...prev, open: false }))
          if (action === 'register') void handleRegisterSelected('register')
          else if (action === 'auto_run') void handleRegisterSelected('auto_run')
          else if (action === 'split_register') void handleSplitSelected('register')
          else void handleSplitSelected('auto_run')
        }}
      >
        <div className='space-y-1.5 rounded-md border bg-muted/25 p-3'>
          <div className='flex items-center justify-between gap-2'>
            <Label htmlFor='email-dispatch-country' className='text-xs font-medium'>
              本次出口国家库
            </Label>
            <span className='text-[11px] text-muted-foreground'>仅影响本次任务</span>
          </div>
          <CountryPoolPicker
            id='email-dispatch-country'
            compact
            value={dispatchCountry}
            onChange={setDispatchCountry}
            globalRandom={globalProxyRandom}
            globalCountries={globalProxyCountries}
            defaultCountries={defaultProxyCountries}
            proxySupportsCountry={proxySupportsCountry}
          />
        </div>
      </ConfirmDialog>
      <ConfirmDialog
        open={Boolean(deleteConfigTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteConfigTarget(null)
        }}
        title='删除邮箱通道配置'
        desc={`确定删除通道「${deleteConfigTarget?.name || ''}」吗？删除后该通道将从任务中心与换绑选项中移除，不会删除已写入邮箱池的历史记录。`}
        confirmText='确认删除'
        destructive
        handleConfirm={() => {
          if (deleteConfigTarget) {
            void handleDeleteGmailConfig(deleteConfigTarget.id)
          }
        }}
      />

      <Sheet open={gmailEditorOpen} onOpenChange={setGmailEditorOpen}>
        <SheetContent className='flex w-full flex-col gap-0 p-0 sm:max-w-lg'>
          <SheetHeader className='border-b px-6 py-4 pr-12'>
            <SheetTitle>
              {editingVendorId === 'cloudflare_temp'
                ? editingGmailId
                  ? '编辑 Cloudflare Temp 通道'
                  : '新增 Cloudflare Temp 通道'
                : editingGmailId
                  ? '编辑 SMSBower Gmail 通道'
                  : '新增 SMSBower Gmail 通道'}
            </SheetTitle>
            <SheetDescription className='text-xs leading-relaxed'>
              {editingVendorId === 'cloudflare_temp' ? (
                <>
                  站点访问密码推荐使用{' '}
                  <code className='rounded bg-muted px-1 py-0.5 font-mono text-[11px]'>
                    env:KESTREL_CFTEMP_CUSTOM_AUTH
                  </code>{' '}
                  引用环境变量（无站密 Worker 可留空）
                </>
              ) : (
                <>
                  API Key 推荐使用{' '}
                  <code className='rounded bg-muted px-1 py-0.5 font-mono text-[11px]'>
                    env:SMSBOWER_GMAIL_API_KEY
                  </code>{' '}
                  引用环境变量，或配置主密钥后密文入库
                </>
              )}
            </SheetDescription>
          </SheetHeader>
          <div className='flex-1 space-y-5 overflow-y-auto px-6 py-5'>
            <div className='space-y-1.5'>
              <Label htmlFor='email-cfg-name'>通道名称 *</Label>
              <Input
                id='email-cfg-name'
                value={gmailName}
                onChange={(e) => setGmailName(e.target.value)}
                placeholder='例如：SMSBower Gmail 主通道'
              />
            </div>
            <div className='grid grid-cols-2 items-end gap-4'>
              <div className='space-y-1.5'>
                <Label htmlFor='email-cfg-priority'>优先级（小者优先）</Label>
                <Input
                  id='email-cfg-priority'
                  type='number'
                  value={gmailPriority}
                  onChange={(e) => setGmailPriority(e.target.value)}
                />
              </div>
              <div className='space-y-1.5'>
                <Label htmlFor='gmail-cfg-enabled'>状态</Label>
                <div className='flex h-9 items-center justify-between rounded-md border px-3'>
                  <span className='text-xs text-muted-foreground'>
                    {gmailEnabled ? '已启用' : '已停用'}
                  </span>
                  <Switch
                    id='gmail-cfg-enabled'
                    checked={gmailEnabled}
                    onCheckedChange={setGmailEnabled}
                  />
                </div>
              </div>
            </div>
            <div className='space-y-1.5'>
              <Label htmlFor='email-cfg-secret'>
                {editingVendorId === 'cloudflare_temp'
                  ? '站点口令 x-custom-auth（留空保持原值）'
                  : 'API Key（留空保持原值）'}
              </Label>
              <PasswordInput
                id='email-cfg-secret'
                value={gmailSecretInput}
                onChange={(e) => setGmailSecretInput(e.target.value)}
                placeholder={
                  editingVendorId === 'cloudflare_temp'
                    ? 'env:KESTREL_CFTEMP_CUSTOM_AUTH 或留空'
                    : 'env:SMSBOWER_GMAIL_API_KEY 或直接填 Key'
                }
                className='font-mono text-xs'
              />
              <p className='text-xs text-muted-foreground'>
                留空将保留当前已配置的密钥引用；填写明文需服务端配置 KESTREL_MASTER_KEY（兼容 SENTINEL_MASTER_KEY）。
              </p>
            </div>
            {activeEmailDescriptor && (
              <div className='border-t pt-4'>
                <p className='mb-3 text-xs font-medium text-muted-foreground'>
                  {editingVendorId === 'cloudflare_temp' ? 'Worker 与域名参数' : '协议与裂变参数'}
                </p>
                <DynamicProviderForm
                  fields={activeEmailDescriptor.config_fields}
                  values={gmailSettings}
                  onChange={(k, v) => setGmailSettings((prev) => ({ ...prev, [k]: v }))}
                />
              </div>
            )}
          </div>
          <SheetFooter className='border-t bg-muted/20 px-6 py-3.5 sm:flex-row sm:justify-end'>
            <Button variant='outline' disabled={savingConfig} onClick={() => setGmailEditorOpen(false)}>
              取消
            </Button>
            <Button disabled={savingConfig} onClick={() => void handleSaveGmailConfig()}>
              {savingConfig ? '保存中...' : '保存配置'}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </>
  )
}

function SummaryPill({
  label,
  value,
  sub,
  active,
  onClick,
}: {
  label: string
  value: number
  sub?: string
  active: boolean
  onClick: () => void
}) {
  return (
    <button
      type='button'
      onClick={onClick}
      className={`inline-flex items-baseline gap-1.5 rounded-md px-2.5 py-1 transition-colors ${
        active
          ? 'bg-secondary font-medium text-secondary-foreground'
          : 'text-muted-foreground hover:bg-muted/60 hover:text-foreground'
      }`}
    >
      <span>{label}</span>
      <span className='font-semibold text-foreground tabular-nums'>{value}</span>
      {sub && <span className='hidden text-[11px] text-muted-foreground xl:inline'>({sub})</span>}
    </button>
  )
}
