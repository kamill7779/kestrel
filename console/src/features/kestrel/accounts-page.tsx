import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate, useSearch } from '@tanstack/react-router'
import {
  Activity,
  AlertCircle,
  BadgeCheck,
  CheckCheck,
  ChevronDown,
  Download,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  MailCheck,
  MoreHorizontal,
  Phone,
  RefreshCw,
  RotateCcw,
  Search,
  SlidersHorizontal,
  Trash2,
  Upload,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { ConfirmDialog } from '@/components/confirm-dialog'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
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
import { Skeleton } from '@/components/ui/skeleton'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Main } from '@/components/layout/main'
import { ConsoleHeader } from '@/components/kestrel/console-header'
import { StatusBadge } from '@/components/kestrel/status-badge'
import { AccountDetailDrawer } from './account-detail-drawer'
import { AccountExportDialog } from './account-export-dialog'
import { AccountImportDialog } from './account-import-dialog'
import { Rebind2faDialog } from './rebind-2fa-dialog'
import { RebindEmailDialog } from './rebind-email-dialog'
import { useRuntime } from '@/context/runtime-provider'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import {
  formatUnixTime,
  PROXY_COUNTRY_OPTIONS,
  kestrelApi,
  type AccountDetail,
  type AccountListRow,
  type RevealedAccount,
} from '@/lib/kestrel-api'

const PAGE_SIZE = 50

type AccountView = 'all' | 'qualified' | 'shipped' | 'trash'
type PlanFilter = 'all' | 'plan_plus' | 'converted_plus'

const MAILBOX_LABEL: Record<string, string> = {
  url: '链接',
  graph: 'Graph',
  imap: 'IMAP',
  smsbower_gmail: 'Gmail',
  none: '无邮',
}

const FILTER_LABELS = {
  status: {
    registered: '完整 2FA',
    imported: '已导入',
    '2fa_pending': '2FA 进行中',
    registered_no_2fa: '缺 2FA',
    registered_no_token: '缺 AT',
    pending_otp: '待邮箱验证',
    mfa_needs_recovery: 'MFA 待核实',
    recover_blocked: '恢复受阻',
  } as Record<string, string>,
  rebind: {
    rebound: '已换绑 2FA',
    unrebound: '未换绑 2FA',
    attention: '2FA 需关注',
    email_rebound: '已换绑邮箱',
    email_unrebound: '未换绑邮箱',
    email_attention: '邮箱换绑需关注',
  } as Record<string, string>,
  health: {
    alive: '存活',
    unchecked: '未测活',
    failed: '已封停',
  } as Record<string, string>,
  source: {
    register: '产号注册',
    import: '手动导入',
  } as Record<string, string>,
  mailbox: {
    url: '接码链接',
    graph: 'Graph',
    imap: 'IMAP',
    smsbower_gmail: 'SMSBower Gmail',
    none: '无邮箱',
  } as Record<string, string>,
  phone: {
    bound: '已完成 OAuth',
    unbound: '未完成',
    oauth_expired: 'OAuth 失效',
    error: '报错（含缺邮）',
  } as Record<string, string>,
  plan: {
    plan_plus: 'Plus 账号',
    converted_plus: '转正 Plus',
  } as Record<string, string>,
}

function parseAccountView(v?: string): AccountView {
  if (v === 'qualified' || v === 'shipped' || v === 'trash') {
    return v
  }
  return 'all'
}

function parsePlanFilter(v?: string, legacyView?: string): PlanFilter {
  if (v === 'plan_plus' || v === 'converted_plus') return v
  if (legacyView === 'plus') return 'plan_plus'
  if (legacyView === 'converted_plus') return 'converted_plus'
  return 'all'
}

function parsePhoneFilter(v?: string, legacyView?: string): string {
  if (v && v !== 'all') return v
  if (legacyView === 'oauth_complete') return 'bound'
  return 'all'
}

export function AccountsPage() {
  const { activeRuns } = useRuntime()
  const routeSearch = useSearch({ from: '/_authenticated/accounts/' })
  const navigate = useNavigate()
  const initialView: AccountView = parseAccountView(routeSearch.view)

  const [items, setItems] = useState<AccountListRow[]>([])
  const [total, setTotal] = useState(0)
  const [groups, setGroups] = useState<string[]>([])
  const [deletedCount, setDeletedCount] = useState(0)
  const [offset, setOffset] = useState(0)

  const [view, setView] = useState<AccountView>(initialView)
  const [status, setStatus] = useState(routeSearch.status || 'all')
  const [phone, setPhone] = useState(() => parsePhoneFilter(routeSearch.phone, routeSearch.view))
  const [planFilter, setPlanFilter] = useState<PlanFilter>(() =>
    parsePlanFilter(routeSearch.plan, routeSearch.view)
  )
  const [source, setSource] = useState('all')
  const [mailboxKind, setMailboxKind] = useState('all')
  const [healthFilter, setHealthFilter] = useState('all')
  const [rebindFilter, setRebindFilter] = useState('all')
  const [group, setGroup] = useState('all')
  const [sort, setSort] = useState('id_desc')
  const [search, setSearch] = useState('')
  const debouncedSearch = useDebouncedValue(search.trim(), 200)
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [filtersOpen, setFiltersOpen] = useState(false)

  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [allFilteredSelected, setAllFilteredSelected] = useState(false)
  const [selectingAllFiltered, setSelectingAllFiltered] = useState(false)
  const [allFilteredMeta, setAllFilteredMeta] = useState<{
    shippable_count: number
    shipped_count: number
    oauth_count: number
    expired_oauth_count: number
  } | null>(null)
  const [oauthConfirm, setOauthConfirm] = useState<{ open: boolean; ids: number[] }>({
    open: false,
    ids: [],
  })
  const [importOpen, setImportOpen] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)
  const [rebindOpen, setRebindOpen] = useState(false)
  const [rebindIds, setRebindIds] = useState<number[]>([])
  const [rebindEmailOpen, setRebindEmailOpen] = useState(false)
  const [rebindEmailIds, setRebindEmailIds] = useState<number[]>([])
  const [probing, setProbing] = useState(false)
  const [qualifying, setQualifying] = useState(false)
  const [webLoggingIn, setWebLoggingIn] = useState(false)
  const [lockingCountry, setLockingCountry] = useState(false)
  const [lockCountryOpen, setLockCountryOpen] = useState(false)
  const [batchLockCountry, setBatchLockCountry] = useState('US')
  const [deleteConfirm, setDeleteConfirm] = useState<{ open: boolean; hard: boolean; ids: number[] }>({
    open: false,
    hard: false,
    ids: [],
  })

  const [detail, setDetail] = useState<AccountDetail | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const detailReqIdRef = useRef(0)
  const [revealed, setRevealed] = useState<RevealedAccount | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)

  const trashView = view === 'trash'
  const qualificationQuery =
    view === 'qualified'
      ? 'plus_or_team'
      : view === 'shipped'
        ? 'shipped'
        : planFilter === 'all'
          ? undefined
          : planFilter
  const effectivePhone = phone

  const prevRouteSearchRef = useRef(
    `${routeSearch.view ?? ''}|${routeSearch.status ?? ''}|${routeSearch.phone ?? ''}|${routeSearch.plan ?? ''}`
  )
  useEffect(() => {
    const key = `${routeSearch.view ?? ''}|${routeSearch.status ?? ''}|${routeSearch.phone ?? ''}|${routeSearch.plan ?? ''}`
    if (prevRouteSearchRef.current === key) return
    prevRouteSearchRef.current = key
    const nextView = parseAccountView(routeSearch.view)
    setView(nextView)
    setStatus(routeSearch.status || 'all')
    setPhone(parsePhoneFilter(routeSearch.phone, routeSearch.view))
    setPlanFilter(
      nextView === 'qualified' || nextView === 'shipped'
        ? 'all'
        : parsePlanFilter(routeSearch.plan, routeSearch.view)
    )
    setOffset(0)
  }, [routeSearch.view, routeSearch.status, routeSearch.phone, routeSearch.plan])

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await kestrelApi.accounts({
        status: status === 'all' ? undefined : status,
        phone: effectivePhone === 'all' ? undefined : effectivePhone,
        source: source === 'all' ? undefined : source,
        mailbox_kind: mailboxKind === 'all' ? undefined : mailboxKind,
        health: healthFilter === 'all' ? undefined : healthFilter,
        rebind: rebindFilter === 'all' ? undefined : rebindFilter,
        qualification: qualificationQuery,
        group: group === 'all' ? undefined : group,
        deleted: trashView ? 1 : 0,
        sort,
        search: debouncedSearch || undefined,
        limit: PAGE_SIZE,
        offset,
      })
      setItems(res.items)
      setTotal(res.total)
      setGroups(res.groups || [])
      setDeletedCount(res.deleted_count || 0)
      setLoadError(null)
    } catch (err) {
      const msg = (err as Error).message || '读取账号列表失败'
      setLoadError(msg)
      toast.error(`读取账号列表失败：${msg}`)
    } finally {
      setLoading(false)
    }
  }, [
    status,
    effectivePhone,
    source,
    mailboxKind,
    healthFilter,
    rebindFilter,
    qualificationQuery,
    group,
    trashView,
    sort,
    debouncedSearch,
    offset,
  ])

  useEffect(() => {
    void load()
  }, [load])

  const activeRunsKey = activeRuns.map((r) => `${r.id}:${r.status}`).join(',')
  const prevActiveRunsKeyRef = useRef<string | null>(null)
  useEffect(() => {
    if (prevActiveRunsKeyRef.current !== null && prevActiveRunsKeyRef.current !== activeRunsKey) {
      void load()
      if (drawerOpen && detail) {
        void kestrelApi.accountDetail(detail.id).then(setDetail).catch(() => {})
      }
    }
    prevActiveRunsKeyRef.current = activeRunsKey
  }, [activeRunsKey, load, drawerOpen, detail])

  const advancedFilterCount =
    (status !== 'all' ? 1 : 0) +
    (planFilter !== 'all' ? 1 : 0) +
    (rebindFilter !== 'all' ? 1 : 0) +
    (healthFilter !== 'all' ? 1 : 0) +
    (source !== 'all' ? 1 : 0) +
    (mailboxKind !== 'all' ? 1 : 0)

  const hasFilters =
    advancedFilterCount > 0 ||
    phone !== 'all' ||
    group !== 'all' ||
    search.trim() !== ''

  const resetOffset = () => setOffset(0)

  const clearAdvancedFilters = () => {
    setStatus('all')
    setPlanFilter('all')
    setRebindFilter('all')
    setHealthFilter('all')
    setSource('all')
    setMailboxKind('all')
    setOffset(0)
  }

  const clearAllFilters = () => {
    clearAdvancedFilters()
    setPhone('all')
    setGroup('all')
    setSearch('')
    setOffset(0)
  }

  const clearSelection = useCallback(() => {
    setSelected(() => new Set())
    setAllFilteredSelected(false)
    setAllFilteredMeta(null)
  }, [])

  const filterKey = [
    view,
    status,
    planFilter,
    effectivePhone,
    source,
    mailboxKind,
    healthFilter,
    rebindFilter,
    group,
    sort,
    debouncedSearch,
  ].join('|')

  useEffect(() => {
    clearSelection()
  }, [filterKey, clearSelection])

  const filterSummary = useMemo(() => {
    const parts: string[] = []
    const viewLabels: Record<AccountView, string> = {
      all: '全部账号',
      qualified: '资格号 (plus-1-month-free)',
      shipped: '已出库',
      trash: '回收站',
    }
    parts.push(viewLabels[view])
    if (planFilter !== 'all') parts.push(`权益: ${FILTER_LABELS.plan[planFilter] || planFilter}`)
    if (group !== 'all') parts.push(`分组: ${group}`)
    if (healthFilter !== 'all') parts.push(`测活: ${FILTER_LABELS.health[healthFilter] || healthFilter}`)
    if (status !== 'all') parts.push(`状态: ${FILTER_LABELS.status[status] || status}`)
    if (phone !== 'all') {
      parts.push(`手机 / OAuth: ${FILTER_LABELS.phone[phone] || phone}`)
    }
    if (source !== 'all') parts.push(`来源: ${FILTER_LABELS.source[source] || source}`)
    if (mailboxKind !== 'all') {
      parts.push(`邮箱: ${FILTER_LABELS.mailbox[mailboxKind] || mailboxKind}`)
    }
    if (rebindFilter !== 'all') {
      parts.push(`换绑: ${FILTER_LABELS.rebind[rebindFilter] || rebindFilter}`)
    }
    if (debouncedSearch) parts.push(`搜索: "${debouncedSearch}"`)
    return parts.join(' · ')
  }, [view, planFilter, group, healthFilter, status, phone, source, mailboxKind, rebindFilter, debouncedSearch])

  const handleSelectAllFiltered = async () => {
    if (total === 0 || selectingAllFiltered) return
    setSelectingAllFiltered(true)
    try {
      const res = await kestrelApi.accountIds({
        status: status === 'all' ? undefined : status,
        phone: effectivePhone === 'all' ? undefined : effectivePhone,
        source: source === 'all' ? undefined : source,
        mailbox_kind: mailboxKind === 'all' ? undefined : mailboxKind,
        health: healthFilter === 'all' ? undefined : healthFilter,
        rebind: rebindFilter === 'all' ? undefined : rebindFilter,
        qualification: qualificationQuery,
        group: group === 'all' ? undefined : group,
        deleted: trashView ? 1 : 0,
        sort,
        search: debouncedSearch || undefined,
      })
      setSelected(new Set(res.ids))
      setAllFilteredSelected(true)
      setAllFilteredMeta({
        shippable_count: res.shippable_count,
        shipped_count: res.shipped_count,
        oauth_count: res.oauth_count,
        expired_oauth_count: res.expired_oauth_count,
      })
    } catch (err) {
      toast.error(`加载全部筛选账号失败：${(err as Error).message}`)
    } finally {
      setSelectingAllFiltered(false)
    }
  }

  const switchView = (next: AccountView) => {
    const nextPlan: PlanFilter =
      next === 'qualified' || next === 'shipped' ? 'all' : planFilter
    setView(next)
    if (nextPlan !== planFilter) setPlanFilter(nextPlan)
    setOffset(0)
    clearSelection()
    void navigate({
      to: '/accounts',
      search: {
        view: next === 'all' ? undefined : next,
        status: status === 'all' ? undefined : status,
        phone: phone === 'all' ? undefined : phone,
        plan: nextPlan === 'all' ? undefined : nextPlan,
      },
      replace: true,
    })
  }

  const handlePlanFilterChange = (next: PlanFilter) => {
    resetOffset()
    setPlanFilter(next)
    if (next !== 'all' && (view === 'qualified' || view === 'shipped')) {
      setView('all')
      void navigate({
        to: '/accounts',
        search: {
          view: undefined,
          status: status === 'all' ? undefined : status,
          phone: phone === 'all' ? undefined : phone,
          plan: next,
        },
        replace: true,
      })
    }
  }

  const pageIds = useMemo(() => items.map((r) => r.id), [items])
  const allPageSelected =
    pageIds.length > 0 && pageIds.every((id) => selected.has(id))
  const selectedIds = useMemo(() => Array.from(selected), [selected])
  const selectedPageRows = useMemo(
    () => items.filter((r) => selected.has(r.id)),
    [items, selected]
  )
  const selectedShippableCount = useMemo(() => {
    if (allFilteredSelected && allFilteredMeta) return allFilteredMeta.shippable_count
    return selectedPageRows.filter(
      (r) => Boolean(r.trial_to_plus_at && r.trial_to_plus_at > 0) && !r.shipped_at
    ).length
  }, [allFilteredSelected, allFilteredMeta, selectedPageRows])
  const selectedShippedCount = useMemo(() => {
    if (allFilteredSelected && allFilteredMeta) return allFilteredMeta.shipped_count
    return selectedPageRows.filter((r) => Boolean(r.shipped_at && r.shipped_at > 0)).length
  }, [allFilteredSelected, allFilteredMeta, selectedPageRows])
  const selectedOauthCount = useMemo(() => {
    if (allFilteredSelected && allFilteredMeta) return allFilteredMeta.oauth_count
    return selectedPageRows.filter(
      (r) =>
        r.phone_status === 'oauth_complete' ||
        (r.has_oauth_tokens &&
          r.phone_status !== 'oauth_expired' &&
          r.oauth_check_status !== 'invalid')
    ).length
  }, [allFilteredSelected, allFilteredMeta, selectedPageRows])
  const selectedExpiredOauthCount = useMemo(() => {
    if (allFilteredSelected && allFilteredMeta) return allFilteredMeta.expired_oauth_count
    return selectedPageRows.filter(
      (r) => r.phone_status === 'oauth_expired' || r.oauth_check_status === 'invalid'
    ).length
  }, [allFilteredSelected, allFilteredMeta, selectedPageRows])
  const allSelectedExpiredOauth =
    selectedIds.length > 0 && selectedExpiredOauthCount === selectedIds.length

  const toggleOne = (id: number) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) {
        next.delete(id)
        if (allFilteredSelected) {
          setAllFilteredSelected(false)
          setAllFilteredMeta(null)
        }
      } else {
        next.add(id)
      }
      return next
    })
  }

  const toggleAllPage = () => {
    if (allFilteredSelected) {
      clearSelection()
      return
    }
    setSelected((prev) => {
      const next = new Set(prev)
      if (allPageSelected) {
        pageIds.forEach((id) => next.delete(id))
      } else {
        pageIds.forEach((id) => next.add(id))
      }
      return next
    })
  }

  const openDetail = async (id: number) => {
    const reqId = ++detailReqIdRef.current
    setDetail(null)
    setRevealed(null)
    setDetailLoading(true)
    setDrawerOpen(true)
    try {
      const d = await kestrelApi.accountDetail(id)
      if (detailReqIdRef.current === reqId) {
        setDetail(d)
      }
    } catch (err) {
      if (detailReqIdRef.current === reqId) {
        toast.error(`读取详情失败：${(err as Error).message}`)
      }
    } finally {
      if (detailReqIdRef.current === reqId) {
        setDetailLoading(false)
      }
    }
  }

  const handleDrawerOpenChange = (open: boolean) => {
    setDrawerOpen(open)
    if (!open) {
      setRevealed(null)
    }
  }

  const handleReveal = async () => {
    if (!detail) return
    try {
      const r = await kestrelApi.revealAccount(detail.id)
      setRevealed(r)
    } catch (err) {
      toast.error(`获取凭据失败：${(err as Error).message}`)
    }
  }

  const handleQualification = async (
    ids: number[],
    mode: 'selected' | 'stale_72h' | 'probe_failed' | 'eligible' = 'selected'
  ) => {
    if (mode === 'selected' && ids.length === 0) return
    setQualifying(true)
    try {
      const res = await kestrelApi.batchQualification(ids, {
        only_stale_non_eligible_72h: mode === 'stale_72h',
        only_probe_failed: mode === 'probe_failed',
        only_eligible: mode === 'eligible',
      })
      if (res.status === 'idle' || res.queued === 0) {
        toast.info(res.message || '没有需要检测的账号')
      } else {
        const concNote = res.concurrency ? `，并发 ${res.concurrency}` : ''
        const title =
          mode === 'stale_72h'
            ? ' 72h+ 非资格号复测'
            : mode === 'probe_failed'
              ? '检测失败账号复测'
              : mode === 'eligible'
                ? '已有资格号复测'
                : '资格检测'
        toast.success(
          `已启动${title}（${res.run_id.slice(0, 8)}，共 ${res.queued} 条${concNote}）`
        )
        clearSelection()
      }
    } catch (err) {
      toast.error(`启动资格检测失败：${(err as Error).message}`)
    } finally {
      setQualifying(false)
    }
  }

  const handleHealthCheck = async (ids: number[], onlyUnchecked = false) => {
    if (!onlyUnchecked && ids.length === 0) return
    setProbing(true)
    try {
      const res = await kestrelApi.batchHealthCheck(ids, {
        concurrency: 5,
        only_unchecked: onlyUnchecked,
      })
      if (res.status === 'idle' || res.queued === 0) {
        toast.info(res.message || '没有需要测活的账号')
      } else {
        toast.success(`已启动测活任务（${res.run_id.slice(0, 8)}，共 ${res.queued} 条）`)
        clearSelection()
      }
    } catch (err) {
      toast.error(`启动测活失败：${(err as Error).message}`)
    } finally {
      setProbing(false)
    }
  }

  const handleDispatchOAuth = async (ids: number[]) => {
    if (ids.length === 0) return
    let targetIds = ids
    let skippedComplete = 0
    if (ids.length > 1) {
      const byId = new Map(items.map((r) => [r.id, r]))
      const remaining = ids.filter((id) => {
        const row = byId.get(id)
        if (!row) return true
        const healthyComplete =
          row.phone_status === 'oauth_complete' &&
          row.has_oauth_tokens &&
          row.oauth_check_status !== 'invalid'
        return !healthyComplete
      })
      if (remaining.length > 0 && remaining.length < ids.length) {
        skippedComplete = ids.length - remaining.length
        targetIds = remaining
      }
    }
    try {
      const res = await kestrelApi.startTask({
        kind: 'phone_bind',
        dry_run: false,
        account_ids: targetIds,
      })
      const skipNote =
        skippedComplete > 0 ? `（已跳过 ${skippedComplete} 个已完成 OAuth 账号）` : ''
      if (res.mode === 'idle') {
        toast.info((res.message || '没有符合条件的账号可加入 OAuth 任务') + skipNote)
      } else if (res.mode === 'enqueued') {
        toast.success(
          `已追加到运行中 OAuth 任务：入队 ${res.enqueued ?? 0}，已在途跳过 ${res.skipped ?? 0}${skipNote}`
        )
        clearSelection()
      } else {
        toast.success(`已启动 OAuth 任务（${res.run_id.slice(0, 8)}），共派发 ${targetIds.length} 个${skipNote}`)
        clearSelection()
      }
    } catch (err) {
      toast.error(`派发失败：${(err as Error).message}`)
    }
  }

  const handleWebLogin = async (ids: number[]) => {
    if (ids.length === 0) return
    setWebLoggingIn(true)
    try {
      const res = await kestrelApi.batchWebLogin(ids)
      if (res.status === 'idle' || res.queued === 0) {
        toast.info(res.message || '没有需要刷新网页 AT 的账号')
      } else {
        const busyNote = res.skipped_busy ? `，已在途跳过 ${res.skipped_busy}` : ''
        toast.success(`已启动刷新网页 AT（${res.run_id.slice(0, 8)}，共 ${res.queued} 条，免接码${busyNote}）`)
        clearSelection()
      }
    } catch (err) {
      toast.error(`启动刷新网页 AT 失败：${(err as Error).message}`)
    } finally {
      setWebLoggingIn(false)
    }
  }

  const confirmDelete = async () => {
    const { ids, hard } = deleteConfirm
    setDeleteConfirm({ open: false, hard: false, ids: [] })
    if (ids.length === 0) return
    try {
      const res = await kestrelApi.batchDeleteAccounts(ids, hard)
      const blockedNote =
        res.blocked_ids.length > 0 ? `；${res.blocked_ids.length} 条因有未决短信订单被阻止` : ''
      toast.success(`${hard ? '已彻底删除' : '已移入回收站'} ${res.deleted} 条${blockedNote}`)
      const idSet = new Set(ids)
      const remainingOnPage = items.filter((r) => !idSet.has(r.id)).length
      clearSelection()
      if (detail && ids.includes(detail.id)) {
        handleDrawerOpenChange(false)
      }
      if (remainingOnPage === 0 && offset > 0) {
        setOffset(Math.max(0, offset - PAGE_SIZE))
      } else {
        void load()
      }
    } catch (err) {
      toast.error(`删除失败：${(err as Error).message}`)
    }
  }

  const handleRestore = async (ids: number[]) => {
    if (ids.length === 0) return
    try {
      const res = await kestrelApi.batchRestoreAccounts(ids)
      toast.success(`已恢复 ${res.restored} 条账号`)
      const idSet = new Set(ids)
      const remainingOnPage = items.filter((r) => !idSet.has(r.id)).length
      clearSelection()
      if (detail && ids.includes(detail.id)) {
        handleDrawerOpenChange(false)
      }
      if (remainingOnPage === 0 && offset > 0) {
        setOffset(Math.max(0, offset - PAGE_SIZE))
      } else {
        void load()
      }
    } catch (err) {
      toast.error(`恢复失败：${(err as Error).message}`)
    }
  }

  const handleExportAll = async () => {
    try {
      const res = await kestrelApi.exportArtifacts()
      toast.success(`已导出全量产物：2FA 成品 ${res.exported}，手机+OAuth ${res.phone_exported}`)
    } catch (err) {
      toast.error(`导出失败：${(err as Error).message}`)
    }
  }

  const handleShip = async (ids: number[], ship: boolean) => {
    if (ids.length === 0) return
    try {
      const res = await kestrelApi.batchShipAccounts(ids, ship)
      if (ship) {
        if (res.updated === 0) {
          toast.info('所选账号中没有可出库的未出库转正 Plus 账号')
        } else {
          const skipNote = res.skipped > 0 ? `（跳过 ${res.skipped} 个非转正或已出库账号）` : ''
          toast.success(`已出库 ${res.updated} 个账号${skipNote}`)
        }
      } else {
        toast.success(`已撤销出库 ${res.updated} 个账号`)
      }
      if (ids.length > 1) {
        clearSelection()
      }
      void load()
      if (drawerOpen && detail && ids.includes(detail.id)) {
        const refreshed = await kestrelApi.accountDetail(detail.id)
        setDetail(refreshed)
      }
    } catch (err) {
      toast.error(`${ship ? '出库' : '撤销出库'}失败：${(err as Error).message}`)
    }
  }

  const handleLockCountry = async (ids: number[], country: string) => {
    if (ids.length === 0) return
    setLockingCountry(true)
    try {
      const res = await kestrelApi.batchLockAccountCountry(ids, country, true)
      toast.success(
        `已锁定 ${res.updated} 个账号代理国家为 ${res.country}（并同步设备指纹区域）`
      )
      setLockCountryOpen(false)
      if (ids.length > 1) {
        clearSelection()
      }
      void load()
      if (drawerOpen && detail && ids.includes(detail.id)) {
        const refreshed = await kestrelApi.accountDetail(detail.id)
        setDetail(refreshed)
      }
    } catch (err) {
      toast.error(`锁定代理国家失败：${(err as Error).message}`)
    } finally {
      setLockingCountry(false)
    }
  }

  const activeChips: { key: string; label: string; clear: () => void }[] = []
  if (phone !== 'all') {
    activeChips.push({
      key: 'phone',
      label: `手机 / OAuth: ${FILTER_LABELS.phone[phone] || phone}`,
      clear: () => { resetOffset(); setPhone('all') },
    })
  }
  if (planFilter !== 'all') {
    activeChips.push({
      key: 'plan',
      label: `权益: ${FILTER_LABELS.plan[planFilter] || planFilter}`,
      clear: () => { resetOffset(); setPlanFilter('all') },
    })
  }
  if (status !== 'all') {
    activeChips.push({
      key: 'status',
      label: `状态: ${FILTER_LABELS.status[status] || status}`,
      clear: () => { resetOffset(); setStatus('all') },
    })
  }
  if (rebindFilter !== 'all') {
    activeChips.push({
      key: 'rebind',
      label: `换绑: ${FILTER_LABELS.rebind[rebindFilter] || rebindFilter}`,
      clear: () => { resetOffset(); setRebindFilter('all') },
    })
  }
  if (healthFilter !== 'all') {
    activeChips.push({
      key: 'health',
      label: `测活: ${FILTER_LABELS.health[healthFilter] || healthFilter}`,
      clear: () => { resetOffset(); setHealthFilter('all') },
    })
  }
  if (source !== 'all') {
    activeChips.push({
      key: 'source',
      label: `来源: ${FILTER_LABELS.source[source] || source}`,
      clear: () => { resetOffset(); setSource('all') },
    })
  }
  if (mailboxKind !== 'all') {
    activeChips.push({
      key: 'mailbox',
      label: `邮箱: ${FILTER_LABELS.mailbox[mailboxKind] || mailboxKind}`,
      clear: () => { resetOffset(); setMailboxKind('all') },
    })
  }

  return (
    <>
      <ConsoleHeader />
      <Main className='space-y-4'>
        <div className='flex flex-wrap items-end justify-between gap-4'>
          <div>
            <h1 className='text-2xl font-semibold tracking-tight'>账号台账</h1>
            <p className='text-sm text-muted-foreground tabular-nums'>
              {trashView
                ? `回收站 · 共 ${total} 条`
                : view === 'qualified'
                  ? `Plus / Team 资格号（不含已订阅 Plus / Go）· 共 ${total} 条`
                  : view === 'shipped'
                    ? `已出库账号（仅限人工确认出库的转正 Plus）· 共 ${total} 条`
                    : planFilter === 'plan_plus'
                      ? `Plus 账号（plan_type = plus）· 共 ${total} 条`
                      : planFilter === 'converted_plus'
                        ? `资格号转正 Plus（换绑与复测后保留，可按需出库）· 共 ${total} 条`
                        : `共 ${total} 条账号`}
            </p>
          </div>
          <div className='flex items-center gap-2'>
            <Button
              variant='outline'
              size='icon'
              className='size-8'
              aria-label='刷新台账'
              title='刷新台账'
              onClick={() => void load()}
            >
              <RefreshCw className={`size-3.5 ${loading ? 'animate-spin' : ''}`} />
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant='outline' size='sm' className='h-8 text-xs'>
                  批量运维
                  <ChevronDown className='ml-1.5 size-3.5 text-muted-foreground' />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align='end' className='w-52'>
                <DropdownMenuItem
                  disabled={qualifying}
                  onClick={() => void handleQualification([], 'eligible')}
                >
                  <BadgeCheck className='mr-2 size-3.5' />
                  复测已有资格号
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={qualifying}
                  onClick={() => void handleQualification([], 'stale_72h')}
                >
                  <RotateCcw className='mr-2 size-3.5' />
                  重测 72h+ 非资格号
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={qualifying}
                  onClick={() => void handleQualification([], 'probe_failed')}
                >
                  <RefreshCw className='mr-2 size-3.5' />
                  重测检测失败账号
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={probing}
                  onClick={() => void handleHealthCheck([], true)}
                >
                  <Activity className='mr-2 size-3.5' />
                  测活全部未测活
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => void handleExportAll()}>
                  <Download className='mr-2 size-3.5' />
                  导出全量产物
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
            <Button size='sm' className='h-8 text-xs' onClick={() => setImportOpen(true)}>
              <Upload className='mr-1.5 size-3.5' />
              导入账号
            </Button>
          </div>
        </div>

        {loadError && (
          <div
            role='alert'
            className='flex items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive'
          >
            <span className='flex items-center gap-2'>
              <AlertCircle className='size-4 shrink-0' />
              读取账号台账失败：{loadError}
            </span>
            <Button
              size='sm'
              variant='outline'
              className='h-7 shrink-0 text-xs'
              onClick={() => void load()}
            >
              重试
            </Button>
          </div>
        )}

        <div className='flex flex-wrap items-center justify-between gap-3'>
          <div className='max-w-full overflow-x-auto pb-1'>
            <Tabs value={view} onValueChange={(v) => switchView(v as AccountView)}>
              <TabsList className='h-8 w-max'>
                <TabsTrigger value='all' className='px-3 text-xs'>
                  全部
                </TabsTrigger>
                <TabsTrigger value='qualified' className='gap-1.5 px-3 text-xs'>
                  <BadgeCheck className='size-3.5' />
                  资格号
                </TabsTrigger>
                <TabsTrigger value='shipped' className='px-3 text-xs'>
                  已出库
                </TabsTrigger>
                <TabsTrigger value='trash' className='gap-1.5 px-3 text-xs'>
                  回收站
                  {deletedCount > 0 && (
                    <span className='rounded bg-muted-foreground/15 px-1 text-[11px] tabular-nums'>
                      {deletedCount}
                    </span>
                  )}
                </TabsTrigger>
              </TabsList>
            </Tabs>
          </div>

          <div className='flex flex-wrap items-center gap-2'>
            <div className='relative'>
              <Search className='pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
              <Input
                placeholder='搜索邮箱 / 分组 / 国家 / IP...'
                value={search}
                onChange={(e) => {
                  resetOffset()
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
                    resetOffset()
                    setSearch('')
                  }}
                >
                  <X className='size-3.5' />
                </button>
              )}
            </div>

            {groups.length > 0 && (
              <Select value={group} onValueChange={(v) => { resetOffset(); setGroup(v) }}>
                <SelectTrigger className='h-8 w-32 text-xs'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='all'>全部分组</SelectItem>
                  {groups.map((g) => (
                    <SelectItem key={g} value={g}>
                      {g}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}

            <Select value={phone} onValueChange={(v) => { resetOffset(); setPhone(v) }}>
              <SelectTrigger className='h-8 w-32 text-xs'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='all'>手机 / OAuth</SelectItem>
                <SelectItem value='bound'>已完成 OAuth</SelectItem>
                <SelectItem value='unbound'>未完成</SelectItem>
                <SelectItem value='oauth_expired'>OAuth 失效</SelectItem>
                <SelectItem value='error'>报错（含缺邮）</SelectItem>
              </SelectContent>
            </Select>

            <Popover open={filtersOpen} onOpenChange={setFiltersOpen}>
              <PopoverTrigger asChild>
                <Button
                  variant={advancedFilterCount > 0 ? 'secondary' : 'outline'}
                  size='sm'
                  className='h-8 gap-1.5 text-xs'
                >
                  <SlidersHorizontal className='size-3.5' />
                  筛选
                  {advancedFilterCount > 0 && (
                    <span className='rounded-full bg-primary px-1.5 py-0.2 text-[10px] font-medium text-primary-foreground tabular-nums'>
                      {advancedFilterCount}
                    </span>
                  )}
                </Button>
              </PopoverTrigger>
              <PopoverContent align='end' className='w-80 space-y-3 p-4'>
                <div className='flex items-center justify-between'>
                  <span className='text-xs font-medium'>高级筛选</span>
                  {advancedFilterCount > 0 && (
                    <Button
                      variant='ghost'
                      size='sm'
                      className='h-6 px-2 text-xs text-muted-foreground'
                      onClick={clearAdvancedFilters}
                    >
                      重置
                    </Button>
                  )}
                </div>
                <div className='grid grid-cols-2 gap-3'>
                  <div className='space-y-1'>
                    <Label htmlFor='acc-filter-plan' className='text-[11px] text-muted-foreground'>
                      权益 / Plus
                    </Label>
                    <Select
                      value={planFilter}
                      onValueChange={(v) => handlePlanFilterChange(v as PlanFilter)}
                    >
                      <SelectTrigger id='acc-filter-plan' className='h-8 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='all'>全部权益</SelectItem>
                        <SelectItem value='plan_plus'>Plus 账号</SelectItem>
                        <SelectItem value='converted_plus'>转正 Plus</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className='space-y-1'>
                    <Label htmlFor='acc-filter-status' className='text-[11px] text-muted-foreground'>
                      账号状态
                    </Label>
                    <Select value={status} onValueChange={(v) => { resetOffset(); setStatus(v) }}>
                      <SelectTrigger id='acc-filter-status' className='h-8 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='all'>全部</SelectItem>
                        <SelectItem value='registered'>完整 2FA</SelectItem>
                        <SelectItem value='imported'>已导入</SelectItem>
                        <SelectItem value='2fa_pending'>2FA 进行中</SelectItem>
                        <SelectItem value='registered_no_2fa'>缺 2FA</SelectItem>
                        <SelectItem value='registered_no_token'>缺 AT</SelectItem>
                        <SelectItem value='pending_otp'>待邮箱验证</SelectItem>
                        <SelectItem value='mfa_needs_recovery'>MFA 待核实</SelectItem>
                        <SelectItem value='recover_blocked'>恢复受阻</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className='space-y-1'>
                    <Label htmlFor='acc-filter-health' className='text-[11px] text-muted-foreground'>
                      AT 测活
                    </Label>
                    <Select value={healthFilter} onValueChange={(v) => { resetOffset(); setHealthFilter(v) }}>
                      <SelectTrigger id='acc-filter-health' className='h-8 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='all'>全部</SelectItem>
                        <SelectItem value='alive'>存活</SelectItem>
                        <SelectItem value='unchecked'>未测活</SelectItem>
                        <SelectItem value='failed'>已封停</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className='space-y-1'>
                    <Label htmlFor='acc-filter-rebind' className='text-[11px] text-muted-foreground'>
                      换绑状态
                    </Label>
                    <Select value={rebindFilter} onValueChange={(v) => { resetOffset(); setRebindFilter(v) }}>
                      <SelectTrigger id='acc-filter-rebind' className='h-8 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='all'>全部</SelectItem>
                        <SelectItem value='rebound'>已换绑 2FA</SelectItem>
                        <SelectItem value='unrebound'>未换绑 2FA</SelectItem>
                        <SelectItem value='attention'>2FA 需关注</SelectItem>
                        <SelectItem value='email_rebound'>已换绑邮箱</SelectItem>
                        <SelectItem value='email_unrebound'>未换绑邮箱</SelectItem>
                        <SelectItem value='email_attention'>邮箱换绑需关注</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className='space-y-1'>
                    <Label htmlFor='acc-filter-source' className='text-[11px] text-muted-foreground'>
                      账号来源
                    </Label>
                    <Select value={source} onValueChange={(v) => { resetOffset(); setSource(v) }}>
                      <SelectTrigger id='acc-filter-source' className='h-8 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='all'>全部</SelectItem>
                        <SelectItem value='register'>产号注册</SelectItem>
                        <SelectItem value='import'>手动导入</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className='space-y-1'>
                    <Label htmlFor='acc-filter-mailbox' className='text-[11px] text-muted-foreground'>
                      邮箱收码能力
                    </Label>
                    <Select value={mailboxKind} onValueChange={(v) => { resetOffset(); setMailboxKind(v) }}>
                      <SelectTrigger id='acc-filter-mailbox' className='h-8 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='all'>全部邮箱</SelectItem>
                        <SelectItem value='url'>接码链接</SelectItem>
                        <SelectItem value='graph'>Graph</SelectItem>
                        <SelectItem value='imap'>IMAP</SelectItem>
                        <SelectItem value='smsbower_gmail'>SMSBower Gmail</SelectItem>
                        <SelectItem value='none'>无邮箱</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              </PopoverContent>
            </Popover>

            <Select value={sort} onValueChange={(v) => { resetOffset(); setSort(v) }}>
              <SelectTrigger className='h-8 w-32 text-xs'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='id_desc'>最新导入/注册</SelectItem>
                <SelectItem value='id_asc'>最早 ID 顺序</SelectItem>
                <SelectItem value='updated_desc'>最近更新</SelectItem>
                <SelectItem value='email_asc'>邮箱 A-Z</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        {activeChips.length > 0 && (
          <div className='flex flex-wrap items-center gap-1.5 text-xs'>
            {activeChips.map((chip) => (
              <Badge
                key={chip.key}
                variant='secondary'
                className='gap-1 pr-1 font-normal'
              >
                {chip.label}
                <button
                  type='button'
                  aria-label={`移除 ${chip.label}`}
                  className='rounded-full p-0.5 hover:bg-muted-foreground/20'
                  onClick={chip.clear}
                >
                  <X className='size-3' />
                </button>
              </Badge>
            ))}
            <Button
              variant='ghost'
              size='sm'
              className='h-6 px-2 text-xs text-muted-foreground'
              onClick={clearAllFilters}
            >
              全部清空
            </Button>
          </div>
        )}

        {selectedIds.length > 0 && (
          <div className='space-y-2'>
            <div className='flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/50 px-3 py-2 text-xs'>
              <div className='flex flex-wrap items-center gap-2'>
                <span className='font-medium tabular-nums'>
                  已选 {selectedIds.length.toLocaleString()} 条
                </span>
                {allFilteredSelected && (
                  <Badge
                    variant='secondary'
                    className='gap-1 bg-primary/10 px-1.5 py-0 text-[11px] font-medium text-primary'
                  >
                    <CheckCheck className='size-3' />
                    当前筛选全量
                  </Badge>
                )}
                {!allFilteredSelected && total > selectedIds.length && (
                  <Button
                    variant='link'
                    size='sm'
                    className='h-6 px-1 text-xs font-medium'
                    disabled={selectingAllFiltered}
                    onClick={() => void handleSelectAllFiltered()}
                  >
                    {selectingAllFiltered ? (
                      <>
                        <Loader2 className='mr-1 size-3 animate-spin' />
                        正在全选...
                      </>
                    ) : (
                      `选中当前筛选下的全部 ${total.toLocaleString()} 条`
                    )}
                  </Button>
                )}
                <Button
                  variant='ghost'
                  size='sm'
                  className='h-7 px-2 text-xs text-muted-foreground'
                  onClick={clearSelection}
                >
                  取消
                </Button>
              </div>
              <div className='flex flex-wrap items-center gap-1.5'>
                {trashView ? (
                  <>
                    <Button size='sm' variant='outline' className='h-7 text-xs' onClick={() => void handleRestore(selectedIds)}>
                      <RotateCcw className='mr-1.5 size-3.5' />
                      批量恢复
                    </Button>
                    <Button
                      size='sm'
                      variant='destructive'
                      className='h-7 text-xs'
                      onClick={() => setDeleteConfirm({ open: true, hard: true, ids: selectedIds })}
                    >
                      <Trash2 className='mr-1.5 size-3.5' />
                      彻底删除
                    </Button>
                  </>
                ) : (
                  <>
                    <Button
                      size='sm'
                      className='h-7 text-xs'
                      title={
                        allSelectedExpiredOauth
                          ? '使用最新邮箱与原 2FA 补跑 OAuth（复用已绑手机号）'
                          : '对已选账号发起 OAuth（已绑手机号的账号复用原号，不新租短信）'
                      }
                      onClick={() => setOauthConfirm({ open: true, ids: selectedIds })}
                    >
                      <Phone className='mr-1.5 size-3.5' />
                      {allSelectedExpiredOauth ? '补跑 OAuth' : '批量 OAuth'}
                    </Button>
                    <Button
                      size='sm'
                      variant='outline'
                      className='h-7 text-xs'
                      disabled={webLoggingIn}
                      title='原生 ChatGPT Web 登录刷新网页 AT 与 Session Cookie（免手机接码）'
                      onClick={() => void handleWebLogin(selectedIds)}
                    >
                      <Globe className='mr-1.5 size-3.5' />
                      {webLoggingIn ? '登录中...' : '刷新网页 AT'}
                    </Button>
                    <Button
                      size='sm'
                      variant='outline'
                      className='h-7 text-xs'
                      disabled={qualifying}
                      title='只读检测 Plus 1个月免费试用资格'
                      onClick={() => void handleQualification(selectedIds)}
                    >
                      <BadgeCheck className='mr-1.5 size-3.5' />
                      {qualifying ? '检测中...' : '资格检测'}
                    </Button>
                    <Button size='sm' variant='outline' className='h-7 text-xs' onClick={() => setExportOpen(true)}>
                      <Download className='mr-1.5 size-3.5' />
                      {allFilteredSelected ? `导出全部 (${selectedIds.length.toLocaleString()})` : '导出'}
                    </Button>
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button size='sm' variant='outline' className='h-7 px-2 text-xs'>
                          <MoreHorizontal className='mr-1 size-3.5' />
                          更多
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align='end' className='w-44'>
                        <DropdownMenuItem
                          disabled={probing}
                          onClick={() => void handleHealthCheck(selectedIds)}
                        >
                          <Activity className='mr-2 size-3.5' />
                          {probing ? '测活中...' : 'AT 测活'}
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          onClick={() => {
                            setRebindIds(selectedIds)
                            setRebindOpen(true)
                          }}
                        >
                          <KeyRound className='mr-2 size-3.5' />
                          换绑 2FA
                        </DropdownMenuItem>
                        <DropdownMenuItem
                          onClick={() => {
                            setRebindEmailIds(selectedIds)
                            setRebindEmailOpen(true)
                          }}
                        >
                          <MailCheck className='mr-2 size-3.5' />
                          换绑邮箱
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => setLockCountryOpen(true)}>
                          <Lock className='mr-2 size-3.5' />
                          锁定代理国家
                        </DropdownMenuItem>
                        {selectedShippableCount > 0 && (
                          <DropdownMenuItem onClick={() => void handleShip(selectedIds, true)}>
                            <BadgeCheck className='mr-2 size-3.5' />
                            标记出库（{selectedShippableCount.toLocaleString()}）
                          </DropdownMenuItem>
                        )}
                        {selectedShippedCount > 0 && (
                          <DropdownMenuItem onClick={() => void handleShip(selectedIds, false)}>
                            <RotateCcw className='mr-2 size-3.5' />
                            撤销出库（{selectedShippedCount.toLocaleString()}）
                          </DropdownMenuItem>
                        )}
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          className='text-rose-600 focus:text-rose-600'
                          onClick={() => setDeleteConfirm({ open: true, hard: false, ids: selectedIds })}
                        >
                          <Trash2 className='mr-2 size-3.5' />
                          移入回收站
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </>
                )}
              </div>
            </div>
            {allFilteredSelected && (
              <div className='flex flex-wrap items-center justify-between gap-2 rounded-md border border-primary/25 bg-primary/5 px-3 py-1.5 text-xs text-foreground'>
                <span>
                  已跨页选中当前筛选条件下的全部{' '}
                  <span className='font-semibold tabular-nums'>
                    {selectedIds.length.toLocaleString()}
                  </span>{' '}
                  条账号（{filterSummary}）。取消勾选任意单行将自动转为自定义多选。
                </span>
                <button
                  type='button'
                  className='font-medium text-primary underline-offset-2 hover:underline'
                  onClick={clearSelection}
                >
                  取消全选
                </button>
              </div>
            )}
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
                <TableHead>账号</TableHead>
                <TableHead>状态与凭据</TableHead>
                <TableHead>手机 / OAuth</TableHead>
                <TableHead>资格与套餐</TableHead>
                <TableHead>出口</TableHead>
                <TableHead className='text-right'>更新时间</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && items.length === 0 ? (
                Array.from({ length: 6 }).map((_, i) => (
                  <TableRow key={`sk-${i}`}>
                    <TableCell colSpan={7} className='py-3'>
                      <Skeleton className='h-5 w-full' />
                    </TableCell>
                  </TableRow>
                ))
              ) : items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className='py-12 text-center text-muted-foreground'>
                    <div className='flex flex-col items-center gap-2'>
                      <span>
                        {trashView
                          ? '回收站为空'
                          : hasFilters
                            ? '没有符合当前筛选条件的账号'
                            : view === 'qualified'
                              ? '当前暂无 Plus / Team 资格号'
                              : view === 'shipped'
                                ? '当前暂无已出库账号'
                                : '台账暂无账号'}
                      </span>
                      {!trashView && hasFilters ? (
                        <Button variant='outline' size='sm' onClick={clearAllFilters}>
                          清空筛选
                        </Button>
                      ) : !trashView && view === 'all' ? (
                        <Button size='sm' onClick={() => setImportOpen(true)}>
                          <Upload className='mr-1.5 size-3.5' />
                          导入账号
                        </Button>
                      ) : null}
                    </div>
                  </TableCell>
                </TableRow>
              ) : (
                items.map((row) => {
                  const oauthExpired =
                    row.phone_status === 'oauth_expired' || row.oauth_check_status === 'invalid'
                  const hasValidOauthAt = row.has_oauth_tokens && !oauthExpired
                  const hasAt = row.has_access_token || hasValidOauthAt
                  const mbLabel = MAILBOX_LABEL[row.mailbox_kind] || '无邮'
                  const routeDrifted =
                    !!row.route_country &&
                    !!row.route_last_country &&
                    row.route_last_country !== row.route_country

                  return (
                    <TableRow
                      key={row.id}
                      tabIndex={0}
                      data-state={selected.has(row.id) ? 'selected' : undefined}
                      className='cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset'
                      onClick={() => void openDetail(row.id)}
                      onKeyDown={(e) => {
                        if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
                          e.preventDefault()
                          void openDetail(row.id)
                        }
                      }}
                    >
                      <TableCell onClick={(e) => e.stopPropagation()}>
                        <Checkbox
                          aria-label={`选择 ${row.email}`}
                          checked={selected.has(row.id)}
                          onCheckedChange={() => toggleOne(row.id)}
                        />
                      </TableCell>

                      <TableCell className='max-w-[260px]'>
                        <div
                          className='truncate font-medium'
                          title={row.prev_email ? `${row.email}（原邮箱：${row.prev_email}）` : row.email}
                        >
                          {row.email}
                        </div>
                        <div className='mt-0.5 flex items-center gap-1.5 text-[11px] text-muted-foreground'>
                          <span className='tabular-nums'>#{row.id}</span>
                          <span>·</span>
                          <span>{row.source === 'import' ? '导入' : '注册'}</span>
                          {row.group_name && (
                            <>
                              <span>·</span>
                              <span className='max-w-[110px] truncate'>{row.group_name}</span>
                            </>
                          )}
                          {row.email_rebind_status === 'rebound' && (
                            <span className='text-emerald-700 dark:text-emerald-400'>· 已换邮</span>
                          )}
                        </div>
                      </TableCell>

                      <TableCell>
                        <div className='flex flex-wrap items-center gap-1.5'>
                          <StatusBadge value={row.status} />
                          {row.totp_rebind_status && (
                            <StatusBadge value={row.totp_rebind_status} />
                          )}
                          {row.email_rebind_status && row.email_rebind_status !== 'rebound' && (
                            <StatusBadge value={row.email_rebind_status} />
                          )}
                        </div>
                        <div className='mt-1 flex items-center gap-2 text-[11px]'>
                          <CapDot label='密' on={row.has_password} />
                          <CapDot label='2FA' on={row.has_totp} />
                          <CapDot
                            label='AT'
                            on={hasAt}
                            title={
                              row.has_access_token && hasValidOauthAt
                                ? 'Web AT + OAuth AT'
                                : row.has_access_token
                                  ? 'Web AT'
                                  : hasValidOauthAt
                                    ? 'OAuth AT'
                                    : oauthExpired
                                      ? '原 OAuth 已失效'
                                      : '无 AT'
                            }
                          />
                          <span
                            className={
                              row.mailbox_kind && row.mailbox_kind !== 'none'
                                ? 'text-foreground/80'
                                : 'text-muted-foreground/60'
                            }
                          >
                            {mbLabel}
                          </span>
                        </div>
                      </TableCell>

                      <TableCell className='text-xs'>
                        {row.phone_status ? (
                          <div className='space-y-0.5'>
                            <div className='flex items-center gap-1.5'>
                              <StatusBadge value={row.phone_status} />
                              {row.phone_status === 'oauth_complete' &&
                                row.has_oauth_tokens &&
                                row.at_phone_verified === false && (
                                  <span
                                    title='当前 AT 不含 phone_number_verified（多见于重跑刷新）'
                                    className='text-[11px] text-amber-700 dark:text-amber-300'
                                  >
                                    无手机验
                                  </span>
                                )}
                            </div>
                            {(row.phone_number_masked || row.oauth_check_status) && (
                              <div className='flex items-center gap-1.5 text-[11px] text-muted-foreground'>
                                {row.phone_number_masked && (
                                  <span className='font-mono'>{row.phone_number_masked}</span>
                                )}
                                {row.oauth_check_status === 'valid' && (
                                  <span className='text-emerald-700 dark:text-emerald-400'>核验有效</span>
                                )}
                                {row.oauth_check_status === 'unknown' && <span>待重检</span>}
                              </div>
                            )}
                          </div>
                        ) : (
                          <span className='text-muted-foreground'>未绑定</span>
                        )}
                      </TableCell>

                      <TableCell className='text-xs'>
                        <div className='space-y-0.5'>
                          <div className='flex flex-wrap items-center gap-1'>
                            {row.promotion_state ? (
                              <Badge
                                variant={
                                  row.plus_trial_eligible || row.team_trial_eligible
                                    ? 'default'
                                    : 'secondary'
                                }
                                className='px-1.5 py-0 text-[11px]'
                                title={
                                  row.promotion_checked_at
                                    ? `检测于 ${formatUnixTime(row.promotion_checked_at)}`
                                    : undefined
                                }
                              >
                                {row.promotion_label || row.promotion_state}
                              </Badge>
                            ) : (
                              <span className='text-muted-foreground'>未检测</span>
                            )}
                            {row.plan_type && (
                              <span className='rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground'>
                                {row.plan_type}
                              </span>
                            )}
                            {Boolean(row.trial_to_plus_at && row.trial_to_plus_at > 0) && (
                              <Badge
                                variant='outline'
                                className='border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0 text-[11px] text-emerald-700 dark:text-emerald-300'
                                title={`转正于 ${formatUnixTime(row.trial_to_plus_at || 0)}`}
                              >
                                转正Plus
                              </Badge>
                            )}
                            {Boolean(row.shipped_at && row.shipped_at > 0) && (
                              <Badge
                                variant='outline'
                                className='border-sky-500/30 bg-sky-500/10 px-1.5 py-0 text-[11px] text-sky-700 dark:text-sky-300'
                                title={`出库于 ${formatUnixTime(row.shipped_at || 0)}`}
                              >
                                已出库
                              </Badge>
                            )}
                          </div>
                          <div className='flex items-center gap-1.5 text-[11px] text-muted-foreground'>
                            <HealthDot status={row.health_status} />
                            {row.payment_qualification_label && (
                              <span className='truncate'>· {row.payment_qualification_label}</span>
                            )}
                            {row.health_error && (
                              <span className='max-w-[110px] truncate text-rose-600 dark:text-rose-400' title={row.health_error}>
                                · {row.health_error}
                              </span>
                            )}
                          </div>
                        </div>
                      </TableCell>

                      <TableCell className='text-xs'>
                        {row.route_country || row.route_exit_ip || row.fp_country ? (
                          <div
                            className='space-y-0.5'
                            title={[
                              row.route_country ? `绑定国家：${row.route_country}` : '',
                              row.route_last_country ? `最近实测：${row.route_last_country}` : '',
                              row.route_exit_ip ? `出口 IP：${row.route_exit_ip}` : '',
                              row.route_org ? `ISP：${row.route_org}` : '',
                              row.fp_emulation ? `TLS：${row.fp_emulation}` : '',
                            ]
                              .filter(Boolean)
                              .join('\n')}
                          >
                            <div className='flex items-center gap-1.5'>
                              {(row.route_country || row.fp_country) && (
                                <Badge
                                  variant='outline'
                                  className={
                                    routeDrifted
                                      ? 'border-amber-500/40 bg-amber-500/10 px-1.5 py-0 font-mono text-[11px] text-amber-700 dark:text-amber-300'
                                      : 'px-1.5 py-0 font-mono text-[11px]'
                                  }
                                >
                                  {row.route_country || row.fp_country}
                                </Badge>
                              )}
                              {row.route_exit_ip && (
                                <span className='font-mono text-[11px] text-muted-foreground'>
                                  {row.route_exit_ip}
                                </span>
                              )}
                            </div>
                            {row.route_org && (
                              <div className='max-w-[140px] truncate text-[11px] text-muted-foreground'>
                                {row.route_org}
                              </div>
                            )}
                          </div>
                        ) : (
                          <span className='text-muted-foreground'>—</span>
                        )}
                      </TableCell>

                      <TableCell className='text-right tabular-nums text-xs text-muted-foreground'>
                        {formatUnixTime(row.updated_at)}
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
            <Button
              size='sm'
              variant='outline'
              className='h-8 text-xs'
              disabled={offset === 0}
              onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
            >
              上一页
            </Button>
            <Button
              size='sm'
              variant='outline'
              className='h-8 text-xs'
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => setOffset((o) => o + PAGE_SIZE)}
            >
              下一页
            </Button>
          </div>
        </div>
      </Main>

      <AccountImportDialog
        open={importOpen}
        onOpenChange={setImportOpen}
        onImported={() => void load()}
      />
      <AccountExportDialog
        open={exportOpen}
        onOpenChange={setExportOpen}
        selectedIds={selectedIds}
        expiredOauthCount={selectedExpiredOauthCount}
        allFilteredSelected={allFilteredSelected}
        filterSummary={filterSummary}
      />
      <ConfirmDialog
        open={oauthConfirm.open}
        onOpenChange={(open) => setOauthConfirm((prev) => ({ ...prev, open }))}
        title={allSelectedExpiredOauth ? '确认补跑 OAuth' : '确认发起真实 OAuth 任务'}
        desc={
          allSelectedExpiredOauth
            ? `即将对 ${oauthConfirm.ids.length.toLocaleString()} 条账号补跑 OAuth（复用已绑手机号，不新租短信）。确认继续吗？`
            : `即将以真实执行模式对 ${oauthConfirm.ids.length.toLocaleString()} 条账号发起 OAuth：未绑手机号的账号将消耗短信接码余额，已绑手机号的账号将复用原号${
                oauthConfirm.ids.length > 1 && selectedOauthCount > 0
                  ? `（多选时将跳过 ${selectedOauthCount.toLocaleString()} 个已完成 OAuth 的账号）`
                  : ''
              }。确认继续吗？`
        }
        confirmText={`确认发起 (${oauthConfirm.ids.length.toLocaleString()})`}
        handleConfirm={() => {
          const ids = oauthConfirm.ids
          setOauthConfirm({ open: false, ids: [] })
          void handleDispatchOAuth(ids)
        }}
      />
      <Rebind2faDialog
        open={rebindOpen}
        onOpenChange={setRebindOpen}
        selectedIds={rebindIds}
        onStarted={() => {
          clearSelection()
          void load()
        }}
      />
      <RebindEmailDialog
        open={rebindEmailOpen}
        onOpenChange={setRebindEmailOpen}
        selectedIds={rebindEmailIds}
        selectedOauthCount={
          rebindEmailIds.length === 1 && detail && detail.id === rebindEmailIds[0]
            ? detail.phone?.status === 'oauth_complete' ||
              (detail.phone?.has_oauth_tokens &&
                detail.phone?.status !== 'oauth_expired' &&
                detail.oauth_check_status !== 'invalid')
              ? 1
              : 0
            : selectedOauthCount
        }
        onStarted={() => {
          clearSelection()
          void load()
        }}
      />
      <ConfirmDialog
        open={deleteConfirm.open}
        onOpenChange={(open) => setDeleteConfirm((prev) => ({ ...prev, open }))}
        title={deleteConfirm.hard ? '彻底删除账号' : '移入回收站'}
        desc={
          deleteConfirm.hard
            ? `确定永久删除已选的 ${deleteConfirm.ids.length} 条账号及其手机绑定？此操作不可撤销。`
            : `确定将已选的 ${deleteConfirm.ids.length} 条账号移入回收站？有未决短信订单的账号会被自动阻止。`
        }
        confirmText={deleteConfirm.hard ? '彻底删除' : '移入回收站'}
        destructive
        handleConfirm={() => void confirmDelete()}
      />

      <Dialog open={lockCountryOpen} onOpenChange={setLockCountryOpen}>
        <DialogContent className='sm:max-w-sm'>
          <DialogHeader>
            <DialogTitle>批量锁定代理国家</DialogTitle>
            <DialogDescription className='text-xs'>
              为已选的 {selectedIds.length} 个账号固定代理出口国家，并同步更新设备指纹的国家、时区与语言。
            </DialogDescription>
          </DialogHeader>
          <div className='space-y-2 py-2'>
            <Label htmlFor='batch-lock-country' className='text-xs'>
              目标出口国家
            </Label>
            <Select value={batchLockCountry} onValueChange={setBatchLockCountry}>
              <SelectTrigger id='batch-lock-country' className='h-9 text-xs'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {PROXY_COUNTRY_OPTIONS.map((c) => (
                  <SelectItem key={c.code} value={c.code}>
                    {c.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className='text-[11px] leading-relaxed text-muted-foreground'>
              使用含 <code className='font-mono'>{'{country}'}</code> 占位符的动态代理时立即生效；后续测活、资格检测、OAuth 与换绑均固定走该国家出口。
            </p>
          </div>
          <DialogFooter>
            <Button
              variant='outline'
              size='sm'
              onClick={() => setLockCountryOpen(false)}
              disabled={lockingCountry}
            >
              取消
            </Button>
            <Button
              size='sm'
              disabled={lockingCountry || selectedIds.length === 0}
              onClick={() => void handleLockCountry(selectedIds, batchLockCountry)}
            >
              <Lock className='mr-1.5 size-3.5' />
              {lockingCountry ? '锁定中...' : `锁定为 ${batchLockCountry}`}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AccountDetailDrawer
        open={drawerOpen}
        onOpenChange={handleDrawerOpenChange}
        detail={detail}
        detailLoading={detailLoading}
        revealed={revealed}
        probing={probing}
        qualifying={qualifying}
        webLoggingIn={webLoggingIn}
        lockingCountry={lockingCountry}
        onReveal={handleReveal}
        onDispatchOAuth={async (ids) => {
          setOauthConfirm({ open: true, ids })
        }}
        onWebLogin={handleWebLogin}
        onQualification={(ids) => handleQualification(ids, 'selected')}
        onHealthCheck={(ids) => handleHealthCheck(ids, false)}
        onLockCountry={handleLockCountry}
        onShip={handleShip}
        onOpenRebind2fa={(id) => {
          setRebindIds([id])
          setRebindOpen(true)
        }}
        onOpenRebindEmail={(id) => {
          setRebindEmailIds([id])
          setRebindEmailOpen(true)
        }}
        onRestore={handleRestore}
        onRequestDelete={(id, hard) => setDeleteConfirm({ open: true, hard, ids: [id] })}
      />
    </>
  )
}

function CapDot({ label, on, title }: { label: string; on: boolean; title?: string }) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1 ${
        on ? 'text-foreground/85' : 'text-muted-foreground/45'
      }`}
    >
      <span
        className={`inline-block size-1.5 rounded-full ${
          on ? 'bg-emerald-500' : 'bg-muted-foreground/30'
        }`}
      />
      {label}
    </span>
  )
}

function HealthDot({ status }: { status?: string }) {
  if (status === 'alive') {
    return (
      <span className='inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400'>
        <span className='size-1.5 rounded-full bg-emerald-500' />
        存活
      </span>
    )
  }
  if (status === 'failed') {
    return (
      <span className='inline-flex items-center gap-1 text-rose-600 dark:text-rose-400'>
        <span className='size-1.5 rounded-full bg-rose-500' />
        已封停
      </span>
    )
  }
  return <span>未测活</span>
}
