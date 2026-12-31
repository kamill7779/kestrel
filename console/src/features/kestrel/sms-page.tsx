import { useCallback, useEffect, useState } from 'react'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { Plus, RefreshCw, ShieldAlert, Trash2, Unlock, Wallet } from 'lucide-react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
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
  SheetFooter,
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
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import { ConsoleHeader } from '@/components/kestrel/console-header'
import { DynamicProviderForm } from '@/components/kestrel/dynamic-provider-form'
import { StatusBadge } from '@/components/kestrel/status-badge'
import { useRuntime } from '@/context/runtime-provider'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import {
  formatUnixTime,
  kestrelApi,
  type OfferStatView,
  type PhoneOrderAction,
  type ProviderConfigView,
  type SmsVendorDescriptor,
} from '@/lib/kestrel-api'

export function SmsPage() {
  const { registry, offerRevision } = useRuntime()
  const navigate = useNavigate()
  const routeSearch = useSearch({ from: '/_authenticated/sms/' })
  const [activeTab, setActiveTab] = useState<string>(() =>
    routeSearch.tab === 'offers' || routeSearch.tab === 'orders' ? routeSearch.tab : 'providers'
  )
  const [configs, setConfigs] = useState<ProviderConfigView[]>([])
  const [offers, setOffers] = useState<OfferStatView[]>([])
  const [orders, setOrders] = useState<PhoneOrderAction[]>([])
  const [loadError, setLoadError] = useState<string | null>(null)
  const [orderStatus, setOrderStatus] = useState('all')
  const [orderSearch, setOrderSearch] = useState('')
  const debouncedOrderSearch = useDebouncedValue(orderSearch, 200)
  const [balances, setBalances] = useState<Record<string, string>>({})

  // 动态新增/编辑供应商配置抽屉
  const [editorOpen, setEditorOpen] = useState(false)
  const [savingConfig, setSavingConfig] = useState(false)
  const [editingId, setEditingId] = useState<string | undefined>(undefined)
  const [selectedVendorId, setSelectedVendorId] = useState('')
  const [cfgName, setCfgName] = useState('')
  const [cfgPriority, setCfgPriority] = useState('100')
  const [cfgEnabled, setCfgEnabled] = useState(true)
  const [cfgSecretInput, setCfgSecretInput] = useState('')
  const [cfgSettings, setCfgSettings] = useState<Record<string, unknown>>({})
  const [deleteTarget, setDeleteTarget] = useState<ProviderConfigView | null>(null)
  const [confirmResetAllOpen, setConfirmResetAllOpen] = useState(false)

  useEffect(() => {
    const next =
      routeSearch.tab === 'offers' || routeSearch.tab === 'orders'
        ? routeSearch.tab
        : 'providers'
    setActiveTab(next)
  }, [routeSearch.tab])

  const handleTabChange = (next: string) => {
    setActiveTab(next)
    void navigate({
      to: '/sms',
      search: next === 'providers' ? {} : { tab: next },
      replace: true,
    })
  }

  const loadConfigs = useCallback(async () => {
    try {
      setConfigs(await kestrelApi.providerConfigs('sms'))
      setLoadError(null)
    } catch (err) {
      const msg = `读取供应商配置失败：${(err as Error).message}`
      setLoadError(msg)
      toast.error(msg)
    }
  }, [])

  const loadOffers = useCallback(async () => {
    try {
      setOffers(await kestrelApi.smsOffers())
    } catch (err) {
      setLoadError((prev) => prev || `读取候选评分榜失败：${(err as Error).message}`)
    }
  }, [])

  const loadOrders = useCallback(async () => {
    try {
      const res = await kestrelApi.orders({
        status: orderStatus === 'all' ? undefined : orderStatus,
        search: debouncedOrderSearch.trim() || undefined,
        limit: 80,
      })
      setOrders(res.items)
    } catch (err) {
      setLoadError((prev) => prev || `读取订单对账记录失败：${(err as Error).message}`)
    }
  }, [orderStatus, debouncedOrderSearch])

  useEffect(() => {
    void loadConfigs()
    void loadOffers()
  }, [loadConfigs, loadOffers, offerRevision])

  useEffect(() => {
    void loadOrders()
  }, [loadOrders])

  const vendors: SmsVendorDescriptor[] = registry?.sms_vendors || []
  const currentVendor = vendors.find((v) => v.id === selectedVendorId) || vendors[0]

  const openNewConfig = (vendorId?: string) => {
    const v = vendors.find((x) => x.id === vendorId) || vendors[0]
    if (!v) return
    setEditingId(undefined)
    setSelectedVendorId(v.id)
    setCfgName(`${v.display_name} 默认池`)
    setCfgPriority('100')
    setCfgEnabled(true)
    setCfgSecretInput(`env:${v.env_key}`)
    const defaults: Record<string, unknown> = {}
    for (const f of v.config_fields) {
      defaults[f.key] = f.key === 'endpoint' ? v.default_endpoint : f.default_value
    }
    setCfgSettings(defaults)
    setEditorOpen(true)
  }

  const openEditConfig = (row: ProviderConfigView) => {
    setEditingId(row.id)
    setSelectedVendorId(row.vendor_id)
    setCfgName(row.name)
    setCfgPriority(String(row.priority))
    setCfgEnabled(row.enabled)
    setCfgSecretInput('')
    setCfgSettings({ ...row.settings })
    setEditorOpen(true)
  }

  const handleSaveConfig = async () => {
    if (!currentVendor || savingConfig) return
    if (!cfgName.trim()) {
      toast.error('请填写配置名称')
      return
    }
    setSavingConfig(true)
    try {
      await kestrelApi.upsertProviderConfig({
        id: editingId,
        kind: 'sms',
        vendor_id: currentVendor.id,
        name: cfgName.trim(),
        enabled: cfgEnabled,
        priority: Number(cfgPriority) || 100,
        settings: cfgSettings,
        secret_input: cfgSecretInput.trim() || undefined,
      })
      toast.success('供应商配置已保存（新任务立即生效）')
      setEditorOpen(false)
      void loadConfigs()
    } catch (err) {
      toast.error(`保存失败：${(err as Error).message}`)
    } finally {
      setSavingConfig(false)
    }
  }

  const handleDeleteConfig = async (id: string) => {
    try {
      await kestrelApi.deleteProviderConfig(id)
      toast.success('已删除供应商配置')
      void loadConfigs()
    } catch (err) {
      toast.error(`删除失败：${(err as Error).message}`)
    }
  }

  const handleCheckBalance = async (id: string) => {
    setBalances((b) => ({ ...b, [id]: '查询中...' }))
    try {
      const res = await kestrelApi.checkProviderBalance(id)
      const bal = res.balance ?? 0
      setBalances((b) => ({ ...b, [id]: `$${bal.toFixed(4)}` }))
      toast.success(`余额查询成功：$${bal.toFixed(4)}`)
    } catch (err) {
      setBalances((b) => ({ ...b, [id]: '失败' }))
      toast.error(`查余额失败：${(err as Error).message}`)
    }
  }

  const handleResetCooldown = async (provider?: string, country?: string) => {
    try {
      const res = await kestrelApi.resetSmsCooldown(provider, country)
      toast.success(`已解除 ${res.cleared} 条冷却记录`)
      void loadOffers()
    } catch (err) {
      toast.error(`解冷失败：${(err as Error).message}`)
    }
  }

  const handleReconcile = async () => {
    try {
      const res = await kestrelApi.reconcileOrders()
      toast.success(`对账完成：接管 ${res.discovered}，确认 ${res.confirmed}，未决 ${res.unresolved}`)
      void loadOrders()
    } catch (err) {
      toast.error(`对账失败：${(err as Error).message}`)
    }
  }

  return (
    <>
      <ConsoleHeader />
      <Main className='space-y-6'>
        <div className='flex flex-wrap items-end justify-between gap-4'>
          <div>
            <h1 className='text-2xl font-semibold tracking-tight'>接码与订单</h1>
            <p className='text-sm text-muted-foreground'>
              后端注册表驱动的多供应商配置、在线到码率评分榜与订单对账中心
            </p>
          </div>
          <Button size='sm' onClick={() => openNewConfig()}>
            <Plus className='mr-1.5 size-4' />
            新增供应商配置
          </Button>
        </div>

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
                setLoadError(null)
                void loadConfigs()
                void loadOffers()
                void loadOrders()
              }}
            >
              重试
            </Button>
          </div>
        )}

        <Tabs value={activeTab} onValueChange={handleTabChange} className='space-y-4'>
          <div className='max-w-full overflow-x-auto pb-1'>
            <TabsList>
              <TabsTrigger value='providers'>供应商与路由 ({configs.length})</TabsTrigger>
              <TabsTrigger value='offers'>候选评分榜 ({offers.length})</TabsTrigger>
              <TabsTrigger value='orders'>订单对账 ({orders.length})</TabsTrigger>
            </TabsList>
          </div>

          <TabsContent value='providers' className='space-y-6'>
            <div className='rounded-md border'>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>名称</TableHead>
                    <TableHead>供应商</TableHead>
                    <TableHead>优先级</TableHead>
                    <TableHead>Poller 限速 / 并发</TableHead>
                    <TableHead>秘钥状态</TableHead>
                    <TableHead>余额</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead className='text-right'>操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {configs.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={8} className='py-10 text-center text-muted-foreground'>
                        尚未在数据库添加供应商配置（默认回退 .env 配置）。点击右上角「新增供应商配置」可为任意已注册供应商配置独立价格档与 Poller QPS。
                      </TableCell>
                    </TableRow>
                  ) : (
                    configs.map((row) => {
                      const spacing = String(row.settings.poller_min_spacing_ms ?? 200)
                      const inflight = String(row.settings.poller_max_in_flight ?? 16)
                      const desc = vendors.find((v) => v.id === row.vendor_id)
                      return (
                        <TableRow key={row.id}>
                          <TableCell className='font-medium'>{row.name}</TableCell>
                          <TableCell className='text-xs'>{desc?.display_name || row.vendor_id}</TableCell>
                          <TableCell className='tabular-nums text-xs'>{row.priority}</TableCell>
                          <TableCell className='tabular-nums text-xs font-mono'>
                            {spacing}ms / {inflight}
                          </TableCell>
                          <TableCell className='text-xs'>
                            <Badge variant='outline' className='font-mono text-[11px]'>
                              {row.secret_configured ? row.secret_hint : '未配置'}
                            </Badge>
                          </TableCell>
                          <TableCell className='tabular-nums text-xs'>
                            {balances[row.id] || '—'}
                          </TableCell>
                          <TableCell>
                            <StatusBadge value={row.enabled ? 'enabled' : 'disabled'} />
                          </TableCell>
                          <TableCell className='text-right'>
                            <div className='inline-flex items-center gap-1'>
                              {desc?.capabilities.balance && (
                                <Button
                                  size='sm'
                                  variant='outline'
                                  className='h-7 px-2 text-xs'
                                  onClick={() => void handleCheckBalance(row.id)}
                                >
                                  <Wallet className='mr-1 size-3' />
                                  查余额
                                </Button>
                              )}
                              <Button
                                size='sm'
                                variant='outline'
                                className='h-7 px-2 text-xs'
                                onClick={() => openEditConfig(row)}
                              >
                                编辑
                              </Button>
                              <Button
                                size='icon'
                                variant='ghost'
                                aria-label={`删除 ${row.name}`}
                                title={`删除 ${row.name}`}
                                className='size-7 text-muted-foreground hover:text-rose-600'
                                onClick={() => setDeleteTarget(row)}
                              >
                                <Trash2 className='size-3.5' />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      )
                    })
                  )}
                </TableBody>
              </Table>
            </div>

            <div className='space-y-3'>
              <h2 className='text-sm font-medium text-muted-foreground'>
                后端已注册的 SMS 供应商能力（来自 /api/providers/registry）
              </h2>
              <div className='grid gap-3 sm:grid-cols-2 lg:grid-cols-3'>
                {vendors.map((v) => (
                  <Card key={v.id}>
                    <CardHeader className='pb-2'>
                      <CardTitle className='text-sm'>{v.display_name}</CardTitle>
                      <CardDescription className='font-mono text-xs'>
                        {v.id} · {v.protocol}
                      </CardDescription>
                    </CardHeader>
                    <CardContent className='space-y-3'>
                      <div className='flex flex-wrap gap-1.5'>
                        {v.capabilities.auto_prices && (
                          <Badge variant='outline' className='text-[11px]'>自动报价</Badge>
                        )}
                        {v.capabilities.balance && (
                          <Badge variant='outline' className='text-[11px]'>余额查询</Badge>
                        )}
                        {v.capabilities.operator_filter && (
                          <Badge variant='outline' className='text-[11px]'>运营商过滤</Badge>
                        )}
                        <Badge variant='outline' className='text-[11px] tabular-nums'>
                          取消下限 {v.capabilities.min_cancel_wait_secs}s
                        </Badge>
                      </div>
                      <Button
                        size='sm'
                        variant='outline'
                        className='w-full'
                        onClick={() => openNewConfig(v.id)}
                      >
                        添加 {v.id} 配置
                      </Button>
                    </CardContent>
                  </Card>
                ))}
              </div>
            </div>
          </TabsContent>

          <TabsContent value='offers' className='space-y-3'>
            <div className='flex items-center justify-between gap-2'>
              <p className='text-xs text-muted-foreground'>
                连续 5 次超时自动冷却 10 分钟；样本 ≥ 5 次后自动启用动态早取消止损。
              </p>
              <div className='flex items-center gap-2'>
                <Button variant='outline' size='sm' onClick={() => void loadOffers()}>
                  <RefreshCw className='mr-1.5 size-3.5' />
                  刷新
                </Button>
                <Button
                  variant='outline'
                  size='sm'
                  onClick={() => setConfirmResetAllOpen(true)}
                >
                  <Unlock className='mr-1.5 size-3.5' />
                  全部解冷
                </Button>
              </div>
            </div>

            <div className='rounded-md border'>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>供应商 / 国家</TableHead>
                    <TableHead className='text-right'>平滑到码率</TableHead>
                    <TableHead className='text-right'>到码 / 超时 / 拒号</TableHead>
                    <TableHead className='text-right'>EWMA 耗时</TableHead>
                    <TableHead className='text-right'>早止损窗口</TableHead>
                    <TableHead className='text-right'>累计花费</TableHead>
                    <TableHead>冷却</TableHead>
                    <TableHead className='text-right'>操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {offers.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={8} className='py-10 text-center text-muted-foreground'>
                        暂无评分数据
                      </TableCell>
                    </TableRow>
                  ) : (
                    offers.map((o) => (
                      <TableRow key={`${o.provider}-${o.country}`}>
                        <TableCell className='font-medium'>
                          {o.provider} / <span className='font-mono'>{o.country}</span>
                        </TableCell>
                        <TableCell className='text-right tabular-nums'>
                          {(o.smoothed_arrival_rate * 100).toFixed(1)}%
                        </TableCell>
                        <TableCell className='text-right tabular-nums text-xs'>
                          {o.codes_received} / {o.timeouts} / {o.number_rejected}
                        </TableCell>
                        <TableCell className='text-right tabular-nums text-xs'>
                          {o.ewma_wait_secs ? `${o.ewma_wait_secs.toFixed(1)}s` : '—'}
                        </TableCell>
                        <TableCell className='text-right tabular-nums text-xs'>
                          {o.effective_timeout_secs}s
                        </TableCell>
                        <TableCell className='text-right tabular-nums text-xs'>
                          ${(o.total_spend_micros / 1_000_000).toFixed(4)}
                        </TableCell>
                        <TableCell>
                          {o.cooldown_remaining_secs > 0 ? (
                            <Badge
                              variant='outline'
                              className='border-amber-500/30 bg-amber-500/10 tabular-nums text-amber-700 dark:text-amber-300'
                            >
                              {o.cooldown_remaining_secs}s
                            </Badge>
                          ) : (
                            <span className='text-xs text-muted-foreground'>正常</span>
                          )}
                        </TableCell>
                        <TableCell className='text-right'>
                          <Button
                            size='sm'
                            variant='ghost'
                            className='h-7 px-2 text-xs'
                            disabled={o.cooldown_remaining_secs === 0 && o.consecutive_timeouts === 0}
                            onClick={() => void handleResetCooldown(o.provider, o.country)}
                          >
                            解冷
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>

          <TabsContent value='orders' className='space-y-3'>
            <div className='flex flex-wrap items-center justify-between gap-2'>
              <div className='flex items-center gap-2'>
                <Select value={orderStatus} onValueChange={setOrderStatus}>
                  <SelectTrigger className='h-8 w-36 text-xs'>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='all'>全部状态</SelectItem>
                    <SelectItem value='pending'>待处理</SelectItem>
                    <SelectItem value='done'>已确认</SelectItem>
                    <SelectItem value='needs_review'>需人工核实</SelectItem>
                  </SelectContent>
                </Select>
                <Input
                  placeholder='搜索 activation_id / 邮箱 / 原因 / 错误...'
                  value={orderSearch}
                  onChange={(e) => setOrderSearch(e.target.value)}
                  className='h-8 w-64 text-xs'
                />
              </div>
              <Button variant='outline' size='sm' onClick={() => void handleReconcile()}>
                <ShieldAlert className='mr-1.5 size-3.5' />
                立即对账
              </Button>
            </div>

            <div className='rounded-md border'>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>激活 ID</TableHead>
                    <TableHead>账号</TableHead>
                    <TableHead>供应商</TableHead>
                    <TableHead>动作</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead>结单原因</TableHead>
                    <TableHead className='text-right'>重试</TableHead>
                    <TableHead>最近回执 / 错误</TableHead>
                    <TableHead className='text-right'>更新时间</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {orders.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={9} className='py-10 text-center text-muted-foreground'>
                        暂无订单对账记录
                      </TableCell>
                    </TableRow>
                  ) : (
                    orders.map((o) => {
                      const reason = (o.reason || '').trim()
                      const isFailedComplete =
                        o.desired_action === 'complete' &&
                        reason !== '' &&
                        !reason.startsWith('validated')
                      return (
                        <TableRow key={o.activation_id}>
                          <TableCell className='font-mono text-xs'>{o.activation_id}</TableCell>
                          <TableCell className='max-w-44 truncate text-xs'>{o.email}</TableCell>
                          <TableCell className='text-xs'>{o.provider}</TableCell>
                          <TableCell className='font-mono text-xs'>{o.desired_action}</TableCell>
                          <TableCell>
                            <StatusBadge value={o.status} />
                          </TableCell>
                          <TableCell
                            className={`max-w-48 truncate font-mono text-xs ${
                              isFailedComplete
                                ? 'text-amber-700 dark:text-amber-300'
                                : 'text-muted-foreground'
                            }`}
                            title={reason || undefined}
                          >
                            {reason || '—'}
                          </TableCell>
                          <TableCell className='text-right tabular-nums text-xs'>
                            {o.attempts}
                          </TableCell>
                          <TableCell
                            className='max-w-52 truncate text-xs text-muted-foreground'
                            title={o.last_error || undefined}
                          >
                            {o.last_error || '—'}
                          </TableCell>
                          <TableCell className='text-right tabular-nums text-xs text-muted-foreground'>
                            {formatUnixTime(o.updated_at)}
                          </TableCell>
                        </TableRow>
                      )
                    })
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>
        </Tabs>
      </Main>

      <Sheet open={editorOpen} onOpenChange={setEditorOpen}>
        <SheetContent className='flex flex-col p-0 sm:max-w-lg'>
          <SheetHeader className='border-b px-5 py-4'>
            <SheetTitle>{editingId ? '编辑供应商配置' : '新增供应商配置'}</SheetTitle>
            <SheetDescription>
              表单字段由 /api/providers/registry 动态生成；秘钥支持 env:变量名 引用或 AES-256-GCM 加密写入
            </SheetDescription>
          </SheetHeader>
          <div className='flex-1 space-y-4 overflow-y-auto px-5 py-4'>
            <div className='space-y-1.5'>
              <Label htmlFor='sms-vendor-select'>供应商类型</Label>
              <Select
                value={currentVendor?.id || ''}
                disabled={Boolean(editingId)}
                onValueChange={(vid) => {
                  setSelectedVendorId(vid)
                  const v = vendors.find((x) => x.id === vid)
                  if (v) {
                    setCfgSecretInput(`env:${v.env_key}`)
                    setCfgSettings((prev) => ({ ...prev, endpoint: v.default_endpoint }))
                  }
                }}
              >
                <SelectTrigger id='sms-vendor-select' className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {vendors.map((v) => (
                    <SelectItem key={v.id} value={v.id}>
                      {v.display_name} ({v.id})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className='space-y-1.5'>
              <Label htmlFor='sms-cfg-name'>配置名称 *</Label>
              <Input
                id='sms-cfg-name'
                value={cfgName}
                onChange={(e) => setCfgName(e.target.value)}
                placeholder='例如：SMSBower 低价池 ≤$0.06'
              />
            </div>
            <div className='grid grid-cols-2 gap-3'>
              <div className='space-y-1.5'>
                <Label htmlFor='sms-cfg-priority'>优先级（小者优先）</Label>
                <Input
                  id='sms-cfg-priority'
                  type='number'
                  value={cfgPriority}
                  onChange={(e) => setCfgPriority(e.target.value)}
                />
              </div>
              <div className='flex items-end justify-between rounded-md border px-3 py-2'>
                <Label htmlFor='prov-enabled' className='text-xs'>启用</Label>
                <Switch
                  id='prov-enabled'
                  checked={cfgEnabled}
                  onCheckedChange={setCfgEnabled}
                />
              </div>
            </div>
            <div className='space-y-1.5'>
              <Label htmlFor='sms-cfg-secret'>API Key 引用或密文</Label>
              <Input
                id='sms-cfg-secret'
                value={cfgSecretInput}
                onChange={(e) => setCfgSecretInput(e.target.value)}
                placeholder={
                  editingId
                    ? '留空保留原有秘钥；可填 env:VAR_NAME 或新 Key'
                    : `env:${currentVendor?.env_key || 'API_KEY'}`
                }
              />
              <p className='text-xs text-muted-foreground'>
                推荐填写 env:变量名；若直接填明文，服务端要求已配置 KESTREL_MASTER_KEY（兼容 SENTINEL_MASTER_KEY）才会 AES-256-GCM 加密落库。
              </p>
            </div>

            {currentVendor && (
              <div className='border-t pt-4'>
                <p className='mb-3 text-xs font-medium text-muted-foreground'>
                  协议参数（动态字段）
                </p>
                <DynamicProviderForm
                  fields={currentVendor.config_fields}
                  values={cfgSettings}
                  onChange={(k, v) =>
                    setCfgSettings((prev) => ({ ...prev, [k]: v }))
                  }
                />
              </div>
            )}
          </div>
          <SheetFooter className='border-t px-5 py-3'>
            <Button
              variant='outline'
              size='sm'
              disabled={savingConfig}
              onClick={() => setEditorOpen(false)}
            >
              取消
            </Button>
            <Button size='sm' disabled={savingConfig} onClick={() => void handleSaveConfig()}>
              {savingConfig ? '保存中...' : '保存配置'}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => !o && setDeleteTarget(null)}
        title='确认删除 SMS 供应商配置'
        desc={`确定删除供应商配置「${deleteTarget?.name ?? ''}」吗？删除后新任务将不再调度该通道。`}
        confirmText='确认删除'
        destructive
        handleConfirm={() => {
          if (deleteTarget) {
            const id = deleteTarget.id
            setDeleteTarget(null)
            void handleDeleteConfig(id)
          }
        }}
      />

      <ConfirmDialog
        open={confirmResetAllOpen}
        onOpenChange={setConfirmResetAllOpen}
        title='确认解除全部冷却记录'
        desc='将清除所有因连续超时进入冷却的供应商/国家记录，新任务会立即重新调度这些候选。确认继续吗？'
        confirmText='全部解冷'
        handleConfirm={() => {
          setConfirmResetAllOpen(false)
          void handleResetCooldown()
        }}
      />
    </>
  )
}
