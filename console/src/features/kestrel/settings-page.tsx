import { useCallback, useEffect, useMemo, useState } from 'react'
import { ExternalLink, Globe, RefreshCw, Save, Trash2 } from 'lucide-react'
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
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import { ConsoleHeader } from '@/components/kestrel/console-header'
import {
  poolItemsToDraft,
  ProxyPoolEditor,
  type ProxyPoolDraftItem,
} from '@/components/kestrel/proxy-pool-editor'
import { versionStatusBadge } from '@/components/kestrel/version-dialog'
import { useRuntime } from '@/context/runtime-provider'
import {
  COUNTRY_POOL_PRESETS,
  formatUnixTime,
  getConsoleToken,
  getCountryName,
  kestrelApi,
  parseCountryList,
  PROXY_COUNTRY_OPTIONS,
  setConsoleToken,
  type ConfigResponse,
  type ProxyStatusItem,
} from '@/lib/kestrel-api'

function ProxyStatusBadge({ item }: { item?: ProxyStatusItem }) {
  if (!item || !item.configured) {
    return (
      <Badge variant='outline' className='text-muted-foreground'>
        未配置（直连）
      </Badge>
    )
  }
  return (
    <div className='flex flex-wrap items-center gap-1.5'>
      <Badge
        variant='outline'
        className='border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
      >
        {item.source === 'settings' ? 'Web 覆盖' : '环境变量 .env'}
      </Badge>
      {item.has_sid && <Badge variant='secondary'>含 {'{sid}'}</Badge>}
      {item.has_country && <Badge variant='secondary'>含 {'{country}'}</Badge>}
      {item.encrypted && <Badge variant='outline'>已加密</Badge>}
      {item.hint && <code className='font-mono text-xs text-muted-foreground'>{item.hint}</code>}
    </div>
  )
}

export function SettingsPage() {
  const { reconnect, versionInfo, checkingVersion, checkVersion } = useRuntime()
  const [defaults, setDefaults] = useState<ConfigResponse['defaults'] | null>(null)
  const [proxyStatus, setProxyStatus] = useState<ConfigResponse['proxy_status'] | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [baselineSnapshot, setBaselineSnapshot] = useState<string | null>(null)
  const [clearProxyTarget, setClearProxyTarget] = useState<{ key: string; label: string } | null>(null)
  const [registerWorkers, setRegisterWorkers] = useState('2')
  const [phoneWorkers, setPhoneWorkers] = useState('2')
  const [qualConcurrency, setQualConcurrency] = useState('20')
  const [recoverConcurrency, setRecoverConcurrency] = useState('50')
  const [pollerSpacingMs, setPollerSpacingMs] = useState('200')
  const [pollerInFlight, setPollerInFlight] = useState('16')
  const [exportDebounce, setExportDebounce] = useState('15')
  const [defaultDryRun, setDefaultDryRun] = useState(true)
  const [enable2fa, setEnable2fa] = useState(true)
  const [autoRebindOnEmailOtp, setAutoRebindOnEmailOtp] = useState(true)
  const [autoRebindPoolGroup, setAutoRebindPoolGroup] = useState('')
  const [startIntervalMs, setStartIntervalMs] = useState('500')
  const [startJitterMs, setStartJitterMs] = useState('1500')
  const [fissionCooldownMin, setFissionCooldownMin] = useState('4')
  const [fissionCooldownMax, setFissionCooldownMax] = useState('10')
  const [emailFile, setEmailFile] = useState('')

  const [proxyUrl, setProxyUrl] = useState('')
  const [proxyPoolDraft, setProxyPoolDraft] = useState<ProxyPoolDraftItem[]>([])
  const [proxyPoolDirty, setProxyPoolDirty] = useState(false)
  const [proxySidTpl, setProxySidTpl] = useState('')
  const [smsProxyUrl, setSmsProxyUrl] = useState('')
  const [mailboxProxyUrl, setMailboxProxyUrl] = useState('')
  const [proxyRandomCountry, setProxyRandomCountry] = useState(false)
  const [proxyCountries, setProxyCountries] = useState<string[]>([])
  const [customCountryInput, setCustomCountryInput] = useState('')
  const [testingProxy, setTestingProxy] = useState(false)

  const [consoleToken, setLocalToken] = useState(() => getConsoleToken())
  const [saving, setSaving] = useState(false)

  const load = useCallback(async () => {
    try {
      const res = await kestrelApi.config()
      setDefaults(res.defaults)
      setProxyStatus(res.proxy_status ?? null)
      const s = res.settings
      setRegisterWorkers(String(s.register_workers ?? res.defaults.register_workers))
      setPhoneWorkers(String(s.phone_workers ?? res.defaults.phone_workers))
      setQualConcurrency(String(s.qualification_concurrency ?? res.defaults.qualification_concurrency ?? 20))
      setRecoverConcurrency(String(s.recover_concurrency ?? res.defaults.recover_concurrency ?? 50))
      setPollerSpacingMs(String(s.poller_min_spacing_ms ?? res.defaults.poller_min_spacing_ms))
      setPollerInFlight(String(s.poller_max_in_flight ?? res.defaults.poller_max_in_flight))
      setExportDebounce(String(s.export_debounce_secs ?? res.defaults.export_debounce_secs))
      setDefaultDryRun(Boolean(s.default_dry_run ?? res.defaults.default_dry_run))
      setEnable2fa(Boolean(s.enable_2fa ?? res.defaults.enable_2fa))
      setAutoRebindOnEmailOtp(
        Boolean(s.auto_rebind_on_email_otp ?? res.defaults.auto_rebind_on_email_otp ?? true)
      )
      setAutoRebindPoolGroup(
        String(s.auto_rebind_pool_group ?? res.defaults.auto_rebind_pool_group ?? '')
      )
      setStartIntervalMs(String(s.start_interval_ms ?? res.defaults.start_interval_ms ?? 500))
      setStartJitterMs(String(s.start_jitter_ms ?? res.defaults.start_jitter_ms ?? 1500))
      setFissionCooldownMin(
        String(s.gmail_fission_cooldown_min_secs ?? res.defaults.gmail_fission_cooldown_min_secs ?? 4)
      )
      setFissionCooldownMax(
        String(s.gmail_fission_cooldown_max_secs ?? res.defaults.gmail_fission_cooldown_max_secs ?? 10)
      )
      setEmailFile(String(s.email_file ?? res.defaults.email_file ?? ''))
      const defaultPool = parseCountryList(
        res.defaults.default_proxy_countries,
        PROXY_COUNTRY_OPTIONS.map((c) => c.code)
      )
      const parsedPool = parseCountryList(
        s.proxy_countries ?? res.defaults.proxy_countries,
        defaultPool
      )
      setProxyCountries(parsedPool)
      const nextPoolDraft =
        res.proxy_status?.pool?.source === 'settings'
          ? poolItemsToDraft(res.proxy_status.pool.items)
          : []
      setProxyPoolDraft(nextPoolDraft)
      setProxyPoolDirty(false)
      const mainHasCountry = Boolean(
        res.proxy_status?.main?.has_country || res.proxy_status?.pool?.has_country
      )
      setProxyRandomCountry(
        s.proxy_random_country !== undefined
          ? Boolean(s.proxy_random_country)
          : Boolean(res.defaults.proxy_random_country || mainHasCountry)
      )
      setLoadError(null)
      const nextReg = String(s.register_workers ?? res.defaults.register_workers)
      const nextPhone = String(s.phone_workers ?? res.defaults.phone_workers)
      const nextQual = String(s.qualification_concurrency ?? res.defaults.qualification_concurrency ?? 20)
      const nextRec = String(s.recover_concurrency ?? res.defaults.recover_concurrency ?? 50)
      const nextSpacing = String(s.poller_min_spacing_ms ?? res.defaults.poller_min_spacing_ms)
      const nextInflight = String(s.poller_max_in_flight ?? res.defaults.poller_max_in_flight)
      const nextDebounce = String(s.export_debounce_secs ?? res.defaults.export_debounce_secs)
      const nextDryRun = Boolean(s.default_dry_run ?? res.defaults.default_dry_run)
      const next2fa = Boolean(s.enable_2fa ?? res.defaults.enable_2fa)
      const nextAutoRebind = Boolean(
        s.auto_rebind_on_email_otp ?? res.defaults.auto_rebind_on_email_otp ?? true
      )
      const nextAutoGroup = String(s.auto_rebind_pool_group ?? res.defaults.auto_rebind_pool_group ?? '')
      const nextInterval = String(s.start_interval_ms ?? res.defaults.start_interval_ms ?? 500)
      const nextJitter = String(s.start_jitter_ms ?? res.defaults.start_jitter_ms ?? 1500)
      const nextCoolMin = String(
        s.gmail_fission_cooldown_min_secs ?? res.defaults.gmail_fission_cooldown_min_secs ?? 4
      )
      const nextCoolMax = String(
        s.gmail_fission_cooldown_max_secs ?? res.defaults.gmail_fission_cooldown_max_secs ?? 10
      )
      const nextEmailFile = String(s.email_file ?? res.defaults.email_file ?? '')
      const nextCountries = parsedPool.length > 0 ? parsedPool : defaultPool
      const nextRandCountry =
        s.proxy_random_country !== undefined
          ? Boolean(s.proxy_random_country)
          : Boolean(res.defaults.proxy_random_country || mainHasCountry)
      setBaselineSnapshot(
        JSON.stringify({
          nextReg,
          nextPhone,
          nextQual,
          nextRec,
          nextSpacing,
          nextInflight,
          nextDebounce,
          nextDryRun,
          next2fa,
          nextAutoRebind,
          nextAutoGroup,
          nextInterval,
          nextJitter,
          nextCoolMin,
          nextCoolMax,
          nextEmailFile,
          nextCountries,
          nextRandCountry,
        })
      )
    } catch (err) {
      const msg = `读取系统配置失败：${(err as Error).message}`
      setLoadError(msg)
      toast.error(msg)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const currentSnapshot = useMemo(
    () =>
      JSON.stringify({
        nextReg: registerWorkers,
        nextPhone: phoneWorkers,
        nextQual: qualConcurrency,
        nextRec: recoverConcurrency,
        nextSpacing: pollerSpacingMs,
        nextInflight: pollerInFlight,
        nextDebounce: exportDebounce,
        nextDryRun: defaultDryRun,
        next2fa: enable2fa,
        nextAutoRebind: autoRebindOnEmailOtp,
        nextAutoGroup: autoRebindPoolGroup,
        nextInterval: startIntervalMs,
        nextJitter: startJitterMs,
        nextCoolMin: fissionCooldownMin,
        nextCoolMax: fissionCooldownMax,
        nextEmailFile: emailFile,
        nextCountries: proxyCountries,
        nextRandCountry: proxyRandomCountry,
      }),
    [
      registerWorkers,
      phoneWorkers,
      qualConcurrency,
      recoverConcurrency,
      pollerSpacingMs,
      pollerInFlight,
      exportDebounce,
      defaultDryRun,
      enable2fa,
      autoRebindOnEmailOtp,
      autoRebindPoolGroup,
      startIntervalMs,
      startJitterMs,
      fissionCooldownMin,
      fissionCooldownMax,
      emailFile,
      proxyCountries,
      proxyRandomCountry,
    ]
  )

  const isDirty =
    (baselineSnapshot !== null && currentSnapshot !== baselineSnapshot) ||
    proxyPoolDirty ||
    Boolean(proxyUrl.trim() || proxySidTpl.trim() || smsProxyUrl.trim() || mailboxProxyUrl.trim())

  useEffect(() => {
    if (!isDirty) return
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault()
      e.returnValue = ''
    }
    window.addEventListener('beforeunload', onBeforeUnload)
    return () => window.removeEventListener('beforeunload', onBeforeUnload)
  }, [isDirty])

  const handleSave = async () => {
    const parseIntChecked = (raw: string, label: string, min: number, max: number) => {
      const n = Number(raw.trim())
      if (raw.trim() === '' || !Number.isFinite(n) || !Number.isInteger(n) || n < min || n > max) {
        throw new Error(`「${label}」必须是 ${min}–${max} 的整数`)
      }
      return n
    }
    let payload: Record<string, unknown>
    try {
      const coolMin = parseIntChecked(fissionCooldownMin, '裂变子号冷却下限', 0, 300)
      const coolMax = parseIntChecked(fissionCooldownMax, '裂变子号冷却上限', 0, 300)
      if (coolMin > coolMax) {
        throw new Error('裂变子号冷却下限不能大于上限')
      }
      if (proxyRandomCountry && proxyCountries.length === 0) {
        throw new Error('开启多国随机出口时请至少保留 1 个国家')
      }
      payload = {
        register_workers: parseIntChecked(registerWorkers, '注册并发', 1, 1000),
        phone_workers: parseIntChecked(phoneWorkers, '接码 / OAuth 并发', 1, 500),
        qualification_concurrency: parseIntChecked(qualConcurrency, '资格检测并发', 1, 1000),
        recover_concurrency: parseIntChecked(recoverConcurrency, '中间态恢复并发', 1, 500),
        poller_min_spacing_ms: parseIntChecked(pollerSpacingMs, 'Poller 请求间距', 0, 60000),
        poller_max_in_flight: parseIntChecked(pollerInFlight, 'Poller 并发查码上限', 1, 500),
        export_debounce_secs: parseIntChecked(exportDebounce, '导出防抖间隔', 1, 3600),
        default_dry_run: defaultDryRun,
        enable_2fa: enable2fa,
        auto_rebind_on_email_otp: autoRebindOnEmailOtp,
        auto_rebind_pool_group: autoRebindPoolGroup.trim(),
        start_interval_ms: parseIntChecked(startIntervalMs, '启动错峰基础间距', 0, 60000),
        start_jitter_ms: parseIntChecked(startJitterMs, '启动错峰随机抖动上限', 0, 60000),
        gmail_fission_cooldown_min_secs: coolMin,
        gmail_fission_cooldown_max_secs: coolMax,
        email_file: emailFile.trim(),
        proxy_random_country: proxyRandomCountry,
        proxy_countries: proxyCountries,
      }
      if (proxyPoolDirty) {
        const normalizedPool = proxyPoolDraft.map((item, idx) => {
          const w = parseIntChecked(item.weight, `代理池第 ${idx + 1} 条权重`, 1, 1000)
          const rawUrl = item.url.trim()
          if (!item.persisted && !rawUrl) {
            throw new Error(`代理池第 ${idx + 1} 条（${item.label || '未命名'}）缺少代理地址`)
          }
          return {
            id: item.id,
            label: item.label.trim(),
            url: rawUrl,
            weight: w,
            enabled: item.enabled,
          }
        })
        payload.proxy_pool = normalizedPool
      }
    } catch (err) {
      toast.error((err as Error).message)
      return
    }
    setSaving(true)
    try {
      if (proxyUrl.trim()) payload.proxy_url = proxyUrl.trim()
      if (proxySidTpl.trim()) payload.proxy_sid_template = proxySidTpl.trim()
      if (smsProxyUrl.trim()) payload.sms_proxy_url = smsProxyUrl.trim()
      if (mailboxProxyUrl.trim()) payload.mailbox_proxy_url = mailboxProxyUrl.trim()

      await kestrelApi.updateConfig(payload)
      setProxyUrl('')
      setProxyPoolDirty(false)
      setProxySidTpl('')
      setSmsProxyUrl('')
      setMailboxProxyUrl('')
      toast.success('配置已保存，新任务立即生效')
      void load()
    } catch (err) {
      toast.error(`保存失败：${(err as Error).message}`)
    } finally {
      setSaving(false)
    }
  }

  const handleClearProxy = async (key: string, label: string) => {
    try {
      await kestrelApi.updateConfig({}, [key])
      toast.success(`已清除「${label}」Web 覆盖，回退至 .env`)
      void load()
    } catch (err) {
      toast.error(`清除失败：${(err as Error).message}`)
    }
  }

  const handleTestProxy = async () => {
    setTestingProxy(true)
    try {
      const res = await kestrelApi.testProxy(proxyUrl.trim() || undefined)
      const reqNote = res.requested_country ? ` · 抽选 ${res.requested_country}` : ''
      const poolNote =
        res.pool_item_id || res.pool_item_label
          ? `[${res.pool_item_label || res.pool_item_id}${res.pool_item_weight ? ` · 权重 ${res.pool_item_weight}` : ''}] `
          : ''
      toast.success(
        `${poolNote}代理连通：出口 IP ${res.egress_ip}（${res.loc || '—'}${reqNote}）${res.has_sid ? '，已启用 {sid} 隔离' : ''}`
      )
    } catch (err) {
      toast.error(`代理测试失败：${(err as Error).message}`)
    } finally {
      setTestingProxy(false)
    }
  }

  const presetCountries =
    defaults?.default_proxy_countries && defaults.default_proxy_countries.length > 0
      ? defaults.default_proxy_countries
      : ['FR', 'BE', 'DK', 'NO', 'DE', 'IT', 'CA', 'AT', 'CH', 'ES']
  const allDisplayCountries = Array.from(
    new Set([
      ...PROXY_COUNTRY_OPTIONS.map((c) => c.code),
      ...presetCountries,
      ...proxyCountries,
    ])
  )

  const toggleCountry = (code: string) => {
    setProxyCountries((prev) =>
      prev.includes(code)
        ? prev.length > 1
          ? prev.filter((c) => c !== code)
          : prev
        : [...prev, code]
    )
  }

  const addCustomCountries = () => {
    const tokens = customCountryInput
      .split(/[\s,;|]+/)
      .map((s) => s.trim().toUpperCase())
      .filter((s) => /^[A-Z]{2}$/.test(s))
    if (tokens.length === 0) return
    setProxyCountries((prev) => Array.from(new Set([...prev, ...tokens])))
    setCustomCountryInput('')
  }

  const handleSaveToken = () => {
    setConsoleToken(consoleToken)
    reconnect()
    void load()
    toast.success('已更新访问令牌并重新建立实时连接')
  }

  return (
    <>
      <ConsoleHeader />
      <Main className='max-w-4xl space-y-5'>
        <div className='flex flex-wrap items-end justify-between gap-4'>
          <div>
            <h1 className='text-2xl font-semibold tracking-tight'>系统配置</h1>
            <p className='text-sm text-muted-foreground'>
              持久化至 SQLite app_settings，保存后无需重启
            </p>
          </div>
          <div className='flex items-center gap-2'>
            {isDirty && (
              <span className='rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1 text-xs text-amber-700 dark:text-amber-300'>
                有未保存修改
              </span>
            )}
            <Button size='sm' onClick={() => void handleSave()} disabled={saving}>
              <Save className='mr-1.5 size-3.5' />
              {saving ? '保存中...' : '保存全部配置'}
            </Button>
          </div>
        </div>

        {loadError && (
          <div
            role='alert'
            className='flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300'
          >
            <span>{loadError}</span>
            <Button size='sm' variant='outline' className='h-7 text-xs' onClick={() => void load()}>
              重试
            </Button>
          </div>
        )}

        <Tabs defaultValue='pipeline' className='space-y-4'>
          <TabsList>
            <TabsTrigger value='pipeline'>并发与风控</TabsTrigger>
            <TabsTrigger value='proxy'>代理与出口</TabsTrigger>
            <TabsTrigger value='security'>安全与存储</TabsTrigger>
          </TabsList>

          <TabsContent value='pipeline'>
            <Card>
              <CardHeader className='pb-3'>
                <CardTitle className='text-base'>并发与流水线默认参数</CardTitle>
                <CardDescription>
                  任务中心与账号批处理默认读取这里的值，单次任务也可在高级参数里临时覆盖
                </CardDescription>
              </CardHeader>
              <CardContent className='space-y-5'>
                <div className='grid gap-4 sm:grid-cols-2 lg:grid-cols-4'>
                  <div className='space-y-1.5'>
                    <Label htmlFor='cfg-register-workers'>注册并发</Label>
                    <Input
                      id='cfg-register-workers'
                      type='number'
                      min={1}
                      value={registerWorkers}
                      onChange={(e) => setRegisterWorkers(e.target.value)}
                    />
                  </div>
                  <div className='space-y-1.5'>
                    <Label htmlFor='cfg-phone-workers'>接码 / OAuth 并发</Label>
                    <Input
                      id='cfg-phone-workers'
                      type='number'
                      min={1}
                      value={phoneWorkers}
                      onChange={(e) => setPhoneWorkers(e.target.value)}
                    />
                  </div>
                  <div className='space-y-1.5'>
                    <Label htmlFor='cfg-qual-conc'>资格检测并发（1–1000）</Label>
                    <Input
                      id='cfg-qual-conc'
                      type='number'
                      min={1}
                      max={1000}
                      value={qualConcurrency}
                      onChange={(e) => setQualConcurrency(e.target.value)}
                    />
                  </div>
                  <div className='space-y-1.5'>
                    <Label htmlFor='cfg-recover-conc'>中间态恢复并发（1–500）</Label>
                    <Input
                      id='cfg-recover-conc'
                      type='number'
                      min={1}
                      max={500}
                      value={recoverConcurrency}
                      onChange={(e) => setRecoverConcurrency(e.target.value)}
                    />
                  </div>
                </div>

                <div className='border-t pt-4'>
                  <div className='mb-3 text-xs font-medium text-muted-foreground'>
                    防风控节奏与轮询参数
                  </div>
                  <div className='grid gap-4 sm:grid-cols-2'>
                    <div className='space-y-1.5'>
                      <Label htmlFor='cfg-start-interval'>启动错峰基础间距 (ms)</Label>
                      <Input
                        id='cfg-start-interval'
                        type='number'
                        min={0}
                        max={60000}
                        value={startIntervalMs}
                        onChange={(e) => setStartIntervalMs(e.target.value)}
                      />
                    </div>
                    <div className='space-y-1.5'>
                      <Label htmlFor='cfg-start-jitter'>启动错峰随机抖动上限 (ms)</Label>
                      <Input
                        id='cfg-start-jitter'
                        type='number'
                        min={0}
                        max={60000}
                        value={startJitterMs}
                        onChange={(e) => setStartJitterMs(e.target.value)}
                      />
                    </div>
                    <div className='space-y-1.5'>
                      <Label htmlFor='cfg-fission-min'>Gmail 裂变子号冷却下限 (秒)</Label>
                      <Input
                        id='cfg-fission-min'
                        type='number'
                        min={0}
                        max={300}
                        value={fissionCooldownMin}
                        onChange={(e) => setFissionCooldownMin(e.target.value)}
                      />
                    </div>
                    <div className='space-y-1.5'>
                      <Label htmlFor='cfg-fission-max'>Gmail 裂变子号冷却上限 (秒)</Label>
                      <Input
                        id='cfg-fission-max'
                        type='number'
                        min={0}
                        max={300}
                        value={fissionCooldownMax}
                        onChange={(e) => setFissionCooldownMax(e.target.value)}
                      />
                    </div>
                    <div className='space-y-1.5'>
                      <Label htmlFor='cfg-poller-spacing'>Poller 请求间距 (ms)</Label>
                      <Input
                        id='cfg-poller-spacing'
                        type='number'
                        min={0}
                        value={pollerSpacingMs}
                        onChange={(e) => setPollerSpacingMs(e.target.value)}
                      />
                    </div>
                    <div className='space-y-1.5'>
                      <Label htmlFor='cfg-poller-inflight'>Poller 并发查码上限</Label>
                      <Input
                        id='cfg-poller-inflight'
                        type='number'
                        min={1}
                        value={pollerInFlight}
                        onChange={(e) => setPollerInFlight(e.target.value)}
                      />
                    </div>
                    <div className='space-y-1.5'>
                      <Label htmlFor='cfg-export-debounce'>导出防抖间隔 (秒)</Label>
                      <Input
                        id='cfg-export-debounce'
                        type='number'
                        min={1}
                        value={exportDebounce}
                        onChange={(e) => setExportDebounce(e.target.value)}
                      />
                    </div>
                    <div className='space-y-1.5'>
                      <Label htmlFor='cfg-email-file'>兼容邮箱导入文件路径（可选）</Label>
                      <Input
                        id='cfg-email-file'
                        value={emailFile}
                        onChange={(e) => setEmailFile(e.target.value)}
                        placeholder='留空使用 REG_MAIL_EMAIL_FILE'
                        className='font-mono text-xs'
                      />
                    </div>
                  </div>
                </div>

                <div className='space-y-3 border-t pt-4'>
                  <div className='flex items-center justify-between gap-4'>
                    <div>
                      <Label htmlFor='cfg-dry-run'>默认开启 Dry-run</Label>
                      <p className='text-xs text-muted-foreground'>防止在任务中心误触消耗邮箱与余额</p>
                    </div>
                    <Switch
                      id='cfg-dry-run'
                      checked={defaultDryRun}
                      onCheckedChange={setDefaultDryRun}
                    />
                  </div>
                  <div className='flex items-center justify-between gap-4'>
                    <div>
                      <Label htmlFor='cfg-2fa'>默认内联绑定 2FA</Label>
                      <p className='text-xs text-muted-foreground'>注册成功后自动完成 TOTP 绑定</p>
                    </div>
                    <Switch id='cfg-2fa' checked={enable2fa} onCheckedChange={setEnable2fa} />
                  </div>
                  <div className='space-y-2 border-t pt-3'>
                    <div className='flex items-center justify-between gap-4'>
                      <div>
                        <Label htmlFor='cfg-auto-rebind-otp'>OAuth 邮箱二验缺收码方式时自动换绑邮箱</Label>
                        <p className='text-xs text-muted-foreground'>
                          无可用 URL / Graph / IMAP / Gmail 收码通道时自动从邮箱池换绑后再续跑 OAuth
                        </p>
                      </div>
                      <Switch
                        id='cfg-auto-rebind-otp'
                        checked={autoRebindOnEmailOtp}
                        onCheckedChange={setAutoRebindOnEmailOtp}
                      />
                    </div>
                    {autoRebindOnEmailOtp && (
                      <div className='space-y-1 pt-1'>
                        <Label className='text-xs'>优先取号分组（留空不限）</Label>
                        <Input
                          value={autoRebindPoolGroup}
                          onChange={(e) => setAutoRebindPoolGroup(e.target.value)}
                          placeholder='例如：batch-us-01'
                          className='h-8 text-xs'
                        />
                      </div>
                    )}
                  </div>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value='proxy'>
            <Card>
              <CardHeader className='flex flex-row items-start justify-between gap-4 pb-3'>
                <div>
                  <CardTitle className='text-base'>代理与出口隔离</CardTitle>
                  <CardDescription>
                    留空保持现有值不变；口令默认脱敏不回显，配置主密钥后自动加密入库
                  </CardDescription>
                </div>
                <Button
                  variant='outline'
                  size='sm'
                  className='shrink-0'
                  disabled={testingProxy}
                  onClick={() => void handleTestProxy()}
                >
                  <Globe className='mr-1.5 size-3.5' />
                  {testingProxy
                    ? '探测中...'
                    : proxyStatus?.mode === 'pool' && !proxyUrl.trim()
                      ? '轮询测试下一条'
                      : '测试主代理'}
                </Button>
              </CardHeader>
              <CardContent className='space-y-4'>
                <ProxyPoolEditor
                  poolStatus={proxyStatus?.pool}
                  mainConfigured={Boolean(proxyStatus?.main?.configured)}
                  mainHint={proxyStatus?.main?.hint}
                  items={proxyPoolDraft}
                  onChange={(next) => {
                    setProxyPoolDraft(next)
                    setProxyPoolDirty(true)
                  }}
                  onRequestClear={() =>
                    setClearProxyTarget({ key: 'proxy_pool', label: '加权代理池' })
                  }
                />

                <div className='space-y-1.5 border-t pt-4'>
                  <div className='flex flex-wrap items-center justify-between gap-2'>
                    <div className='flex flex-wrap items-center gap-2'>
                      <Label htmlFor='cfg-proxy-url'>
                        OpenAI 单主代理（未启用代理池时的回退通道）
                      </Label>
                      {proxyStatus?.mode === 'pool' && (
                        <Badge variant='outline' className='text-[11px] text-muted-foreground'>
                          当前由上方加权代理池接管
                        </Badge>
                      )}
                    </div>
                    <div className='flex items-center gap-2'>
                      <ProxyStatusBadge item={proxyStatus?.main} />
                      {proxyStatus?.main.source === 'settings' && (
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-7'
                          aria-label='清除 OpenAI 主代理覆盖'
                          title='清除覆盖回退 .env'
                          onClick={() =>
                            setClearProxyTarget({ key: 'proxy_url', label: 'OpenAI 主代理' })
                          }
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      )}
                    </div>
                  </div>
                  <Input
                    id='cfg-proxy-url'
                    type='password'
                    value={proxyUrl}
                    onChange={(e) => setProxyUrl(e.target.value)}
                    placeholder='http://user-region-{country}-sid-{sid}:pass@host:port 或 env:KESTREL_PROXY（留空不变）'
                    className='font-mono text-xs'
                  />
                </div>

                <div className='space-y-3 border-t pt-4'>
                  <div className='flex items-center justify-between gap-4'>
                    <div>
                      <Label htmlFor='cfg-proxy-random-country'>动态代理多国随机出口</Label>
                      <p className='text-xs text-muted-foreground'>
                        主代理含 <code className='font-mono'>{'{country}'}</code> / <code className='font-mono'>{'{region}'}</code> 时，新号注册逐个随机抽选国家并自动对齐当地时区与语言指纹；已绑定国家的既有账号保持原国不漂移
                      </p>
                    </div>
                    <Switch
                      id='cfg-proxy-random-country'
                      checked={proxyRandomCountry}
                      onCheckedChange={setProxyRandomCountry}
                    />
                  </div>
                  {proxyRandomCountry && (
                    <div className='space-y-2.5'>
                      <div className='flex flex-wrap items-center justify-between gap-2 text-xs'>
                        <span className='text-muted-foreground tabular-nums'>
                          当前全局国家库：
                          {proxyCountries.length === 1
                            ? `仅 ${proxyCountries[0]}${getCountryName(proxyCountries[0]) ? ` · ${getCountryName(proxyCountries[0])}` : ''}`
                            : `已选 ${proxyCountries.length} 国随机`}
                        </span>
                        <div className='flex flex-wrap items-center gap-1'>
                          {COUNTRY_POOL_PRESETS.map((preset) => {
                            const list =
                              preset.id === 'tier1_10' ? presetCountries : preset.countries
                            return (
                              <Button
                                key={preset.id}
                                type='button'
                                variant='secondary'
                                size='sm'
                                className='h-6 px-2 text-[11px] font-normal'
                                onClick={() => setProxyCountries([...list])}
                              >
                                {preset.id === 'tier1_10'
                                  ? `默认 ${presetCountries.length} 国`
                                  : preset.label}
                              </Button>
                            )
                          })}
                        </div>
                      </div>
                      <div className='flex flex-wrap gap-1.5'>
                        {allDisplayCountries.map((code) => {
                          const active = proxyCountries.includes(code)
                          const name = getCountryName(code)
                          return (
                            <button
                              key={code}
                              type='button'
                              onClick={() => toggleCountry(code)}
                              className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-xs transition-colors ${
                                active
                                  ? 'border-primary bg-primary text-primary-foreground'
                                  : 'border-border bg-background text-muted-foreground hover:border-foreground/30 hover:text-foreground'
                              }`}
                            >
                              <span className='font-mono font-medium'>{code}</span>
                              {name && (
                                <span
                                  className={`text-[11px] ${
                                    active ? 'opacity-90' : 'text-muted-foreground'
                                  }`}
                                >
                                  {name}
                                </span>
                              )}
                            </button>
                          )
                        })}
                      </div>
                      <div className='flex gap-2'>
                        <Input
                          value={customCountryInput}
                          onChange={(e) => setCustomCountryInput(e.target.value)}
                          placeholder='追加两位国家码，如 PL,IE,CZ（回车或点添加）'
                          className='h-8 font-mono text-xs'
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              e.preventDefault()
                              addCustomCountries()
                            }
                          }}
                        />
                        <Button
                          type='button'
                          variant='outline'
                          size='sm'
                          className='h-8 shrink-0 text-xs'
                          onClick={addCustomCountries}
                        >
                          添加
                        </Button>
                      </div>
                    </div>
                  )}
                </div>

                <div className='space-y-1.5'>
                  <div className='flex flex-wrap items-center justify-between gap-2'>
                    <Label htmlFor='cfg-proxy-sid'>独立 {'{sid}'} 凭据模板（可选）</Label>
                    <div className='flex items-center gap-2'>
                      <ProxyStatusBadge item={proxyStatus?.sid_template} />
                      {proxyStatus?.sid_template.source === 'settings' && (
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-7'
                          aria-label='清除 sid 模板覆盖'
                          title='清除覆盖'
                          onClick={() =>
                            setClearProxyTarget({ key: 'proxy_sid_template', label: 'sid 模板' })
                          }
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      )}
                    </div>
                  </div>
                  <Input
                    id='cfg-proxy-sid'
                    type='password'
                    value={proxySidTpl}
                    onChange={(e) => setProxySidTpl(e.target.value)}
                    placeholder='user-region-US-sid-{sid}:pass（仅当主代理不含凭据时生效）'
                    className='font-mono text-xs'
                  />
                </div>

                <div className='grid gap-4 border-t pt-4 sm:grid-cols-2'>
                  <div className='space-y-1.5'>
                    <div className='flex items-center justify-between gap-1'>
                      <Label htmlFor='cfg-sms-proxy'>接码 API 代理（可选）</Label>
                      {proxyStatus?.sms.source === 'settings' && (
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-7'
                          aria-label='清除接码代理覆盖'
                          title='清除覆盖'
                          onClick={() =>
                            setClearProxyTarget({ key: 'sms_proxy_url', label: '接码 API 代理' })
                          }
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      )}
                    </div>
                    <ProxyStatusBadge item={proxyStatus?.sms} />
                    <Input
                      id='cfg-sms-proxy'
                      type='password'
                      value={smsProxyUrl}
                      onChange={(e) => setSmsProxyUrl(e.target.value)}
                      placeholder='留空不变 / 默认跟随 SMS_PROXY'
                      className='font-mono text-xs'
                    />
                  </div>

                  <div className='space-y-1.5'>
                    <div className='flex items-center justify-between gap-1'>
                      <Label htmlFor='cfg-mailbox-proxy'>邮箱 / Graph / IMAP 代理（可选）</Label>
                      {proxyStatus?.mailbox.source === 'settings' && (
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-7'
                          aria-label='清除邮箱代理覆盖'
                          title='清除覆盖'
                          onClick={() =>
                            setClearProxyTarget({ key: 'mailbox_proxy_url', label: '邮箱代理' })
                          }
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      )}
                    </div>
                    <ProxyStatusBadge item={proxyStatus?.mailbox} />
                    <Input
                      id='cfg-mailbox-proxy'
                      type='password'
                      value={mailboxProxyUrl}
                      onChange={(e) => setMailboxProxyUrl(e.target.value)}
                      placeholder='留空不变，默认跟随邮箱环境变量'
                      className='font-mono text-xs'
                    />
                  </div>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value='security' className='space-y-4'>
            <Card>
              <CardHeader className='pb-3'>
                <CardTitle className='text-base'>安全与存储状态</CardTitle>
                <CardDescription>只读环境状态与可选控制台访问令牌</CardDescription>
              </CardHeader>
              <CardContent className='space-y-4 text-sm'>
                <div className='flex items-start justify-between gap-4 border-b pb-3'>
                  <span className='shrink-0 whitespace-nowrap text-muted-foreground'>SQLite 路径</span>
                  <code className='break-all text-right font-mono text-xs'>{defaults?.db_path || '—'}</code>
                </div>
                <div className='flex items-center justify-between border-b pb-3'>
                  <span className='text-muted-foreground'>主密钥 (KESTREL_MASTER_KEY)</span>
                  <Badge variant='outline'>
                    {defaults?.master_key_configured ? '已配置（AES-256-GCM）' : '未配置（本地 SQLite 0600）'}
                  </Badge>
                </div>
                <div className='space-y-2'>
                  <Label htmlFor='cfg-console-token'>控制台访问令牌（仅当服务端设置了 KESTREL_CONSOLE_TOKEN 时需要）</Label>
                  <div className='flex gap-2'>
                    <Input
                      id='cfg-console-token'
                      type='password'
                      value={consoleToken}
                      onChange={(e) => setLocalToken(e.target.value)}
                      placeholder='保存在当前浏览器 localStorage'
                    />
                    <Button variant='outline' onClick={handleSaveToken}>
                      应用并重连
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-3'>
                <div>
                  <CardTitle className='text-base'>关于与版本更新</CardTitle>
                  <CardDescription>当前运行版本与上游 GitHub Release 检查状态</CardDescription>
                </div>
                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  className='h-8 gap-1.5 text-xs'
                  disabled={checkingVersion}
                  onClick={async () => {
                    const res = await checkVersion(true)
                    if (!res) {
                      toast.error('无法连接服务端获取版本信息')
                    } else if (res.status === 'update_available' && res.latest_version) {
                      toast.success(`发现新版本 v${res.latest_version}`)
                    } else if (res.status === 'up_to_date') {
                      toast.success(`当前 v${res.current_version} 已是最新版本`)
                    } else if (res.status === 'unconfigured') {
                      toast.info('未配置 KESTREL_UPDATE_REPO 更新源')
                    } else if (res.status === 'disabled') {
                      toast.info('更新检查已通过 KESTREL_UPDATE_CHECK=0 禁用')
                    } else if (res.error) {
                      toast.error(`检查更新失败：${res.error}`)
                    }
                  }}
                >
                  <RefreshCw className={`size-3.5 ${checkingVersion ? 'animate-spin' : ''}`} />
                  {checkingVersion ? '检查中...' : '立即检查更新'}
                </Button>
              </CardHeader>
              <CardContent className='space-y-3 text-sm'>
                <div className='flex items-center justify-between gap-4 border-b pb-2.5'>
                  <span className='text-muted-foreground'>当前版本</span>
                  <span className='font-mono text-xs'>
                    v{versionInfo?.current_version || '1.0.0'}
                    {versionInfo?.git_sha ? ` (${versionInfo.git_sha})` : ''}
                  </span>
                </div>
                <div className='flex items-center justify-between gap-4 border-b pb-2.5'>
                  <span className='text-muted-foreground'>更新状态</span>
                  <Badge variant='outline' className={versionStatusBadge(versionInfo).className}>
                    {versionStatusBadge(versionInfo).label}
                  </Badge>
                </div>
                <div className='flex items-center justify-between gap-4 border-b pb-2.5'>
                  <span className='text-muted-foreground'>更新源 (KESTREL_UPDATE_REPO)</span>
                  <code className='font-mono text-xs text-muted-foreground'>
                    {versionInfo?.repo || '未配置（可在 .env 指定 owner/repo）'}
                  </code>
                </div>
                <div className='flex items-center justify-between gap-4'>
                  <span className='text-muted-foreground'>上次检查</span>
                  <span className='font-mono text-xs tabular-nums text-muted-foreground'>
                    {versionInfo?.checked_at ? formatUnixTime(versionInfo.checked_at) : '—'}
                  </span>
                </div>
                {versionInfo?.has_update && versionInfo.latest_version && (
                  <div className='space-y-2 rounded-md border border-amber-500/35 bg-amber-500/5 p-3 text-xs'>
                    <div className='flex items-center justify-between gap-2'>
                      <span className='font-medium text-foreground'>
                        可升级至 v{versionInfo.latest_version}
                      </span>
                      {versionInfo.release_url && (
                        <Button size='sm' variant='outline' className='h-7 gap-1 px-2 text-xs' asChild>
                          <a
                            href={versionInfo.release_url}
                            target='_blank'
                            rel='noopener noreferrer'
                          >
                            查看 Release
                            <ExternalLink className='size-3' />
                          </a>
                        </Button>
                      )}
                    </div>
                    {versionInfo.release_notes && (
                      <pre className='max-h-32 overflow-y-auto rounded border bg-background/80 p-2 font-sans text-[11px] leading-relaxed whitespace-pre-wrap text-muted-foreground'>
                        {versionInfo.release_notes}
                      </pre>
                    )}
                  </div>
                )}
                {versionInfo?.status === 'error' && versionInfo.error && (
                  <div className='rounded-md border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-700 dark:text-rose-300'>
                    {versionInfo.error}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </Main>

      <ConfirmDialog
        open={Boolean(clearProxyTarget)}
        onOpenChange={(o) => !o && setClearProxyTarget(null)}
        title='确认清除代理 Web 覆盖'
        desc={`确定清除「${clearProxyTarget?.label ?? ''}」的 Web 覆盖配置并回退到服务端 .env 环境变量吗？`}
        confirmText='确认清除'
        destructive
        handleConfirm={() => {
          if (clearProxyTarget) {
            const { key, label } = clearProxyTarget
            setClearProxyTarget(null)
            void handleClearProxy(key, label)
          }
        }}
      />
    </>
  )
}
