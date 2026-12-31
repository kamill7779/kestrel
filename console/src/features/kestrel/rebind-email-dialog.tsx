import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { AlertCircle, AlertTriangle, CheckCircle2, ChevronDown, Info, MailCheck } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/collapsible'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { kestrelApi, type EmailPoolGroupCount, type ProviderConfigView } from '@/lib/kestrel-api'

const POOL_GROUP_STORAGE_KEY = 'kestrel_rebind_email_pool_group'
const LEGACY_POOL_GROUP_STORAGE_KEY = 'sentinel_rebind_email_pool_group'
const EMAIL_SOURCE_STORAGE_KEY = 'kestrel_rebind_email_source'
const LEGACY_EMAIL_SOURCE_STORAGE_KEY = 'sentinel_rebind_email_source'
const ALL_GROUPS_SENTINEL = '__all__'

interface Props {
  open: boolean
  onOpenChange: (open: boolean) => void
  selectedIds: number[]
  selectedOauthCount?: number
  onStarted: () => void
}

export function RebindEmailDialog({
  open,
  onOpenChange,
  selectedIds,
  selectedOauthCount = 0,
  onStarted,
}: Props) {
  const [emailSource, setEmailSource] = useState<'db_pool' | 'cloudflare_temp'>(() => {
    try {
      const raw =
        localStorage.getItem(EMAIL_SOURCE_STORAGE_KEY) ||
        localStorage.getItem(LEGACY_EMAIL_SOURCE_STORAGE_KEY)
      return raw === 'cloudflare_temp' ? 'cloudflare_temp' : 'db_pool'
    } catch {
      return 'db_pool'
    }
  })
  const [cftempProviders, setCftempProviders] = useState<ProviderConfigView[]>([])
  const [cftempProviderId, setCftempProviderId] = useState('')
  const [groupCounts, setGroupCounts] = useState<EmailPoolGroupCount[]>([])
  const [loadingGroups, setLoadingGroups] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [poolGroup, setPoolGroup] = useState<string>(() => {
    try {
      return (
        localStorage.getItem(POOL_GROUP_STORAGE_KEY) ||
        localStorage.getItem(LEGACY_POOL_GROUP_STORAGE_KEY) ||
        ALL_GROUPS_SENTINEL
      )
    } catch {
      return ALL_GROUPS_SENTINEL
    }
  })
  const [onlyUnrebound, setOnlyUnrebound] = useState(true)
  const [reloginVerify, setReloginVerify] = useState(true)
  const [verifyOauth, setVerifyOauth] = useState(true)
  const [autoReauthOauth, setAutoReauthOauth] = useState(true)
  const [concurrency, setConcurrency] = useState('2')
  const [mailTimeoutSecs, setMailTimeoutSecs] = useState('120')
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [busy, setBusy] = useState(false)

  const loadSources = useCallback(async () => {
    setLoadingGroups(true)
    try {
      const [res, providers] = await Promise.all([
        kestrelApi.emails({ limit: 1 }),
        kestrelApi.providerConfigs('email'),
      ])
      const counts = res.group_counts || []
      setGroupCounts(counts)
      setPoolGroup((prev) =>
        prev !== ALL_GROUPS_SENTINEL && !counts.some((c) => c.group_name === prev)
          ? ALL_GROUPS_SENTINEL
          : prev
      )
      const enabledCftemp = providers.filter(
        (p) => p.vendor_id === 'cloudflare_temp' && p.enabled
      )
      setCftempProviders(enabledCftemp)
      setCftempProviderId((prev) => {
        if (prev && enabledCftemp.some((c) => c.id === prev)) return prev
        return enabledCftemp[0]?.id || ''
      })
      setLoadError(null)
    } catch (err) {
      setLoadError((err as Error).message || '读取邮箱池与通道列表失败')
    } finally {
      setLoadingGroups(false)
    }
  }, [])

  useEffect(() => {
    if (!open) return
    void loadSources()
  }, [open, loadSources])

  const handleSourceChange = (val: 'db_pool' | 'cloudflare_temp') => {
    setEmailSource(val)
    try {
      localStorage.setItem(EMAIL_SOURCE_STORAGE_KEY, val)
    } catch {
      // ignore storage errors
    }
  }

  const handleGroupChange = (val: string) => {
    setPoolGroup(val)
    try {
      localStorage.setItem(POOL_GROUP_STORAGE_KEY, val)
    } catch {
      // ignore storage errors
    }
  }

  const namedGroups = useMemo(
    () => groupCounts.filter((g) => g.group_name.trim() !== ''),
    [groupCounts]
  )
  const totalAvailable = useMemo(
    () => groupCounts.reduce((sum, g) => sum + g.available, 0),
    [groupCounts]
  )
  const selectedAvailable = useMemo(() => {
    if (poolGroup === ALL_GROUPS_SENTINEL) return totalAvailable
    return groupCounts.find((g) => g.group_name === poolGroup)?.available ?? 0
  }, [groupCounts, poolGroup, totalAvailable])

  const sourceUnavailable =
    Boolean(loadError) ||
    (emailSource === 'db_pool'
      ? !loadingGroups && selectedAvailable === 0
      : !loadingGroups && (cftempProviders.length === 0 || !cftempProviderId))

  const advancedSummary = useMemo(() => {
    const conc = Math.min(5, Math.max(1, Number(concurrency) || 2))
    const timeout = Math.min(300, Math.max(20, Number(mailTimeoutSecs) || 120))
    const parts = [`并发 ${conc}`, `超时 ${timeout}s`]
    if (!reloginVerify) parts.push('跳过重登')
    if (!onlyUnrebound) parts.push('允许复换')
    return parts.join(' · ')
  }, [concurrency, mailTimeoutSecs, reloginVerify, onlyUnrebound])

  const oauthScenario = useMemo(() => {
    if (verifyOauth && autoReauthOauth) {
      return {
        tone: 'ok' as const,
        title: '换绑邮箱 + 自动补跑 OAuth（推荐，免短信）',
        body: '实测换绑邮箱会吊销原 Codex OAuth 授权。当前已开启自动闭环：先检 eligibility（不通过不领新号）→ 换绑并原子迁移绑定 → 仅对原 OAuth 失效的账号自动用新邮箱 + 原 2FA 补跑 OAuth（复用已绑手机号，不新租短信；无手机账号不触发租号）。',
      }
    }
    return {
      tone: 'warn' as const,
      title: '注意：换绑邮箱会使原 OAuth 失效',
      body: verifyOauth
        ? '当前未开启「自动补跑 OAuth」。换绑后原 OAuth 会被标为失效且禁止导出 Sub2API/CPA，需稍后在台账手动点「补跑 OAuth（免短信）」恢复。'
        : '当前已关闭 OAuth 核验与自动补跑。换绑后原 OAuth 实际上已失效，请务必稍后补跑 OAuth，切勿继续沿用旧导出文件。',
    }
  }, [verifyOauth, autoReauthOauth])

  const handleSubmit = async () => {
    if (selectedIds.length === 0) return
    setBusy(true)
    try {
      const res = await kestrelApi.batchRebindEmail({
        ids: selectedIds,
        pool_group:
          emailSource === 'db_pool' && poolGroup !== ALL_GROUPS_SENTINEL ? poolGroup : '',
        email_source: emailSource,
        provider_id: emailSource === 'cloudflare_temp' ? cftempProviderId : undefined,
        only_unrebound: onlyUnrebound,
        relogin_verify: reloginVerify,
        verify_oauth: verifyOauth,
        auto_reauth_oauth: verifyOauth && autoReauthOauth,
        mail_timeout_secs: Math.min(300, Math.max(20, Number(mailTimeoutSecs) || 120)),
        concurrency: Math.min(5, Math.max(1, Number(concurrency) || 2)),
      })
      if (res.status === 'idle' || res.queued === 0) {
        toast.info(res.message || '所选账号当前正在执行其他写任务，暂未入队')
      } else {
        const skipNote = res.skipped_busy ? `，跳过在途冲突 ${res.skipped_busy} 条` : ''
        const srcNote =
          emailSource === 'cloudflare_temp'
            ? '（Cloudflare Temp 动态邮箱）'
            : res.pool_group
              ? `（固定分组「${res.pool_group}」）`
              : '（任意可用分组）'
        toast.success(
          `已启动邮箱换绑任务（${res.run_id.slice(0, 8)}，共 ${res.queued} 条${skipNote}）${srcNote}`
        )
      }
      onOpenChange(false)
      onStarted()
    } catch (err) {
      toast.error(`启动失败：${(err as Error).message}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='flex max-h-[88vh] flex-col gap-0 overflow-hidden p-0 sm:max-w-lg'>
        <DialogHeader className='shrink-0 border-b px-6 pt-5 pr-10 pb-4'>
          <DialogTitle>换绑账号邮箱（纯协议）</DialogTitle>
          <DialogDescription>
            已选 <span className='font-medium tabular-nums text-foreground'>{selectedIds.length}</span> 个账号
            {selectedOauthCount > 0 && (
              <>
                （其中 <span className='font-medium tabular-nums text-foreground'>{selectedOauthCount}</span> 个含现有 OAuth，换绑后原 OAuth 将失效）
              </>
            )}
            。仅完整账号（含密码与正常 2FA、未封停）进入换绑；可与测活/资格检测等并行运行。
          </DialogDescription>
        </DialogHeader>

        <div className='flex-1 space-y-3.5 overflow-y-auto px-6 py-4 text-sm'>
          {loadError && (
            <div
              role='alert'
              className='flex items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive'
            >
              <span className='flex items-center gap-2'>
                <AlertCircle className='size-4 shrink-0' />
                {loadError}
              </span>
              <Button
                size='sm'
                variant='outline'
                className='h-7 shrink-0 text-xs'
                onClick={() => void loadSources()}
              >
                重试
              </Button>
            </div>
          )}
          {!loadError && emailSource === 'db_pool' && selectedAvailable === 0 && !loadingGroups && (
            <div className='flex gap-2.5 rounded-md border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200'>
              <AlertTriangle className='mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400' />
              <div className='space-y-1'>
                <div className='font-medium'>当前所选邮箱池分组无可用邮箱</div>
                <p className='leading-relaxed opacity-90'>
                  换绑需要具备 URL / Graph / IMAP 取码凭证且未被账号占用的可用邮箱。请先前往{' '}
                  <Link
                    to='/emails'
                    className='font-medium underline'
                    onClick={() => onOpenChange(false)}
                  >
                    邮箱池
                  </Link>{' '}
                  导入新邮箱、划入指定分组，或改选「Cloudflare Temp 动态邮箱」。
                </p>
              </div>
            </div>
          )}
          {!loadError && emailSource === 'cloudflare_temp' && cftempProviders.length === 0 && !loadingGroups && (
            <div className='flex gap-2.5 rounded-md border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200'>
              <AlertTriangle className='mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400' />
              <div className='space-y-1'>
                <div className='font-medium'>尚未启用 Cloudflare Temp 动态邮箱通道</div>
                <p className='leading-relaxed opacity-90'>
                  请先前往{' '}
                  <Link
                    to='/emails'
                    className='font-medium underline'
                    onClick={() => onOpenChange(false)}
                  >
                    邮箱池 → Cloudflare Temp
                  </Link>{' '}
                  配置并启用。
                </p>
              </div>
            </div>
          )}

          <div
            className={
              oauthScenario.tone === 'warn'
                ? 'flex gap-2.5 rounded-md border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200'
                : 'flex gap-2.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-900 dark:text-emerald-200'
            }
          >
            {oauthScenario.tone === 'warn' ? (
              <AlertTriangle className='mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400' />
            ) : (
              <CheckCircle2 className='mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400' />
            )}
            <div className='space-y-1'>
              <div className='font-medium'>{oauthScenario.title}</div>
              <p className='leading-relaxed opacity-90'>{oauthScenario.body}</p>
              {oauthScenario.tone === 'warn' && (
                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  className='mt-1.5 h-6 px-2 text-[11px]'
                  onClick={() => {
                    setVerifyOauth(true)
                    setAutoReauthOauth(true)
                  }}
                >
                  一键开启核验并自动补跑 OAuth
                </Button>
              )}
            </div>
          </div>

          <div className='space-y-3'>
            <div className='space-y-1.5'>
              <Label htmlFor='rebind-email-source' className='text-sm font-medium'>
                新邮箱来源
              </Label>
              <Select
                value={emailSource}
                onValueChange={(v) => handleSourceChange(v as 'db_pool' | 'cloudflare_temp')}
              >
                <SelectTrigger id='rebind-email-source' className='h-9 text-xs'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='db_pool'>
                    数据库邮箱池（email_pool · {totalAvailable} 可用）
                  </SelectItem>
                  <SelectItem value='cloudflare_temp'>
                    Cloudflare Temp 动态邮箱（{cftempProviders.length} 通道）
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>

            {emailSource === 'db_pool' ? (
              <div className='space-y-1.5'>
                <div className='flex items-center justify-between gap-2'>
                  <Label htmlFor='rebind-email-group' className='text-sm font-medium'>
                    目标新邮箱来源分组（email_pool）
                  </Label>
                  <span className='text-xs tabular-nums text-muted-foreground'>
                    {loadingGroups ? '读取中...' : `当前可用 ${selectedAvailable} 个`}
                  </span>
                </div>
                <Select value={poolGroup} onValueChange={handleGroupChange}>
                  <SelectTrigger id='rebind-email-group' className='h-9 text-xs'>
                    <SelectValue placeholder='选择邮箱池分组' />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={ALL_GROUPS_SENTINEL}>
                      不限分组 · 全部可用邮箱（{totalAvailable} 可用）
                    </SelectItem>
                    {namedGroups.map((g) => (
                      <SelectItem key={g.group_name} value={g.group_name}>
                        固定分组：{g.group_name}（{g.available} 可用 / {g.total} 总计）
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className='text-xs text-muted-foreground'>
                  可在「邮箱池」导入时填写分组名，或勾选已有邮箱批量设为专属分组，实现固定从指定池取号。
                </p>
              </div>
            ) : (
              <div className='space-y-1.5'>
                <Label htmlFor='rebind-cftemp-provider' className='text-sm font-medium'>
                  Cloudflare Temp 通道
                </Label>
                <Select value={cftempProviderId} onValueChange={setCftempProviderId}>
                  <SelectTrigger id='rebind-cftemp-provider' className='h-9 text-xs'>
                    <SelectValue placeholder='选择已启用通道' />
                  </SelectTrigger>
                  <SelectContent>
                    {cftempProviders.map((c) => (
                      <SelectItem key={c.id} value={c.id}>
                        {c.name}
                        {c.settings?.domain ? ` (@${String(c.settings.domain)})` : ''}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className='text-xs text-muted-foreground'>
                  仅在通过 eligibility 检查后才动态创建新邮箱，并自动持久化写入数据库邮箱池（可长期复登与轮询取码）。
                </p>
              </div>
            )}
          </div>

          {emailSource === 'db_pool' && selectedAvailable > 0 && selectedAvailable < selectedIds.length && (
            <div className='flex gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground'>
              <Info className='mt-0.5 size-3.5 shrink-0' />
              <span>
                当前分组可用邮箱（{selectedAvailable}）少于已选账号数（{selectedIds.length}），余量耗尽后剩余账号会安全停止并提示分组耗尽。
              </span>
            </div>
          )}

          <div className='space-y-3 border-t pt-3'>
            <ToggleRow
              id='rebind-email-verify-oauth'
              label='实测并刷新原 OAuth 凭据'
              desc='换绑后走一号一 IP 代理实测原 RT 刷新能力并回写最新 tokens，准确确认旧 OAuth 是否仍有效'
              checked={verifyOauth}
              onCheckedChange={setVerifyOauth}
            />
            <ToggleRow
              id='rebind-email-auto-reauth'
              label='原 OAuth 失效时自动补跑（免短信）'
              desc='仅对原本有 OAuth 且换绑后实测失效的账号自动用新邮箱 + 原 2FA 补跑 OAuth（复用已绑手机，不新租短信；无手机账号不触发租号）'
              checked={autoReauthOauth}
              disabled={!verifyOauth}
              onCheckedChange={setAutoReauthOauth}
            />
          </div>

          <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen} className='border-t pt-3'>
            <CollapsibleTrigger asChild>
              <button
                type='button'
                className='flex w-full items-center justify-between rounded-md py-1 text-left text-xs font-medium text-muted-foreground transition-colors hover:text-foreground'
              >
                <span className='flex items-center gap-1.5'>
                  <ChevronDown
                    className={`size-3.5 transition-transform ${advancedOpen ? 'rotate-180' : ''}`}
                  />
                  高级选项（跳过规则、重登验收、并发与超时）
                </span>
                <span className='font-normal tabular-nums'>{advancedSummary}</span>
              </button>
            </CollapsibleTrigger>
            <CollapsibleContent className='space-y-3 pt-3'>
              <ToggleRow
                id='rebind-email-only-unrebound'
                label='跳过已换绑邮箱的账号'
                desc='关闭时允许对已换绑过的账号再次换绑；处于「待重登验收」的账号会自动续跑重登、不消耗新邮箱'
                checked={onlyUnrebound}
                onCheckedChange={setOnlyUnrebound}
              />
              <ToggleRow
                id='rebind-email-relogin'
                label='换绑后新邮箱重登验收'
                desc='用新邮箱 + 原密码 + 原 2FA 重建会话并核对 session email，刷新数据库 Web AT 与 Cookies'
                checked={reloginVerify}
                onCheckedChange={setReloginVerify}
              />
              <div className='grid grid-cols-2 gap-3 border-t pt-3'>
                <div className='space-y-1'>
                  <Label htmlFor='rebind-email-conc' className='text-xs font-medium'>
                    并发数（1–5）
                  </Label>
                  <Input
                    id='rebind-email-conc'
                    type='number'
                    min={1}
                    max={5}
                    value={concurrency}
                    onChange={(e) => setConcurrency(e.target.value)}
                    className='h-8 tabular-nums text-xs'
                  />
                </div>
                <div className='space-y-1'>
                  <Label htmlFor='rebind-email-timeout' className='text-xs font-medium'>
                    收码超时（秒）
                  </Label>
                  <Input
                    id='rebind-email-timeout'
                    type='number'
                    min={20}
                    max={300}
                    value={mailTimeoutSecs}
                    onChange={(e) => setMailTimeoutSecs(e.target.value)}
                    className='h-8 tabular-nums text-xs'
                  />
                </div>
              </div>
            </CollapsibleContent>
          </Collapsible>
        </div>

        <DialogFooter className='shrink-0 border-t bg-background px-6 py-4'>
          <Button variant='outline' onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button
            disabled={busy || loadingGroups || selectedIds.length === 0 || sourceUnavailable}
            onClick={() => void handleSubmit()}
          >
            <MailCheck className='mr-1.5 size-3.5' />
            {busy ? '启动中...' : '启动换绑邮箱'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function ToggleRow({
  id,
  label,
  desc,
  checked,
  disabled,
  onCheckedChange,
}: {
  id: string
  label: string
  desc: string
  checked: boolean
  disabled?: boolean
  onCheckedChange: (val: boolean) => void
}) {
  return (
    <div className='flex items-start justify-between gap-4'>
      <div className='space-y-0.5'>
        <Label htmlFor={id} className={disabled ? 'text-muted-foreground' : ''}>
          {label}
        </Label>
        <p className='text-xs text-muted-foreground'>{desc}</p>
      </div>
      <Switch id={id} checked={checked} disabled={disabled} onCheckedChange={onCheckedChange} />
    </div>
  )
}
