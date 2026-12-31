import { useMemo, useState } from 'react'
import { AlertTriangle, CheckCircle2, ChevronDown, Info, KeyRound } from 'lucide-react'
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
import { Switch } from '@/components/ui/switch'
import { kestrelApi } from '@/lib/kestrel-api'

interface Props {
  open: boolean
  onOpenChange: (open: boolean) => void
  selectedIds: number[]
  onStarted: () => void
}

export function Rebind2faDialog({ open, onOpenChange, selectedIds, onStarted }: Props) {
  const [rotateSecret, setRotateSecret] = useState(true)
  const [onlyUnrebound, setOnlyUnrebound] = useState(true)
  const [clearChats, setClearChats] = useState(false)
  const [logoutAll, setLogoutAll] = useState(false)
  const [verifyOauth, setVerifyOauth] = useState(true)
  const [autoReauthOauth, setAutoReauthOauth] = useState(false)
  const [concurrency, setConcurrency] = useState('2')
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [busy, setBusy] = useState(false)

  const advancedSummary = useMemo(() => {
    const tags: string[] = [`并发 ${Math.min(5, Math.max(1, Number(concurrency) || 2))}`]
    if (!onlyUnrebound && rotateSecret) tags.push('含已换绑')
    if (clearChats) tags.push('清对话')
    if (logoutAll) tags.push('全设备登出')
    return tags.join(' · ')
  }, [concurrency, onlyUnrebound, rotateSecret, clearChats, logoutAll])

  const scenario = useMemo(() => {
    if (!rotateSecret) {
      return {
        tone: 'neutral' as const,
        title: '仅核验 / 清理（保留原 2FA 密钥）',
        body: verifyOauth
          ? '不改动服务端 TOTP 因子；核验 OAuth 时会用原 RT 真实刷新并写回新 RT/AT，请以数据库最新导出为准。'
          : '不改动服务端 TOTP 因子，仅按开关执行清理对话或登出。',
      }
    }
    if (logoutAll && verifyOauth && autoReauthOauth) {
      return {
        tone: 'ok' as const,
        title: '强制登出换 2FA + 自动重认证 OAuth',
        body: '全设备登出会吊销旧 OAuth 授权（实测判失效），随后自动用新 2FA 重认证并恢复 oauth_complete（复用已绑手机号，不新租短信）；完成后请重新导出最新凭据。',
      }
    }
    if (logoutAll) {
      return {
        tone: 'warn' as const,
        title: '注意：全设备登出会吊销旧 OAuth 授权',
        body: '当前未同时启用「校验 OAuth」与「自动补跑 OAuth」。换绑并登出后旧 OAuth 将失效，需后续手动执行 OAuth 恢复。',
      }
    }
    if (verifyOauth) {
      return {
        tone: 'ok' as const,
        title: '普通换 2FA（不登出，原 OAuth 授权通常保持有效）',
        body: '只轮换 TOTP 不会自动吊销旧 OAuth 授权；但核验时会用原 RT 刷新并轮换为新 RT/AT 立即入库，旧 token 字符串已被替换，请重新导出最新 token 勿继续沿用旧导出。',
      }
    }
    return {
      tone: 'neutral' as const,
      title: '普通换 2FA（跳过 OAuth 核验）',
      body: '只替换 TOTP 因子，不检测也不刷新现有 OAuth token。如需确认原 OAuth 是否可用，可稍后开启核验。',
    }
  }, [rotateSecret, logoutAll, verifyOauth, autoReauthOauth])

  const handleSubmit = async () => {
    if (selectedIds.length === 0) return
    setBusy(true)
    try {
      const res = await kestrelApi.batchRebind2fa({
        ids: selectedIds,
        rotate_secret: rotateSecret,
        only_unrebound: onlyUnrebound,
        clear_chats: clearChats,
        logout_all: logoutAll,
        verify_oauth: verifyOauth,
        auto_reauth_oauth: verifyOauth && autoReauthOauth,
        concurrency: Math.min(5, Math.max(1, Number(concurrency) || 2)),
      })
      if (res.status === 'idle' || res.queued === 0) {
        toast.info(res.message || '所选账号当前正在执行其他写任务，暂未入队')
      } else {
        const skipNote = res.skipped_busy ? `，跳过正在执行中的 ${res.skipped_busy} 条` : ''
        toast.success(
          `已启动后台任务（${res.run_id.slice(0, 8)}，共 ${res.queued} 条${skipNote}），进度将实时同步到本页与任务中心`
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
          <DialogTitle>换绑 2FA 并核验 OAuth</DialogTitle>
          <DialogDescription>
            已选 <span className='font-medium tabular-nums text-foreground'>{selectedIds.length}</span> 个账号。纯协议登录获取 180s 内新凭证（兼容密码/邮箱二验后 TOTP 挑战），按需原子替换 TOTP 并实测 OAuth 状态。
          </DialogDescription>
        </DialogHeader>

        <div className='flex-1 space-y-3.5 overflow-y-auto px-6 py-4 text-sm'>
          <div
            className={
              scenario.tone === 'warn'
                ? 'flex gap-2.5 rounded-md border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200'
                : scenario.tone === 'ok'
                  ? 'flex gap-2.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-900 dark:text-emerald-200'
                  : 'flex gap-2.5 rounded-md border bg-muted/50 p-3 text-xs text-foreground'
            }
          >
            {scenario.tone === 'warn' ? (
              <AlertTriangle className='mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400' />
            ) : scenario.tone === 'ok' ? (
              <CheckCircle2 className='mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400' />
            ) : (
              <Info className='mt-0.5 size-4 shrink-0 text-muted-foreground' />
            )}
            <div className='space-y-1'>
              <div className='font-medium'>{scenario.title}</div>
              <p className='leading-relaxed opacity-90'>{scenario.body}</p>
              {rotateSecret && logoutAll && (!verifyOauth || !autoReauthOauth) && (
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
                  一键开启校验并自动补跑 OAuth
                </Button>
              )}
            </div>
          </div>

          <div className='space-y-3'>
            <ToggleRow
              id='rebind-rotate'
              label='轮换 2FA 密钥'
              desc='关闭时沿用原密钥，仅执行清理或 OAuth 真实刷新核验'
              checked={rotateSecret}
              onCheckedChange={setRotateSecret}
            />
            <ToggleRow
              id='rebind-verify-oauth'
              label='实测并刷新 OAuth 凭据'
              desc='走一号一 IP 代理用原 RT 真实交换新 RT/AT 并立刻写库；网络波动记为待重检，不误判失效'
              checked={verifyOauth}
              onCheckedChange={setVerifyOauth}
            />
            <ToggleRow
              id='rebind-auto-reauth'
              label='确认失效 / 缺失时自动补跑 OAuth'
              desc='仅当实测原 OAuth 明确失效或缺失时，用新 2FA 自动重认证并回写有效状态（不新租号）'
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
                  高级选项（跳过规则、清理登出、并发）
                </span>
                <span className='font-normal tabular-nums'>{advancedSummary}</span>
              </button>
            </CollapsibleTrigger>
            <CollapsibleContent className='space-y-3 pt-3'>
              <ToggleRow
                id='rebind-only-unrebound'
                label='跳过已换绑账号'
                desc='仅在开启「轮换 2FA 密钥」时生效，已换绑账号仍会按需执行 OAuth 核验'
                checked={onlyUnrebound}
                disabled={!rotateSecret}
                onCheckedChange={setOnlyUnrebound}
              />
              <ToggleRow
                id='rebind-clear-chats'
                label='清理对话记录'
                desc='调用 PATCH /conversations 隐藏历史对话'
                checked={clearChats}
                onCheckedChange={setClearChats}
              />
              <ToggleRow
                id='rebind-logout-all'
                label='全设备登出（会吊销旧 OAuth）'
                desc='仅在 2FA 激活确认后执行；普通换绑无需开启，开启时建议同步启用自动补跑 OAuth'
                checked={logoutAll}
                onCheckedChange={setLogoutAll}
              />
              <div className='flex items-center justify-between gap-4 border-t pt-3'>
                <div>
                  <Label htmlFor='rebind-conc' className='text-sm font-medium'>
                    并发数
                  </Label>
                  <p className='text-xs text-muted-foreground'>范围 1–5，建议 1–2 降低登录风控概率</p>
                </div>
                <Input
                  id='rebind-conc'
                  type='number'
                  min={1}
                  max={5}
                  value={concurrency}
                  onChange={(e) => setConcurrency(e.target.value)}
                  className='h-8 w-20 text-right tabular-nums text-xs'
                />
              </div>
            </CollapsibleContent>
          </Collapsible>

          <p className='text-[11px] leading-relaxed text-muted-foreground'>
            保护机制：enroll 得到新密钥后会立刻写入待激活字段并保留旧密钥备份；若激活遇纯网络故障进入「待激活2FA」，不会执行全设备登出，可在账号详情查看并重新登录恢复。
          </p>
        </div>

        <DialogFooter className='shrink-0 border-t bg-background px-6 py-4'>
          <Button variant='outline' onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button disabled={busy || selectedIds.length === 0} onClick={() => void handleSubmit()}>
            <KeyRound className='mr-1.5 size-3.5' />
            {busy ? '启动中...' : rotateSecret ? '启动换绑 2FA' : '启动 OAuth 核验'}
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
