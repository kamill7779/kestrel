import { useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  BadgeCheck,
  Copy,
  Eye,
  Fingerprint,
  Globe,
  KeyRound,
  Lock,
  Mail,
  MailCheck,
  MoreHorizontal,
  Phone,
  RotateCcw,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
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
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { StatusBadge } from '@/components/kestrel/status-badge'
import {
  formatUnixTime,
  PROXY_COUNTRY_OPTIONS,
  type AccountDetail,
  type RevealedAccount,
} from '@/lib/kestrel-api'

interface AccountDetailDrawerProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  detail: AccountDetail | null
  detailLoading?: boolean
  revealed: RevealedAccount | null
  probing: boolean
  qualifying: boolean
  webLoggingIn: boolean
  lockingCountry: boolean
  onReveal: () => Promise<void>
  onDispatchOAuth: (ids: number[]) => Promise<void>
  onWebLogin: (ids: number[]) => Promise<void>
  onQualification: (ids: number[]) => Promise<void>
  onHealthCheck: (ids: number[]) => Promise<void>
  onLockCountry: (ids: number[], country: string) => Promise<void>
  onShip: (ids: number[], ship: boolean) => Promise<void>
  onOpenRebind2fa: (id: number) => void
  onOpenRebindEmail: (id: number) => void
  onRestore: (ids: number[]) => Promise<void>
  onRequestDelete: (id: number, hard: boolean) => void
}

export function AccountDetailDrawer({
  open,
  onOpenChange,
  detail,
  detailLoading = false,
  revealed,
  probing,
  qualifying,
  webLoggingIn,
  lockingCountry,
  onReveal,
  onDispatchOAuth,
  onWebLogin,
  onQualification,
  onHealthCheck,
  onLockCountry,
  onShip,
  onOpenRebind2fa,
  onOpenRebindEmail,
  onRestore,
  onRequestDelete,
}: AccountDetailDrawerProps) {
  const [tab, setTab] = useState('overview')
  const [lockCountry, setLockCountry] = useState('US')

  useEffect(() => {
    if (!open) {
      setTab('overview')
    }
  }, [open, detail?.id])

  useEffect(() => {
    const cur = (
      detail?.route?.country ||
      detail?.device_profile?.country_code ||
      'US'
    ).toUpperCase()
    setLockCountry(
      PROXY_COUNTRY_OPTIONS.some((o) => o.code === cur) ? cur : 'US'
    )
  }, [detail?.id, detail?.route?.country, detail?.device_profile?.country_code])

  const copy = async (label: string, val: string) => {
    if (!val) return
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(val)
      } else {
        const ta = document.createElement('textarea')
        ta.value = val
        ta.setAttribute('readonly', '')
        ta.style.position = 'fixed'
        ta.style.opacity = '0'
        document.body.appendChild(ta)
        ta.select()
        const ok = document.execCommand('copy')
        document.body.removeChild(ta)
        if (!ok) throw new Error('clipboard copy blocked')
      }
      toast.success(`已复制 ${label}`)
    } catch {
      toast.error(`复制 ${label} 失败，请手动选中复制`)
    }
  }

  const canOAuth =
    !!detail && ['registered', 'imported'].includes(detail.status) && detail.has_totp

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className='flex w-full flex-col gap-0 p-0 sm:max-w-lg'>
        <SheetHeader className='space-y-3 border-b px-5 py-4 pr-12'>
          <div className='space-y-1'>
            <div className='flex items-center gap-1.5'>
              <SheetTitle className='truncate text-base font-semibold'>
                {detail?.email || '账号详情'}
              </SheetTitle>
              {detail?.email && (
                <Button
                  size='icon'
                  variant='ghost'
                  className='size-7 shrink-0'
                  aria-label='复制邮箱'
                  title='复制邮箱'
                  onClick={() => void copy('邮箱', detail.email)}
                >
                  <Copy className='size-3.5' />
                </Button>
              )}
            </div>
            <SheetDescription className='flex flex-wrap items-center gap-x-2 gap-y-1 text-xs'>
              <span className='tabular-nums'>#{detail?.id ?? '—'}</span>
              {detail && (
                <>
                  <span>·</span>
                  <span>{detail.source === 'import' ? '手动导入' : '产号注册'}</span>
                  {detail.group_name && (
                    <>
                      <span>·</span>
                      <span>{detail.group_name}</span>
                    </>
                  )}
                </>
              )}
            </SheetDescription>
          </div>

          {detail && (
            <div className='flex flex-wrap items-center gap-2'>
              {detail.deleted_at > 0 ? (
                <>
                  <Button size='sm' variant='outline' className='h-8 text-xs' onClick={() => void onRestore([detail.id])}>
                    <RotateCcw className='mr-1.5 size-3.5' />
                    恢复账号
                  </Button>
                  <Button
                    size='sm'
                    variant='destructive'
                    className='h-8 text-xs'
                    onClick={() => onRequestDelete(detail.id, true)}
                  >
                    <Trash2 className='mr-1.5 size-3.5' />
                    彻底删除
                  </Button>
                </>
              ) : (
                <>
                  <Button
                    size='sm'
                    className='h-8 text-xs'
                    disabled={!canOAuth}
                    title={
                      detail.phone?.status === 'oauth_complete'
                        ? '重新登录并刷新新 OAuth tokens（复用已绑手机号）'
                        : detail.phone?.status === 'oauth_expired'
                          ? '使用当前邮箱与原 2FA 补跑 OAuth（复用已绑手机号）'
                          : undefined
                    }
                    onClick={() => void onDispatchOAuth([detail.id])}
                  >
                    <Phone className='mr-1.5 size-3.5' />
                    {detail.phone?.status === 'oauth_complete'
                      ? '重新 OAuth'
                      : detail.phone?.status === 'oauth_expired'
                        ? '补跑 OAuth'
                        : '执行 OAuth'}
                  </Button>
                  <Button
                    size='sm'
                    variant='outline'
                    className='h-8 text-xs'
                    disabled={webLoggingIn || !detail.has_password}
                    title='原生 ChatGPT Web 登录刷新网页 AT 与 Session Cookie（免手机接码）'
                    onClick={() => void onWebLogin([detail.id])}
                  >
                    <Globe className='mr-1.5 size-3.5' />
                    {webLoggingIn ? '登录中...' : '刷新网页 AT'}
                  </Button>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button size='sm' variant='outline' className='h-8 px-2.5 text-xs'>
                        <MoreHorizontal className='mr-1 size-3.5' />
                        更多
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align='end' className='w-44'>
                      <DropdownMenuItem
                        disabled={qualifying}
                        onClick={() => void onQualification([detail.id])}
                      >
                        <BadgeCheck className='mr-2 size-3.5' />
                        资格检测
                      </DropdownMenuItem>
                      <DropdownMenuItem
                        disabled={probing}
                        onClick={() => void onHealthCheck([detail.id])}
                      >
                        <Activity className='mr-2 size-3.5' />
                        AT 测活
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem onClick={() => onOpenRebind2fa(detail.id)}>
                        <KeyRound className='mr-2 size-3.5' />
                        换绑 2FA
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => onOpenRebindEmail(detail.id)}>
                        <MailCheck className='mr-2 size-3.5' />
                        换绑邮箱
                      </DropdownMenuItem>
                      {Boolean(detail.trial_to_plus_at && detail.trial_to_plus_at > 0) && (
                        <>
                          <DropdownMenuSeparator />
                          <DropdownMenuItem
                            onClick={() => void onShip([detail.id], !(detail.shipped_at && detail.shipped_at > 0))}
                          >
                            <BadgeCheck className='mr-2 size-3.5' />
                            {detail.shipped_at && detail.shipped_at > 0 ? '撤销出库' : '标记出库'}
                          </DropdownMenuItem>
                        </>
                      )}
                      <DropdownMenuSeparator />
                      <DropdownMenuItem
                        className='text-rose-600 focus:text-rose-600'
                        onClick={() => onRequestDelete(detail.id, false)}
                      >
                        <Trash2 className='mr-2 size-3.5' />
                        移入回收站
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </>
              )}
            </div>
          )}
        </SheetHeader>

        {!detail && detailLoading ? (
          <div className='flex-1 space-y-4 p-5'>
            <Skeleton className='h-9 w-full' />
            <div className='space-y-2.5'>
              <Skeleton className='h-4 w-28' />
              <Skeleton className='h-5 w-full' />
              <Skeleton className='h-5 w-5/6' />
              <Skeleton className='h-5 w-4/6' />
            </div>
            <div className='space-y-2.5 border-t pt-4'>
              <Skeleton className='h-4 w-24' />
              <Skeleton className='h-5 w-full' />
              <Skeleton className='h-5 w-3/4' />
            </div>
          </div>
        ) : detail ? (
          <Tabs
            value={tab}
            onValueChange={setTab}
            className='flex min-h-0 flex-1 flex-col'
          >
            <div className='border-b px-5 py-2.5'>
              <TabsList className='grid w-full grid-cols-3'>
                <TabsTrigger value='overview' className='text-xs'>
                  概览与资格
                </TabsTrigger>
                <TabsTrigger value='network' className='text-xs'>
                  出口与指纹
                </TabsTrigger>
                <TabsTrigger value='secrets' className='text-xs'>
                  敏感凭据
                </TabsTrigger>
              </TabsList>
            </div>

            <div className='flex-1 overflow-y-auto px-5 py-4 text-sm'>
              <TabsContent value='overview' className='mt-0 space-y-4'>
                <AccountAlerts
                  detail={detail}
                  canOAuth={canOAuth}
                  onDispatchOAuth={() => void onDispatchOAuth([detail.id])}
                />

                <DetailSection title='账号与邮箱'>
                  <DetailRow label='账号状态'>
                    <StatusBadge value={detail.status} />
                  </DetailRow>
                  <DetailRow label='邮箱取码'>
                    <span className='flex items-center gap-1.5 truncate font-mono text-xs'>
                      <Mail className='size-3.5 shrink-0 text-muted-foreground' />
                      <span className='truncate'>{detail.mailbox_preview || '无'}</span>
                    </span>
                  </DetailRow>
                  {detail.gmail_activation && (
                    <div className='space-y-1 rounded-md border bg-muted/30 px-2.5 py-2 text-xs'>
                      <div className='flex items-center justify-between gap-2'>
                        <span className='text-muted-foreground'>Gmail 临时通道</span>
                        <div className='flex items-center gap-1.5'>
                          <Badge variant='outline' className='text-[10px]'>
                            {detail.gmail_activation.is_alias ? '+alias 子号' : '根母号'}
                          </Badge>
                          <Badge
                            variant='outline'
                            className={
                              detail.gmail_activation.usable
                                ? 'border-emerald-500/30 bg-emerald-500/10 text-[10px] text-emerald-700 dark:text-emerald-300'
                                : 'text-[10px] text-muted-foreground'
                            }
                          >
                            {detail.gmail_activation.usable
                              ? '可继续收码'
                              : detail.gmail_activation.expired
                                ? '已过期'
                                : '窗口已用尽'}
                          </Badge>
                        </div>
                      </div>
                      <div className='flex items-center justify-between text-[11px] text-muted-foreground'>
                        <span className='tabular-nums'>
                          收码 {detail.gmail_activation.used_codes_count}/{detail.gmail_activation.max_code_windows}
                          {' · '}裂变 {detail.gmail_activation.children_done}/{detail.gmail_activation.fission_capacity}
                        </span>
                        <span className='font-mono'>
                          到期 {formatUnixTime(detail.gmail_activation.expires_at)}
                        </span>
                      </div>
                    </div>
                  )}
                  <DetailRow label='2FA 换绑'>
                    <div className='flex items-center gap-1.5 text-xs'>
                      {detail.totp_rebind_status ? (
                        <StatusBadge value={detail.totp_rebind_status} />
                      ) : (
                        <span className='text-muted-foreground'>未换绑</span>
                      )}
                      {detail.totp_rebound_at > 0 && (
                        <span className='tabular-nums text-muted-foreground'>
                          {formatUnixTime(detail.totp_rebound_at)}
                        </span>
                      )}
                    </div>
                  </DetailRow>
                  <DetailRow label='邮箱换绑'>
                    <div className='flex items-center gap-1.5 text-xs'>
                      {detail.email_rebind_status ? (
                        <StatusBadge value={detail.email_rebind_status} />
                      ) : (
                        <span className='text-muted-foreground'>未换绑</span>
                      )}
                      {detail.email_rebound_at > 0 && (
                        <span className='tabular-nums text-muted-foreground'>
                          {formatUnixTime(detail.email_rebound_at)}
                        </span>
                      )}
                    </div>
                  </DetailRow>
                  {detail.prev_email && (
                    <DetailRow label='原邮箱'>
                      <span className='truncate font-mono text-xs'>{detail.prev_email}</span>
                    </DetailRow>
                  )}
                  {detail.pending_new_email && (
                    <DetailRow label='待核实新邮箱'>
                      <span className='truncate font-mono text-xs text-amber-700 dark:text-amber-300'>
                        {detail.pending_new_email}
                      </span>
                    </DetailRow>
                  )}
                </DetailSection>

                <DetailSection title='资格与测活'>
                  <DetailRow label='AT 测活 / 套餐'>
                    <div className='flex items-center gap-1.5'>
                      <StatusBadge value={detail.health_status || 'unchecked'} />
                      {detail.plan_type && (
                        <Badge variant='secondary' className='text-xs'>
                          {detail.plan_type}
                        </Badge>
                      )}
                    </div>
                  </DetailRow>
                  {(detail.trial_eligibility || detail.health_error) && (
                    <DetailRow label='试用 / 诊断'>
                      <span className='truncate font-mono text-xs'>
                        {detail.trial_eligibility || '—'}
                        {detail.health_error ? ` · ${detail.health_error}` : ''}
                      </span>
                    </DetailRow>
                  )}
                  <DetailRow label='优惠 / 试用资格'>
                    <span className='font-mono text-xs'>
                      {detail.qualification?.promotion_state
                        ? `${detail.qualification.promotion_label || detail.qualification.promotion_state} (${detail.qualification.promotion_state})`
                        : '未检测'}
                    </span>
                  </DetailRow>
                  <DetailRow label='支付资格'>
                    <span className='font-mono text-xs'>
                      {detail.qualification?.payment_qualification_state
                        ? `${detail.qualification.payment_qualification_label || detail.qualification.payment_qualification_state} (${detail.qualification.payment_qualification_state})`
                        : '未检测'}
                    </span>
                  </DetailRow>
                  {(Boolean(detail.trial_to_plus_at && detail.trial_to_plus_at > 0) ||
                    Boolean(detail.shipped_at && detail.shipped_at > 0)) && (
                    <DetailRow label='转正 / 出库'>
                      <div className='flex flex-wrap items-center gap-1.5 text-xs'>
                        {detail.trial_to_plus_at && detail.trial_to_plus_at > 0 ? (
                          <Badge
                            variant='outline'
                            className='border-emerald-500/30 bg-emerald-500/10 text-[11px] text-emerald-700 dark:text-emerald-300'
                          >
                            转正Plus · {formatUnixTime(detail.trial_to_plus_at)}
                          </Badge>
                        ) : null}
                        {detail.shipped_at && detail.shipped_at > 0 ? (
                          <Badge
                            variant='outline'
                            className='border-sky-500/30 bg-sky-500/10 text-[11px] text-sky-700 dark:text-sky-300'
                          >
                            已出库 · {formatUnixTime(detail.shipped_at)}
                          </Badge>
                        ) : (
                          <Badge variant='outline' className='text-[11px] text-muted-foreground'>
                            未出库
                          </Badge>
                        )}
                      </div>
                    </DetailRow>
                  )}
                </DetailSection>

                <DetailSection title='手机与 OAuth'>
                  <DetailRow label='绑定状态'>
                    {detail.phone ? (
                      <StatusBadge value={detail.phone.status} />
                    ) : (
                      <span className='text-xs text-muted-foreground'>未绑定</span>
                    )}
                  </DetailRow>
                  <DetailRow label='OAuth 核验'>
                    <div className='flex items-center gap-1.5 text-xs'>
                      {detail.oauth_check_status === 'valid' ? (
                        <Badge variant='outline' className='border-emerald-500/30 bg-emerald-500/10 text-[11px] text-emerald-700 dark:text-emerald-300'>
                          有效
                        </Badge>
                      ) : detail.oauth_check_status === 'invalid' ? (
                        <Badge variant='outline' className='border-rose-500/30 bg-rose-500/10 text-[11px] text-rose-700 dark:text-rose-300'>
                          已失效，需补跑
                        </Badge>
                      ) : detail.oauth_check_status === 'missing' ? (
                        <Badge variant='outline' className='border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-700 dark:text-amber-300'>
                          缺少 OAuth 凭据
                        </Badge>
                      ) : detail.oauth_check_status === 'unknown' ? (
                        <Badge variant='outline' className='text-[11px] text-muted-foreground'>
                          待重检
                        </Badge>
                      ) : (
                        <span className='text-muted-foreground'>未核验</span>
                      )}
                      {detail.oauth_checked_at > 0 && (
                        <span className='tabular-nums text-muted-foreground'>
                          {formatUnixTime(detail.oauth_checked_at)}
                        </span>
                      )}
                    </div>
                  </DetailRow>
                  {detail.phone && (
                    <>
                      <DetailRow label='脱敏号码'>
                        <span className='font-mono text-xs'>
                          {detail.phone.phone_number_masked || '—'}
                        </span>
                      </DetailRow>
                      <DetailRow label='供应商 / 订单'>
                        <span className='font-mono text-xs'>
                          {detail.phone.provider || '—'} / {detail.phone.activation_id || '—'}
                        </span>
                      </DetailRow>
                      {detail.phone.has_oauth_tokens && (
                        <DetailRow label='AT 手机声明'>
                          {detail.phone.at_phone_verified ? (
                            <Badge variant='outline' className='border-emerald-500/30 bg-emerald-500/10 text-[11px] text-emerald-700 dark:text-emerald-300'>
                              含 phone_number_verified
                            </Badge>
                          ) : (
                            <Badge variant='outline' className='border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-700 dark:text-amber-300'>
                              未含（刷新态 AT）
                            </Badge>
                          )}
                        </DetailRow>
                      )}
                    </>
                  )}
                </DetailSection>
              </TabsContent>

              <TabsContent value='network' className='mt-0 space-y-4 text-xs'>
                <DetailSection
                  title='出口路由'
                  icon={<Globe className='size-3.5 text-muted-foreground' />}
                >
                  {detail.route ? (
                    <>
                      <DetailRow label='出口国家 / 实测'>
                        <div className='flex items-center gap-1.5'>
                          <Badge
                            variant='outline'
                            className='border-sky-500/35 bg-sky-500/10 px-1.5 py-0 font-mono text-[11px] text-sky-700 dark:text-sky-300'
                          >
                            {detail.route.country || '—'}
                          </Badge>
                          {detail.route.last_country && (
                            <Badge
                              variant='outline'
                              className={
                                detail.route.country &&
                                detail.route.last_country !== detail.route.country
                                  ? 'border-amber-500/40 bg-amber-500/10 px-1.5 py-0 font-mono text-[11px] text-amber-700 dark:text-amber-300'
                                  : 'px-1.5 py-0 font-mono text-[11px] text-muted-foreground'
                              }
                            >
                              实测 {detail.route.last_country}
                            </Badge>
                          )}
                        </div>
                      </DetailRow>
                      <DetailRow label='路由模式 / 来源'>
                        <span className='font-mono'>
                          {detail.route.proxy_mode === 'dynamic_sid'
                            ? '动态 {sid}'
                            : detail.route.proxy_mode === 'static_direct'
                              ? '静态固定代理'
                              : detail.route.proxy_mode || '—'}
                          {detail.route.proxy_source
                            ? ` · ${
                                detail.route.proxy_source === 'registration_preflight'
                                  ? '注册门禁'
                                  : detail.route.proxy_source === 'legacy_backfill'
                                    ? '老号补绑'
                                    : detail.route.proxy_source === 'manual_lock'
                                      ? '手动锁定'
                                      : detail.route.proxy_source
                              }`
                            : ''}
                        </span>
                      </DetailRow>
                      {detail.route.exit_ip && (
                        <DetailRow label='审计出口 IP'>
                          <div className='flex items-center gap-1'>
                            <code className='rounded bg-muted px-1.5 py-0.5 font-mono'>
                              {detail.route.exit_ip}
                            </code>
                            <Button
                              size='icon'
                              variant='ghost'
                              className='size-7'
                              aria-label='复制出口 IP'
                              title='复制出口 IP'
                              onClick={() => void copy('出口 IP', detail.route?.exit_ip || '')}
                            >
                              <Copy className='size-3.5' />
                            </Button>
                          </div>
                        </DetailRow>
                      )}
                      {detail.route.org && (
                        <DetailRow label='ASN / ISP'>
                          <span className='truncate text-right font-mono' title={detail.route.org}>
                            {detail.route.org}
                          </span>
                        </DetailRow>
                      )}
                      <DetailRow label='绑定 / 最近校验'>
                        <span className='tabular-nums text-muted-foreground'>
                          {detail.route.bound_at ? formatUnixTime(detail.route.bound_at) : '—'}
                          {' / '}
                          {detail.route.last_checked_at
                            ? formatUnixTime(detail.route.last_checked_at)
                            : '—'}
                        </span>
                      </DetailRow>
                    </>
                  ) : (
                    <p className='text-muted-foreground'>
                      尚无出口路由记录；首次测活、资格检测、OAuth 或换绑时将按实测出口自动补绑。
                    </p>
                  )}
                  {detail.deleted_at === 0 && (
                    <div className='mt-2 space-y-1.5 border-t pt-2.5'>
                      <div className='flex items-center justify-between gap-2'>
                        <span className='text-muted-foreground'>手动锁定国家</span>
                        <div className='flex items-center gap-1.5'>
                          <Select value={lockCountry} onValueChange={setLockCountry}>
                            <SelectTrigger className='h-7 w-32 text-xs'>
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
                          <Button
                            size='sm'
                            variant='outline'
                            className='h-7 px-2.5 text-xs'
                            disabled={lockingCountry}
                            onClick={() => void onLockCountry([detail.id], lockCountry)}
                          >
                            <Lock className='mr-1 size-3' />
                            {lockingCountry ? '锁定中...' : '锁定'}
                          </Button>
                        </div>
                      </div>
                      <p className='text-[11px] text-muted-foreground'>
                        锁定后同步更新设备指纹的国家、时区与语言；后续后链路任务固定走该国家出口。
                      </p>
                    </div>
                  )}
                </DetailSection>

                <DetailSection
                  title='设备指纹'
                  icon={<Fingerprint className='size-3.5 text-muted-foreground' />}
                >
                  {detail.device_profile ? (
                    <>
                      <DetailRow label='设备画像 ID'>
                        <span className='font-mono'>
                          {detail.device_profile.fingerprint_id}
                          {detail.oai_did_prefix ? ` · did:${detail.oai_did_prefix}` : ''}
                        </span>
                      </DetailRow>
                      <DetailRow label='TLS / 浏览器'>
                        <span className='font-mono'>
                          {detail.device_profile.emulation || `Chrome${detail.device_profile.chrome_major}`}
                          {detail.device_profile.chrome_full_version
                            ? ` (${detail.device_profile.chrome_full_version})`
                            : ''}
                          {detail.device_profile.platform ? ` · ${detail.device_profile.platform}` : ''}
                        </span>
                      </DetailRow>
                      <DetailRow label='国家 / 时区 / 语言'>
                        <span className='truncate font-mono'>
                          {[
                            detail.device_profile.country_code || 'DEFAULT',
                            detail.device_profile.timezone,
                            detail.device_profile.lang,
                          ]
                            .filter(Boolean)
                            .join(' · ')}
                        </span>
                      </DetailRow>
                      <DetailRow label='屏幕 / 硬件'>
                        <span className='font-mono'>
                          {detail.device_profile.screen} @{detail.device_profile.device_pixel_ratio}x ·{' '}
                          {detail.device_profile.hardware_concurrency}核 /{' '}
                          {detail.device_profile.device_memory}GB
                        </span>
                      </DetailRow>
                      {detail.device_profile.accept_language && (
                        <DetailRow label='Accept-Language'>
                          <span
                            className='truncate text-right font-mono text-muted-foreground'
                            title={detail.device_profile.accept_language}
                          >
                            {detail.device_profile.accept_language}
                          </span>
                        </DetailRow>
                      )}
                      {detail.device_profile.user_agent && (
                        <DetailRow label='User-Agent'>
                          <span
                            className='truncate text-right font-mono text-[11px] text-muted-foreground'
                            title={detail.device_profile.user_agent}
                          >
                            {detail.device_profile.user_agent}
                          </span>
                        </DetailRow>
                      )}
                    </>
                  ) : (
                    <p className='text-muted-foreground'>
                      尚无持久化设备指纹；首次后链路操作时将生成并固定复用。
                    </p>
                  )}
                </DetailSection>
              </TabsContent>

              <TabsContent value='secrets' className='mt-0 space-y-4'>
                {!revealed ? (
                  <div className='flex flex-col items-center gap-3 rounded-md border border-dashed px-4 py-10 text-center'>
                    <p className='max-w-xs text-xs text-muted-foreground'>
                      明文密码、TOTP、邮箱凭证与 Token 仅在点击后按需解密，关闭抽屉后即刻销毁内存视图。
                    </p>
                    <Button size='sm' variant='outline' onClick={() => void onReveal()}>
                      <Eye className='mr-1.5 size-3.5' />
                      读取敏感凭据
                    </Button>
                  </div>
                ) : (
                  <div className='space-y-2.5 rounded-md border border-amber-500/30 bg-amber-500/5 p-3.5'>
                    <div className='text-xs font-medium text-amber-800 dark:text-amber-200'>
                      明文凭据（关闭抽屉自动清除）
                    </div>
                    <SecretLine label='密码' value={revealed.password} onCopy={copy} />
                    <SecretLine label='TOTP' value={revealed.totp_secret} onCopy={copy} />
                    <SecretLine label='待激活 2FA' value={revealed.pending_totp_secret} onCopy={copy} />
                    <SecretLine label='旧 2FA' value={revealed.prev_totp_secret} onCopy={copy} />
                    <SecretLine label='邮箱凭证' value={revealed.mailbox_ref} onCopy={copy} />
                    <SecretLine label='手机号' value={revealed.phone_number} onCopy={copy} />
                    <SecretLine label='Web AT' value={revealed.access_token} onCopy={copy} />
                    <SecretLine label='OAuth AT' value={revealed.oauth_access_token} onCopy={copy} />
                    <SecretLine label='OAuth RT' value={revealed.oauth_refresh_token} onCopy={copy} />
                  </div>
                )}
              </TabsContent>
            </div>
          </Tabs>
        ) : null}
      </SheetContent>
    </Sheet>
  )
}

function AccountAlerts({
  detail,
  canOAuth,
  onDispatchOAuth,
}: {
  detail: AccountDetail
  canOAuth: boolean
  onDispatchOAuth: () => void
}) {
  const alerts: React.ReactNode[] = []

  if (detail.totp_rebind_status === 'pending_activation') {
    alerts.push(
      <div
        key='totp_pending'
        className='flex gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200'
      >
        <AlertTriangle className='mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400' />
        <div className='space-y-1'>
          <div className='font-medium'>新 2FA 密钥已生成但未确认激活</div>
          <p className='leading-relaxed opacity-90'>
            可在「敏感凭据」查看待激活 2FA；若远端旧因子已移除，重新发起「换绑 2FA」即可恢复。
          </p>
        </div>
      </div>
    )
  }

  if (detail.totp_rebind_status === 'mfa_cleared') {
    alerts.push(
      <div
        key='mfa_cleared'
        className='flex gap-2 rounded-md border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-900 dark:text-rose-200'
      >
        <AlertTriangle className='mt-0.5 size-4 shrink-0 text-rose-600 dark:text-rose-400' />
        <div className='space-y-1'>
          <div className='font-medium'>旧 2FA 因子已移除，生成新密钥失败</div>
          <p className='leading-relaxed opacity-90'>
            请确保具备邮箱取码凭证后重新发起「换绑 2FA」以自动生成并激活新因子。
          </p>
        </div>
      </div>
    )
  }

  if (
    detail.email_rebind_status === 'rebound' &&
    (detail.oauth_check_status === 'invalid' || detail.phone?.status === 'oauth_expired')
  ) {
    alerts.push(
      <div
        key='email_rebound_oauth_expired'
        className='flex gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200'
      >
        <AlertTriangle className='mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400' />
        <div className='space-y-1.5'>
          <div className='font-medium'>邮箱已换绑，原 OAuth 已失效</div>
          <p className='leading-relaxed opacity-90'>
            使用新邮箱 + 原 2FA 补跑一次 OAuth 即可恢复（复用已绑手机号，不新租短信）。
          </p>
          <Button
            size='sm'
            variant='outline'
            className='h-6 px-2 text-[11px]'
            disabled={!canOAuth}
            onClick={onDispatchOAuth}
          >
            <Phone className='mr-1 size-3' />
            立即补跑 OAuth
          </Button>
        </div>
      </div>
    )
  }

  if (detail.email_rebind_status === 'pending_verify') {
    alerts.push(
      <div
        key='email_pending_verify'
        className='flex gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200'
      >
        <AlertTriangle className='mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400' />
        <div className='space-y-1'>
          <div className='font-medium'>邮箱换绑提交未决（待核实）</div>
          <p className='leading-relaxed opacity-90'>
            已提交新邮箱{detail.pending_new_email ? `（${detail.pending_new_email}）` : ''}验证码但网络超时，请核实后再操作。
          </p>
        </div>
      </div>
    )
  }

  if (detail.email_rebind_status === 'relogin_pending') {
    alerts.push(
      <div
        key='email_relogin'
        className='flex gap-2 rounded-md border border-blue-500/35 bg-blue-500/10 p-3 text-xs text-blue-900 dark:text-blue-200'
      >
        <AlertTriangle className='mt-0.5 size-4 shrink-0 text-blue-600 dark:text-blue-400' />
        <div className='space-y-1'>
          <div className='font-medium'>邮箱已切换，待新邮箱重登验收</div>
          <p className='leading-relaxed opacity-90'>
            再次发起「换绑邮箱」将直接补跑重登并刷新 Web AT，不消耗新邮箱池配额。
          </p>
        </div>
      </div>
    )
  }

  if (detail.email_rebind_status === 'not_eligible') {
    alerts.push(
      <div
        key='email_not_eligible'
        className='rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground'
      >
        OpenAI 返回暂不支持换绑邮箱（eligible=false），未消耗邮箱池。
      </div>
    )
  }

  if (alerts.length === 0) return null
  return <div className='space-y-2'>{alerts}</div>
}

function DetailSection({
  title,
  icon,
  children,
}: {
  title: string
  icon?: React.ReactNode
  children: React.ReactNode
}) {
  return (
    <div className='space-y-2.5 border-b pb-4 last:border-b-0 last:pb-0'>
      <div className='flex items-center gap-1.5 text-xs font-medium text-foreground'>
        {icon}
        <span>{title}</span>
      </div>
      <div className='space-y-2'>{children}</div>
    </div>
  )
}

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className='flex items-center justify-between gap-3 text-xs'>
      <span className='shrink-0 text-muted-foreground'>{label}</span>
      <div className='min-w-0 text-right'>{children}</div>
    </div>
  )
}

function SecretLine({
  label,
  value,
  onCopy,
}: {
  label: string
  value: string
  onCopy: (label: string, val: string) => void
}) {
  if (!value) return null
  return (
    <div className='flex items-center justify-between gap-2 text-xs'>
      <span className='w-16 shrink-0 text-muted-foreground'>{label}</span>
      <code className='min-w-0 flex-1 truncate rounded bg-background/80 px-1.5 py-0.5 font-mono'>
        {value}
      </code>
      <Button
        size='icon'
        variant='ghost'
        className='size-7 shrink-0'
        aria-label={`复制${label}`}
        title={`复制${label}`}
        onClick={() => onCopy(label, value)}
      >
        <Copy className='size-3.5' />
      </Button>
    </div>
  )
}
