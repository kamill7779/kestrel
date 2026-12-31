import { Badge } from '@/components/ui/badge'

const STATUS_MAP: Record<string, { label: string; className: string }> = {
  // run / task / account / order unified palette
  running: {
    label: '运行中',
    className: 'border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300',
  },
  draining: {
    label: '优雅停机中',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  waiting_io: {
    label: '等待回执',
    className: 'border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300',
  },
  queued: {
    label: '排队中',
    className: 'border-border bg-muted text-muted-foreground',
  },
  completed: {
    label: '已完成',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  succeeded: {
    label: '成功',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  done: {
    label: '已确认',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  available: {
    label: '可用',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  leased: {
    label: '注册中',
    className: 'border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300',
  },
  registered: {
    label: '完整 2FA',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  imported: {
    label: '已导入',
    className: 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300',
  },
  email_otp_missing: {
    label: '缺邮箱二验',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  code_ready_recovery: {
    label: '保留码恢复中',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  alive: {
    label: '存活',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  unchecked: {
    label: '未测活',
    className: 'border-border bg-muted text-muted-foreground',
  },
  rebound: {
    label: '已换绑',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  pending_verify: {
    label: '待核实换绑',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  relogin_pending: {
    label: '待重登验收',
    className: 'border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300',
  },
  not_eligible: {
    label: '不支持换绑',
    className: 'border-border bg-muted text-muted-foreground',
  },
  pending_activation: {
    label: '待激活2FA',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  mfa_cleared: {
    label: '已清旧因子',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  oauth_expired: {
    label: 'OAuth 失效',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  oauth_complete: {
    label: '手机+OAuth 成品',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  validated: {
    label: '已绑手机待换Token',
    className: 'border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300',
  },
  pending: {
    label: '待处理',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  pending_otp: {
    label: '待邮箱验证',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  '2fa_pending': {
    label: '2FA 进行中',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  registered_no_2fa: {
    label: '缺 2FA',
    className: 'border-orange-500/30 bg-orange-500/10 text-orange-700 dark:text-orange-300',
  },
  registered_no_token: {
    label: '缺 AT',
    className: 'border-orange-500/30 bg-orange-500/10 text-orange-700 dark:text-orange-300',
  },
  mfa_needs_recovery: {
    label: 'MFA 待核实',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  recover_blocked: {
    label: '恢复受阻',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  needs_review: {
    label: '需人工核实',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  failed: {
    label: '失败',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  stopped: {
    label: '已停止',
    className: 'border-border bg-muted text-muted-foreground',
  },
  cancelled: {
    label: '已取消',
    className: 'border-border bg-muted text-muted-foreground',
  },
  rate_limited: {
    label: '限流冷却',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  validate_rate_limited: {
    label: '校验限流',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  rented: {
    label: '已租号',
    className: 'border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300',
  },
  code_sent: {
    label: '已发码待收',
    className: 'border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300',
  },
  sms_timeout: {
    label: '等码超时',
    className: 'border-orange-500/30 bg-orange-500/10 text-orange-700 dark:text-orange-300',
  },
  sms_poll_failed: {
    label: '收码失败',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  send_failed: {
    label: '发码失败',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  validate_failed: {
    label: '校验失败',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  interrupted: {
    label: '重启中断',
    className: 'border-border bg-muted text-muted-foreground',
  },
  dry_run: {
    label: 'Dry-run',
    className: 'border-border bg-muted text-muted-foreground',
  },
  live: {
    label: '真实执行',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
  enabled: {
    label: '已启用',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  disabled: {
    label: '已停用',
    className: 'border-border bg-muted text-muted-foreground',
  },
}

export function StatusBadge({ value }: { value: string }) {
  const key = (value || '').trim().toLowerCase()
  const meta = STATUS_MAP[key]
  if (!meta) {
    return (
      <Badge variant='outline' className='font-normal'>
        {value || '—'}
      </Badge>
    )
  }
  return (
    <Badge variant='outline' className={`font-medium ${meta.className}`}>
      {meta.label}
    </Badge>
  )
}
