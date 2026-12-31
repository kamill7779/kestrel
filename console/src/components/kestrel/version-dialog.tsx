import { useState } from 'react'
import {
  ArrowRight,
  Check,
  Copy,
  ExternalLink,
  RefreshCw,
} from 'lucide-react'
import { toast } from 'sonner'
import { Logo } from '@/assets/logo'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { useRuntime } from '@/context/runtime-provider'
import { formatUnixTime, type VersionStatusResponse } from '@/lib/kestrel-api'

interface VersionDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

const DOCKER_UPGRADE_CMD = 'docker compose pull && docker compose up -d'

export function versionStatusBadge(info: VersionStatusResponse | null) {
  if (!info) {
    return {
      label: '未检查',
      className: 'text-muted-foreground',
    }
  }
  switch (info.status) {
    case 'update_available':
      return {
        label: `发现新版本 v${info.latest_version || ''}`,
        className: 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300',
      }
    case 'up_to_date':
      return {
        label: '已是最新版本',
        className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
      }
    case 'disabled':
      return {
        label: '已禁用更新检查',
        className: 'text-muted-foreground',
      }
    case 'unconfigured':
      return {
        label: '未配置更新源',
        className: 'text-muted-foreground',
      }
    default:
      return {
        label: '检查失败',
        className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
      }
  }
}

function formatIsoDate(raw?: string | null): string {
  if (!raw) return ''
  const ts = Date.parse(raw)
  if (!Number.isFinite(ts)) return raw
  return new Date(ts).toLocaleDateString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  })
}

export function VersionDialog({ open, onOpenChange }: VersionDialogProps) {
  const {
    versionInfo,
    checkingVersion,
    dismissedVersion,
    checkVersion,
    dismissUpdate,
  } = useRuntime()
  const [copied, setCopied] = useState(false)

  const currentVersion = versionInfo?.current_version || '1.0.0'
  const badge = versionStatusBadge(versionInfo)
  const latestVersion = versionInfo?.latest_version || ''
  const isDismissed = Boolean(latestVersion && dismissedVersion === latestVersion)

  const handleManualCheck = async () => {
    const res = await checkVersion(true)
    if (!res) {
      toast.error('无法连接服务端获取版本信息')
      return
    }
    if (res.status === 'update_available' && res.latest_version) {
      toast.success(`发现新版本 v${res.latest_version}`)
    } else if (res.status === 'up_to_date') {
      toast.success(`当前 v${res.current_version} 已是最新版本`)
    } else if (res.status === 'unconfigured') {
      toast.info('当前构建未配置更新仓库（可设 KESTREL_UPDATE_REPO=owner/repo）')
    } else if (res.status === 'disabled') {
      toast.info('更新检查已通过 KESTREL_UPDATE_CHECK=0 禁用')
    } else if (res.error) {
      toast.error(`检查更新失败：${res.error}`)
    }
  }

  const handleCopyUpgrade = async () => {
    try {
      await navigator.clipboard.writeText(DOCKER_UPGRADE_CMD)
      setCopied(true)
      toast.success('已复制 Docker 升级命令')
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      toast.error('复制失败，请手动选中命令复制')
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-md'>
        <DialogHeader>
          <div className='flex items-center gap-2.5'>
            <div className='flex size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground'>
              <Logo className='size-5' />
            </div>
            <div className='min-w-0'>
              <DialogTitle className='flex items-center gap-2 text-base'>
                <span>{versionInfo?.name || 'Kestrel'}</span>
                <span className='font-mono text-xs font-normal text-muted-foreground'>
                  v{currentVersion}
                  {versionInfo?.git_sha ? ` (${versionInfo.git_sha})` : ''}
                </span>
              </DialogTitle>
              <DialogDescription className='text-xs'>
                版本元信息与 GitHub Release 更新检查
              </DialogDescription>
            </div>
          </div>
        </DialogHeader>

        <div className='space-y-3 text-xs'>
          <div className='flex items-center justify-between gap-2 rounded-md border bg-muted/25 px-3 py-2.5'>
            <span className='text-muted-foreground'>更新状态</span>
            <Badge variant='outline' className={badge.className}>
              {badge.label}
            </Badge>
          </div>

          {versionInfo?.has_update && latestVersion && (
            <div className='space-y-2.5 rounded-md border border-amber-500/35 bg-amber-500/5 p-3'>
              <div className='flex items-center justify-between gap-2'>
                <div className='flex items-center gap-1.5 font-mono text-xs'>
                  <span className='text-muted-foreground'>v{currentVersion}</span>
                  <ArrowRight className='size-3 text-muted-foreground' />
                  <span className='font-semibold text-foreground'>v{latestVersion}</span>
                </div>
                {versionInfo.published_at && (
                  <span className='text-[11px] tabular-nums text-muted-foreground'>
                    发布于 {formatIsoDate(versionInfo.published_at)}
                  </span>
                )}
              </div>

              {versionInfo.release_notes && (
                <pre className='max-h-36 overflow-y-auto rounded border bg-background/80 p-2 font-sans text-[11px] leading-relaxed whitespace-pre-wrap text-muted-foreground'>
                  {versionInfo.release_notes}
                </pre>
              )}

              <div className='space-y-1'>
                <div className='text-[11px] text-muted-foreground'>Docker Compose 快速升级</div>
                <div className='flex items-center gap-1.5'>
                  <code className='flex-1 truncate rounded border bg-background px-2 py-1 font-mono text-[11px]'>
                    {DOCKER_UPGRADE_CMD}
                  </code>
                  <Button
                    type='button'
                    size='sm'
                    variant='outline'
                    className='h-7 shrink-0 px-2 text-xs'
                    onClick={() => void handleCopyUpgrade()}
                  >
                    {copied ? <Check className='size-3' /> : <Copy className='size-3' />}
                  </Button>
                </div>
              </div>

              <div className='flex flex-wrap items-center justify-between gap-2 pt-1'>
                <button
                  type='button'
                  className='text-[11px] text-muted-foreground underline-offset-2 hover:text-foreground hover:underline'
                  onClick={() => {
                    dismissUpdate(isDismissed ? '' : latestVersion)
                    if (!isDismissed) {
                      toast.info(`已暂不提示 v${latestVersion}（后续新版本仍会提醒）`)
                    }
                  }}
                >
                  {isDismissed ? '恢复此版本提示' : '暂不提醒此版本'}
                </button>
                {versionInfo.release_url && (
                  <Button size='sm' className='h-7 gap-1 px-2.5 text-xs' asChild>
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
            </div>
          )}

          {versionInfo?.status === 'unconfigured' && (
            <div className='rounded-md border bg-muted/20 p-2.5 leading-relaxed text-muted-foreground'>
              当前本地构建未内置上游仓库坐标。在 <code className='font-mono'>.env</code> 中设置{' '}
              <code className='font-mono text-foreground'>KESTREL_UPDATE_REPO=owner/repo</code>{' '}
              即可开启版本更新检查；通过 GitHub Actions 发布的镜像与二进制会自动注入所属仓库。
            </div>
          )}

          {versionInfo?.status === 'disabled' && (
            <div className='rounded-md border bg-muted/20 p-2.5 leading-relaxed text-muted-foreground'>
              已通过环境变量 <code className='font-mono text-foreground'>KESTREL_UPDATE_CHECK=0</code>{' '}
              关闭联网更新检查。
            </div>
          )}

          {versionInfo?.status === 'error' && versionInfo.error && (
            <div className='rounded-md border border-rose-500/30 bg-rose-500/10 p-2.5 leading-relaxed text-rose-700 dark:text-rose-300'>
              {versionInfo.error}
            </div>
          )}

          <div className='flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground'>
            <span>
              更新源：
              {versionInfo?.repo ? (
                <code className='font-mono text-foreground'>{versionInfo.repo}</code>
              ) : (
                '未配置'
              )}
            </span>
            <span className='tabular-nums'>
              上次检查：{versionInfo?.checked_at ? formatUnixTime(versionInfo.checked_at) : '—'}
            </span>
          </div>
        </div>

        <DialogFooter className='gap-2 sm:justify-between'>
          {versionInfo?.release_url && !versionInfo.has_update ? (
            <Button variant='ghost' size='sm' className='h-8 gap-1 text-xs' asChild>
              <a href={versionInfo.release_url} target='_blank' rel='noopener noreferrer'>
                发布历史
                <ExternalLink className='size-3' />
              </a>
            </Button>
          ) : (
            <span />
          )}
          <Button
            type='button'
            size='sm'
            variant='outline'
            className='h-8 gap-1.5 text-xs'
            disabled={checkingVersion}
            onClick={() => void handleManualCheck()}
          >
            <RefreshCw className={`size-3.5 ${checkingVersion ? 'animate-spin' : ''}`} />
            {checkingVersion ? '检查中...' : '检查更新'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
