import { useState } from 'react'
import { AlertTriangle, Download } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { kestrelApi } from '@/lib/kestrel-api'

type ExportMode =
  | 'sub2api'
  | 'cpa'
  | 'phone_oauth'
  | 'oauth_tokens'
  | 'at_lines'
  | 'credentials_2fa'
  | 'credentials_2fa_mail'
type ExportFormat = 'zip' | 'json' | 'txt' | 'tsv' | 'csv'

interface Props {
  open: boolean
  onOpenChange: (open: boolean) => void
  selectedIds: number[]
  expiredOauthCount?: number
  allFilteredSelected?: boolean
  filterSummary?: string
}

function base64ToBlob(b64: string, mime: string): Blob {
  const bin = atob(b64)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i)
  }
  return new Blob([bytes], { type: mime })
}

export function AccountExportDialog({
  open,
  onOpenChange,
  selectedIds,
  expiredOauthCount = 0,
  allFilteredSelected = false,
  filterSummary = '',
}: Props) {
  const [mode, setMode] = useState<ExportMode>('sub2api')
  const [format, setFormat] = useState<ExportFormat>('json')
  const [busy, setBusy] = useState(false)

  const oauthOnlyMode = mode === 'sub2api' || mode === 'cpa'
  const atLinesMode = mode === 'at_lines'

  const handleModeChange = (next: ExportMode) => {
    setMode(next)
    if (next === 'sub2api' || next === 'cpa') {
      if (format !== 'json' && format !== 'zip') setFormat('json')
    } else if (next === 'at_lines') {
      setFormat('txt')
    } else if (format === 'zip') {
      setFormat('txt')
    }
  }

  const handleDownload = async () => {
    if (selectedIds.length === 0) return
    setBusy(true)
    try {
      const res = await kestrelApi.batchExportAccounts({
        ids: selectedIds,
        mode,
        format,
      })
      if (res.exported === 0) {
        const exp = res.skip_counts.oauth_expired || 0
        const missMail = res.skip_counts.missing_mailbox || 0
        toast.warning(
          `没有符合条件的账号可导出（缺凭据 ${res.skip_counts.missing_credentials}${missMail > 0 ? `，缺邮箱URL ${missMail}` : ''}，缺 OAuth ${res.skip_counts.missing_oauth}${exp > 0 ? `，OAuth 已失效 ${exp}` : ''}）`
        )
        return
      }
      const blob = res.is_base64
        ? base64ToBlob(res.content, 'application/zip')
        : new Blob([res.content], {
            type:
              format === 'json'
                ? 'application/json;charset=utf-8'
                : format === 'csv'
                  ? 'text/csv;charset=utf-8'
                  : 'text/plain;charset=utf-8',
          })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = res.filename
      a.click()
      URL.revokeObjectURL(url)
      const exp = res.skip_counts.oauth_expired || 0
      const missMail = res.skip_counts.missing_mailbox || 0
      const skipMsg =
        res.skipped > 0
          ? `（跳过 ${res.skipped}：缺凭据 ${res.skip_counts.missing_credentials}${missMail > 0 ? ` / 缺邮箱URL ${missMail}` : ''} / 缺 OAuth ${res.skip_counts.missing_oauth}${exp > 0 ? ` / OAuth 已失效 ${exp}` : ''}）`
          : ''
      toast.success(`已下载 ${res.filename}：导出 ${res.exported} 条${skipMsg}`)
      onOpenChange(false)
    } catch (err) {
      toast.error(`导出失败：${(err as Error).message}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-md'>
        <DialogHeader>
          <DialogTitle>
            {allFilteredSelected ? '批量导出当前筛选的全部账号' : '批量导出已选账号'}
          </DialogTitle>
          <DialogDescription>
            已选择{' '}
            <span className='font-medium tabular-nums text-foreground'>
              {selectedIds.length.toLocaleString()}
            </span>{' '}
            条账号
            {allFilteredSelected && filterSummary ? `（${filterSummary}）` : ''}
            ；sub2api 与 CPA 严格仅导出完整 OAuth（含 AT+RT）账号，支持单文件 JSON 与逐号 ZIP。
          </DialogDescription>
        </DialogHeader>
        <div className='rounded-md border bg-muted/40 px-3 py-2 text-xs leading-relaxed text-muted-foreground'>
          导出始终读取数据库中的<span className='font-medium text-foreground'>最新邮箱、2FA 与最新有效 OAuth tokens</span>；换绑 2FA、换绑邮箱或刷新过 OAuth 的账号请勿继续沿用旧导出文件。
        </div>
        {expiredOauthCount > 0 &&
          mode !== 'credentials_2fa' &&
          mode !== 'credentials_2fa_mail' &&
          mode !== 'at_lines' && (
          <div className='flex gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs leading-relaxed text-amber-900 dark:text-amber-200'>
            <AlertTriangle className='mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400' />
            <span>
              已选账号中有 <span className='font-medium tabular-nums'>{expiredOauthCount.toLocaleString()}</span> 个处于「OAuth 失效」状态（如换绑邮箱后尚未补跑），导出当前 OAuth 格式时将被自动跳过，建议先执行「补跑 OAuth（免短信）」。
            </span>
          </div>
        )}
        <div className='space-y-4'>
          <div className='space-y-1.5'>
            <Label className='text-xs'>导出格式</Label>
            <Select value={mode} onValueChange={(v) => handleModeChange(v as ExportMode)}>
              <SelectTrigger className='h-9 text-xs'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='sub2api'>sub2api 导入格式（仅 OAuth）</SelectItem>
                <SelectItem value='cpa'>CPA / CLIProxyAPI 格式（仅 OAuth）</SelectItem>
                <SelectItem value='phone_oauth'>手机 + OAuth 全量（8 列）</SelectItem>
                <SelectItem value='oauth_tokens'>仅 OAuth Token（5 列）</SelectItem>
                <SelectItem value='at_lines'>1行1at（纯 AT，每行一个）</SelectItem>
                <SelectItem value='credentials_2fa_mail'>
                  账号 + 密码 + 2FA + 邮箱URL（4 列）
                </SelectItem>
                <SelectItem value='credentials_2fa'>账号 + 密码 + 2FA（3 列）</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className='space-y-1.5'>
            <Label className='text-xs'>打包方式</Label>
            <Select value={format} onValueChange={(v) => setFormat(v as ExportFormat)}>
              <SelectTrigger className='h-9 text-xs'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {oauthOnlyMode ? (
                  <>
                    <SelectItem value='json'>单文件 JSON（多号合并）</SelectItem>
                    <SelectItem value='zip'>单号单文件 ZIP（解压即用）</SelectItem>
                  </>
                ) : atLinesMode ? (
                  <SelectItem value='txt'>TXT（1行1at，换行分隔）</SelectItem>
                ) : (
                  <>
                    <SelectItem value='txt'>TXT（---- 分隔）</SelectItem>
                    <SelectItem value='tsv'>TSV（无歧义制表符，带表头）</SelectItem>
                    <SelectItem value='csv'>CSV（标准转义，带表头）</SelectItem>
                    <SelectItem value='json'>JSON 数组</SelectItem>
                  </>
                )}
              </SelectContent>
            </Select>
          </div>
        </div>
        <DialogFooter>
          <Button variant='outline' size='sm' onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button size='sm' disabled={busy} onClick={() => void handleDownload()}>
            <Download className='mr-1.5 size-3.5' />
            下载导出文件
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
