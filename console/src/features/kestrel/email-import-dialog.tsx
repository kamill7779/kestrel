import { useMemo, useRef, useState } from 'react'
import { FileUp, Upload, X } from 'lucide-react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { kestrelApi, type ImportEmailsResponse } from '@/lib/kestrel-api'

interface Props {
  open: boolean
  onOpenChange: (open: boolean) => void
  onImported: () => void
}

const ACTION_LABEL: Record<string, { text: string; className: string }> = {
  create: {
    text: '新增',
    className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  update: {
    text: '覆盖',
    className: 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300',
  },
  skip_dup: {
    text: '重复跳过',
    className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  error: {
    text: '错误',
    className: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
}

const KIND_LABEL: Record<string, string> = {
  url: '取码链接',
  graph: 'Graph',
  imap: 'IMAP',
  none: '无凭证',
}

export function EmailImportDialog({ open, onOpenChange, onImported }: Props) {
  const [text, setText] = useState('')
  const [groupName, setGroupName] = useState('')
  const [skipExisting, setSkipExisting] = useState(true)
  const [syncAccounts, setSyncAccounts] = useState(true)
  const [busy, setBusy] = useState(false)
  const [preview, setPreview] = useState<ImportEmailsResponse | null>(null)
  const [fileName, setFileName] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)

  const lineCount = useMemo(
    () =>
      text
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0 && !l.startsWith('#')).length,
    [text]
  )

  const handleFile = async (file?: File) => {
    if (!file) return
    const content = await file.text()
    setText(content)
    setFileName(file.name)
    setPreview(null)
    if (fileRef.current) {
      fileRef.current.value = ''
    }
  }

  const handlePreview = async () => {
    if (!text.trim()) {
      toast.error('请先粘贴或选择邮箱文件')
      return
    }
    setBusy(true)
    try {
      const res = await kestrelApi.importEmails({
        text,
        group_name: groupName.trim() || undefined,
        dry_run: true,
        skip_existing: skipExisting,
        sync_accounts: syncAccounts,
      })
      setPreview(res)
    } catch (err) {
      toast.error(`解析失败：${(err as Error).message}`)
    } finally {
      setBusy(false)
    }
  }

  const handleConfirm = async () => {
    if (!text.trim()) return
    setBusy(true)
    try {
      const res = await kestrelApi.importEmails({
        text,
        group_name: groupName.trim() || undefined,
        dry_run: false,
        skip_existing: skipExisting,
        sync_accounts: syncAccounts,
      })
      toast.success(
        `导入完成：新增 ${res.created}，覆盖 ${res.updated}，跳过 ${res.skipped_dup}（链接 ${res.mailbox_counts.url} / Graph ${res.mailbox_counts.graph} / IMAP ${res.mailbox_counts.imap ?? 0}）`
      )
      setText('')
      setFileName('')
      setPreview(null)
      onOpenChange(false)
      onImported()
    } catch (err) {
      toast.error(`导入失败：${(err as Error).message}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='flex max-h-[88vh] w-[calc(100vw-2rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-3xl'>
        <DialogHeader className='shrink-0 border-b px-6 py-4 pr-12'>
          <DialogTitle>多格式导入邮箱池</DialogTitle>
          <DialogDescription>
            自动识别 :（GMX 账号:授权码）、----、Tab、|、--、;、, 分隔以及 JSON 数组 / JSONL。支持 GMX.CH 账号:授权码、IMAP、取码链接（URL）与 Microsoft Graph（client_id + refresh_token）。
          </DialogDescription>
        </DialogHeader>

        <div className='min-h-0 flex-1 space-y-4 overflow-y-auto px-6 py-4'>
          <div className='grid min-w-0 gap-3 sm:grid-cols-[1fr_auto]'>
            <div className='min-w-0 space-y-1.5'>
              <Label htmlFor='email-import-group' className='text-xs'>
                分组 / 批次标签（可选）
              </Label>
              <Input
                id='email-import-group'
                placeholder='例如：outlook-1219'
                value={groupName}
                onChange={(e) => {
                  setGroupName(e.target.value)
                  setPreview(null)
                }}
                className='h-8 text-xs'
              />
            </div>
            <div className='flex items-end gap-2'>
              <input
                ref={fileRef}
                type='file'
                accept='.txt,.csv,.tsv,.json,.jsonl'
                className='hidden'
                onChange={(e) => void handleFile(e.target.files?.[0])}
              />
              <Button
                type='button'
                variant='outline'
                size='sm'
                className='h-8 shrink-0 text-xs'
                onClick={() => fileRef.current?.click()}
              >
                <FileUp className='mr-1.5 size-3.5' />
                {fileName ? `已选：${fileName.slice(0, 18)}${fileName.length > 18 ? '…' : ''}` : '选择文件'}
              </Button>
            </div>
          </div>

          <div className='min-w-0 space-y-1.5'>
            <div className='flex items-center justify-between gap-2'>
              <Label htmlFor='email-import-text' className='text-xs'>
                邮箱文本或 JSON（支持 # 注释）
              </Label>
              <div className='flex items-center gap-2 text-[11px] text-muted-foreground'>
                {lineCount > 0 && <span className='tabular-nums'>已输入 {lineCount} 行</span>}
                {text && (
                  <button
                    type='button'
                    className='inline-flex items-center gap-0.5 text-muted-foreground hover:text-foreground'
                    onClick={() => {
                      setText('')
                      setFileName('')
                      setPreview(null)
                    }}
                  >
                    <X className='size-3' />
                    清空
                  </button>
                )}
              </div>
            </div>
            <Textarea
              id='email-import-text'
              rows={8}
              value={text}
              onChange={(e) => {
                setText(e.target.value)
                setFileName('')
                setPreview(null)
              }}
              placeholder={
                'user@gmx.ch:AppPassword123\n' +
                'a@example.com----https://mail.example/code?t=...\n' +
                'b@outlook.com----password----<client_id_uuid>----<refresh_token>\n' +
                '{"email":"d@example.com","code_url":"https://mail.example/api?id=1"}'
              }
              className='h-44 max-h-64 min-h-32 w-full resize-y overflow-auto font-mono text-xs leading-relaxed whitespace-pre'
            />
          </div>

          <div className='flex flex-wrap items-center gap-6 text-xs'>
            <label className='flex cursor-pointer items-center gap-2'>
              <Checkbox
                checked={skipExisting}
                onCheckedChange={(v) => {
                  setSkipExisting(Boolean(v))
                  setPreview(null)
                }}
              />
              <span>跳过库内已存在邮箱（取消勾选则覆盖凭证）</span>
            </label>
            <label className='flex cursor-pointer items-center gap-2'>
              <Checkbox
                checked={syncAccounts}
                onCheckedChange={(v) => {
                  setSyncAccounts(Boolean(v))
                  setPreview(null)
                }}
              />
              <span>导入后自动对齐账号台账（标记已注册 / 已完成 OAuth）</span>
            </label>
          </div>

          {preview && (
            <div className='space-y-2 rounded-md border p-3'>
              <div className='flex flex-wrap items-center gap-2 text-xs'>
                <span className='font-medium'>解析预览：共 {preview.requested} 条</span>
                <Badge variant='outline' className='text-[11px]'>
                  有效 {preview.valid}
                </Badge>
                <Badge variant='outline' className='border-emerald-500/30 bg-emerald-500/10 text-[11px] text-emerald-700 dark:text-emerald-300'>
                  新增 {preview.created}
                </Badge>
                <Badge variant='outline' className='border-sky-500/30 bg-sky-500/10 text-[11px] text-sky-700 dark:text-sky-300'>
                  覆盖 {preview.updated}
                </Badge>
                <Badge variant='outline' className='border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-700 dark:text-amber-300'>
                  重复 {preview.skipped_dup}
                </Badge>
                {preview.error_count > 0 && (
                  <Badge variant='outline' className='border-rose-500/30 bg-rose-500/10 text-[11px] text-rose-700 dark:text-rose-300'>
                    错误 {preview.error_count}
                  </Badge>
                )}
                <span className='text-muted-foreground'>
                  （链接 {preview.mailbox_counts.url} / Graph {preview.mailbox_counts.graph} / IMAP {preview.mailbox_counts.imap ?? 0}）
                </span>
              </div>

              <div className='max-h-60 overflow-auto rounded border'>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className='w-12'>行</TableHead>
                      <TableHead>邮箱</TableHead>
                      <TableHead className='w-20'>收件方式</TableHead>
                      <TableHead>脱敏凭证</TableHead>
                      <TableHead className='w-24'>动作</TableHead>
                      <TableHead>台账命中 / 错误</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(preview.rows || []).slice(0, 120).map((r, i) => {
                      const act = ACTION_LABEL[r.action] || { text: r.action, className: '' }
                      return (
                        <TableRow key={`${r.line}-${i}`}>
                          <TableCell className='tabular-nums text-xs text-muted-foreground'>
                            {r.line}
                          </TableCell>
                          <TableCell className='font-mono text-xs'>{r.email || '—'}</TableCell>
                          <TableCell className='text-xs'>
                            {KIND_LABEL[r.mailbox_kind] || r.mailbox_kind}
                          </TableCell>
                          <TableCell className='max-w-[160px] truncate font-mono text-[11px] text-muted-foreground'>
                            {r.mailbox_preview || '—'}
                          </TableCell>
                          <TableCell>
                            <Badge variant='outline' className={`text-[11px] ${act.className}`}>
                              {act.text}
                            </Badge>
                          </TableCell>
                          <TableCell className='text-[11px]'>
                            {r.error ? (
                              <span className='text-rose-600 dark:text-rose-400'>{r.error}</span>
                            ) : r.account_oauth_done ? (
                              <span className='text-emerald-600 dark:text-emerald-400'>
                                台账已完成 OAuth
                              </span>
                            ) : r.account_registered ? (
                              <span className='text-sky-600 dark:text-sky-400'>台账已注册</span>
                            ) : (
                              <span className='text-muted-foreground'>—</span>
                            )}
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>
              {(() => {
                const shown = Math.min((preview.rows || []).length, 120)
                return preview.requested > shown ? (
                  <p className='text-[11px] text-muted-foreground tabular-nums'>
                    仅预览前 {shown} 条，共解析 {preview.requested} 条；确认导入时将处理全部有效记录。
                  </p>
                ) : null
              })()}
              {preview.created + preview.updated === 0 && (
                <p className='text-[11px] text-amber-700 dark:text-amber-300'>
                  当前无可新增或可覆盖的邮箱记录（全部重复或格式有误），请调整内容或取消「跳过库内已存在邮箱」后重试。
                </p>
              )}
            </div>
          )}
        </div>

        <DialogFooter className='shrink-0 gap-2 border-t bg-muted/20 px-6 py-3.5'>
          <Button variant='outline' size='sm' onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button variant='outline' size='sm' disabled={busy || !text.trim()} onClick={() => void handlePreview()}>
            解析预览
          </Button>
          <Button
            size='sm'
            disabled={
              busy ||
              !text.trim() ||
              (preview ? preview.created + preview.updated === 0 : false)
            }
            onClick={() => void handleConfirm()}
          >
            <Upload className='mr-1.5 size-3.5' />
            {preview ? `确认导入 (${preview.created + preview.updated})` : '确认导入'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
