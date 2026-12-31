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
import { kestrelApi, type ImportAccountsResponse } from '@/lib/kestrel-api'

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
    text: '更新',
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

const MAIL_LABEL: Record<string, string> = {
  none: '无邮箱',
  url: '接码链接',
  graph: 'Graph',
  imap: 'IMAP',
}

export function AccountImportDialog({ open, onOpenChange, onImported }: Props) {
  const [text, setText] = useState('')
  const [groupName, setGroupName] = useState('')
  const [skipInvalid, setSkipInvalid] = useState(true)
  const [restoreDeleted, setRestoreDeleted] = useState(false)
  const [busy, setBusy] = useState(false)
  const [preview, setPreview] = useState<ImportAccountsResponse | null>(null)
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
      toast.error('请先粘贴或选择账号文件')
      return
    }
    setBusy(true)
    try {
      const res = await kestrelApi.importAccounts({
        text,
        group_name: groupName.trim() || undefined,
        dry_run: true,
        skip_invalid: skipInvalid,
        restore_deleted: restoreDeleted,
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
      const res = await kestrelApi.importAccounts({
        text,
        group_name: groupName.trim() || undefined,
        dry_run: false,
        skip_invalid: skipInvalid,
        restore_deleted: restoreDeleted,
      })
      toast.success(
        `导入完成：新增 ${res.created}，更新 ${res.updated}（链接 ${res.mailbox_counts.url} / Graph ${res.mailbox_counts.graph} / IMAP ${res.mailbox_counts.imap ?? 0} / 无邮 ${res.mailbox_counts.none}）`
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
          <DialogTitle>导入账号列表</DialogTitle>
          <DialogDescription>
            自动识别 ----、Tab 或 | 分隔；支持 3 段（无邮箱）、4 段（接码链接、GMX 账号:授权码 或 JSON）、5 段（client_id 与 refresh_token 或 IMAP 凭据）及 6+ 段微软导出。导入后可直接并入统一 OAuth 任务池。
          </DialogDescription>
        </DialogHeader>

        <div className='min-h-0 flex-1 space-y-4 overflow-y-auto px-6 py-4'>
          <div className='grid min-w-0 gap-3 sm:grid-cols-[1fr_auto]'>
            <div className='min-w-0 space-y-1.5'>
              <Label htmlFor='import-group' className='text-xs'>
                分组 / 批次标签（可选）
              </Label>
              <Input
                id='import-group'
                placeholder='例如：batch-1219'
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
                accept='.txt,.tsv,.csv'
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
                {fileName ? `已选：${fileName.slice(0, 18)}${fileName.length > 18 ? '…' : ''}` : '选择文本文件'}
              </Button>
            </div>
          </div>

          <div className='min-w-0 space-y-1.5'>
            <div className='flex items-center justify-between gap-2'>
              <Label htmlFor='import-text' className='text-xs'>
                账号文本（每行一条，支持 # 注释）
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
              id='import-text'
              rows={8}
              value={text}
              onChange={(e) => {
                setText(e.target.value)
                setFileName('')
                setPreview(null)
              }}
              placeholder={
                'user1@example.com----pass----JBSWY3DPEHPK3PXP\n' +
                'user2@example.com----pass----JBSWY3DPEHPK3PXP----https://mail.example/code?t=...\n' +
                'user@gmx.ch----pass----JBSWY3DPEHPK3PXP----user@gmx.ch:AppPassword123\n' +
                'user3@example.com----pass----JBSWY3DPEHPK3PXP----00000000-0000-0000-0000-000000000000----M.C500_...'
              }
              className='h-44 max-h-64 min-h-32 w-full resize-y overflow-auto font-mono text-xs leading-relaxed whitespace-pre'
            />
          </div>

          <div className='flex flex-wrap gap-5 text-xs'>
            <label className='flex cursor-pointer items-center gap-2'>
              <Checkbox
                checked={skipInvalid}
                onCheckedChange={(v) => {
                  setSkipInvalid(Boolean(v))
                  setPreview(null)
                }}
              />
              跳过格式错误行，仅导入合法账号
            </label>
            <label className='flex cursor-pointer items-center gap-2'>
              <Checkbox
                checked={restoreDeleted}
                onCheckedChange={(v) => {
                  setRestoreDeleted(Boolean(v))
                  setPreview(null)
                }}
              />
              遇到回收站中的同邮箱账号时自动恢复
            </label>
          </div>

          {preview && (
            <div className='space-y-3 rounded-md border p-3'>
              <div className='flex flex-wrap gap-2 text-xs'>
                <Badge variant='outline'>总行 {preview.requested}</Badge>
                <Badge variant='outline' className='border-emerald-500/30 text-emerald-700 dark:text-emerald-300'>
                  新增 {preview.created}
                </Badge>
                <Badge variant='outline' className='border-sky-500/30 text-sky-700 dark:text-sky-300'>
                  更新 {preview.updated}
                </Badge>
                <Badge variant='outline'>重复跳过 {preview.skipped_dup}</Badge>
                <Badge variant='outline' className={preview.error_count > 0 ? 'border-rose-500/30 text-rose-700 dark:text-rose-300' : ''}>
                  错误 {preview.error_count}
                </Badge>
                <Badge variant='secondary'>无邮 {preview.mailbox_counts.none}</Badge>
                <Badge variant='secondary'>链接 {preview.mailbox_counts.url}</Badge>
                <Badge variant='secondary'>Graph {preview.mailbox_counts.graph}</Badge>
                <Badge variant='secondary'>IMAP {preview.mailbox_counts.imap ?? 0}</Badge>
              </div>

              {preview.rows && preview.rows.length > 0 && (
                <>
                  <div className='max-h-56 overflow-y-auto rounded border'>
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead className='w-12'>行</TableHead>
                          <TableHead>邮箱</TableHead>
                          <TableHead className='w-20'>邮箱类型</TableHead>
                          <TableHead>脱敏摘要</TableHead>
                          <TableHead className='w-20'>动作</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {preview.rows.slice(0, 120).map((row) => {
                          const meta = ACTION_LABEL[row.action] || { text: row.action, className: '' }
                          return (
                            <TableRow key={`${row.line}-${row.email}`}>
                              <TableCell className='tabular-nums text-xs text-muted-foreground'>
                                {row.line}
                              </TableCell>
                              <TableCell className='font-mono text-xs'>{row.email || '—'}</TableCell>
                              <TableCell className='text-xs'>
                                {MAIL_LABEL[row.mailbox_kind] || row.mailbox_kind}
                              </TableCell>
                              <TableCell className='max-w-[240px] truncate text-xs text-muted-foreground'>
                                {row.error || row.mailbox_preview || '—'}
                              </TableCell>
                              <TableCell>
                                <Badge variant='outline' className={meta.className}>
                                  {meta.text}
                                </Badge>
                              </TableCell>
                            </TableRow>
                          )
                        })}
                      </TableBody>
                    </Table>
                  </div>
                  {(() => {
                    const shown = Math.min(preview.rows.length, 120)
                    return preview.requested > shown ? (
                      <p className='text-[11px] text-muted-foreground tabular-nums'>
                        仅预览前 {shown} 条，共解析 {preview.requested} 条；确认导入时将处理全部有效记录。
                      </p>
                    ) : null
                  })()}
                </>
              )}
              {preview.created + preview.updated === 0 && (
                <p className='text-[11px] text-amber-700 dark:text-amber-300'>
                  当前无可新增或可更新的账号记录（全部重复或格式有误）。
                </p>
              )}
            </div>
          )}
        </div>

        <DialogFooter className='shrink-0 gap-2 border-t bg-muted/20 px-6 py-3.5'>
          <Button variant='outline' size='sm' onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button
            variant='outline'
            size='sm'
            disabled={busy || !text.trim()}
            onClick={() => void handlePreview()}
          >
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
