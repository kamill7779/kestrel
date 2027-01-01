import { useMemo, useState } from 'react'
import {
  ClipboardPaste,
  Download,
  Globe,
  KeyRound,
  Plus,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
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
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import {
  kestrelApi,
  type ProxyPoolStatus,
  type ProxyPoolStatusItem,
} from '@/lib/kestrel-api'

export const IMPORT_CURRENT_MAIN_SENTINEL = '__IMPORT_CURRENT_MAIN__'

export interface ProxyPoolDraftItem {
  id: string
  label: string
  /** 既有节点留空表示沿用服务端已加密保存的原地址；新节点填写新地址或 IMPORT_CURRENT_MAIN_SENTINEL */
  url: string
  weight: string
  enabled: boolean
  persisted: boolean
  editingUrl?: boolean
  hint?: string
  has_sid?: boolean
  has_country?: boolean
  encrypted?: boolean
  cooled?: boolean
}

export function poolItemsToDraft(items?: ProxyPoolStatusItem[]): ProxyPoolDraftItem[] {
  if (!items || items.length === 0) return []
  return items.map((item) => ({
    id: item.id,
    label: item.label || '',
    url: '',
    weight: String(Math.max(1, item.weight || 1)),
    enabled: Boolean(item.enabled),
    persisted: true,
    editingUrl: false,
    hint: item.hint,
    has_sid: item.has_sid,
    has_country: item.has_country,
    encrypted: item.encrypted,
    cooled: item.cooled,
  }))
}

function parseBatchLine(rawLine: string): { url: string; weight: number; label: string } | null {
  const trimmed = rawLine.trim()
  if (!trimmed || trimmed.startsWith('#')) return null

  const pipeIdx = trimmed.indexOf('|')
  if (pipeIdx > 0) {
    const head = trimmed.slice(0, pipeIdx).trim()
    const tail = trimmed.slice(pipeIdx + 1)
    const parts = tail.split('|')
    const wRaw = (parts[0] ?? '').trim().replace(/^(?:weight=|w=)/i, '')
    const wNum = Number(wRaw)
    if (head && Number.isInteger(wNum) && wNum >= 1) {
      return {
        url: head,
        weight: Math.min(1000, wNum),
        label: parts.slice(1).join('|').trim().slice(0, 64),
      }
    }
  }

  const tokens = trimmed.split(/\s+/)
  if (tokens.length >= 2) {
    const wRaw = tokens[1].replace(/^(?:weight=|w=)/i, '')
    const wNum = Number(wRaw)
    if (Number.isInteger(wNum) && wNum >= 1) {
      return {
        url: tokens[0],
        weight: Math.min(1000, wNum),
        label: tokens.slice(2).join(' ').trim().slice(0, 64),
      }
    }
  }

  return { url: trimmed, weight: 1, label: '' }
}

function newDraftId(prefix = 'new'): string {
  return `${prefix}_${Math.random().toString(36).slice(2, 10)}`
}

interface ProxyPoolEditorProps {
  poolStatus?: ProxyPoolStatus
  mainConfigured: boolean
  mainHint?: string
  items: ProxyPoolDraftItem[]
  onChange: (next: ProxyPoolDraftItem[]) => void
  onRequestClear: () => void
}

export function ProxyPoolEditor({
  poolStatus,
  mainConfigured,
  mainHint,
  items,
  onChange,
  onRequestClear,
}: ProxyPoolEditorProps) {
  const [testingId, setTestingId] = useState<string | null>(null)
  const [bulkOpen, setBulkOpen] = useState(false)
  const [bulkText, setBulkText] = useState('')

  const envReadonlyItems =
    poolStatus?.source === 'env' && items.length === 0 ? poolStatus.items : []

  const totalEnabledWeight = useMemo(() => {
    return items.reduce((acc, item) => {
      if (!item.enabled) return acc
      const w = Number(item.weight.trim())
      return acc + (Number.isFinite(w) && w >= 1 ? Math.min(1000, Math.floor(w)) : 1)
    }, 0)
  }, [items])

  const enabledCount = useMemo(() => items.filter((i) => i.enabled).length, [items])

  const bulkParsed = useMemo(() => {
    return bulkText
      .split(/\r?\n/)
      .map(parseBatchLine)
      .filter((x): x is NonNullable<typeof x> => x !== null)
  }, [bulkText])

  const updateItem = (id: string, patch: Partial<ProxyPoolDraftItem>) => {
    onChange(items.map((item) => (item.id === id ? { ...item, ...patch } : item)))
  }

  const removeItem = (id: string) => {
    onChange(items.filter((item) => item.id !== id))
  }

  const addBlankRow = () => {
    onChange([
      ...items,
      {
        id: newDraftId(),
        label: `通道 ${items.length + 1}`,
        url: '',
        weight: '1',
        enabled: true,
        persisted: false,
        editingUrl: true,
      },
    ])
  }

  const importCurrentMain = () => {
    if (!mainConfigured) {
      toast.error('当前尚未配置可用的单主代理')
      return
    }
    onChange([
      ...items,
      {
        id: newDraftId('main'),
        label: items.length === 0 ? '主力通道' : `主代理 ${items.length + 1}`,
        url: IMPORT_CURRENT_MAIN_SENTINEL,
        weight: '1',
        enabled: true,
        persisted: false,
        editingUrl: false,
        hint: mainHint || '当前生效单主代理',
      },
    ])
    toast.success('已加入草稿列表，点击顶部「保存配置」即安全克隆入库')
  }

  const applyBulkImport = () => {
    if (bulkParsed.length === 0) {
      toast.error('请至少粘贴 1 条有效代理')
      return
    }
    const base = items.length
    const appended: ProxyPoolDraftItem[] = bulkParsed.map((entry, idx) => ({
      id: newDraftId('bulk'),
      label: entry.label || `通道 ${base + idx + 1}`,
      url: entry.url,
      weight: String(entry.weight),
      enabled: true,
      persisted: false,
      editingUrl: true,
    }))
    onChange([...items, ...appended])
    setBulkText('')
    setBulkOpen(false)
    toast.success(`已追加 ${appended.length} 条代理节点，点击顶部「保存配置」后生效`)
  }

  const handleTestItem = async (item: ProxyPoolDraftItem) => {
    const rawUrl = item.url.trim()
    const useImportMain = rawUrl === IMPORT_CURRENT_MAIN_SENTINEL
    if (!item.persisted && !rawUrl) {
      toast.error('请先填写该节点的代理地址再测试')
      return
    }
    setTestingId(item.id)
    try {
      const res = useImportMain
        ? await kestrelApi.testProxy()
        : rawUrl
          ? await kestrelApi.testProxy({ proxy_url: rawUrl })
          : await kestrelApi.testProxy({ pool_item_id: item.id })
      const reqNote = res.requested_country ? ` · 抽选 ${res.requested_country}` : ''
      const title = item.label.trim() || item.id
      toast.success(
        `[${title}] 连通：IP ${res.egress_ip}（${res.loc || '—'}${reqNote}）${res.has_sid ? ' · {sid}' : ''}`
      )
    } catch (err) {
      const title = item.label.trim() || item.id
      toast.error(`[${title}] 测试失败：${(err as Error).message}`)
    } finally {
      setTestingId(null)
    }
  }

  const handleTestEnvItem = async (item: ProxyPoolStatusItem) => {
    setTestingId(item.id)
    try {
      const res = await kestrelApi.testProxy({ pool_item_id: item.id })
      const reqNote = res.requested_country ? ` · 抽选 ${res.requested_country}` : ''
      toast.success(
        `[${item.label || item.id}] 连通：IP ${res.egress_ip}（${res.loc || '—'}${reqNote}）`
      )
    } catch (err) {
      toast.error(`[${item.label || item.id}] 测试失败：${(err as Error).message}`)
    } finally {
      setTestingId(null)
    }
  }

  return (
    <div className='space-y-3 rounded-lg border bg-muted/20 p-3.5'>
      <div className='flex flex-wrap items-start justify-between gap-3'>
        <div className='space-y-1'>
          <div className='flex flex-wrap items-center gap-2'>
            <Label className='text-sm font-medium'>加权代理池（并发平滑轮询）</Label>
            {items.length > 0 && enabledCount > 0 ? (
              <Badge
                variant='outline'
                className='border-emerald-500/30 bg-emerald-500/10 text-emerald-700 tabular-nums dark:text-emerald-300'
              >
                平滑轮询 · {enabledCount}/{items.length} 条启用 · 总权重 {totalEnabledWeight}
              </Badge>
            ) : items.length > 0 ? (
              <Badge variant='outline' className='text-muted-foreground'>
                已全部停用（回退单主代理）
              </Badge>
            ) : envReadonlyItems.length > 0 ? (
              <Badge
                variant='outline'
                className='border-emerald-500/30 bg-emerald-500/10 text-emerald-700 tabular-nums dark:text-emerald-300'
              >
                环境变量代理池 · {poolStatus?.enabled_count ?? envReadonlyItems.length} 条 · 总权重{' '}
                {poolStatus?.total_weight ?? envReadonlyItems.length}
              </Badge>
            ) : (
              <Badge variant='outline' className='text-muted-foreground'>
                未启用（当前走下方单主代理）
              </Badge>
            )}
          </div>
          <p className='text-xs text-muted-foreground'>
            启用 ≥ 1 条节点后，所有并发任务自动按 Nginx 平滑加权算法（SWRR）交替分配出口并跳过故障冷却节点；每条代理均可独立携带{' '}
            <code className='font-mono'>{'{country}'}</code> /{' '}
            <code className='font-mono'>{'{sid}'}</code> 占位符。
          </p>
        </div>

        <div className='flex flex-wrap items-center gap-1.5'>
          {items.length === 0 && mainConfigured && (
            <Button
              type='button'
              variant='outline'
              size='sm'
              className='h-8 text-xs'
              onClick={importCurrentMain}
            >
              <Download className='mr-1.5 size-3.5' />
              导入当前主代理
            </Button>
          )}
          <Button
            type='button'
            variant='outline'
            size='sm'
            className='h-8 text-xs'
            onClick={() => setBulkOpen(true)}
          >
            <ClipboardPaste className='mr-1.5 size-3.5' />
            批量粘贴
          </Button>
          <Button
            type='button'
            variant='secondary'
            size='sm'
            className='h-8 text-xs'
            onClick={addBlankRow}
          >
            <Plus className='mr-1.5 size-3.5' />
            添加节点
          </Button>
          {poolStatus?.source === 'settings' && (poolStatus.total_count > 0 || items.length > 0) && (
            <Button
              type='button'
              variant='ghost'
              size='sm'
              className='h-8 text-xs text-muted-foreground hover:text-destructive'
              onClick={onRequestClear}
            >
              <Trash2 className='mr-1 size-3.5' />
              清空池
            </Button>
          )}
        </div>
      </div>

      {/* 环境变量只读池展示 */}
      {envReadonlyItems.length > 0 && (
        <div className='space-y-2'>
          {envReadonlyItems.map((item) => (
            <div
              key={item.id}
              className='flex flex-wrap items-center justify-between gap-2 rounded-md border bg-background px-3 py-2 text-xs'
            >
              <div className='flex min-w-0 flex-wrap items-center gap-2'>
                <span className='font-medium'>{item.label || item.id}</span>
                <Badge variant='secondary' className='font-mono tabular-nums'>
                  权重 {item.weight} ({item.share_pct}%)
                </Badge>
                {item.has_sid && <Badge variant='outline'>{'{sid}'}</Badge>}
                {item.has_country && <Badge variant='outline'>{'{country}'}</Badge>}
                {item.cooled && (
                  <Badge variant='destructive' className='text-[11px]'>
                    冷却中
                  </Badge>
                )}
                <code className='truncate font-mono text-muted-foreground'>{item.hint}</code>
              </div>
              <Button
                type='button'
                variant='outline'
                size='sm'
                className='h-7 px-2 text-xs'
                disabled={testingId !== null}
                onClick={() => void handleTestEnvItem(item)}
              >
                <Globe className='mr-1 size-3' />
                {testingId === item.id ? '探测中...' : '测试'}
              </Button>
            </div>
          ))}
        </div>
      )}

      {/* Web 可编辑代理池节点列表 */}
      {items.length > 0 && (
        <div className='space-y-2'>
          {items.map((item, idx) => {
            const parsedW = Number(item.weight.trim())
            const validW =
              Number.isFinite(parsedW) && parsedW >= 1 ? Math.min(1000, Math.floor(parsedW)) : 1
            const sharePct =
              item.enabled && totalEnabledWeight > 0
                ? ((validW / totalEnabledWeight) * 100).toFixed(1)
                : '0.0'
            const isMainImport = item.url.trim() === IMPORT_CURRENT_MAIN_SENTINEL

            return (
              <div
                key={item.id}
                className={`space-y-2 rounded-md border bg-background p-3 transition-colors ${
                  item.enabled ? 'border-border' : 'border-border/60 opacity-70'
                }`}
              >
                <div className='flex flex-wrap items-center gap-2'>
                  <Switch
                    checked={item.enabled}
                    onCheckedChange={(checked) => updateItem(item.id, { enabled: checked })}
                    aria-label={`启用代理节点 ${item.label || idx + 1}`}
                  />
                  <Input
                    value={item.label}
                    onChange={(e) => updateItem(item.id, { label: e.target.value })}
                    placeholder={`通道 ${idx + 1}`}
                    aria-label={`代理节点 ${idx + 1} 备注名`}
                    className='h-8 w-36 text-xs sm:w-44'
                  />
                  <div className='flex items-center gap-1.5'>
                    <Label
                      htmlFor={`pool-weight-${item.id}`}
                      className='shrink-0 text-xs text-muted-foreground'
                    >
                      权重
                    </Label>
                    <Input
                      id={`pool-weight-${item.id}`}
                      type='number'
                      min={1}
                      max={1000}
                      value={item.weight}
                      onChange={(e) => updateItem(item.id, { weight: e.target.value })}
                      className='h-8 w-20 font-mono text-xs tabular-nums'
                    />
                    <Badge
                      variant='secondary'
                      className='min-w-[3.75rem] justify-center font-mono text-[11px] tabular-nums'
                    >
                      {sharePct}%
                    </Badge>
                  </div>

                  <div className='ml-auto flex items-center gap-1'>
                    <Button
                      type='button'
                      variant='outline'
                      size='sm'
                      className='h-7 px-2 text-xs'
                      disabled={testingId !== null}
                      onClick={() => void handleTestItem(item)}
                    >
                      <Globe className='mr-1 size-3' />
                      {testingId === item.id ? '探测中...' : '测试'}
                    </Button>
                    <Button
                      type='button'
                      variant='ghost'
                      size='icon'
                      className='size-7 text-muted-foreground hover:text-destructive'
                      aria-label={`删除代理节点 ${item.label || idx + 1}`}
                      onClick={() => removeItem(item.id)}
                    >
                      <Trash2 className='size-3.5' />
                    </Button>
                  </div>
                </div>

                {/* 地址展示 / 编辑行 */}
                {isMainImport ? (
                  <div className='flex flex-wrap items-center justify-between gap-2 rounded border border-dashed px-2.5 py-1.5 text-xs'>
                    <div className='flex min-w-0 flex-wrap items-center gap-2'>
                      <Badge variant='secondary'>待保存：克隆当前生效主代理</Badge>
                      {item.hint && (
                        <code className='truncate font-mono text-muted-foreground'>
                          {item.hint}
                        </code>
                      )}
                    </div>
                    <Button
                      type='button'
                      variant='ghost'
                      size='sm'
                      className='h-6 px-2 text-[11px]'
                      onClick={() => updateItem(item.id, { url: '', editingUrl: true })}
                    >
                      改填自定义地址
                    </Button>
                  </div>
                ) : item.persisted && !item.editingUrl ? (
                  <div className='flex flex-wrap items-center justify-between gap-2 rounded border bg-muted/30 px-2.5 py-1.5 text-xs'>
                    <div className='flex min-w-0 flex-wrap items-center gap-1.5'>
                      <code className='truncate font-mono text-muted-foreground'>
                        {item.hint || '<已保存代理地址>'}
                      </code>
                      {item.has_sid && <Badge variant='secondary'>含 {'{sid}'}</Badge>}
                      {item.has_country && <Badge variant='secondary'>含 {'{country}'}</Badge>}
                      {item.encrypted && <Badge variant='outline'>已加密</Badge>}
                      {item.cooled && <Badge variant='destructive'>冷却中</Badge>}
                    </div>
                    <Button
                      type='button'
                      variant='ghost'
                      size='sm'
                      className='h-6 shrink-0 px-2 text-[11px]'
                      onClick={() => updateItem(item.id, { editingUrl: true })}
                    >
                      <KeyRound className='mr-1 size-3' />
                      更换地址
                    </Button>
                  </div>
                ) : (
                  <div className='flex items-center gap-2'>
                    <Input
                      type='password'
                      value={item.url}
                      onChange={(e) => updateItem(item.id, { url: e.target.value })}
                      placeholder={
                        item.persisted
                          ? '留空保留原加密地址，或输入新代理 URL / host:port:user:pass'
                          : 'http://user-region-{country}-sid-{sid}:pass@host:port 或 host:port:user:pass'
                      }
                      aria-label={`代理节点 ${idx + 1} 地址`}
                      className='h-8 font-mono text-xs'
                    />
                    {item.persisted && (
                      <Button
                        type='button'
                        variant='ghost'
                        size='sm'
                        className='h-8 shrink-0 px-2 text-xs'
                        onClick={() => updateItem(item.id, { url: '', editingUrl: false })}
                      >
                        取消
                      </Button>
                    )}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}

      {/* 批量粘贴导入弹窗（固定顶底栏 + 固定高度内部滚动防撑爆） */}
      <Dialog open={bulkOpen} onOpenChange={setBulkOpen}>
        <DialogContent className='flex max-h-[85vh] flex-col gap-0 overflow-hidden p-0 sm:max-w-xl'>
          <DialogHeader className='shrink-0 border-b px-5 py-4'>
            <DialogTitle className='text-base'>批量粘贴加权代理节点</DialogTitle>
            <DialogDescription className='text-xs'>
              每行一条，支持完整 URL（可含 {'{country}'}/{'{sid}'}）或{' '}
              <code className='font-mono'>host:port:user:pass</code>，末尾可附加{' '}
              <code className='font-mono'>|权重|备注</code> 或 <code className='font-mono'>w=权重</code>
            </DialogDescription>
          </DialogHeader>
          <div className='min-h-0 flex-1 space-y-2.5 overflow-y-auto px-5 py-4'>
            <div className='flex items-center justify-between text-xs'>
              <Label htmlFor='bulk-proxy-pool-input'>代理清单</Label>
              <span className='text-muted-foreground tabular-nums'>
                已识别 {bulkParsed.length} 条有效节点
              </span>
            </div>
            <Textarea
              id='bulk-proxy-pool-input'
              value={bulkText}
              onChange={(e) => setBulkText(e.target.value)}
              placeholder={
                'http://u1-region-{country}-sid-{sid}:p1@geo1.example.com:3010|5|主力住宅\n' +
                'http://u2-region-{country}-sid-{sid}:p2@geo2.example.com:3010|3|备用住宅\n' +
                'geo3.example.com:3010:u3-region-{country}-sid-{sid}:p3|2|通道C'
              }
              className='h-56 resize-none overflow-y-auto font-mono text-xs whitespace-pre'
            />
          </div>
          <DialogFooter className='shrink-0 border-t px-5 py-3'>
            <Button type='button' variant='outline' size='sm' onClick={() => setBulkOpen(false)}>
              取消
            </Button>
            <Button
              type='button'
              size='sm'
              disabled={bulkParsed.length === 0}
              onClick={applyBulkImport}
            >
              追加 {bulkParsed.length} 条到草稿
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
