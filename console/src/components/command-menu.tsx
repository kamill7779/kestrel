import React, { useState } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { Activity, ArrowRight, Download, Laptop, Moon, RefreshCw, ShieldAlert, Sparkles, Sun, Wrench } from 'lucide-react'
import { toast } from 'sonner'
import { useSearch } from '@/context/search-provider'
import { useTheme } from '@/context/theme-provider'
import { ConfirmDialog } from '@/components/confirm-dialog'
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command'
import { kestrelApi } from '@/lib/kestrel-api'
import { sidebarData } from './layout/data/sidebar-data'
import { ScrollArea } from './ui/scroll-area'

type PendingAction = {
  title: string
  desc: string
  confirmText: string
  run: () => Promise<void>
}

export function CommandMenu() {
  const navigate = useNavigate()
  const { setTheme } = useTheme()
  const { open, setOpen } = useSearch()
  const [pendingAction, setPendingAction] = useState<PendingAction | null>(null)
  const [running, setRunning] = useState(false)

  const runCommand = React.useCallback(
    (command: () => unknown) => {
      setOpen(false)
      command()
    },
    [setOpen]
  )

  const requestConfirm = React.useCallback(
    (action: PendingAction) => {
      setOpen(false)
      setPendingAction(action)
    },
    [setOpen]
  )

  const executePending = async () => {
    if (!pendingAction) return
    setRunning(true)
    try {
      await pendingAction.run()
    } finally {
      setRunning(false)
      setPendingAction(null)
    }
  }

  return (
    <>
      <CommandDialog modal open={open} onOpenChange={setOpen}>
        <CommandInput placeholder='输入页面名或快捷命令...' />
        <CommandList>
          <ScrollArea type='hover' className='h-72 pe-1'>
            <CommandEmpty>未找到匹配项</CommandEmpty>
            {sidebarData.navGroups.map((group) => (
              <CommandGroup key={group.title} heading={group.title}>
                {group.items.map((navItem, i) => {
                  if (navItem.url) {
                    return (
                      <CommandItem
                        key={`${navItem.url}-${i}`}
                        value={navItem.title}
                        onSelect={() => {
                          runCommand(() => navigate({ to: navItem.url }))
                        }}
                      >
                        <ArrowRight className='size-3 text-muted-foreground' />
                        <span>{navItem.title}</span>
                      </CommandItem>
                    )
                  }
                  return null
                })}
              </CommandGroup>
            ))}
            <CommandSeparator />
            <CommandGroup heading='快捷操作'>
              <CommandItem
                onSelect={() =>
                  requestConfirm({
                    title: '确认重测 72h+ 非资格号',
                    desc: '将对全库中超过 72 小时未复测的非资格账号发起后台资格检测。确认继续吗？',
                    confirmText: '启动重测',
                    run: async () => {
                      try {
                        const res = await kestrelApi.batchQualification([], {
                          only_stale_non_eligible_72h: true,
                        })
                        if (res.status === 'idle' || res.queued === 0) {
                          toast.info(res.message || '当前没有超过 72 小时的非资格号需要重测')
                        } else {
                          toast.success(`已启动 72h+ 非资格号重测（${res.run_id.slice(0, 8)}，共 ${res.queued} 条）`)
                        }
                      } catch (err) {
                        toast.error(`启动资格重测失败：${(err as Error).message}`)
                      }
                    },
                  })
                }
              >
                <Sparkles className='size-3.5' />
                <span>重测 72h+ 非资格号</span>
              </CommandItem>
              <CommandItem
                onSelect={() =>
                  requestConfirm({
                    title: '确认重测检测失败账号',
                    desc: '将对全库中上次检测失败或 AT 失效的账号发起后台资格重测。确认继续吗？',
                    confirmText: '启动重测',
                    run: async () => {
                      try {
                        const res = await kestrelApi.batchQualification([], {
                          only_probe_failed: true,
                        })
                        if (res.status === 'idle' || res.queued === 0) {
                          toast.info(res.message || '当前没有检测失败或 AT 失效的账号')
                        } else {
                          toast.success(`已启动检测失败账号重测（${res.run_id.slice(0, 8)}，共 ${res.queued} 条）`)
                        }
                      } catch (err) {
                        toast.error(`启动重测失败：${(err as Error).message}`)
                      }
                    },
                  })
                }
              >
                <RefreshCw className='size-3.5' />
                <span>重测检测失败账号</span>
              </CommandItem>
              <CommandItem
                onSelect={() =>
                  requestConfirm({
                    title: '确认测活全部未测活账号',
                    desc: '将对全库未测活账号启动后台测活任务（只读，不消耗短信余额）。确认继续吗？',
                    confirmText: '启动测活',
                    run: async () => {
                      try {
                        const res = await kestrelApi.batchHealthCheck([], { only_unchecked: true, concurrency: 5 })
                        if (res.status === 'idle' || res.queued === 0) {
                          toast.info(res.message || '当前没有未测活的账号')
                        } else {
                          toast.success(`已启动后台测活（${res.run_id.slice(0, 8)}，共 ${res.queued} 条）`)
                        }
                      } catch (err) {
                        toast.error(`启动测活失败：${(err as Error).message}`)
                      }
                    },
                  })
                }
              >
                <Activity className='size-3.5' />
                <span>测活全部未测活账号</span>
              </CommandItem>
              <CommandItem
                onSelect={() =>
                  requestConfirm({
                    title: '确认对齐邮箱池与账号台账',
                    desc: '根据账号台账中的已注册/已完成 OAuth 记录，自动同步邮箱池对应状态。确认执行吗？',
                    confirmText: '立即对齐',
                    run: async () => {
                      try {
                        const res = await kestrelApi.syncEmailsFromAccounts()
                        toast.success(`邮箱池已对齐：新标已注册 ${res.registered_updated}，新标 OAuth ${res.oauth_updated}`)
                      } catch (err) {
                        toast.error(`对齐失败：${(err as Error).message}`)
                      }
                    },
                  })
                }
              >
                <RefreshCw className='size-3.5' />
                <span>对齐邮箱池与账号台账</span>
              </CommandItem>
              <CommandItem
                onSelect={() =>
                  requestConfirm({
                    title: '确认立即执行订单对账',
                    desc: '将核查所有未决短信与 Gmail 订单状态，并对满足安全条件的过期未用订单执行退单。确认继续吗？',
                    confirmText: '执行对账',
                    run: async () => {
                      try {
                        const res = await kestrelApi.reconcileOrders()
                        toast.success(`对账完成：确认 ${res.confirmed}，未决 ${res.unresolved}`)
                      } catch (err) {
                        toast.error(`对账失败：${(err as Error).message}`)
                      }
                    },
                  })
                }
              >
                <ShieldAlert className='size-3.5' />
                <span>立即执行订单对账</span>
              </CommandItem>
              <CommandItem
                onSelect={() =>
                  requestConfirm({
                    title: '确认恢复中间态账号',
                    desc: '将串行强制恢复最多 5 个中间态账号（重登/取码/补绑 2FA，不消耗短信余额）。确认执行吗？',
                    confirmText: '开始恢复',
                    run: async () => {
                      try {
                        const res = await kestrelApi.recoverPending({ limit: 5, force: true })
                        toast.success(`恢复完成：成功 ${res.registered} / 尝试 ${res.attempted}`)
                      } catch (err) {
                        toast.error(`恢复失败：${(err as Error).message}`)
                      }
                    },
                  })
                }
              >
                <Wrench className='size-3.5' />
                <span>恢复中间态账号</span>
              </CommandItem>
              <CommandItem
                onSelect={() =>
                  requestConfirm({
                    title: '确认立即导出成品文件',
                    desc: '将在服务端数据目录刷新全量 2FA 与手机+OAuth 成品导出文件。确认执行吗？',
                    confirmText: '立即导出',
                    run: async () => {
                      try {
                        const res = await kestrelApi.exportArtifacts()
                        toast.success(`导出完成：2FA ${res.exported}，手机+OAuth ${res.phone_exported}`)
                      } catch (err) {
                        toast.error(`导出失败：${(err as Error).message}`)
                      }
                    },
                  })
                }
              >
                <Download className='size-3.5' />
                <span>立即导出成品文件</span>
              </CommandItem>
            </CommandGroup>
            <CommandSeparator />
            <CommandGroup heading='主题'>
              <CommandItem onSelect={() => runCommand(() => setTheme('light'))}>
                <Sun /> <span>浅色</span>
              </CommandItem>
              <CommandItem onSelect={() => runCommand(() => setTheme('dark'))}>
                <Moon /> <span>深色</span>
              </CommandItem>
              <CommandItem onSelect={() => runCommand(() => setTheme('system'))}>
                <Laptop /> <span>跟随系统</span>
              </CommandItem>
            </CommandGroup>
          </ScrollArea>
        </CommandList>
      </CommandDialog>
      <ConfirmDialog
        open={Boolean(pendingAction)}
        onOpenChange={(v) => {
          if (!v && !running) setPendingAction(null)
        }}
        title={pendingAction?.title ?? ''}
        desc={pendingAction?.desc ?? ''}
        confirmText={pendingAction?.confirmText ?? '确认'}
        isLoading={running}
        handleConfirm={() => void executePending()}
      />
    </>
  )
}
