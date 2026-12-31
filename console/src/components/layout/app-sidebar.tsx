import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ArrowUpCircle, Tag } from 'lucide-react'
import { Logo } from '@/assets/logo'
import { VersionDialog } from '@/components/kestrel/version-dialog'
import { useLayout } from '@/context/layout-provider'
import { useRuntime } from '@/context/runtime-provider'
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
} from '@/components/ui/sidebar'
import { sidebarData } from './data/sidebar-data'
import { NavGroup } from './nav-group'

export function AppSidebar() {
  const { collapsible, variant } = useLayout()
  const { connected, activeRuns, versionInfo, hasVisibleUpdate } = useRuntime()
  const [versionOpen, setVersionOpen] = useState(false)
  const currentVersion = versionInfo?.current_version || '1.0.0'
  const latestVersion = versionInfo?.latest_version || ''

  return (
    <>
      <Sidebar collapsible={collapsible} variant={variant}>
        <SidebarHeader>
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton size='lg' asChild>
                <Link to='/'>
                  <div className='flex aspect-square size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground'>
                    <Logo className='size-5' />
                  </div>
                  <div className='grid flex-1 text-start text-sm leading-tight'>
                    <span className='truncate font-semibold tracking-tight'>Kestrel</span>
                    <span className='truncate text-xs text-muted-foreground'>
                      流水线控制台
                    </span>
                  </div>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarHeader>
        <SidebarContent>
          {sidebarData.navGroups.map((props) => (
            <NavGroup key={props.title} {...props} />
          ))}
        </SidebarContent>
        <SidebarFooter>
          <div className='space-y-1.5 group-data-[collapsible=icon]:hidden'>
            {hasVisibleUpdate && latestVersion && (
              <button
                type='button'
                onClick={() => setVersionOpen(true)}
                className='flex w-full items-center justify-between gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-left text-xs text-amber-800 transition-colors hover:bg-amber-500/15 dark:text-amber-300'
              >
                <span className='flex min-w-0 items-center gap-1.5 truncate font-medium'>
                  <ArrowUpCircle className='size-3.5 shrink-0' />
                  <span className='truncate'>新版本 v{latestVersion}</span>
                </span>
                <span className='shrink-0 text-[11px] opacity-80'>查看</span>
              </button>
            )}
            <div className='flex items-center justify-between gap-2 px-2 py-1 text-xs text-muted-foreground'>
              <span className='flex min-w-0 items-center gap-1.5 truncate'>
                <span
                  aria-hidden='true'
                  className={`inline-block size-1.5 shrink-0 rounded-full ${connected ? 'bg-emerald-500' : 'bg-rose-500'}`}
                />
                <span className='truncate'>
                  {activeRuns.length > 0
                    ? `${activeRuns.length} 任务运行中`
                    : connected
                      ? '控制台在线'
                      : '连接中断'}
                </span>
              </span>
              <button
                type='button'
                onClick={() => setVersionOpen(true)}
                title={
                  versionInfo?.has_update && latestVersion
                    ? `当前 v${currentVersion}，发现新版本 v${latestVersion}`
                    : `当前版本 v${currentVersion}（点击检查更新）`
                }
                className='inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground'
              >
                <span>v{currentVersion}</span>
                {versionInfo?.has_update && (
                  <span
                    aria-hidden='true'
                    className='inline-block size-1.5 rounded-full bg-amber-500'
                  />
                )}
              </button>
            </div>
          </div>
          <div className='hidden justify-center py-1 group-data-[collapsible=icon]:flex'>
            <button
              type='button'
              onClick={() => setVersionOpen(true)}
              aria-label={`版本 v${currentVersion}，检查更新`}
              title={
                versionInfo?.has_update && latestVersion
                  ? `Kestrel v${currentVersion} → 发现新版本 v${latestVersion}`
                  : `Kestrel v${currentVersion}`
              }
              className='relative flex size-8 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground'
            >
              {hasVisibleUpdate ? (
                <ArrowUpCircle className='size-4 text-amber-500' />
              ) : (
                <Tag className='size-3.5' />
              )}
              {versionInfo?.has_update && (
                <span
                  aria-hidden='true'
                  className='absolute top-1.5 right-1.5 size-1.5 rounded-full bg-amber-500'
                />
              )}
            </button>
          </div>
        </SidebarFooter>
        <SidebarRail />
      </Sidebar>
      <VersionDialog open={versionOpen} onOpenChange={setVersionOpen} />
    </>
  )
}
