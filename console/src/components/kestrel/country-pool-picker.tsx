import { useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { AlertTriangle, Check, ChevronDown, Globe, Plus, X } from 'lucide-react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@/components/ui/popover'
import {
  COUNTRY_POOL_PRESETS,
  formatCountryBadge,
  getCountryName,
  PROXY_COUNTRY_OPTIONS,
} from '@/lib/kestrel-api'

export type CountryPoolSelection =
  | { mode: 'inherit' }
  | { mode: 'single'; country: string }
  | { mode: 'multi'; countries: string[] }

export function resolveCountrySelectionPayload(
  selection: CountryPoolSelection
): { proxy_countries?: string[]; proxy_random_country?: boolean } {
  if (selection.mode === 'single') {
    const code = selection.country.trim().toUpperCase()
    return code ? { proxy_countries: [code], proxy_random_country: true } : {}
  }
  if (selection.mode === 'multi') {
    const cleaned = Array.from(
      new Set(
        selection.countries
          .map((c) => c.trim().toUpperCase())
          .filter((c) => /^[A-Z]{2}$/.test(c))
      )
    )
    return cleaned.length > 0
      ? { proxy_countries: cleaned, proxy_random_country: true }
      : {}
  }
  return {}
}

export function validateCountrySelection(selection: CountryPoolSelection): string | null {
  if (selection.mode === 'single' && !/^[A-Z]{2}$/.test(selection.country.trim().toUpperCase())) {
    return '请选择一个有效的目标国家（两位 ISO 国家码）'
  }
  if (selection.mode === 'multi' && selection.countries.length === 0) {
    return '多国随机模式下请至少选择 1 个国家'
  }
  return null
}

export function describeCountrySelection(
  selection: CountryPoolSelection,
  globalRandom: boolean,
  globalCountries: string[]
): string {
  if (selection.mode === 'single') {
    return `仅 ${formatCountryBadge(selection.country)}`
  }
  if (selection.mode === 'multi') {
    if (selection.countries.length === 0) return '未选择国家'
    if (selection.countries.length === 1) {
      return `仅 ${formatCountryBadge(selection.countries[0])}`
    }
    const preview = selection.countries.slice(0, 4).join(', ')
    const suffix = selection.countries.length > 4 ? '…' : ''
    return `随机 ${selection.countries.length} 国 (${preview}${suffix})`
  }
  if (globalRandom) {
    if (globalCountries.length === 1) {
      return `默认 · 仅 ${formatCountryBadge(globalCountries[0])}`
    }
    return `默认 · 随机 ${globalCountries.length} 国`
  }
  return '默认 · 跟随出口探测'
}

interface CountryPoolPickerProps {
  value: CountryPoolSelection
  onChange: (next: CountryPoolSelection) => void
  globalRandom: boolean
  globalCountries: string[]
  defaultCountries?: string[]
  proxySupportsCountry?: boolean
  id?: string
  triggerClassName?: string
  align?: 'start' | 'center' | 'end'
  compact?: boolean
}

const KNOWN_CODES = PROXY_COUNTRY_OPTIONS.map((c) => c.code)

export function CountryPoolPicker({
  value,
  onChange,
  globalRandom,
  globalCountries,
  defaultCountries,
  proxySupportsCountry = true,
  id,
  triggerClassName,
  align = 'start',
  compact = false,
}: CountryPoolPickerProps) {
  const [open, setOpen] = useState(false)
  const [customInput, setCustomInput] = useState('')

  const allCodes = useMemo(() => {
    const merged = new Set<string>(KNOWN_CODES)
    for (const c of defaultCountries || []) merged.add(c.toUpperCase())
    for (const c of globalCountries) merged.add(c.toUpperCase())
    if (value.mode === 'single' && value.country) merged.add(value.country.toUpperCase())
    if (value.mode === 'multi') {
      for (const c of value.countries) merged.add(c.toUpperCase())
    }
    return Array.from(merged)
  }, [defaultCountries, globalCountries, value])

  const summary = useMemo(
    () => describeCountrySelection(value, globalRandom, globalCountries),
    [value, globalRandom, globalCountries]
  )

  const switchMode = (nextMode: CountryPoolSelection['mode']) => {
    if (nextMode === value.mode) return
    if (nextMode === 'inherit') {
      onChange({ mode: 'inherit' })
      return
    }
    if (nextMode === 'single') {
      const seed =
        value.mode === 'multi' && value.countries.length > 0
          ? value.countries[0]
          : globalCountries.includes('US')
            ? 'US'
            : globalCountries[0] || 'US'
      onChange({ mode: 'single', country: seed })
      return
    }
    // multi
    const seed =
      value.mode === 'single'
        ? [value.country]
        : globalCountries.length > 0
          ? [...globalCountries]
          : [...(defaultCountries && defaultCountries.length > 0 ? defaultCountries : ['US', 'GB', 'DE', 'JP'])]
    onChange({ mode: 'multi', countries: Array.from(new Set(seed)) })
  }

  const toggleMultiCountry = (code: string) => {
    const up = code.toUpperCase()
    const current = value.mode === 'multi' ? value.countries : []
    const next = current.includes(up)
      ? current.filter((c) => c !== up)
      : [...current, up]
    onChange({ mode: 'multi', countries: next })
  }

  const handleAddCustom = () => {
    const parsed = customInput
      .split(/[\s,;|]+/)
      .map((s) => s.trim().toUpperCase())
      .filter((s) => /^[A-Z]{2}$/.test(s))
    if (parsed.length === 0) {
      toast.error('请输入两位 ISO 国家码，例如 US、GB、PL')
      return
    }
    if (value.mode === 'single') {
      onChange({ mode: 'single', country: parsed[0] })
      setCustomInput('')
      return
    }
    const base = value.mode === 'multi' ? value.countries : []
    const next = Array.from(new Set([...base, ...parsed]))
    onChange({ mode: 'multi', countries: next })
    setCustomInput('')
  }

  const hasError = value.mode === 'multi' && value.countries.length === 0
  const isOverridden = value.mode !== 'inherit'

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          id={id}
          type='button'
          variant='outline'
          size='sm'
          className={`h-8 justify-between gap-2 px-2.5 text-xs font-normal ${
            hasError
              ? 'border-destructive text-destructive'
              : isOverridden
                ? 'border-foreground/35 bg-muted/40 font-medium text-foreground'
                : ''
          } ${triggerClassName || (compact ? 'w-full' : 'w-52')}`}
        >
          <span className='flex min-w-0 items-center gap-1.5 truncate'>
            <Globe
              className={`size-3.5 shrink-0 ${
                isOverridden ? 'text-foreground' : 'text-muted-foreground'
              }`}
            />
            <span className='truncate'>{summary}</span>
          </span>
          <ChevronDown className='size-3.5 shrink-0 text-muted-foreground' />
        </Button>
      </PopoverTrigger>

      <PopoverContent
        align={align}
        className='w-[min(23.5rem,calc(100vw-2rem))] space-y-3 p-3.5'
      >
        <div className='space-y-1.5'>
          <div className='flex items-center justify-between gap-2'>
            <span className='text-xs font-medium'>注册出口国家库</span>
            {value.mode !== 'inherit' && (
              <button
                type='button'
                className='text-[11px] text-muted-foreground underline-offset-2 hover:text-foreground hover:underline'
                onClick={() => onChange({ mode: 'inherit' })}
              >
                恢复默认
              </button>
            )}
          </div>

          <div
            role='tablist'
            aria-label='国家库策略模式'
            className='grid grid-cols-3 gap-1 rounded-md border bg-muted/40 p-1'
          >
            {(
              [
                { id: 'inherit', label: '跟随全局' },
                { id: 'single', label: '指定单国' },
                { id: 'multi', label: '多国随机' },
              ] as const
            ).map((tab) => {
              const active = value.mode === tab.id
              return (
                <button
                  key={tab.id}
                  type='button'
                  role='tab'
                  aria-selected={active}
                  onClick={() => switchMode(tab.id)}
                  className={`rounded px-2 py-1 text-xs font-medium transition-colors ${
                    active
                      ? 'bg-background text-foreground shadow-xs'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {tab.label}
                </button>
              )
            })}
          </div>
        </div>

        {value.mode === 'inherit' && (
          <div className='space-y-2 rounded-md border bg-muted/25 p-2.5 text-xs'>
            <div className='flex items-center justify-between gap-2'>
              <span className='text-muted-foreground'>当前全局策略</span>
              <span className='font-medium tabular-nums'>
                {globalRandom ? `多国随机 · ${globalCountries.length} 国` : '跟随代理默认出口'}
              </span>
            </div>
            {globalRandom && globalCountries.length > 0 && (
              <div className='flex flex-wrap gap-1'>
                {globalCountries.map((code) => (
                  <Badge
                    key={code}
                    variant='secondary'
                    className='px-1.5 py-0 font-mono text-[11px] font-normal'
                  >
                    {code}
                    {getCountryName(code) ? ` ${getCountryName(code)}` : ''}
                  </Badge>
                ))}
              </div>
            )}
            <div className='flex items-center justify-between border-t pt-2 text-[11px] text-muted-foreground'>
              <span>快捷切换：</span>
              <div className='flex items-center gap-2'>
                <button
                  type='button'
                  className='font-medium text-foreground underline-offset-2 hover:underline'
                  onClick={() => {
                    onChange({ mode: 'single', country: 'US' })
                    setOpen(false)
                  }}
                >
                  仅跑美国 (US)
                </button>
                <span>·</span>
                <Link
                  to='/settings'
                  className='underline-offset-2 hover:text-foreground hover:underline'
                  onClick={() => setOpen(false)}
                >
                  修改全局默认
                </Link>
              </div>
            </div>
          </div>
        )}

        {value.mode === 'single' && (
          <div className='space-y-2.5'>
            <div className='flex items-center justify-between text-[11px] text-muted-foreground'>
              <span>全量注册与重试/裂变均固定走该国出口</span>
              <span className='font-mono font-medium text-foreground'>{value.country}</span>
            </div>
            <div className='grid max-h-48 grid-cols-3 gap-1.5 overflow-y-auto pr-0.5'>
              {allCodes.map((code) => {
                const active = value.country.toUpperCase() === code
                const name = getCountryName(code)
                return (
                  <button
                    key={code}
                    type='button'
                    onClick={() => {
                      onChange({ mode: 'single', country: code })
                      setOpen(false)
                    }}
                    className={`flex items-center justify-between rounded-md border px-2 py-1.5 text-left text-xs transition-colors ${
                      active
                        ? 'border-primary bg-primary text-primary-foreground'
                        : 'border-border bg-background text-foreground hover:border-foreground/30 hover:bg-muted/50'
                    }`}
                  >
                    <span className='truncate'>
                      <span className='font-mono font-medium'>{code}</span>
                      {name && (
                        <span
                          className={`ml-1 text-[11px] ${
                            active ? 'opacity-90' : 'text-muted-foreground'
                          }`}
                        >
                          {name}
                        </span>
                      )}
                    </span>
                    {active && <Check className='size-3 shrink-0' />}
                  </button>
                )
              })}
            </div>
            <div className='flex gap-1.5'>
              <Input
                value={customInput}
                onChange={(e) => setCustomInput(e.target.value)}
                placeholder='其他两位国码，如 PL（回车生效）'
                className='h-7 font-mono text-xs'
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault()
                    handleAddCustom()
                  }
                }}
              />
              <Button
                type='button'
                size='sm'
                variant='outline'
                className='h-7 shrink-0 px-2 text-xs'
                onClick={handleAddCustom}
              >
                <Plus className='size-3' />
              </Button>
            </div>
          </div>
        )}

        {value.mode === 'multi' && (
          <div className='space-y-2.5'>
            <div className='flex flex-wrap items-center gap-1'>
              {COUNTRY_POOL_PRESETS.filter((p) => p.countries.length > 1).map((preset) => {
                const list =
                  preset.id === 'tier1_10' && defaultCountries && defaultCountries.length > 0
                    ? defaultCountries
                    : preset.countries
                return (
                  <Button
                    key={preset.id}
                    type='button'
                    variant='secondary'
                    size='sm'
                    className='h-6 px-2 text-[11px] font-normal'
                    onClick={() => onChange({ mode: 'multi', countries: [...list] })}
                  >
                    {preset.label}
                  </Button>
                )
              })}
              {value.countries.length > 0 && (
                <Button
                  type='button'
                  variant='ghost'
                  size='sm'
                  className='ml-auto h-6 px-1.5 text-[11px] text-muted-foreground'
                  onClick={() => onChange({ mode: 'multi', countries: [] })}
                >
                  <X className='mr-0.5 size-3' />
                  清空
                </Button>
              )}
            </div>

            <div className='flex items-center justify-between text-[11px]'>
              <span className={hasError ? 'text-destructive' : 'text-muted-foreground'}>
                {hasError
                  ? '请至少选择 1 个国家'
                  : `已选 ${value.countries.length} 国，逐号随机抽选并在重试时避开失败国`}
              </span>
            </div>

            <div className='grid max-h-44 grid-cols-3 gap-1.5 overflow-y-auto pr-0.5'>
              {allCodes.map((code) => {
                const active = value.countries.includes(code)
                const name = getCountryName(code)
                return (
                  <button
                    key={code}
                    type='button'
                    onClick={() => toggleMultiCountry(code)}
                    className={`flex items-center justify-between rounded-md border px-2 py-1.5 text-left text-xs transition-colors ${
                      active
                        ? 'border-primary bg-primary text-primary-foreground'
                        : 'border-border bg-background text-foreground hover:border-foreground/30 hover:bg-muted/50'
                    }`}
                  >
                    <span className='truncate'>
                      <span className='font-mono font-medium'>{code}</span>
                      {name && (
                        <span
                          className={`ml-1 text-[11px] ${
                            active ? 'opacity-90' : 'text-muted-foreground'
                          }`}
                        >
                          {name}
                        </span>
                      )}
                    </span>
                    {active && <Check className='size-3 shrink-0' />}
                  </button>
                )
              })}
            </div>

            <div className='flex gap-1.5'>
              <Input
                value={customInput}
                onChange={(e) => setCustomInput(e.target.value)}
                placeholder='追加国家码，如 PL,IE,CZ（回车添加）'
                className='h-7 font-mono text-xs'
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault()
                    handleAddCustom()
                  }
                }}
              />
              <Button
                type='button'
                size='sm'
                variant='outline'
                className='h-7 shrink-0 px-2 text-xs'
                onClick={handleAddCustom}
              >
                添加
              </Button>
            </div>
          </div>
        )}

        {!proxySupportsCountry && (
          <div className='flex items-start gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-2 text-[11px] leading-relaxed text-amber-900 dark:text-amber-200'>
            <AlertTriangle className='mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400' />
            <span>
              当前主代理未含 <code className='font-mono'>{'{country}'}</code> 占位符：无法动态切换物理出口国家（单国时仅作为指纹国家参考）。可在{' '}
              <Link
                to='/settings'
                className='font-medium underline'
                onClick={() => setOpen(false)}
              >
                系统配置
              </Link>{' '}
              配置含 <code className='font-mono'>{'{country}'}</code> 的动态代理。
            </span>
          </div>
        )}
      </PopoverContent>
    </Popover>
  )
}
