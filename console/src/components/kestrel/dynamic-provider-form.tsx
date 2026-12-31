import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { PasswordInput } from '@/components/password-input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import type { ConfigFieldSpec } from '@/lib/kestrel-api'

type Props = {
  fields: ConfigFieldSpec[]
  values: Record<string, unknown>
  onChange: (key: string, value: unknown) => void
}

/**
 * 后端自描述注册表驱动的动态表单渲染器：
 * 后续在 Rust 侧新增 SMS / 邮箱供应商并注册 ConfigFieldSpec，前端无需改任何表单代码。
 */
export function DynamicProviderForm({ fields, values, onChange }: Props) {
  return (
    <div className='space-y-4'>
      {fields.map((field) => {
        const raw = values[field.key]
        const strVal = raw === undefined || raw === null ? field.default_value : String(raw)
        const fieldId = `field-${field.key}`
        if (field.field_type === 'bool') {
          const checked =
            raw === undefined ? field.default_value === 'true' : Boolean(raw)
          return (
            <div
              key={field.key}
              className='flex items-center justify-between gap-4 rounded-md border p-3'
            >
              <div className='space-y-0.5'>
                <Label htmlFor={fieldId}>{field.label}</Label>
                {field.help && (
                  <p className='text-xs text-muted-foreground'>{field.help}</p>
                )}
              </div>
              <Switch
                id={fieldId}
                checked={checked}
                onCheckedChange={(v) => onChange(field.key, v)}
              />
            </div>
          )
        }

        if (field.field_type === 'select' && field.options?.length) {
          const currentVal = strVal || field.options[0].value
          const hasCurrentOption = field.options.some((opt) => opt.value === currentVal)
          return (
            <div key={field.key} className='space-y-1.5'>
              <Label htmlFor={fieldId}>
                {field.label}
                {field.required ? ' *' : ''}
              </Label>
              <Select
                value={currentVal}
                onValueChange={(v) => onChange(field.key, v)}
              >
                <SelectTrigger
                  id={fieldId}
                  aria-required={field.required || undefined}
                  className='w-full'
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {!hasCurrentOption && currentVal && (
                    <SelectItem value={currentVal}>
                      {currentVal}（当前值）
                    </SelectItem>
                  )}
                  {field.options.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {field.help && (
                <p className='text-xs text-muted-foreground'>{field.help}</p>
              )}
            </div>
          )
        }

        return (
          <div key={field.key} className='space-y-1.5'>
            <Label htmlFor={fieldId}>
              {field.label}
              {field.required ? ' *' : ''}
            </Label>
            {field.field_type === 'secret' ? (
              <PasswordInput
                id={fieldId}
                required={field.required}
                aria-required={field.required || undefined}
                value={strVal}
                placeholder={field.default_value || undefined}
                onChange={(e) => onChange(field.key, e.target.value)}
              />
            ) : (
              <Input
                id={fieldId}
                type={field.field_type === 'number' ? 'number' : 'text'}
                required={field.required}
                aria-required={field.required || undefined}
                step={field.field_type === 'number' ? 'any' : undefined}
                value={strVal}
                placeholder={field.default_value || undefined}
                onChange={(e) => onChange(field.key, e.target.value)}
              />
            )}
            {field.help && (
              <p className='text-xs text-muted-foreground'>{field.help}</p>
            )}
          </div>
        )
      })}
    </div>
  )
}
