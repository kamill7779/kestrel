import { type SVGProps } from 'react'
import { cn } from '@/lib/utils'

export function Logo({ className, ...props }: SVGProps<SVGSVGElement>) {
  return (
    <svg
      id='kestrel-logo'
      viewBox='0 0 32 32'
      xmlns='http://www.w3.org/2000/svg'
      fill='none'
      className={cn('size-6', className)}
      {...props}
    >
      <title>Kestrel</title>
      <path d='M3.5 12.5L28.5 5.5L22.5 13L7 16.2L3.5 12.5Z' fill='currentColor' />
      <path d='M8.5 18.2L24 15.2L19 21L11 22L8.5 18.2Z' fill='currentColor' />
      <path d='M12.5 23.8L20.5 22.5L14.5 28L12.5 23.8Z' fill='currentColor' />
    </svg>
  )
}
