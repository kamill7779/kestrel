import { createFileRoute } from '@tanstack/react-router'
import { SmsPage } from '@/features/kestrel/sms-page'

export type SmsSearch = {
  tab?: string
}

export const Route = createFileRoute('/_authenticated/sms/')({
  validateSearch: (search: Record<string, unknown>): SmsSearch => ({
    tab: typeof search.tab === 'string' ? search.tab : undefined,
  }),
  component: SmsPage,
})
