import { createFileRoute } from '@tanstack/react-router'
import { AccountsPage } from '@/features/kestrel/accounts-page'

export type AccountsSearch = {
  view?: string
  status?: string
  phone?: string
  plan?: string
}

export const Route = createFileRoute('/_authenticated/accounts/')({
  validateSearch: (search: Record<string, unknown>): AccountsSearch => ({
    view: typeof search.view === 'string' ? search.view : undefined,
    status: typeof search.status === 'string' ? search.status : undefined,
    phone: typeof search.phone === 'string' ? search.phone : undefined,
    plan: typeof search.plan === 'string' ? search.plan : undefined,
  }),
  component: AccountsPage,
})
