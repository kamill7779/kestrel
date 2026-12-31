import { createFileRoute } from '@tanstack/react-router'
import { EmailsPage } from '@/features/kestrel/emails-page'

export const Route = createFileRoute('/_authenticated/emails/')({
  component: EmailsPage,
})
