import { createFileRoute } from '@tanstack/react-router'
import { OverviewPage } from '@/features/kestrel/overview-page'

export const Route = createFileRoute('/_authenticated/')({
  component: OverviewPage,
})
