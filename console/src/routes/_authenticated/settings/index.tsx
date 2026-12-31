import { createFileRoute } from '@tanstack/react-router'
import { SettingsPage } from '@/features/kestrel/settings-page'

export const Route = createFileRoute('/_authenticated/settings/')({
  component: SettingsPage,
})
