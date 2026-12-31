import { createFileRoute } from '@tanstack/react-router'
import { TasksPage } from '@/features/kestrel/tasks-page'

export const Route = createFileRoute('/_authenticated/tasks/')({
  component: TasksPage,
})
