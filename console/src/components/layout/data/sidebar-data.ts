import {
  LayoutDashboard,
  ListTodo,
  Mail,
  Phone,
  Settings,
  Users,
} from 'lucide-react'
import { type SidebarData } from '../types'

export const sidebarData: SidebarData = {
  user: {
    name: 'Local Operator',
    email: '127.0.0.1:8787',
    avatar: '',
  },
  teams: [],
  navGroups: [
    {
      title: '工作台',
      items: [
        {
          title: '总览',
          url: '/',
          icon: LayoutDashboard,
        },
        {
          title: '任务中心',
          url: '/tasks',
          icon: ListTodo,
        },
      ],
    },
    {
      title: '资源与台账',
      items: [
        {
          title: '账号台账',
          url: '/accounts',
          icon: Users,
        },
        {
          title: '接码与订单',
          url: '/sms',
          icon: Phone,
        },
        {
          title: '邮箱池',
          url: '/emails',
          icon: Mail,
        },
      ],
    },
    {
      title: '系统',
      items: [
        {
          title: '系统配置',
          url: '/settings',
          icon: Settings,
        },
      ],
    },
  ],
}
