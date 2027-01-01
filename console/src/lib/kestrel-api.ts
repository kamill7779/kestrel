// Kestrel 控制台类型化 API 客户端（与 src/web.rs 严格对齐）。

export interface FieldOption {
  value: string
  label: string
}

export interface ConfigFieldSpec {
  key: string
  label: string
  field_type: 'text' | 'secret' | 'number' | 'select' | 'bool' | string
  required: boolean
  default_value: string
  help: string
  options?: FieldOption[]
}

export interface SmsVendorCapabilities {
  auto_prices: boolean
  balance: boolean
  operator_filter: boolean
  resend_sms: boolean
  batch_poll: boolean
  min_cancel_wait_secs: number
}

export interface SmsVendorDescriptor {
  id: string
  display_name: string
  protocol: string
  default_endpoint: string
  env_key: string
  capabilities: SmsVendorCapabilities
  config_fields: ConfigFieldSpec[]
}

export interface EmailSourceCapabilities {
  dynamic_allocate: boolean
  file_pool_inspect: boolean
  custom_endpoint: boolean
}

export interface EmailSourceDescriptor {
  id: string
  display_name: string
  capabilities: EmailSourceCapabilities
  config_fields: ConfigFieldSpec[]
}

export interface StageMeta {
  id: string
  label: string
  flow: string
  order: number
}

export interface RegistrySnapshot {
  sms_vendors: SmsVendorDescriptor[]
  email_sources: EmailSourceDescriptor[]
  stages: StageMeta[]
  error_kinds: FieldOption[]
  master_key_configured: boolean
}

export interface JobRunRow {
  id: string
  kind: string
  mode: string
  status: string
  params_json: string
  summary_json: string
  error: string
  started_at: number
  finished_at: number
}

export interface TaskItemRow {
  id: string
  run_id: string
  kind: string
  subject: string
  provider_config_id: string
  vendor_id: string
  country: string
  stage: string
  status: string
  attempt: number
  error_kind: string
  error_detail: string
  started_at: number
  stage_updated_at: number
  updated_at: number
  finished_at: number
}

export interface LogEntry {
  seq: number
  ts: number
  level: string
  target: string
  message: string
  run_id?: string
  task_id?: string
}

export interface RuntimeSnapshot {
  seq: number
  active_run: JobRunRow | null
  active_runs?: JobRunRow[]
  active_tasks: TaskItemRow[]
  recent_logs: LogEntry[]
  dropped_logs: number
  poller_depths: Record<string, number>
  global_gate_remaining_secs: number
}

export type RuntimeEventPayload =
  | { type: 'run_updated'; run: JobRunRow }
  | { type: 'task_updated'; task: TaskItemRow; removed: boolean }
  | { type: 'log'; entry: LogEntry }
  | {
      type: 'metrics'
      poller_depths: Record<string, number>
      global_gate_remaining_secs: number
      active_task_count: number
    }
  | { type: 'offer_updated'; provider: string; country: string }

export interface SequencedEvent {
  seq: number
  ts: number
  payload: RuntimeEventPayload
}

export interface OverviewCounts {
  total_accounts: number
  registered_2fa: number
  phone_oauth_complete: number
  pending_recovery: number
  mfa_needs_recovery: number
  orders_pending: number
  orders_needs_review: number
  runs_total: number
}

export interface OfferStatView {
  provider: string
  country: string
  attempts: number
  sent_ok: number
  codes_received: number
  timeouts: number
  number_rejected: number
  smoothed_arrival_rate: number
  ewma_wait_secs: number | null
  effective_timeout_secs: number
  total_spend_micros: number
  consecutive_timeouts: number
  cooldown_remaining_secs: number
}

export interface OverviewResponse {
  counts: OverviewCounts
  runtime: RuntimeSnapshot
  provider_count: number
  enabled_sms_providers: number
  offers_top: OfferStatView[]
  settings: Record<string, unknown>
}

export interface PageResult<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}

export interface AccountListRow {
  id: number
  email: string
  status: string
  source: string
  mailbox_kind: 'none' | 'url' | 'graph' | 'imap' | 'smsbower_gmail' | string
  has_mailbox: boolean
  group_name: string
  deleted_at: number
  has_password: boolean
  has_totp: boolean
  has_access_token: boolean
  has_cookies: boolean
  phone_number_masked: string
  phone_provider: string
  phone_status: string
  has_oauth_tokens: boolean
  at_phone_verified?: boolean
  health_status: string
  plan_type: string
  trial_eligibility: string
  health_error: string
  health_checked_at: number
  totp_rebound_at: number
  totp_rebind_status: string
  oauth_check_status: string
  oauth_checked_at: number
  /** 资格检测（仅 coupon 肯定答复才为 true）；promotion_state 为空表示尚未检测。 */
  plus_trial_eligible: boolean
  team_trial_eligible: boolean
  team_trial_state: string
  promotion_state: string
  promotion_label: string
  promotion_checked_at: number
  payment_qualification_state: string
  payment_qualification_label: string
  payment_checked_at: number
  prev_email: string
  pending_new_email: string
  email_rebound_at: number
  email_rebind_status: string
  trial_to_plus_at?: number
  shipped_at?: number
  route_country: string
  route_exit_ip: string
  route_org: string
  route_proxy_mode: string
  route_last_country: string
  fp_id: string
  fp_country: string
  fp_emulation: string
  fp_platform: string
  fp_timezone: string
  fp_lang: string
  created_at: number
  updated_at: number
}

export interface AccountsPageResponse extends PageResult<AccountListRow> {
  groups: string[]
  deleted_count: number
}

export interface AccountQualification {
  id: number
  email: string
  plus_trial_eligible: boolean
  team_trial_eligible: boolean
  team_trial_state: string
  promotion_state: string
  promotion_label: string
  promotion_checked_at: number
  payment_qualification_state: string
  payment_qualification_label: string
  payment_checked_at: number
  raw_json?: Record<string, unknown>
}

export interface AccountRouteInfo {
  country: string
  exit_ip: string
  org: string
  proxy_mode: 'dynamic_sid' | 'static_direct' | string
  proxy_source: string
  last_country: string
  bound_at: number
  last_ok_at: number
  last_checked_at: number
}

export interface AccountDeviceProfile {
  fingerprint_id: string
  country_code: string
  emulation: string
  chrome_major: string
  chrome_full_version: string
  platform: string
  sec_ch_ua_platform: string
  lang: string
  accept_language: string
  timezone: string
  screen: string
  viewport: string
  device_pixel_ratio: number
  hardware_concurrency: number
  device_memory: number
  user_agent: string
}

export interface AccountGmailActivation {
  id: number
  provider_config_id: string
  root_email: string
  is_alias: boolean
  fission_capacity: number
  children_done: number
  used_codes_count: number
  max_code_windows: number
  window_seq: number
  status: string
  usable: boolean
  expired: boolean
  expires_at: number
  cost_usd: number
}

export interface AccountDetail {
  id: number
  email: string
  status: string
  source: string
  mailbox_kind: string
  has_mailbox: boolean
  mailbox_preview: string
  group_name: string
  deleted_at: number
  health_status: string
  plan_type: string
  trial_eligibility: string
  health_error: string
  health_checked_at: number
  totp_rebound_at: number
  totp_rebind_status: string
  oauth_check_status: string
  oauth_checked_at: number
  prev_email: string
  pending_new_email: string
  email_rebound_at: number
  email_rebind_status: string
  trial_to_plus_at?: number
  shipped_at?: number
  qualification?: AccountQualification
  has_password: boolean
  has_totp: boolean
  has_access_token: boolean
  has_cookies: boolean
  oai_did_prefix?: string
  route?: AccountRouteInfo | null
  device_profile?: AccountDeviceProfile | null
  gmail_activation?: AccountGmailActivation | null
  created_at: number
  updated_at: number
  phone: {
    phone_number_masked: string
    provider: string
    activation_id: string
    status: string
    has_oauth_tokens: boolean
    at_phone_verified?: boolean
    oauth_expires_at: number
    updated_at: number
  } | null
}

export interface RevealedAccount {
  id: number
  email: string
  password: string
  totp_secret: string
  prev_totp_secret: string
  pending_totp_secret: string
  access_token: string
  mailbox_kind: string
  mailbox_ref: string
  phone_number: string
  oauth_access_token: string
  oauth_refresh_token: string
  oauth_id_token: string
}

export interface ImportPreviewRow {
  line: number
  email: string
  mailbox_kind: string
  mailbox_preview: string
  action: 'create' | 'update' | 'skip_dup' | 'error' | string
  error: string
}

export interface ImportAccountsResponse {
  ok: boolean
  dry_run: boolean
  requested: number
  valid: number
  created: number
  updated: number
  skipped_dup: number
  error_count: number
  mailbox_counts: { none: number; url: number; graph: number; imap?: number }
  rows?: ImportPreviewRow[]
}

export interface AccountIdsResponse {
  ok: boolean
  total: number
  ids: number[]
  shippable_count: number
  shipped_count: number
  oauth_count: number
  expired_oauth_count: number
}

export interface BatchExportResponse {
  ok: boolean
  filename: string
  content: string
  is_base64?: boolean
  requested: number
  exported: number
  skipped: number
  skip_counts: {
    missing_credentials: number
    missing_mailbox?: number
    missing_oauth: number
    oauth_expired?: number
    unavailable_or_deleted: number
  }
}

export interface BatchHealthResponse {
  ok: boolean
  run_id: string
  queued: number
  concurrency?: number
  status: string
  message?: string
}

export interface BatchQualificationResponse {
  ok: boolean
  run_id: string
  queued: number
  concurrency?: number
  payment?: boolean
  country?: string
  status: string
  message?: string
}

export interface PhoneOrderAction {
  activation_id: string
  email: string
  provider: string
  desired_action: string
  status: string
  attempts: number
  last_error: string
  next_attempt_at: number
  created_at: number
  updated_at: number
  done_at: number
  reason?: string
  quoted_price_micros?: number
  cost_status?: string
}

export interface ProviderConfigView {
  id: string
  kind: string
  vendor_id: string
  name: string
  enabled: boolean
  priority: number
  settings: Record<string, unknown>
  secret_configured: boolean
  secret_mode: string
  secret_hint: string
  created_at: number
  updated_at: number
}

export interface ProxyStatusItem {
  configured: boolean
  source: 'settings' | 'env' | 'none' | string
  hint: string
  has_sid: boolean
  has_country?: boolean
  encrypted: boolean
}

export interface ProxyPoolStatusItem {
  id: string
  label: string
  weight: number
  share_pct: number
  enabled: boolean
  configured: boolean
  hint: string
  has_sid: boolean
  has_country: boolean
  encrypted: boolean
  cooled: boolean
}

export interface ProxyPoolStatus {
  active: boolean
  source: 'settings' | 'env' | 'none' | string
  total_count: number
  enabled_count: number
  total_weight: number
  has_sid: boolean
  has_country: boolean
  items: ProxyPoolStatusItem[]
}

export interface ConfigResponse {
  settings: Record<string, unknown>
  proxy_status?: {
    mode?: 'pool' | 'single' | 'none' | string
    pool?: ProxyPoolStatus
    main: ProxyStatusItem
    sid_template: ProxyStatusItem
    sms: ProxyStatusItem
    mailbox: ProxyStatusItem
  }
  defaults: {
    register_workers: number
    phone_workers: number
    qualification_concurrency?: number
    recover_concurrency?: number
    poller_min_spacing_ms: number
    poller_max_in_flight: number
    export_debounce_secs: number
    default_dry_run: boolean
    enable_2fa: boolean
    auto_rebind_on_email_otp?: boolean
    auto_rebind_pool_group?: string
    start_interval_ms?: number
    start_jitter_ms?: number
    gmail_fission_cooldown_min_secs?: number
    gmail_fission_cooldown_max_secs?: number
    proxy_random_country?: boolean
    proxy_countries?: string[]
    default_proxy_countries?: string[]
    proxy_supports_country?: boolean
    email_file: string
    db_path: string
    master_key_configured: boolean
  }
}

export interface StartTaskPayload {
  kind: 'auto_run' | 'register' | 'phone_bind'
  dry_run: boolean
  register_workers?: number
  phone_workers?: number
  max_register?: number
  enable_2fa?: boolean
  poller_min_spacing_ms?: number
  poller_max_in_flight?: number
  export_debounce_secs?: number
  account_ids?: number[]
  group?: string
  email_pool_ids?: number[]
  email_pool_group?: string
  email_source?: 'db_pool' | 'smsbower_gmail' | 'cloudflare_temp' | string
  email_provider_id?: string
  gmail_provider_id?: string
  gmail_fission_capacity?: number
  icloud_fission?: boolean
  icloud_fission_root_pool_ids?: number[]
  proxy_countries?: string[]
  proxy_random_country?: boolean
}

export const PROXY_COUNTRY_OPTIONS: ReadonlyArray<{
  code: string
  name: string
  label: string
}> = [
  { code: 'US', name: '美国', label: 'US · 美国' },
  { code: 'GB', name: '英国', label: 'GB · 英国' },
  { code: 'CA', name: '加拿大', label: 'CA · 加拿大' },
  { code: 'DE', name: '德国', label: 'DE · 德国' },
  { code: 'FR', name: '法国', label: 'FR · 法国' },
  { code: 'JP', name: '日本', label: 'JP · 日本' },
  { code: 'AU', name: '澳大利亚', label: 'AU · 澳大利亚' },
  { code: 'SG', name: '新加坡', label: 'SG · 新加坡' },
  { code: 'NL', name: '荷兰', label: 'NL · 荷兰' },
  { code: 'SE', name: '瑞典', label: 'SE · 瑞典' },
  { code: 'CH', name: '瑞士', label: 'CH · 瑞士' },
  { code: 'NZ', name: '新西兰', label: 'NZ · 新西兰' },
  { code: 'ES', name: '西班牙', label: 'ES · 西班牙' },
  { code: 'IT', name: '意大利', label: 'IT · 意大利' },
  { code: 'NO', name: '挪威', label: 'NO · 挪威' },
  { code: 'FI', name: '芬兰', label: 'FI · 芬兰' },
  { code: 'DK', name: '丹麦', label: 'DK · 丹麦' },
  { code: 'BE', name: '比利时', label: 'BE · 比利时' },
  { code: 'AT', name: '奥地利', label: 'AT · 奥地利' },
  { code: 'KR', name: '韩国', label: 'KR · 韩国' },
  { code: 'TW', name: '台湾', label: 'TW · 台湾' },
]

export const COUNTRY_POOL_PRESETS: ReadonlyArray<{
  id: string
  label: string
  countries: string[]
}> = [
  { id: 'us_only', label: '仅美国', countries: ['US'] },
  {
    id: 'tier1_10',
    label: '默认 10 国',
    countries: ['FR', 'BE', 'DK', 'NO', 'DE', 'IT', 'CA', 'AT', 'CH', 'ES'],
  },
  {
    id: 'major_9',
    label: '欧美日 9 国',
    countries: ['US', 'GB', 'CA', 'DE', 'FR', 'NL', 'AU', 'JP', 'SG'],
  },
  { id: 'na', label: '北美', countries: ['US', 'CA'] },
  {
    id: 'eu',
    label: '欧洲主流',
    countries: ['GB', 'DE', 'FR', 'NL', 'CH', 'SE', 'ES', 'IT', 'AT', 'BE', 'DK', 'NO'],
  },
  { id: 'apac', label: '亚太', countries: ['JP', 'SG', 'AU', 'NZ', 'KR', 'TW'] },
]

const COUNTRY_NAME_MAP = new Map(PROXY_COUNTRY_OPTIONS.map((c) => [c.code, c.name]))

export function getCountryName(code: string): string {
  return COUNTRY_NAME_MAP.get(code.toUpperCase()) || ''
}

export function formatCountryBadge(code: string): string {
  const up = code.toUpperCase()
  const name = COUNTRY_NAME_MAP.get(up)
  return name ? `${up} · ${name}` : up
}

export function parseCountryList(raw: unknown, fallback: string[]): string[] {
  const list = Array.isArray(raw)
    ? raw.map((c) => String(c).trim().toUpperCase())
    : typeof raw === 'string'
      ? raw.split(/[\s,;|]+/).map((c) => c.trim().toUpperCase())
      : []
  const cleaned = Array.from(new Set(list.filter((c) => /^[A-Z]{2}$/.test(c))))
  return cleaned.length > 0 ? cleaned : fallback
}

export interface EmailPoolDbRow {
  id: number
  email: string
  source: string
  status: 'available' | 'leased' | 'registered' | 'failed' | string
  mailbox_kind: 'url' | 'graph' | 'imap' | 'mail_api' | string
  mailbox_preview: string
  group_name: string
  oauth_done: boolean
  account_id: number
  note: string
  leased_at: number
  registered_at: number
  oauth_done_at: number
  last_used_at: number
  created_at: number
  updated_at: number
  parent_email_id?: number
  split_index?: number
  fission_children?: number
  can_icloud_split?: boolean
  retry_count?: number
}

export interface EmailPoolStats {
  total: number
  available: number
  leased: number
  registered: number
  failed: number
  oauth_done: number
  url_count: number
  graph_count: number
  imap_count?: number
  api_count: number
  icloud_splittable?: number
}

export interface EmailPoolGroupCount {
  group_name: string
  available: number
  total: number
}

export interface EmailsDbPageResponse extends PageResult<EmailPoolDbRow> {
  stats: EmailPoolStats
  groups: string[]
  group_counts?: EmailPoolGroupCount[]
}

export interface EmailImportPreviewRow {
  line: number
  email: string
  mailbox_kind: string
  mailbox_preview: string
  action: 'create' | 'update' | 'skip_dup' | 'error' | string
  account_registered: boolean
  account_oauth_done: boolean
  error: string
}

export interface ImportEmailsResponse {
  ok: boolean
  dry_run: boolean
  requested: number
  valid: number
  created: number
  updated: number
  skipped_dup: number
  error_count: number
  mailbox_counts: { url: number; graph: number; imap?: number }
  rows?: EmailImportPreviewRow[]
}

export interface StartTaskResponse {
  ok: boolean
  mode?: 'started' | 'enqueued' | 'idle' | string
  run_id: string
  enqueued?: number
  skipped?: number
  queued?: number
  country_pool?: string[] | null
  message?: string
}

const TOKEN_STORAGE_KEY = 'kestrel_console_token'
const LEGACY_TOKEN_STORAGE_KEY = 'sentinel_console_token'

export function getConsoleToken(): string {
  try {
    return (
      localStorage.getItem(TOKEN_STORAGE_KEY) ||
      localStorage.getItem(LEGACY_TOKEN_STORAGE_KEY) ||
      ''
    )
  } catch {
    return ''
  }
}

export function setConsoleToken(token: string) {
  try {
    if (token.trim()) {
      localStorage.setItem(TOKEN_STORAGE_KEY, token.trim())
    } else {
      localStorage.removeItem(TOKEN_STORAGE_KEY)
      localStorage.removeItem(LEGACY_TOKEN_STORAGE_KEY)
    }
  } catch {
    // ignore storage errors
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getConsoleToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init?.headers as Record<string, string> | undefined) || {}),
  }
  if (token) {
    headers['Authorization'] = `Bearer ${token}`
  }
  const resp = await fetch(path, { ...init, headers })
  const text = await resp.text()
  const data = text ? JSON.parse(text) : {}
  if (!resp.ok) {
    throw new Error(data?.error || `HTTP ${resp.status}`)
  }
  return data as T
}

function buildQuery(params: Record<string, string | number | undefined>) {
  const usp = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '') usp.set(k, String(v))
  }
  const q = usp.toString()
  return q ? `?${q}` : ''
}

export interface RetryFailedResponse {
  ok: boolean
  dry_run: boolean
  run_id: string
  run_kind?: string
  email_pool_group?: string
  had_icloud_fission?: boolean
  max_age_hours?: number
  max_retries?: number
  pending_otp_ttl_mins?: number
  recover_concurrency?: number
  buckets?: {
    retry_failed_roots: number
    split_unsplit_roots: number
    expired_pending_roots: number
    expired_pending_children: number
    recover_intermediate: number
  }
  released?: {
    failed_roots: number
    expired_pending_roots: number
    expired_pending_children: number
  }
  skipped?: {
    max_retries: number
    terminal_error: number
    already_succeeded: number
    fresh_pending_otp: number
  }
  total_actionable?: number
  spawned?: Array<{ role: string; run_id: string; queued: number }>
}

export interface VersionStatusResponse {
  ok: boolean
  name: string
  current_version: string
  git_sha: string
  update_check_enabled: boolean
  repo: string
  status: 'up_to_date' | 'update_available' | 'disabled' | 'unconfigured' | 'error' | string
  has_update: boolean
  latest_version?: string | null
  release_url?: string | null
  release_name?: string | null
  published_at?: string | null
  release_notes?: string | null
  checked_at: number
  error?: string | null
}

export const kestrelApi = {
  version: (refresh = false) =>
    request<VersionStatusResponse>(`/api/version${refresh ? '?refresh=1' : ''}`),
  registry: () => request<RegistrySnapshot>('/api/providers/registry'),
  overview: () => request<OverviewResponse>('/api/overview'),
  runs: (params: { limit?: number; offset?: number } = {}) =>
    request<PageResult<JobRunRow>>(`/api/runs${buildQuery(params)}`),
  retryRunFailed: (
    runId: string,
    payload: {
      dry_run: boolean
      max_age_hours?: number
      max_retries?: number
      pending_otp_ttl_mins?: number
      recover_concurrency?: number
    }
  ) =>
    request<RetryFailedResponse>(`/api/runs/${encodeURIComponent(runId)}/retry-failed`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  taskItems: (params: {
    run_id?: string
    status?: string
    kind?: string
    error_kind?: string
    search?: string
    limit?: number
    offset?: number
  } = {}) => request<PageResult<TaskItemRow>>(`/api/task-items${buildQuery(params)}`),
  accounts: (params: {
    status?: string
    phone?: string
    source?: string
    mailbox_kind?: string
    group?: string
    health?: string
    rebind?: string
    oauth_check?: string
    qualification?: string
    deleted?: number
    sort?: string
    search?: string
    limit?: number
    offset?: number
  } = {}) => request<AccountsPageResponse>(`/api/accounts${buildQuery(params)}`),
  accountIds: (params: {
    status?: string
    phone?: string
    source?: string
    mailbox_kind?: string
    group?: string
    health?: string
    rebind?: string
    oauth_check?: string
    qualification?: string
    deleted?: number
    sort?: string
    search?: string
  } = {}) => request<AccountIdsResponse>(`/api/accounts/ids${buildQuery(params)}`),
  importAccounts: (payload: {
    text: string
    group_name?: string
    dry_run: boolean
    skip_invalid?: boolean
    restore_deleted?: boolean
  }) =>
    request<ImportAccountsResponse>('/api/accounts/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  batchDeleteAccounts: (ids: number[], hard = false) =>
    request<{ ok: boolean; hard: boolean; deleted: number; blocked_ids: number[] }>(
      '/api/accounts/batch-delete',
      { method: 'POST', body: JSON.stringify({ ids, hard }) }
    ),
  batchRestoreAccounts: (ids: number[]) =>
    request<{ ok: boolean; restored: number }>('/api/accounts/batch-restore', {
      method: 'POST',
      body: JSON.stringify({ ids }),
    }),
  batchLockAccountCountry: (ids: number[], country: string, sync_fingerprint = true) =>
    request<{
      ok: boolean
      country: string
      updated: number
      skipped: number
      sync_fingerprint: boolean
    }>('/api/accounts/batch-lock-country', {
      method: 'POST',
      body: JSON.stringify({ ids, country, sync_fingerprint }),
    }),
  batchShipAccounts: (ids: number[], ship: boolean) =>
    request<{
      ok: boolean
      ship: boolean
      updated: number
      skipped: number
    }>('/api/accounts/batch-ship', {
      method: 'POST',
      body: JSON.stringify({ ids, ship }),
    }),
  batchExportAccounts: (payload: {
    ids: number[]
    mode:
      | 'credentials_2fa'
      | 'credentials_2fa_mail'
      | 'phone_oauth'
      | 'oauth_tokens'
      | 'at_lines'
      | 'sub2api'
      | 'cpa'
    format: 'txt' | 'tsv' | 'csv' | 'json' | 'zip'
  }) =>
    request<BatchExportResponse>('/api/accounts/batch-export', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  batchHealthCheck: (
    ids: number[],
    opts: { concurrency?: number; only_unchecked?: boolean } = {}
  ) =>
    request<BatchHealthResponse>('/api/accounts/batch-health-check', {
      method: 'POST',
      body: JSON.stringify({
        ids,
        only_unchecked: Boolean(opts.only_unchecked),
        concurrency: opts.concurrency ?? 5,
      }),
    }),
  /** 资格检测：默认只读优惠/试用探测；payment=true 才创建一次性 Checkout（不提交支付）。 */
  batchQualification: (
    ids: number[],
    opts: {
      concurrency?: number
      only_stale_non_eligible_72h?: boolean
      only_probe_failed?: boolean
      only_eligible?: boolean
      payment?: boolean
      method?: string
      country?: string
    } = {}
  ) =>
    request<BatchQualificationResponse>('/api/accounts/batch-qualification', {
      method: 'POST',
      body: JSON.stringify({
        ids,
        only_stale_non_eligible_72h: Boolean(opts.only_stale_non_eligible_72h),
        only_probe_failed: Boolean(opts.only_probe_failed),
        only_eligible: Boolean(opts.only_eligible),
        ...(opts.concurrency ? { concurrency: opts.concurrency } : {}),
        payment: Boolean(opts.payment),
        ...(opts.method ? { method: opts.method } : {}),
        ...(opts.country ? { country: opts.country } : {}),
      }),
    }),
  /** 原生 ChatGPT Web 登录刷新网页 AT 与 Session Cookie（免手机接码）。 */
  batchWebLogin: (ids: number[], opts: { concurrency?: number } = {}) =>
    request<{
      ok: boolean
      run_id: string
      queued: number
      skipped_busy?: number
      concurrency?: number
      status: string
      message?: string
    }>('/api/accounts/batch-web-login', {
      method: 'POST',
      body: JSON.stringify({
        ids,
        ...(opts.concurrency ? { concurrency: opts.concurrency } : {}),
      }),
    }),
  batchRebind2fa: (payload: {
    ids: number[]
    rotate_secret: boolean
    only_unrebound: boolean
    clear_chats: boolean
    logout_all: boolean
    verify_oauth: boolean
    auto_reauth_oauth: boolean
    concurrency?: number
  }) =>
    request<{
      ok: boolean
      run_id: string
      queued: number
      skipped_busy?: number
      concurrency?: number
      status: string
      message?: string
    }>(
      '/api/accounts/batch-rebind-2fa',
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  batchRebindEmail: (payload: {
    ids: number[]
    pool_group: string
    email_source?: 'db_pool' | 'cloudflare_temp' | string
    provider_id?: string
    only_unrebound: boolean
    relogin_verify: boolean
    verify_oauth: boolean
    auto_reauth_oauth: boolean
    mail_timeout_secs?: number
    concurrency?: number
  }) =>
    request<{
      ok: boolean
      run_id: string
      queued: number
      skipped_busy?: number
      pool_group?: string
      group_available?: number
      concurrency?: number
      status: string
      message?: string
    }>(
      '/api/accounts/batch-rebind-email',
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  accountDetail: (id: number) => request<AccountDetail>(`/api/accounts/${id}`),
  revealAccount: (id: number) =>
    request<RevealedAccount>(`/api/accounts/${id}/reveal`, { method: 'POST' }),
  bindAccountPhone: (id: number) =>
    request<StartTaskResponse>(`/api/accounts/${id}/phone-bind`, { method: 'POST' }),
  smsOffers: () => request<OfferStatView[]>('/api/sms/offers'),
  resetSmsCooldown: (provider?: string, country?: string) =>
    request<{ ok: boolean; cleared: number }>('/api/sms/offers/reset-cooldown', {
      method: 'POST',
      body: JSON.stringify({ provider, country }),
    }),
  orders: (params: {
    status?: string
    provider?: string
    search?: string
    limit?: number
    offset?: number
  } = {}) => request<PageResult<PhoneOrderAction>>(`/api/orders${buildQuery(params)}`),
  providerConfigs: (kind?: string) =>
    request<ProviderConfigView[]>(`/api/providers/configs${buildQuery({ kind })}`),
  upsertProviderConfig: (payload: {
    id?: string
    kind: string
    vendor_id: string
    name: string
    enabled: boolean
    priority: number
    settings: Record<string, unknown>
    secret_input?: string
  }) =>
    request<ProviderConfigView>('/api/providers/configs', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteProviderConfig: (id: string) =>
    request<{ ok: boolean }>(`/api/providers/configs/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  checkProviderBalance: (id: string) =>
    request<{
      ok: boolean
      provider: string
      balance?: number
      price?: number | null
      currency?: string
      version?: string
      domains?: string[]
      enable_address_expiry?: boolean
      enable_user_create_email?: boolean
    }>(
      `/api/providers/configs/${encodeURIComponent(id)}/balance`,
      { method: 'POST' }
    ),
  emails: (params: {
    status?: string
    mailbox_kind?: string
    oauth_done?: string
    group?: string
    fission?: string
    search?: string
    limit?: number
    offset?: number
  } = {}) => request<EmailsDbPageResponse>(`/api/emails${buildQuery(params)}`),
  importEmails: (payload: {
    text: string
    group_name?: string
    dry_run: boolean
    skip_existing?: boolean
    sync_accounts?: boolean
    allow_insecure?: boolean
  }) =>
    request<ImportEmailsResponse>('/api/emails/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  batchEmailStatus: (
    ids: number[],
    action: 'available' | 'registered' | 'oauth_done' | 'oauth_undone' | 'failed' | 'set_group',
    note = ''
  ) =>
    request<{ ok: boolean; updated: number }>('/api/emails/batch-status', {
      method: 'POST',
      body: JSON.stringify({ ids, action, note }),
    }),
  batchDeleteEmails: (ids: number[]) =>
    request<{ ok: boolean; deleted: number }>('/api/emails/batch-delete', {
      method: 'POST',
      body: JSON.stringify({ ids }),
    }),
  batchExportEmails: (payload: {
    ids?: number[]
    only_available?: boolean
    format: 'txt' | 'json'
  }) =>
    request<{ ok: boolean; filename: string; exported: number; content: string }>(
      '/api/emails/batch-export',
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  syncEmailsFromAccounts: () =>
    request<{ ok: boolean; registered_updated: number; oauth_updated: number }>(
      '/api/emails/sync-accounts',
      { method: 'POST' }
    ),
  config: () => request<ConfigResponse>('/api/config'),
  updateConfig: (settings: Record<string, unknown>, clear_proxy_keys: string[] = []) =>
    request<{ ok: boolean }>('/api/config', {
      method: 'PUT',
      body: JSON.stringify({ settings, clear_proxy_keys }),
    }),
  testProxy: (opts?: string | { proxy_url?: string; pool_item_id?: string }) => {
    const body =
      typeof opts === 'string'
        ? { proxy_url: opts || undefined }
        : {
            proxy_url: opts?.proxy_url || undefined,
            pool_item_id: opts?.pool_item_id || undefined,
          }
    return request<{
      ok: boolean
      mode?: string
      egress_ip: string
      loc: string
      requested_country?: string
      hint: string
      has_sid: boolean
      has_country?: boolean
      pool_item_id?: string
      pool_item_label?: string
      pool_item_weight?: number
    }>('/api/config/test-proxy', { method: 'POST', body: JSON.stringify(body) })
  },
  startTask: (payload: StartTaskPayload) =>
    request<StartTaskResponse>('/api/tasks/start', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  stopTask: (runId?: string) =>
    request<{
      ok: boolean
      draining: boolean
      stopped_count?: number
      run_id?: string
      run_ids?: string[]
      message?: string
    }>('/api/tasks/stop', {
      method: 'POST',
      body: JSON.stringify(runId ? { run_id: runId } : {}),
    }),
  recoverPending: (payload: { ids?: number[]; limit?: number; force?: boolean } = {}) =>
    request<{ ok: boolean; attempted: number; registered: number; failed: number }>(
      '/api/tasks/recover',
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  reconcileOrders: () =>
    request<{
      ok: boolean
      discovered: number
      attempted: number
      confirmed: number
      unresolved: number
      gmail_reconcile?: {
        checked: number
        expired: number
        refunded: number
        late_code_preserved: number
        failed: number
      }
    }>('/api/tasks/reconcile', { method: 'POST' }),
  exportArtifacts: () =>
    request<{
      ok: boolean
      total: number
      exported: number
      phone_exported: number
      lines_path: string
      tsv_path: string
      phone_json_path: string
    }>('/api/export', { method: 'POST' }),
}

export function formatUnixTime(ts: number): string {
  if (!ts || ts <= 0) return '—'
  return new Date(ts * 1000).toLocaleString('zh-CN', {
    hour12: false,
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '0s'
  const s = Math.floor(seconds)
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  const rem = s % 60
  if (m < 60) return `${m}m ${rem}s`
  const h = Math.floor(m / 60)
  return `${h}h ${m % 60}m`
}

export function formatTaskKind(kind: string): string {
  switch ((kind || '').trim()) {
    case 'auto_run':
      return '产号 + OAuth 流水线'
    case 'register':
      return '批量注册'
    case 'phone_bind':
      return '批量 OAuth / 接码'
    case 'web_login':
      return '刷新网页 AT（免接码）'
    case 'health_check':
      return 'AT 测活'
    case 'qualification':
      return '资格检测'
    case 'rebind_2fa':
      return '2FA 换绑与核验'
    case 'rebind_email':
      return '邮箱换绑'
    case 'recover':
      return '中间态恢复'
    default:
      return kind || '未知任务'
  }
}

export function formatRunSummary(kind: string, raw: string): string {
  try {
    const v = JSON.parse(raw || '{}')
    if (kind === 'web_login') {
      return `完成 ${Number(v.done || 0)}/${Number(v.queued || 0)} · 成功 ${Number(v.succeeded || 0)} · 失败 ${Number(v.failed || 0)}`
    }
    if (kind === 'health_check') {
      return `测活 ${Number(v.checked || 0)}/${Number(v.queued || 0)} · 存活 ${Number(v.alive || 0)} · 失败 ${Number(v.failed || 0)} · 未决 ${Number(v.unchecked || 0)}`
    }
    if (kind === 'qualification') {
      const payChecked = Number(v.payment_checked || 0)
      const payPart = payChecked > 0 ? ` · 支付可用 ${Number(v.payment_eligible || 0)}/${payChecked}` : ''
      return `检测 ${Number(v.checked || 0)}/${Number(v.queued || 0)} · 试用资格 ${Number(v.trial_eligible || 0)} (Plus ${Number(v.plus_trial_eligible || 0)} / Team ${Number(v.team_trial_eligible || 0)}) · 失败 ${Number(v.probe_failed || 0) + Number(v.auth_invalid || 0)}${payPart}`
    }
    if (kind === 'rebind_2fa') {
      const reauth = Number(v.reauth_queued || 0)
      return `换绑 ${Number(v.rebound || 0)} · 跳过 ${Number(v.skipped || 0)} · 失败 ${Number(v.failed || 0)} · OAuth 有效 ${Number(v.oauth_valid || 0)}/失效 ${Number(v.oauth_invalid || 0)}/缺失 ${Number(v.oauth_missing || 0)}/未决 ${Number(v.oauth_unknown || 0)}${reauth > 0 ? ` · 补跑 ${reauth}` : ''}`
    }
    if (kind === 'rebind_email') {
      const reauth = Number(v.reauth_queued || 0)
      const ov = Number(v.oauth_valid || 0)
      const oi = Number(v.oauth_invalid || 0)
      const om = Number(v.oauth_missing || 0)
      const ou = Number(v.oauth_unknown || 0)
      const oauthPart =
        ov + oi + om + ou > 0
          ? ` · OAuth 有效 ${ov}/失效 ${oi}/缺失 ${om}/未决 ${ou}`
          : ''
      return `换绑 ${Number(v.rebound || 0)}/${Number(v.queued || 0)} · 不支持 ${Number(v.not_eligible || 0)} · 跳过 ${Number(v.skipped || 0)} · 失败 ${Number(v.failed || 0)}${oauthPart}${reauth > 0 ? ` · 补跑 OAuth ${reauth}` : ''}`
    }
    if (kind === 'recover') {
      const skipped = Number(v.skipped_max_attempts || 0)
      return `恢复 ${Number(v.attempted || 0)}/${Number(v.queued || 0)} · 成功 ${Number(v.registered || 0)} · 失败 ${Number(v.failed || 0)}${skipped > 0 ? ` · 达上限跳过 ${skipped}` : ''}`
    }
    return `注册 +${Number(v.registered || 0)}/-${Number(v.register_failed || 0)} · 接码 +${Number(v.phone_completed || 0)}/-${Number(v.phone_failed || 0)}`
  } catch {
    if (kind === 'health_check') return '测活 0/0'
    if (kind === 'qualification') return '检测 0/0'
    return '注册 +0/-0 · 接码 +0/-0'
  }
}
