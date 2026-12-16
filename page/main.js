// Google integration inside Settings › Connections › Services › Google.
//
// Registers `settings.section` (`group: 'integrations'`, `id: 'google'`) so
// Google sits directly alongside GitHub in Settings › Connections. Supports
// multiple Google accounts per Loam, default selection, per-account reconnect
// (`login_hint`) and disconnect, per-service health & Google Cloud enable links,
// and account-scoped held approvals. Talks only to `/x/google/*`; tokens never
// enter the browser.

const BASE = '/x/google'
const STALE_MS = 20000
const FETCH_TIMEOUT_MS = 25000

const AVATAR_TONES = [
  'blue',
  'teal',
  'rust',
  'plum',
  'slate',
  'sage',
  'taupe',
  'olive',
  'rose',
  'gold',
]

// ---------------------------------------------------------------------------
// Pure display helpers (exported for unit tests)
// ---------------------------------------------------------------------------

export function avatarInitial(name, email) {
  for (const cand of [name || '', email || '']) {
    const trimmed = String(cand).trim()
    for (const ch of trimmed) {
      if (/[A-Za-z0-9]/.test(ch)) return ch.toUpperCase()
    }
  }
  return 'G'
}

export function avatarTone(email) {
  const s = String(email || '').trim().toLowerCase()
  if (!s) return AVATAR_TONES[0]
  let h = 2166136261
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return AVATAR_TONES[(h >>> 0) % AVATAR_TONES.length]
}

export function normalizeAccounts(data) {
  if (!data || typeof data !== 'object') return []
  if (Array.isArray(data.accounts)) return data.accounts
  // Backward compatibility for legacy single-account payloads.
  if (data.connected || data.needs_reconnect || data.status === 'needs_reconnect' || data.email) {
    const needsReconnect = Boolean(data.needs_reconnect || data.status === 'needs_reconnect')
    return [{
      id: data.email || 'default',
      email: data.email || null,
      name: data.name || null,
      initial: avatarInitial(data.name, data.email),
      default: true,
      status: needsReconnect ? 'needs_reconnect' : 'connected',
      connected: !needsReconnect,
      needs_reconnect: needsReconnect,
      services: Array.isArray(data.services) ? data.services : [],
      error_message: data.error_message || null,
    }]
  }
  return []
}

export function serviceNames(services) {
  const list = (Array.isArray(services) ? services : [])
    .map(s => (typeof s === 'string' ? s : s?.label || s?.id || ''))
    .filter(Boolean)
  if (list.length === 0) return 'Gmail, Calendar, Drive and Contacts'
  if (list.length === 1) return list[0]
  return `${list.slice(0, -1).join(', ')} and ${list.at(-1)}`
}

export function failingServicesOf(account) {
  const list = Array.isArray(account?.services) ? account.services : []
  return list.filter(s => s && (s.status === 'disabled' || s.status === 'error'))
}

export function safeGoogleConsoleUrl(url) {
  if (typeof url !== 'string') return null
  const trimmed = url.trim()
  if (
    trimmed.startsWith('https://console.developers.google.com/') ||
    trimmed.startsWith('https://console.cloud.google.com/')
  ) {
    return trimmed
  }
  return null
}

export function directRedirectUri(origin = '') {
  const base = String(origin || globalThis.location?.origin || '').trim().replace(/\/+$/, '')
  return base ? `${base}/x/google/oauth/callback` : 'https://<your-loam-domain>/x/google/oauth/callback'
}

export function actionAccountLabel(action) {
  const email = String(action?.account || action?.details?.account || '').trim()
  if (!email) return ''
  switch (action?.kind) {
    case 'gmail_send': return `Send from ${email}`
    case 'gmail_reply': return `Reply from ${email}`
    case 'gmail_forward': return `Forward from ${email}`
    case 'calendar_rsvp': return `RSVP as ${email}`
    case 'calendar_invite': return `Invite from ${email}`
    case 'drive_share': return `Share from ${email}`
    case 'google_confirmation': return `For ${email}`
    default: return `As ${email}`
  }
}

export function parseInlineBold(text) {
  const raw = String(text ?? '')
  if (!raw) return []
  const out = []
  const re = /\*\*([^*\n]+)\*\*/g
  let last = 0
  let match
  while ((match = re.exec(raw)) !== null) {
    if (match.index > last) {
      out.push({ text: raw.slice(last, match.index), bold: false })
    }
    out.push({ text: match[1], bold: true })
    last = match.index + match[0].length
  }
  if (last < raw.length) {
    out.push({ text: raw.slice(last), bold: false })
  }
  return out
}

const TOOL_PLAIN_PHRASES = {
  search_threads: 'searching Gmail',
  list_threads: 'searching Gmail',
  get_thread: 'reading email threads',
  get_message: 'reading emails',
  list_labels: 'listing Gmail labels',
  create_label: 'creating Gmail labels',
  delete_label: 'deleting Gmail labels',
  label_thread: 'labeling emails',
  unlabel_thread: 'updating email labels',
  update_message_labels: 'updating email labels',
  trash_thread: 'moving emails to Trash',
  trash_message: 'moving emails to Trash',
  untrash_thread: 'restoring emails from Trash',
  mark_thread_spam: 'marking emails as spam',
  list_filters: 'listing Gmail filters',
  create_filter: 'creating Gmail filters',
  list_drafts: 'listing Gmail drafts',
  get_draft: 'reading Gmail drafts',
  create_draft: 'saving Gmail drafts',
  update_draft: 'updating Gmail drafts',
  send_message: 'sending emails',
  reply: 'replying to emails',
  forward: 'forwarding emails',
  list_calendars: 'listing calendars',
  list_events: 'reading calendar events',
  search_events: 'searching calendar events',
  get_event: 'reading calendar events',
  suggest_time: 'checking open meeting times',
  create_event: 'creating calendar events',
  update_event: 'updating calendar events',
  delete_event: 'deleting calendar events',
  respond_to_event: 'responding to calendar invites',
  search_files: 'searching Drive files',
  list_recent_files: 'listing Drive files',
  get_file_metadata: 'checking Drive file details',
  get_file_permissions: 'checking Drive sharing details',
  read_file_content: 'reading Drive files',
  download_file_content: 'reading Drive files',
  create_file: 'creating Drive files',
  update_file: 'updating Drive files',
  upload_file_revision: 'updating Drive files',
  copy_file: 'copying Drive files',
  trash_file: 'moving Drive files to Trash',
  search_contacts: 'searching contacts',
  get_user_profile: 'reading your Google profile',
  search_directory_people: 'searching your directory',
}

const ENUM_PLAIN_LABELS = {
  ALLOW_ONCE: 'Allow once',
  ALLOW_TOOL_ALWAYS: 'Always allow this tool',
  ALLOW_RESOURCE_ALWAYS: 'Always allow for this item',
  ALLOW_OWNER_ALWAYS: 'Always allow for this owner',
  ALLOW_SENDER_ALWAYS: 'Always allow for this sender',
  ALLOW_ALWAYS: 'Always allow',
  DENY_ONCE: "Don't allow",
  DENY_TOOL_ALWAYS: 'Never allow this tool',
  DENY_ALWAYS: 'Never allow',
}

const RAW_ENUM_RE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/
const SNAKE_ID_RE = /\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b/g

export function readableChoiceLabel(option, action = null) {
  const val = String(option?.value || '').trim()
  const rawLabel = String(option?.label || '').trim()
  if (!rawLabel || RAW_ENUM_RE.test(rawLabel)) {
    const up = (rawLabel || val).toUpperCase()
    if (up === 'ALLOW_RESOURCE_ALWAYS' && action?.details?.product === 'gmail') {
      return 'Always allow for this email'
    }
    if (ENUM_PLAIN_LABELS[up]) return ENUM_PLAIN_LABELS[up]
    return up
      .toLowerCase()
      .split('_')
      .filter(Boolean)
      .map((w, i) => (i === 0 ? w[0].toUpperCase() + w.slice(1) : w))
      .join(' ')
  }
  // Keep Google's readable label verbatim unless it embeds a raw snake_case tool id.
  if (!rawLabel.includes('_')) return rawLabel
  return rawLabel.replace(SNAKE_ID_RE, (tok) => TOOL_PLAIN_PHRASES[tok] || tok.replace(/_/g, ' '))
}

export function confirmationOptionsOf(action) {
  const raw = action?.details?.options
  if (!Array.isArray(raw)) return []
  return raw
    .filter(o => o && typeof o.value === 'string' && o.value.trim())
    .map((o) => {
      const value = o.value.trim()
      return {
        value,
        label: readableChoiceLabel({ value, label: o.label }, action),
        is_deny: Boolean(o.is_deny || value.toUpperCase().startsWith('DENY')),
        is_persistent: Boolean(o.is_persistent || value.toUpperCase().endsWith('_ALWAYS')),
      }
    })
}

export function hasAlwaysToolChoice(action) {
  return confirmationOptionsOf(action).some(o => o.value === 'ALLOW_TOOL_ALWAYS')
}

export function formatActorName(raw) {
  const s = String(raw || '').trim()
  if (!s) return 'An agent'
  const low = s.toLowerCase()
  if (low === 'agent' || low === 'an agent' || low === 'persona' || low === 'cli') {
    return 'An agent'
  }
  if (s === low && /^[a-z]/.test(s)) {
    return s[0].toUpperCase() + s.slice(1)
  }
  return s
}

function stripToolIds(text) {
  const s = String(text || '').trim()
  if (!s || !s.includes('_')) return s
  // Preserve email addresses containing underscores (e.g. jane_doe@example.com).
  return s.replace(/\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b(?![^\s]*@)/g, (tok) => (
    TOOL_PLAIN_PHRASES[tok] || tok.replace(/_/g, ' ')
  ))
}

function normalizeActionPhrase(action) {
  const d = action?.details || {}
  const explicit = String(d.action_phrase || '').trim()
  if (explicit) {
    return stripToolIds(explicit).replace(/\.$/, '')
  }
  const summary = String(action?.summary || '').trim().replace(/\.$/, '')
  if (summary) {
    // Gracefully upgrade pre-1.2.1 persisted People card text ("Check last email with X").
    const mLast = /^check (?:the )?last email with (.+)$/i.exec(summary)
    if (mLast) return `read your last email with ${mLast[1].trim()}`
    if (/^check (?:the )?last email in gmail$/i.test(summary)) return 'read your last email in Gmail'
    const clean = stripToolIds(summary)
    if (/^(Gmail|Google|Drive|Calendar|Contacts)\b/.test(clean)) return `use ${clean}`
    return clean[0].toLowerCase() + clean.slice(1)
  }
  const prod = String(d.product_label || d.product || 'Google').trim()
  return `access ${prod}`
}

export function confirmationLeadSentence(action) {
  const actor = formatActorName(action?.requested_by)
  const phrase = normalizeActionPhrase(action)
  const acctEmail = String(action?.account || action?.details?.account || '').trim()
  if (acctEmail) {
    return `${actor} wants to ${phrase} in ${acctEmail}.`
  }
  return `${actor} wants to ${phrase}.`
}

export function remainingReadProducts(account) {
  if (!account || !account.connected || account.needs_reconnect || account.status === 'needs_reconnect') {
    return []
  }
  const services = Array.isArray(account.services) ? account.services : []
  const hasService = (id) => {
    if (services.length === 0) return true
    const svc = services.find(s => s && s.id === id)
    if (!svc) return false
    return svc.status !== 'disabled' && svc.status !== 'error'
  }
  const rem = []
  if (hasService('gmail') && !account.gmail_read_ready) {
    rem.push('gmail')
  }
  // If an older server payload omits `calendar_read_ready`, only include Calendar when explicitly present or `read_setup_ready` is false.
  const calReady = account.calendar_read_ready === undefined
    ? Boolean(account.read_setup_ready)
    : Boolean(account.calendar_read_ready)
  if (hasService('calendar') && !calReady) {
    rem.push('calendar')
  }
  return rem
}

export function needsFullAccessSetup(account) {
  if (!account || !account.connected || account.needs_reconnect || account.status === 'needs_reconnect') {
    return false
  }
  if (account.full_access_ready === true) return false
  const services = Array.isArray(account.services) ? account.services : []
  if (services.length === 0) return true
  const healthy = services.filter(s => s && s.status !== 'disabled' && s.status !== 'error')
  return healthy.length > 0
}

export function groupFollowUpsByProduct(followUps = []) {
  const list = Array.isArray(followUps) ? followUps : []
  const order = ['gmail', 'calendar', 'drive', 'people']
  const shortLabels = { gmail: 'Gmail', calendar: 'Calendar', drive: 'Drive', people: 'Contacts' }
  const buckets = new Map()
  for (const item of list) {
    if (!item || typeof item !== 'object') continue
    const prod = String(item.product || '').trim().toLowerCase()
    const lbl = stripToolIds(item.label || '').trim()
    if (!prod || !lbl) continue
    if (!buckets.has(prod)) buckets.set(prod, [])
    const arr = buckets.get(prod)
    if (!arr.includes(lbl)) arr.push(lbl)
  }
  return [...buckets.entries()]
    .sort((a, b) => {
      const ia = order.indexOf(a[0])
      const ib = order.indexOf(b[0])
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib)
    })
    .map(([product, labels]) => ({
      product,
      productLabel: shortLabels[product] || product,
      labels,
    }))
}

export function needsAccountReadSetup(account) {
  if (!account || !account.connected || account.needs_reconnect || account.status === 'needs_reconnect') {
    return false
  }
  if (account.read_setup_ready === true) return false
  return remainingReadProducts(account).length > 0
}

export function needsGmailReadSetup(account) {
  if (!account || !account.connected || account.needs_reconnect || account.status === 'needs_reconnect') {
    return false
  }
  if (account.gmail_read_ready) return false
  const services = Array.isArray(account.services) ? account.services : []
  const gmailSvc = services.find(s => s && s.id === 'gmail')
  if (services.length > 0 && !gmailSvc) return false
  if (gmailSvc && (gmailSvc.status === 'disabled' || gmailSvc.status === 'error')) return false
  // Stays visible even when per-item prompts are open so doing setup clears them.
  return true
}

export function groupPendingActions(pendingActions = []) {
  const list = Array.isArray(pendingActions) ? pendingActions : []
  const setupActions = []
  const queueEntries = []
  const groupByKey = new Map()

  for (const action of list) {
    if (!action || typeof action !== 'object') continue
    const d = action.details || {}
    if (action.kind === 'google_confirmation' && d.setup_step) {
      setupActions.push(action)
      continue
    }
    if (action.kind === 'google_confirmation') {
      const acct = String(action.account || d.account || '').trim().toLowerCase()
      const prod = String(d.product || '').trim().toLowerCase()
      const tool = String(d.upstream_tool || d.tool || action.id || '').trim().toLowerCase()
      const key = `${acct}:${prod}:${tool}`
      const existing = groupByKey.get(key)
      if (existing) {
        existing.items.push(action)
        existing.count = existing.items.length
      } else {
        const entry = { type: 'confirmation_group', key, action, count: 1, items: [action] }
        groupByKey.set(key, entry)
        queueEntries.push(entry)
      }
      continue
    }
    queueEntries.push({ type: 'action', key: action.id, action, count: 1, items: [action] })
  }
  const totalCount = queueEntries.reduce((sum, e) => sum + e.count, 0)
  return { setupActions, queueEntries, totalCount }
}

function visiblePendingCount(data) {
  if (Array.isArray(data?.pending_actions)) {
    return groupPendingActions(data.pending_actions).totalCount
  }
  return Number(data?.pending_count || 0)
}

export function approvalsSummarySubtitle(queueEntries = []) {
  const actors = []
  const products = []
  const shortProduct = (a) => {
    const p = String(a?.details?.product || '').toLowerCase()
    if (p === 'gmail' || String(a?.kind || '').startsWith('gmail_')) return 'Gmail'
    if (p === 'calendar' || String(a?.kind || '').startsWith('calendar_')) return 'Calendar'
    if (p === 'drive' || String(a?.kind || '').startsWith('drive_')) return 'Drive'
    if (p === 'people' || p === 'contacts') return 'Contacts'
    return ''
  }
  for (const entry of queueEntries) {
    for (const item of entry.items || [entry.action]) {
      const who = formatActorName(item?.requested_by)
      if (who && !actors.includes(who)) actors.push(who)
      const prod = shortProduct(item)
      if (prod && !products.includes(prod)) products.push(prod)
    }
  }
  const canonicalOrder = ['Gmail', 'Calendar', 'Drive', 'Contacts']
  products.sort((a, b) => canonicalOrder.indexOf(a) - canonicalOrder.indexOf(b))
  const parts = []
  if (actors.length > 0) parts.push(actors.slice(0, 3).join(', '))
  if (products.length > 0) parts.push(serviceNames(products))
  return parts.join(' · ')
}

export function summaryForState(data, { loaded = false, loadError = '' } = {}) {
  if (!loaded && !data) {
    return { connected: false, summary: 'Gmail, Calendar, Drive and Contacts' }
  }
  if (loadError && !data) {
    return { connected: false, summary: 'Unavailable right now' }
  }
  if (!data || data.status === 'not_configured') {
    return { connected: false, summary: 'Not set up on this server yet' }
  }

  const accounts = normalizeAccounts(data)
  if (accounts.length === 0) {
    return { connected: false, summary: 'Not connected · Gmail, Calendar, Drive and Contacts' }
  }

  const broken = accounts.filter(a => a.needs_reconnect || a.status === 'needs_reconnect')
  const healthy = accounts.filter(a => a.connected && !a.needs_reconnect)
  const pending = visiblePendingCount(data)
  const defAcct = accounts.find(a => a.default) || accounts[0]
  const defEmail = data.default_account || defAcct?.email || ''

  // Single account: preserve calm, concise copy identical to single-account UX.
  if (accounts.length === 1) {
    const only = accounts[0]
    if (broken.length === 1) {
      return {
        connected: false,
        summary: only.email ? `Needs reconnect · ${only.email}` : 'Needs reconnect',
      }
    }
    if (pending > 0) {
      const wait = pending === 1 ? '1 action waiting for approval' : `${pending} actions waiting for approval`
      return {
        connected: true,
        summary: only.email ? `${wait} · ${only.email}` : wait,
      }
    }
    const badSvcs = failingServicesOf(only)
    if (badSvcs.length > 0) {
      const issue = badSvcs.length === 1
        ? `${badSvcs[0].label || badSvcs[0].id} not enabled`
        : `${badSvcs.length} services not enabled`
      return {
        connected: true,
        summary: only.email ? `${only.email} · ${issue}` : issue,
      }
    }
    return {
      connected: true,
      summary: only.email
        ? `Connected as ${only.email}`
        : `Connected · ${serviceNames(only.services)}`,
    }
  }

  // Multiple accounts
  const countLabel = `${accounts.length} accounts`
  if (healthy.length === 0) {
    return { connected: false, summary: `${countLabel} · All need reconnect` }
  }
  if (pending > 0) {
    const wait = pending === 1 ? '1 action waiting for approval' : `${pending} actions waiting for approval`
    return { connected: true, summary: `${wait} · ${countLabel}` }
  }
  if (broken.length > 0) {
    const brokenText = broken.length === 1 && broken[0].email
      ? `${broken[0].email} needs reconnect`
      : `${broken.length} need reconnect`
    return { connected: true, summary: `${countLabel} · ${brokenText}` }
  }
  const anyBadSvcs = healthy.some(a => failingServicesOf(a).length > 0)
  if (anyBadSvcs) {
    return { connected: true, summary: `${countLabel} · Some services not enabled` }
  }
  return {
    connected: true,
    summary: defEmail ? `${countLabel} · Default: ${defEmail}` : countLabel,
  }
}

export function noticeForState(data) {
  if (!data) return null
  const accounts = normalizeAccounts(data)
  if (accounts.length === 0) return null

  const broken = accounts.filter(a => a.needs_reconnect || a.status === 'needs_reconnect')
  if (broken.length > 0) {
    if (accounts.length === 1) {
      return { text: broken[0].error_message || data.error_message || 'Google needs to be reconnected.' }
    }
    if (broken.length === 1) {
      return {
        text: broken[0].email
          ? `Google (${broken[0].email}) needs to be reconnected.`
          : 'A Google account needs to be reconnected.',
      }
    }
    return { text: `${broken.length} Google accounts need to be reconnected.` }
  }

  const pending = visiblePendingCount(data)
  if (pending > 0) {
    return {
      text: pending === 1
        ? '1 Google action is waiting for your approval.'
        : `${pending} Google actions are waiting for your approval.`,
    }
  }

  // Surface disabled Google Cloud APIs calmly so the owner sees why a service isn't working.
  const disabledNames = []
  for (const acct of accounts) {
    if (!acct.connected) continue
    for (const svc of failingServicesOf(acct)) {
      const lbl = svc.label || svc.id
      if (lbl && !disabledNames.includes(lbl)) disabledNames.push(lbl)
    }
  }
  if (disabledNames.length > 0) {
    return {
      text: `${serviceNames(disabledNames)} ${disabledNames.length === 1 ? 'needs' : 'need'} enabling in Google Cloud.`,
    }
  }
  return null
}

export function actionPrimaryLabel(kind) {
  switch (kind) {
    case 'gmail_send': return 'Approve and send'
    case 'gmail_reply': return 'Approve and reply'
    case 'gmail_forward': return 'Approve and forward'
    case 'calendar_rsvp': return 'Approve RSVP'
    case 'calendar_invite': return 'Approve and send invite'
    case 'drive_share': return 'Approve and share'
    default: return 'Approve'
  }
}

export function quotaLine(quotaToday) {
  if (!quotaToday || typeof quotaToday !== 'object') return ''
  const products = quotaToday.products || {}
  const labels = [
    ['gmail', 'Gmail'],
    ['calendar', 'Calendar'],
    ['drive', 'Drive'],
    ['people', 'Contacts'],
  ]
  const total = Number(quotaToday.total_requests || 0)
  if (total === 0) return 'Today: 0 Google requests on this Loam'
  const parts = labels
    .map(([key, label]) => {
      const n = Number(products[key]?.requests || 0)
      return n > 0 ? `${n} ${label}` : null
    })
    .filter(Boolean)
  const thr = Number(quotaToday.total_throttled || 0)
  const tail = thr > 0 ? ` · ${thr} throttled` : ''
  return `Today: ${parts.join(' · ')}${tail}`
}

// ---------------------------------------------------------------------------
// Monochrome Google mark (matches Loam's `.icon-tile` vector glyphs)
// ---------------------------------------------------------------------------

function googleMark(size = 20) {
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg')
  const path = document.createElementNS(ns, 'path')
  for (const [k, v] of Object.entries({
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill: 'currentColor',
    'aria-hidden': 'true',
    class: 'mark',
    'data-mark': 'google',
  })) {
    svg.setAttribute(k, v)
  }
  path.setAttribute(
    'd',
    'M12.24 10.285V14.4h6.806c-.275 1.765-2.056 5.174-6.806 5.174-4.095 0-7.439-3.389-7.439-7.574s3.345-7.574 7.439-7.574c2.33 0 3.891.989 4.785 1.849l3.254-3.138C18.189 1.186 15.479 0 12.24 0c-6.635 0-12 5.365-12 12s5.365 12 12 12c6.926 0 11.52-4.869 11.52-11.726 0-.788-.085-1.39-.189-1.989H12.24z',
  )
  svg.append(path)
  return svg
}

function chevronMark() {
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg')
  const path = document.createElementNS(ns, 'path')
  for (const [k, v] of Object.entries({
    width: 16,
    height: 16,
    viewBox: '0 0 16 16',
    fill: 'none',
    'aria-hidden': 'true',
    class: 'gx-chevron',
  })) {
    svg.setAttribute(k, v)
  }
  path.setAttribute('d', 'M4 6l4 4 4-4')
  path.setAttribute('stroke', 'currentColor')
  path.setAttribute('stroke-width', '1.6')
  path.setAttribute('stroke-linecap', 'round')
  path.setAttribute('stroke-linejoin', 'round')
  svg.append(path)
  return svg
}

// ---------------------------------------------------------------------------
// Fetch helper with timeout & cancellation
// ---------------------------------------------------------------------------

async function fetchJson(path, { method = 'GET', body = null, headers = {}, signal = null, timeoutMs = FETCH_TIMEOUT_MS } = {}) {
  const ctl = new AbortController()
  const onAbort = () => ctl.abort()
  signal?.addEventListener('abort', onAbort, { once: true })
  const timer = setTimeout(() => ctl.abort(), timeoutMs)
  try {
    const reqHeaders = { Accept: 'application/json', ...headers }
    const init = { method, credentials: 'same-origin', headers: reqHeaders, signal: ctl.signal }
    if (body !== null) {
      reqHeaders['Content-Type'] = 'application/json'
      init.body = JSON.stringify(body)
    }
    const resp = await fetch(`${BASE}${path}`, init)
    const text = await resp.text()
    let data = {}
    try { data = text ? JSON.parse(text) : {} } catch { data = { error: text.slice(0, 200) } }
    if (!resp.ok) {
      const err = new Error(data.error || `Request failed (${resp.status})`)
      err.status = resp.status
      err.code = data.code || ''
      err.data = data
      throw err
    }
    return data
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', onAbort)
  }
}

// ---------------------------------------------------------------------------
// Plugin activation
// ---------------------------------------------------------------------------

export function activate(loam) {
  const { h, host } = loam.ui
  loam.ui.styles.add('page/style.css')

  let disposed = false
  let inflight = null
  let fullAccessAbort = null
  const st = {
    loaded: false,
    loading: false,
    loadedAt: 0,
    checkedOnce: false,
    data: null,
    loadError: '',
    busy: '',
    banner: null, // { tone: 'done' | 'alert', text: string, grantDetails?: object }
    confirmDisconnectId: null,
    justConnectedEmail: '',
    fullAccess: null, // { email, accountId, name, fromConnect, loading, granting, preview, error }
    approvalsOpen: false,
    skippedSetupSteps: {}, // { [emailLower]: string[] } for steps where Google offered no always-allow
    setupClearedTotal: 0,
    clientJsonText: '',
    clientFormOpen: false,
    clientFormRev: 0,
    copiedRedirect: false,
  }
  let copiedTimer = null

  const redraw = () => {
    if (!disposed) host.schedule()
  }

  async function refresh({ force = false, check = false, forceCheck = false } = {}) {
    if (disposed) return
    if (!force && !check && !forceCheck && st.loading) return
    if (!force && !check && !forceCheck && st.loaded && (Date.now() - st.loadedAt) < STALE_MS) return
    inflight?.abort()
    const ctl = new AbortController()
    inflight = ctl
    st.loading = true
    if (forceCheck) st.busy = 'recheck'
    redraw()
    try {
      const qs = forceCheck ? '?check=force' : (check ? '?check=1' : '')
      const data = await fetchJson(`/status${qs}`, { signal: ctl.signal })
      if (disposed) return
      const prevBroken = normalizeAccounts(st.data).filter(a => a.needs_reconnect).map(a => a.id).join(',')
      const nextBroken = normalizeAccounts(data).filter(a => a.needs_reconnect).map(a => a.id).join(',')
      if (nextBroken && nextBroken !== prevBroken && st.banner?.tone === 'done') {
        st.banner = null
      }
      st.data = data
      if (check || forceCheck) st.checkedOnce = true
      st.loaded = true
      st.loadedAt = Date.now()
      st.loadError = ''
    } catch (e) {
      if (disposed || e.name === 'AbortError') return
      st.loadError = e.message || 'Could not load Google connection status.'
      st.loaded = true
    } finally {
      if (inflight === ctl) {
        inflight = null
        st.loading = false
        if (st.busy === 'recheck') st.busy = ''
        redraw()
      }
    }
  }

  async function saveDirectClient(rawOverride = null) {
    if (disposed || st.busy) return
    const text = String(rawOverride !== null ? rawOverride : st.clientJsonText).trim()
    if (!text) {
      st.banner = { tone: 'alert', text: 'Paste or upload your Google OAuth client JSON first.' }
      redraw()
      return
    }
    st.busy = 'direct-client-save'
    st.banner = null
    redraw()
    try {
      const res = await fetchJson('/direct-client', {
        method: 'POST',
        body: { client_json: text },
        headers: { 'X-Loam-Google-Confirm': 'owner' },
      })
      if (disposed) return
      if (res.state) st.data = res.state
      st.clientJsonText = ''
      st.clientFormOpen = false
      st.clientFormRev += 1
      st.loaded = true
      st.loadedAt = Date.now()
      st.banner = {
        tone: 'done',
        text: 'Saved your Google Cloud OAuth client. You can connect a Google account now.',
      }
    } catch (e) {
      if (disposed) return
      st.banner = { tone: 'alert', text: e.message || 'Could not save Google OAuth client JSON.' }
    } finally {
      st.busy = ''
      redraw()
    }
  }

  async function removeDirectClient() {
    if (disposed || st.busy) return
    st.busy = 'direct-client-remove'
    st.banner = null
    redraw()
    try {
      const res = await fetchJson('/direct-client/remove', {
        method: 'POST',
        body: {},
        headers: { 'X-Loam-Google-Confirm': 'owner' },
      })
      if (disposed) return
      if (res.state) st.data = res.state
      st.clientFormOpen = false
      st.clientJsonText = ''
      st.clientFormRev += 1
      st.loaded = true
      st.loadedAt = Date.now()
      st.banner = { tone: 'done', text: 'Removed your saved Google OAuth client.' }
    } catch (e) {
      if (disposed) return
      st.banner = { tone: 'alert', text: e.message || 'Could not remove the saved Google OAuth client.' }
    } finally {
      st.busy = ''
      redraw()
    }
  }

  async function handleClientFileUpload(file) {
    if (disposed || !file) return
    if (file.size > 65536) {
      st.banner = { tone: 'alert', text: 'That file is too large. Choose the OAuth client JSON downloaded from Google Cloud Console.' }
      redraw()
      return
    }
    try {
      const text = await file.text()
      if (disposed) return
      st.clientJsonText = text
      await saveDirectClient(text)
    } catch {
      if (disposed) return
      st.banner = { tone: 'alert', text: 'Could not read that JSON file.' }
      redraw()
    }
  }

  async function copyRedirectUri(uri) {
    try {
      await globalThis.navigator?.clipboard?.writeText?.(uri)
      st.copiedRedirect = true
      redraw()
      if (copiedTimer) clearTimeout(copiedTimer)
      copiedTimer = setTimeout(() => {
        copiedTimer = null
        st.copiedRedirect = false
        redraw()
      }, 2000)
    } catch {
      st.banner = { tone: 'alert', text: `Copy this redirect URI manually: ${uri}` }
      redraw()
    }
  }

  async function startConnect({ loginHint = null, selectAccount = null } = {}) {
    if (disposed || st.busy) return
    const key = loginHint ? `reconnect:${loginHint}` : 'connect'
    st.busy = key
    st.banner = null
    st.confirmDisconnectId = null
    redraw()
    try {
      const payload = {}
      if (loginHint) {
        payload.login_hint = loginHint
        payload.select_account = false
      } else {
        payload.select_account = selectAccount === null ? true : Boolean(selectAccount)
      }
      const res = await fetchJson('/connect/start', { method: 'POST', body: payload })
      if (disposed) return
      if (typeof res.auth_url === 'string' && res.auth_url.startsWith('https://')) {
        globalThis.location.assign(res.auth_url)
        return
      }
      st.banner = { tone: 'alert', text: 'Could not start Google sign-in: no sign-in URL returned.' }
    } catch (e) {
      if (disposed) return
      st.banner = { tone: 'alert', text: e.message || 'Could not start Google sign-in.' }
    } finally {
      st.busy = ''
      redraw()
    }
  }

  async function makeDefault(acct) {
    if (disposed || st.busy || !acct) return
    const target = acct.email || acct.id
    st.busy = `default:${acct.id}`
    st.banner = null
    st.confirmDisconnectId = null
    redraw()
    try {
      const res = await fetchJson('/default', { method: 'POST', body: { account: target } })
      if (disposed) return
      if (res.state) st.data = res.state
      st.banner = {
        tone: 'done',
        text: `${res.default_account || target} is now your default Google account.`,
      }
      st.loaded = true
      st.loadedAt = Date.now()
    } catch (e) {
      if (disposed) return
      st.banner = { tone: 'alert', text: e.message || 'Could not update the default account.' }
    } finally {
      st.busy = ''
      redraw()
    }
  }

  async function confirmDisconnectNow(acct) {
    if (disposed || st.busy || !acct) return
    const target = acct.email || acct.id
    st.busy = `disconnect:${acct.id}`
    st.banner = null
    redraw()
    try {
      const res = await fetchJson('/disconnect', { method: 'POST', body: { account: target } })
      if (disposed) return
      if (res.state) st.data = res.state
      st.confirmDisconnectId = null
      const name = res.account || target || 'Google'
      let text
      if (res.was_default && res.new_default) {
        text = `Disconnected ${name}. ${res.new_default} is now your default Google account.`
      } else if (res.revoked_at_google) {
        text = `Disconnected ${name}. Access was revoked at Google and removed from this Loam.`
      } else {
        text = `Disconnected ${name} and removed it from this Loam.`
      }
      st.banner = { tone: 'done', text }
      st.loaded = true
      st.loadedAt = Date.now()
    } catch (e) {
      if (disposed) return
      st.banner = { tone: 'alert', text: e.message || `Could not disconnect ${target} right now.` }
    } finally {
      st.busy = ''
      redraw()
    }
  }

  async function handleAction(action, verb) {
    if (disposed || st.busy) return
    st.busy = `${verb}:${action.id}`
    st.banner = null
    redraw()
    try {
      const headers = { 'X-Loam-Google-Confirm': 'owner' }
      const res = await fetchJson(`/actions/${encodeURIComponent(action.id)}/${verb}`, {
        method: 'POST',
        body: {},
        headers,
      })
      if (disposed) return
      if (res.state) st.data = res.state
      const acctNote = action.account ? ` (${action.account})` : ''
      if (verb === 'approve' && res.needs_confirmation) {
        st.banner = {
          tone: 'done',
          text: res.message || 'Google asked to confirm this action directly. Choose an option below.',
        }
      } else {
        st.banner = {
          tone: 'done',
          text: verb === 'approve'
            ? `Done: ${action.summary}${acctNote}.`
            : `Dismissed: ${action.summary}.`,
        }
      }
    } catch (e) {
      if (disposed) return
      if (e.data?.state) st.data = e.data.state
      st.banner = { tone: 'alert', text: e.message || 'That action could not be completed.' }
    } finally {
      st.busy = ''
      redraw()
    }
  }

  async function openFullAccessStep(acct, { fromConnect = false } = {}) {
    if (disposed || !acct) return
    const target = String(acct.email || acct.id || '').trim()
    fullAccessAbort?.abort()
    const ctl = new AbortController()
    fullAccessAbort = ctl
    st.confirmDisconnectId = null
    if (!fromConnect) st.banner = null
    st.fullAccess = {
      email: String(acct.email || '').trim(),
      accountId: String(acct.id || '').trim(),
      name: String(acct.name || '').trim(),
      fromConnect: Boolean(fromConnect),
      loading: true,
      granting: false,
      preview: null,
      error: '',
    }
    redraw()
    try {
      const body = target ? { account: target } : {}
      const res = await fetchJson('/account/full-access/preview', {
        method: 'POST',
        body,
        headers: { 'X-Loam-Google-Confirm': 'owner' },
        signal: ctl.signal,
        timeoutMs: 75000,
      })
      if (disposed || fullAccessAbort !== ctl || !st.fullAccess) return
      if (res.state) {
        st.data = res.state
        st.loaded = true
        st.loadedAt = Date.now()
      }
      const acctEmail = String(res.account || st.fullAccess.email || '').trim()
      if (fromConnect && res.status === 'ready') {
        st.fullAccess = null
        st.justConnectedEmail = ''
        st.banner = {
          tone: 'done',
          text: acctEmail
            ? `Connected ${acctEmail}. Your agents already have full access.`
            : 'Google is connected. Your agents already have full access.',
        }
        return
      }
      st.fullAccess = {
        ...st.fullAccess,
        email: acctEmail,
        accountId: String(res.account_id || st.fullAccess.accountId || '').trim(),
        name: String(res.account_name || st.fullAccess.name || '').trim(),
        loading: false,
        preview: res,
        error: '',
      }
    } catch (e) {
      if (disposed || e.name === 'AbortError' || fullAccessAbort !== ctl) return
      if (e.data?.state) st.data = e.data.state
      if (st.fullAccess) {
        st.fullAccess = {
          ...st.fullAccess,
          loading: false,
          error: e.message || 'Could not check Google permissions right now. Try again in a moment.',
        }
      }
    } finally {
      if (fullAccessAbort === ctl) {
        fullAccessAbort = null
        redraw()
      }
    }
  }

  async function grantFullAccessNow() {
    if (disposed || !st.fullAccess || st.fullAccess.granting || st.fullAccess.loading) return
    const cur = st.fullAccess
    const target = String(cur.email || cur.accountId || '').trim()
    const previewId = String(cur.preview?.preview_id || '').trim()
    st.fullAccess = { ...cur, granting: true, error: '' }
    st.busy = `full-access:${target || 'default'}`
    st.banner = null
    redraw()
    try {
      const body = {}
      if (target) body.account = target
      if (previewId) body.preview_id = previewId
      const res = await fetchJson('/account/full-access/grant', {
        method: 'POST',
        body,
        headers: { 'X-Loam-Google-Confirm': 'owner' },
        timeoutMs: 95000,
      })
      if (disposed) return
      if (res.state) {
        st.data = res.state
        st.loaded = true
        st.loadedAt = Date.now()
      }
      const acctEmail = String(res.account || cur.email || '').trim()
      if (st.justConnectedEmail && acctEmail && st.justConnectedEmail === acctEmail.toLowerCase()) {
        st.justConnectedEmail = ''
      }
      st.fullAccess = null
      const prefix = cur.fromConnect && acctEmail ? `Connected ${acctEmail}. ` : ''
      const text = res.message || (acctEmail ? `Full access granted for ${acctEmail}.` : 'Full access granted.')
      st.banner = {
        tone: 'done',
        text: prefix && !text.toLowerCase().startsWith('connected ') ? `${prefix}${text}` : text,
        grantDetails: {
          granted: Array.isArray(res.granted) ? res.granted : [],
          alreadyAllowed: Array.isArray(res.already_allowed) ? res.already_allowed : [],
          noAlwaysChoice: Array.isArray(res.no_always_choice) ? res.no_always_choice : [],
          noSample: Array.isArray(res.no_sample) ? res.no_sample : [],
          errors: Array.isArray(res.errors) ? res.errors : [],
        },
      }
    } catch (e) {
      if (disposed) return
      if (e.data?.state) st.data = e.data.state
      if (st.fullAccess) {
        st.fullAccess = {
          ...st.fullAccess,
          granting: false,
          error: e.message || 'Could not finish granting full access right now. Try again in a moment.',
        }
      }
    } finally {
      st.busy = ''
      redraw()
    }
  }

  async function cancelFullAccessStep({ quiet = false } = {}) {
    const cur = st.fullAccess
    fullAccessAbort?.abort()
    fullAccessAbort = null
    st.fullAccess = null
    if (!cur) {
      if (!quiet) redraw()
      return
    }
    const email = String(cur.email || '').trim()
    const previewId = String(cur.preview?.preview_id || '').trim()
    if (!quiet && cur.fromConnect && email) {
      st.banner = {
        tone: 'done',
        text: `Connected ${email}. You can give agents full access from its card any time.`,
      }
    }
    if (!quiet) redraw()
    // Best-effort local server-side cleanup (NEVER sends `decline` to Google).
    if (previewId || email) {
      try {
        await fetchJson('/account/full-access/cancel', {
          method: 'POST',
          body: {
            ...(previewId ? { preview_id: previewId } : {}),
            ...(email ? { account: email } : {}),
          },
          headers: { 'X-Loam-Google-Confirm': 'owner' },
          timeoutMs: 8000,
        })
      } catch {
        // Ignore cleanup errors; preview sessions expire automatically.
      }
    }
  }

  async function retireSetupAction(action) {
    if (disposed || st.busy || !action) return
    st.busy = `retire:${action.id}`
    redraw()
    try {
      const res = await fetchJson(`/actions/${encodeURIComponent(action.id)}/retire`, {
        method: 'POST',
        body: {},
        headers: { 'X-Loam-Google-Confirm': 'owner' },
      })
      if (disposed) return
      if (res.state) st.data = res.state
      st.setupClearedTotal = 0
      st.banner = null
    } catch (e) {
      if (disposed) return
      if (e.data?.state) st.data = e.data.state
      st.banner = { tone: 'alert', text: e.message || 'Could not close setup right now.' }
    } finally {
      st.busy = ''
      redraw()
    }
  }

  async function startAccountReadSetup(acct, { chained = false } = {}) {
    if (disposed || (!chained && st.busy) || !acct) return
    const target = acct.email || acct.id
    const emailLow = String(acct.email || target || '').trim().toLowerCase()
    st.busy = `account-setup:${acct.id}`
    if (!chained) {
      st.banner = null
      st.setupClearedTotal = 0
      delete st.skippedSetupSteps[emailLow]
    }
    st.confirmDisconnectId = null
    redraw()
    try {
      const skipSteps = Array.isArray(st.skippedSetupSteps[emailLow]) ? st.skippedSetupSteps[emailLow] : []
      const body = skipSteps.length > 0 ? { account: target, skip_steps: skipSteps } : { account: target }
      const res = await fetchJson('/account/setup-read', {
        method: 'POST',
        body,
        headers: { 'X-Loam-Google-Confirm': 'owner' },
      })
      if (disposed) return
      if (res.state) st.data = res.state
      st.loaded = true
      st.loadedAt = Date.now()
      const stepCleared = Number(res.cleared_count || 0)
      if (stepCleared > 0) st.setupClearedTotal += stepCleared
      if (res.status === 'ready') {
        if (st.justConnectedEmail && st.justConnectedEmail === emailLow) {
          st.justConnectedEmail = ''
        }
        const totalCleared = st.setupClearedTotal
        st.setupClearedTotal = 0
        let msg = res.message || `Agents can now read Gmail and Calendar for ${target}.`
        if (totalCleared > 0 && !/cleared \d+/i.test(msg)) {
          const noun = totalCleared === 1 ? 'waiting request' : 'waiting requests'
          msg += ` Cleared ${totalCleared} ${noun}.`
        }
        st.banner = { tone: 'done', text: msg }
      } else if (res.status === 'input_required') {
        // Inline setup card renders right inside the account card with its own clear guidance;
        // avoid piling a duplicate banner on top unless Google offered no always-allow choice.
        if (!res.has_always_tool_choice) {
          st.banner = {
            tone: 'done',
            text: res.message || 'Google didn’t offer an always-allow choice here. You can still answer each request as it comes up.',
          }
        } else if (!chained) {
          st.banner = null
        }
      } else {
        st.setupClearedTotal = 0
        st.banner = {
          tone: res.status === 'policy_omitted' ? 'alert' : 'done',
          text: res.message || 'Checked account reading access.',
        }
      }
    } catch (e) {
      if (disposed) return
      st.setupClearedTotal = 0
      if (e.data?.state) st.data = e.data.state
      st.banner = { tone: 'alert', text: e.message || 'Could not check Google access right now. Try again in a moment.' }
    } finally {
      st.busy = ''
      redraw()
    }
  }

  async function answerConfirmation(action, option) {
    if (disposed || st.busy || !action || !option) return
    st.busy = `choice:${action.id}:${option.value}`
    st.banner = null
    redraw()
    let chainNextAcct = null
    try {
      const res = await fetchJson(`/actions/${encodeURIComponent(action.id)}/approve`, {
        method: 'POST',
        body: { choice: option.value },
        headers: { 'X-Loam-Google-Confirm': 'owner' },
      })
      if (disposed) return
      if (res.state) st.data = res.state
      st.loaded = true
      st.loadedAt = Date.now()
      const acctEmail = String(action.account || action.details?.account || '').trim()
      const emailLow = acctEmail.toLowerCase()
      const acctNote = acctEmail ? ` (${acctEmail})` : ''
      const setupStep = String(action.details?.setup_step || res.setup_step || '').trim()
      const offeredAlwaysTool = hasAlwaysToolChoice(action)
      const cleared = Number(res.cleared_count || 0)
      const clearedNote = cleared > 0
        ? ` Cleared ${cleared} other waiting ${cleared === 1 ? 'request' : 'requests'}.`
        : ''

      if (res.reprompted || res.needs_confirmation) {
        st.banner = {
          tone: 'alert',
          text: res.message || 'That Google confirmation expired, so Loam asked again. Choose an option below.',
        }
      } else if (res.denied || option.is_deny) {
        st.setupClearedTotal = 0
        st.banner = {
          tone: 'done',
          text: setupStep
            ? `Paused setup (${option.label}). You can finish any time.`
            : `Declined: ${action.summary}${acctNote}.`,
        }
      } else if (setupStep && option.value === 'ALLOW_TOOL_ALWAYS') {
        st.setupClearedTotal += cleared
        const nextAccts = normalizeAccounts(st.data)
        const matched = nextAccts.find(a => (a.email || '').toLowerCase() === emailLow)
        if (matched && needsAccountReadSetup(matched)) {
          chainNextAcct = matched
        } else {
          if (st.justConnectedEmail === emailLow) st.justConnectedEmail = ''
          const totalCleared = st.setupClearedTotal
          st.setupClearedTotal = 0
          const extra = totalCleared > 0
            ? ` Cleared ${totalCleared} waiting ${totalCleared === 1 ? 'request' : 'requests'}.`
            : ''
          st.banner = {
            tone: 'done',
            text: (acctEmail
              ? `Agents can now read Gmail and Calendar for ${acctEmail}.`
              : 'Agents can now read Gmail and Calendar.') + extra,
          }
        }
      } else if (setupStep) {
        if (!offeredAlwaysTool) {
          const prev = Array.isArray(st.skippedSetupSteps[emailLow]) ? st.skippedSetupSteps[emailLow] : []
          if (!prev.includes(setupStep)) st.skippedSetupSteps[emailLow] = [...prev, setupStep]
          const nextAccts = normalizeAccounts(st.data)
          const matched = nextAccts.find(a => (a.email || '').toLowerCase() === emailLow)
          st.banner = {
            tone: 'done',
            text: `${option.label}. Google didn’t offer an always-allow choice for that action, so Google will ask as needed.`,
          }
          if (matched && needsAccountReadSetup(matched)) {
            chainNextAcct = matched
          }
        } else {
          st.setupClearedTotal = 0
          st.banner = {
            tone: 'done',
            text: `${option.label}. Tap “Let your agents read this account” any time to choose “Always allow this tool”.`,
          }
        }
      } else {
        const retryNote = res.cached && cleared === 0 ? ' Your agent can try again now.' : ''
        st.banner = {
          tone: 'done',
          text: `Done (${option.label}): ${action.summary}${acctNote}.${clearedNote}${retryNote}`,
        }
      }
    } catch (e) {
      if (disposed) return
      st.setupClearedTotal = 0
      if (e.data?.state) st.data = e.data.state
      st.banner = { tone: 'alert', text: e.message || 'Could not send your answer to Google right now.' }
    } finally {
      st.busy = ''
      redraw()
    }
    if (chainNextAcct && !disposed) {
      await startAccountReadSetup(chainNextAcct, { chained: true })
    }
  }

  // Handle OAuth return (`/?loam_google_return=connected|cancelled|error&loam_google_action=...&loam_google_account=...&reason=...`)
  function checkOAuthReturn() {
    try {
      const loc = globalThis.location
      if (!loc?.search) return
      const params = new URLSearchParams(loc.search)
      const outcome = params.get('loam_google_return')
      if (!outcome) return
      const reason = params.get('reason') || ''
      const action = params.get('loam_google_action') || ''
      const account = params.get('loam_google_account') || ''
      params.delete('loam_google_return')
      params.delete('reason')
      params.delete('loam_google_action')
      params.delete('loam_google_account')
      const clean = params.toString()
      globalThis.history?.replaceState?.(null, '', clean ? `${loc.pathname}?${clean}` : loc.pathname || '/')
      let launchFullAccessFor = ''
      if (outcome === 'connected') {
        if (action === 'reconnected') {
          st.banner = { tone: 'done', text: account ? `Reconnected ${account}.` : 'Google reconnected.' }
        } else if (action === 'updated') {
          st.banner = { tone: 'done', text: account ? `Updated ${account} (already connected).` : 'Google connection updated.' }
        } else {
          st.justConnectedEmail = account.trim().toLowerCase()
          st.banner = null
          launchFullAccessFor = account.trim() || 'default'
        }
      } else if (outcome === 'cancelled') {
        st.banner = { tone: 'alert', text: reason || 'Google sign-in was cancelled. Nothing changed.' }
      } else {
        st.banner = { tone: 'alert', text: reason || 'Could not finish connecting Google. Try again.' }
      }
      st.checkedOnce = false
      if (typeof host.goSettings === 'function') {
        host.goSettings('integration', 'google')
      }
      refresh({ force: true, check: true })
      if (launchFullAccessFor) {
        openFullAccessStep(
          { email: launchFullAccessFor === 'default' ? '' : launchFullAccessFor },
          { fromConnect: true },
        )
      }
    } catch {
      // Ignore URL parsing issues in headless/stub environments.
    }
  }

  function renderAvatar(name, email, { small = false } = {}) {
    const initial = avatarInitial(name, email)
    const tone = avatarTone(email || name)
    return h('span', {
      class: small ? `gx-avatar gx-avatar-sm gx-tone-${tone}` : `gx-avatar gx-tone-${tone}`,
      'aria-hidden': 'true',
      text: initial,
    })
  }

  function renderNotice(tone, text, actionNode = null) {
    return h(
      'div',
      {
        class: `gx-notice gx-notice-${tone}`,
        role: tone === 'alert' ? 'alert' : 'status',
      },
      h('span', { class: 'gx-notice-dot', 'aria-hidden': 'true' }),
      h(
        'div',
        { class: 'gx-notice-body' },
        h('p', { class: 'gx-notice-text', text }),
        actionNode,
      ),
    )
  }

  function renderRichInlineText(text) {
    return parseInlineBold(text).map((part, idx) => (
      part.bold ? h('strong', { key: idx, text: part.text }) : part.text
    ))
  }

  function renderGoogleQuote(googleMessage) {
    const text = String(googleMessage || '').trim()
    if (!text) return null
    return h(
      'div',
      { class: 'gx-google-quote' },
      h('span', { class: 'gx-google-label', text: 'Google says' }),
      h('div', { class: 'gx-google-msg' }, ...renderRichInlineText(text)),
    )
  }

  function renderGrantDetails(details) {
    if (!details || typeof details !== 'object') return null
    const granted = Array.isArray(details.granted) ? details.granted : []
    const noAlways = Array.isArray(details.noAlwaysChoice) ? details.noAlwaysChoice : []
    const errors = Array.isArray(details.errors) ? details.errors : []
    if (granted.length === 0 && noAlways.length === 0 && errors.length === 0) return null
    const shortProd = (p) => ({ gmail: 'Gmail', calendar: 'Calendar', drive: 'Drive', people: 'Contacts' }[p] || p || 'Google')
    return h(
      'details',
      { class: 'gx-grant-details' },
      h('summary', { class: 'gx-grant-details-summary', text: granted.length > 0 ? `See what was granted (${granted.length})` : 'See details' }),
      h(
        'div',
        { class: 'gx-grant-details-body' },
        granted.length > 0
          ? h(
              'ul',
              { class: 'gx-grant-list' },
              ...granted.map(g => h(
                'li',
                { key: g.key },
                h('strong', { text: `${shortProd(g.product)} · ` }),
                stripToolIds(g.label || 'Allowed'),
              )),
            )
          : null,
        noAlways.length > 0
          ? h('p', {
              class: 'gx-fa-subnote',
              text: `Stays per-call under Google policy: ${noAlways.map(n => stripToolIds(n.label || '')).filter(Boolean).join(', ')}.`,
            })
          : null,
        errors.length > 0
          ? h('p', {
              class: 'gx-fa-subnote',
              text: `Temporary check issue: ${errors.map(e => stripToolIds(e.label || '')).filter(Boolean).join(', ')}.`,
            })
          : null,
      ),
    )
  }

  function renderFullAccessScreen(fa, accounts) {
    const emailLow = String(fa.email || '').trim().toLowerCase()
    const matched = accounts.find(a => (
      (fa.accountId && a.id === fa.accountId) ||
      (emailLow && String(a.email || '').trim().toLowerCase() === emailLow)
    )) || null
    const email = String(fa.email || matched?.email || '').trim() || 'this Google account'
    const displayName = String(fa.name || matched?.name || '').trim()
    const preview = fa.preview || null
    const prompts = Array.isArray(preview?.prompts) ? preview.prompts : []
    const followUps = Array.isArray(preview?.follow_ups) ? preview.follow_ups : []
    const groupedFollowUps = groupFollowUpsByProduct(followUps)
    const noAlwaysOnly = preview?.status === 'no_always_available'
    const isAlreadyReady = preview?.status === 'ready'
    const shortProd = (p) => ({ gmail: 'Gmail', calendar: 'Calendar', drive: 'Drive', people: 'Contacts' }[p] || p || 'Google')
    const kickerText = fa.fromConnect ? 'Connected · One last step' : 'Full access'

    return h(
      'section',
      {
        class: 'card gx-fa-card',
        'data-full-access-screen': 'true',
        'data-full-access-account': email,
        'aria-label': 'Give your agents full access to this account',
      },
      h('div', { class: 'kicker', text: kickerText }),
      h(
        'div',
        { class: 'gx-pending-account gx-fa-account' },
        renderAvatar(displayName || null, email, { small: true }),
        h('span', { text: email }),
      ),
      h('div', {
        class: 'display gx-headline gx-fa-title',
        role: 'heading',
        'aria-level': '3',
        text: 'Give your agents full access to this account',
      }),
      h('p', {
        class: 'gx-copy gx-fa-lead',
        text: 'Agents can read and organise Gmail, Calendar, Drive and Contacts. Sending, replying, RSVPs, invites and sharing still wait for your approval in Loam.',
      }),

      fa.error ? renderNotice('alert', fa.error) : null,

      fa.loading
        ? h(
            'div',
            { class: 'gx-fa-loading', role: 'status', 'aria-live': 'polite' },
            h('span', { class: 'gx-fa-spinner', 'aria-hidden': 'true' }),
            h('span', { text: `Checking what Google asks for ${email}…` }),
          )
        : null,

      !fa.loading && preview && prompts.length > 0
        ? h(
            'div',
            { class: 'gx-fa-prompts', 'aria-label': 'Google permission prompts' },
            h(
              'div',
              { class: 'gx-fa-prompts-head' },
              h('span', { class: 'gx-google-label', text: 'Google says' }),
              h('span', {
                class: 'gx-fa-count',
                text: `${prompts.length} ${prompts.length === 1 ? 'prompt' : 'prompts'}`,
              }),
            ),
            h(
              'ul',
              { class: 'gx-fa-list' },
              ...prompts.map(p => h(
                'li',
                {
                  class: 'gx-fa-item',
                  key: p.key,
                  'data-fa-tool': p.key,
                  'data-fa-has-always': p.has_always_tool_choice ? 'true' : 'false',
                },
                h(
                  'div',
                  { class: 'gx-fa-item-head' },
                  h('span', { class: 'gx-fa-item-prod', text: shortProd(p.product) }),
                  h('span', { class: 'gx-fa-item-sep', 'aria-hidden': 'true', text: '·' }),
                  h('span', { class: 'gx-fa-item-label', text: stripToolIds(p.label || '') }),
                  !p.has_always_tool_choice
                    ? h('span', { class: 'gx-fa-item-tag', text: 'Per-call only' })
                    : null,
                ),
                p.message
                  ? h('div', { class: 'gx-fa-quote' }, ...renderRichInlineText(p.message))
                  : null,
              )),
            ),
          )
        : null,

      !fa.loading && preview && prompts.length === 0 && !noAlwaysOnly && !isAlreadyReady && groupedFollowUps.length > 0
        ? h('p', {
            class: 'gx-fa-subnote',
            text: 'No immediate prompts came up for reading. Tap below to verify and save permission for the remaining actions as well.',
          })
        : null,

      !fa.loading && preview && noAlwaysOnly
        ? h('p', {
            class: 'gx-fa-subnote',
            text: 'Google didn’t offer an “Always allow this tool” choice on this account (usually set by an administrator policy). Your agents can still use this account, and Google will ask you as needed.',
          })
        : null,

      !fa.loading && preview && isAlreadyReady
        ? h('p', {
            class: 'gx-fa-subnote',
            text: 'Google didn’t raise any prompts for this account — your agents already have access.',
          })
        : null,

      !fa.loading && preview && groupedFollowUps.length > 0 && !noAlwaysOnly
        ? h(
            'details',
            { class: 'gx-fa-more' },
            h('summary', {
              class: 'gx-fa-more-summary',
              text: `Also checked when you tap (${followUps.length} ${followUps.length === 1 ? 'action' : 'actions'})`,
            }),
            h(
              'div',
              { class: 'gx-fa-more-body' },
              ...groupedFollowUps.map(grp => h(
                'p',
                { class: 'gx-fa-more-line', key: grp.product },
                h('strong', { text: `${grp.productLabel}: ` }),
                grp.labels.join(', '),
              )),
              h('p', {
                class: 'gx-fa-subnote',
                text: 'Each prompt is answered “Always allow this tool” only when Google offers that option. Temporary setup checks are removed immediately.',
              }),
            ),
          )
        : null,

      !fa.loading && preview && Array.isArray(preview.skipped_services) && preview.skipped_services.some(s => s.reason !== 'not_granted')
        ? h('p', {
            class: 'gx-fa-subnote',
            text: `Skipped unavailable services: ${preview.skipped_services.filter(s => s.reason !== 'not_granted').map(s => s.label || s.product).join(', ')}.`,
          })
        : null,

      !fa.loading && preview && !noAlwaysOnly && !isAlreadyReady
        ? h('p', {
            class: 'gx-fa-note',
            text: 'Moving items to Trash, deleting calendar events, and spam actions stay per-call or ask on first use. Google keeps saved choices for 90 days.',
          })
        : null,

      fa.granting
        ? h('p', {
            class: 'gx-fa-subnote',
            role: 'status',
            'aria-live': 'polite',
            text: 'Saving your choice with Google across Gmail, Calendar, Drive and Contacts…',
          })
        : null,

      h(
        'div',
        { class: 'gx-actions gx-fa-actions' },
        fa.error && !preview
          ? h('button', {
              class: 'pillbtn primary',
              type: 'button',
              disabled: fa.loading || fa.granting,
              text: 'Try again',
              onclick: () => openFullAccessStep({ email: fa.email, id: fa.accountId, name: fa.name }, { fromConnect: fa.fromConnect }),
            })
          : (!fa.loading && (noAlwaysOnly || isAlreadyReady))
              ? h('button', {
                  class: 'pillbtn primary',
                  type: 'button',
                  text: 'Done',
                  onclick: () => cancelFullAccessStep(),
                })
              : (!fa.loading && preview)
                  ? h('button', {
                      class: 'pillbtn primary',
                      type: 'button',
                      disabled: fa.granting || Boolean(st.busy),
                      'data-full-access-confirm': email,
                      text: fa.granting ? 'Giving full access…' : 'Give full access',
                      onclick: () => grantFullAccessNow(),
                    })
                  : null,
        (!fa.loading && (noAlwaysOnly || isAlreadyReady))
          ? null
          : h('button', {
              class: 'pillbtn account-action',
              type: 'button',
              disabled: fa.granting,
              'data-full-access-cancel': 'true',
              text: 'Not now',
              onclick: () => cancelFullAccessStep(),
            }),
      ),
    )
  }

  function renderInlineSetupPrompt(action, acct) {
    const d = action.details || {}
    const acctEmail = String(acct?.email || action.account || d.account || '').trim()
    const rawOptions = confirmationOptionsOf(action)
    const alwaysOpt = rawOptions.find(o => o.value === 'ALLOW_TOOL_ALWAYS') || null
    const options = alwaysOpt
      ? [alwaysOpt, ...rawOptions.filter(o => o.value !== 'ALLOW_TOOL_ALWAYS')]
      : rawOptions
    const firstAllowIdx = alwaysOpt ? 0 : options.findIndex(o => !o.is_deny)
    const hasAlways = Boolean(alwaysOpt)
    const anyBusy = Boolean(st.busy)
    const retiring = st.busy === `retire:${action.id}`
    const stepLabel = String(d.setup_label || 'Reading setup')
    const googleMessage = String(d.message || '').trim()

    return h(
      'div',
      {
        class: 'gx-setup-prompt',
        key: action.id,
        role: 'region',
        'aria-label': `${stepLabel} for ${acctEmail}`,
        'data-google-action': action.id,
        'data-action-kind': 'google_confirmation',
        'data-setup-step': String(d.setup_step || ''),
        ...(acctEmail ? { 'data-action-account': acctEmail } : {}),
      },
      h('span', { class: 'gx-setup-kicker', text: stepLabel }),
      h('p', { class: 'gx-setup-title', text: stripToolIds(action.summary || 'Allow agents to read this account') }),
      h('p', {
        class: 'gx-confirm-note',
        text: hasAlways
          ? 'Choose “Always allow this tool” below so agents won’t need to ask each time.'
          : 'Google didn’t offer an always-allow choice for this action. You can still allow or decline once.',
      }),
      renderGoogleQuote(googleMessage),
      h(
        'div',
        { class: 'gx-actions gx-choice-actions' },
        ...options.map((opt, idx) => {
          const isPrimary = idx === firstAllowIdx
          const thisBusy = st.busy === `choice:${action.id}:${opt.value}`
          const busyText = opt.is_deny ? 'Declining…' : 'Sending…'
          return h('button', {
            class: isPrimary ? 'pillbtn primary' : 'pillbtn account-action',
            type: 'button',
            key: opt.value,
            disabled: anyBusy,
            'data-choice-value': opt.value,
            text: thisBusy ? busyText : opt.label,
            onclick: () => answerConfirmation(action, opt),
          })
        }),
        h('button', {
          class: 'pillbtn account-action',
          type: 'button',
          disabled: anyBusy,
          'data-setup-retire': action.id,
          text: retiring ? 'Closing…' : 'Not now',
          onclick: () => retireSetupAction(action),
        }),
      ),
    )
  }

  function renderGoogleConfirmation(entry, accounts) {
    const action = entry?.action || entry
    const count = Math.max(1, Number(entry?.count || 1))
    const extraCount = count - 1
    const d = action.details || {}
    const acctEmail = String(action.account || d.account || '').trim()
    const matchedAcct = acctEmail
      ? accounts.find(a => (a.email || '').toLowerCase() === acctEmail.toLowerCase())
      : null
    const acctBroken = Boolean(matchedAcct?.needs_reconnect)
    const options = confirmationOptionsOf(action)
    const hasDenyOption = options.some(o => o.is_deny)
    const firstAllowIdx = options.findIndex(o => !o.is_deny)
    const hasAlways = hasAlwaysToolChoice(action)
    const googleMessage = String(d.message || '').trim()
    const prodLabel = String(d.product_label || (d.product === 'calendar' ? 'Google Calendar' : d.product === 'gmail' ? 'Gmail' : 'Google')).trim()
    const leadSentence = confirmationLeadSentence(action)
    const anyBusy = Boolean(st.busy)
    const dismissing = st.busy === `dismiss:${action.id}`

    return h(
      'section',
      {
        class: 'card gx-pending-card gx-confirm-card',
        key: entry?.key || action.id,
        'data-google-action': action.id,
        'data-action-kind': 'google_confirmation',
        'data-group-count': String(count),
        ...(acctEmail ? { 'data-action-account': acctEmail } : {}),
      },
      h(
        'div',
        { class: 'gx-pending-top' },
        h('span', { class: 'gx-pending-kind', text: prodLabel }),
        extraCount > 0
          ? h('span', { class: 'gx-group-badge', text: `${count} waiting` })
          : null,
      ),
      h('p', { class: 'gx-pending-summary', text: leadSentence }),
      extraCount > 0
        ? h('p', {
            class: 'gx-confirm-note',
            text: hasAlways
              ? `${extraCount} more ${extraCount === 1 ? 'request' : 'requests'} like this waiting. Choosing “Always allow this tool” clears all ${count}.`
              : `${extraCount} more ${extraCount === 1 ? 'request' : 'requests'} like this waiting. Answer this one to see the next.`,
          })
        : null,
      renderGoogleQuote(googleMessage),
      acctBroken
        ? h('p', { class: 'gx-copy', text: `Reconnect ${acctEmail} below before answering this prompt.` })
        : null,
      h(
        'div',
        { class: 'gx-actions gx-choice-actions' },
        ...options.map((opt, idx) => {
          const isPrimary = idx === firstAllowIdx
          const thisBusy = st.busy === `choice:${action.id}:${opt.value}`
          const busyText = opt.is_deny ? 'Declining…' : 'Sending…'
          return h('button', {
            class: isPrimary ? 'pillbtn primary' : 'pillbtn account-action',
            type: 'button',
            key: opt.value,
            disabled: anyBusy || (acctBroken && !opt.is_deny),
            'data-choice-value': opt.value,
            text: thisBusy ? busyText : opt.label,
            onclick: () => answerConfirmation(action, opt),
          })
        }),
        !hasDenyOption
          ? h('button', {
              class: 'pillbtn account-action',
              type: 'button',
              disabled: anyBusy,
              text: dismissing ? 'Dismissing…' : 'Dismiss',
              onclick: () => handleAction(action, 'dismiss'),
            })
          : null,
      ),
    )
  }

  function renderPendingEntry(entry, accounts) {
    const action = entry?.action || entry
    if (action?.kind === 'google_confirmation') {
      return renderGoogleConfirmation(entry, accounts)
    }
    const d = action.details || {}
    const meta = []
    if (d.to) meta.push(`To: ${d.to}`)
    if (d.cc) meta.push(`Cc: ${d.cc}`)
    if (d.subject) meta.push(`Subject: ${d.subject}`)
    if (d.draft_id) meta.push('Also saved in Gmail Drafts')
    if (d.event_summary && action.kind === 'calendar_rsvp') meta.push(`Event: ${d.event_summary}`)
    if (d.response) meta.push(`Response: ${d.response}`)
    if (Array.isArray(d.attendees) && d.attendees.length) meta.push(`Attendees: ${d.attendees.join(', ')}`)
    if (d.start && d.end) meta.push(`When: ${d.start} → ${d.end}`)
    if (d.file_name) meta.push(`File: ${d.file_name}`)
    if (d.email && action.kind === 'drive_share') meta.push(`Share with: ${d.email} (${d.role || 'reader'})`)

    const acctEmail = String(action.account || d.account || '').trim()
    const matchedAcct = acctEmail
      ? accounts.find(a => (a.email || '').toLowerCase() === acctEmail.toLowerCase())
      : null
    const acctBroken = Boolean(matchedAcct?.needs_reconnect)
    const acctLabel = actionAccountLabel(action)
    const approving = st.busy === `approve:${action.id}`
    const dismissing = st.busy === `dismiss:${action.id}`
    const anyBusy = Boolean(st.busy)

    return h(
      'section',
      {
        class: 'card gx-pending-card',
        key: action.id,
        'data-google-action': action.id,
        ...(acctEmail ? { 'data-action-account': acctEmail } : {}),
      },
      h(
        'div',
        { class: 'gx-pending-top' },
        h('span', { class: 'gx-pending-kind', text: action.title || action.kind }),
        h('span', { class: 'gx-pending-by', text: `Asked by ${action.requested_by || 'an agent'}` }),
      ),
      acctLabel
        ? h(
            'div',
            { class: 'gx-pending-account' },
            renderAvatar(matchedAcct?.name || null, acctEmail, { small: true }),
            h('span', { text: acctLabel }),
          )
        : null,
      h('p', { class: 'gx-pending-summary', text: action.summary }),
      meta.length
        ? h('div', { class: 'gx-pending-meta' }, ...meta.map(line => h('span', { text: line })))
        : null,
      d.preview ? h('div', { class: 'gx-pending-preview', text: d.preview }) : null,
      d.message && action.kind === 'drive_share' ? h('div', { class: 'gx-pending-preview', text: d.message }) : null,
      d.comment && action.kind === 'calendar_rsvp' ? h('div', { class: 'gx-pending-preview', text: d.comment }) : null,
      acctBroken
        ? h('p', { class: 'gx-copy', text: `Reconnect ${acctEmail} below before approving this action.` })
        : null,
      h(
        'div',
        { class: 'gx-actions' },
        h('button', {
          class: 'pillbtn primary',
          type: 'button',
          disabled: anyBusy || acctBroken,
          text: approving ? 'Running…' : actionPrimaryLabel(action.kind),
          onclick: () => handleAction(action, 'approve'),
        }),
        h('button', {
          class: 'pillbtn account-action',
          type: 'button',
          disabled: anyBusy,
          text: dismissing ? 'Dismissing…' : 'Dismiss',
          onclick: () => handleAction(action, 'dismiss'),
        }),
      ),
    )
  }

  function renderServiceIssues(acct, badServices) {
    if (!badServices.length) return null
    const heading = badServices.length === 1
      ? `${badServices[0].label || badServices[0].id} isn’t enabled in Google Cloud yet`
      : `${badServices.length} services aren’t enabled in Google Cloud yet`
    const rechecking = st.busy === 'recheck'

    return h(
      'div',
      { class: 'gx-service-issues', role: 'status' },
      h(
        'div',
        { class: 'gx-issues-head' },
        h('span', { class: 'gx-issues-title', text: heading }),
        h('button', {
          class: 'pillbtn gx-recheck-btn',
          type: 'button',
          disabled: Boolean(st.busy),
          text: rechecking ? 'Checking…' : 'Check again',
          onclick: () => refresh({ force: true, forceCheck: true }),
        }),
      ),
      h(
        'ul',
        { class: 'gx-issues-list' },
        ...badServices.map((svc) => {
          const safeUrl = safeGoogleConsoleUrl(svc.enable_url)
          const label = svc.label || svc.id
          const apiLabel = svc.api_name || `${label} MCP API`
          return h(
            'li',
            { class: 'gx-issue-row', key: svc.id },
            h(
              'div',
              { class: 'gx-issue-copy' },
              h('span', { class: 'gx-issue-name', text: label }),
              h('span', {
                class: 'gx-issue-text',
                text: svc.error || `${apiLabel} is not enabled on Loam's Google Cloud project yet.`,
              }),
            ),
            safeUrl
              ? h('a', {
                  class: 'pillbtn gx-enable-link',
                  href: safeUrl,
                  target: '_blank',
                  rel: 'noopener noreferrer',
                  text: `Enable ${label}`,
                })
              : null,
          )
        }),
      ),
    )
  }

  function renderAccountCard(acct, accounts, defaultServices, setupActions) {
    const multi = accounts.length > 1
    const email = acct.email || 'Google account'
    const emailLow = String(acct.email || '').trim().toLowerCase()
    const hasName = Boolean(acct.name && acct.name.trim() && acct.name.trim().toLowerCase() !== email.toLowerCase())
    const titleText = hasName ? acct.name.trim() : email
    const subText = hasName ? email : null
    const needsReconnect = Boolean(acct.needs_reconnect || acct.status === 'needs_reconnect')
    const services = Array.isArray(acct.services) && acct.services.length ? acct.services : defaultServices
    const badServices = needsReconnect ? [] : failingServicesOf(acct)
    const activeSetup = (Array.isArray(setupActions) ? setupActions : []).find((a) => {
      const aEmail = String(a?.account || a?.details?.account || '').trim().toLowerCase()
      return emailLow && aEmail === emailLow
    }) || null
    const showFullAccessSetup = !needsReconnect && !activeSetup && needsFullAccessSetup(acct)
    const setupBtnLabel = 'Give full access'
    const setupHintText = acct.read_setup_ready
      ? 'Finish giving agents full access across Gmail, Calendar, Drive and Contacts so Google stops asking.'
      : 'Give agents full access to Gmail, Calendar, Drive and Contacts so Google stops asking.'
    const isFreshConnect = Boolean(st.justConnectedEmail && emailLow && st.justConnectedEmail === emailLow)
    const isConfirming = st.confirmDisconnectId === acct.id
    const anyBusy = Boolean(st.busy)
    const reconnecting = st.busy === `reconnect:${acct.email}`
    const settingDefault = st.busy === `default:${acct.id}`
    const disconnecting = st.busy === `disconnect:${acct.id}`

    const nextDefault = acct.default && multi
      ? accounts.find(a => a.id !== acct.id)
      : null

    const confirmMessage = nextDefault
      ? `Disconnect ${email}? Loam will revoke access for ${email} at Google and make ${nextDefault.email || 'the next account'} your default account.`
      : `Disconnect ${email}? Loam will revoke access for ${email} at Google and remove it from this server.`

    const badges = []
    if (multi && acct.default) {
      badges.push(h('span', { class: 'gx-badge gx-badge-default', key: 'default', text: 'Default' }))
    }
    if (needsReconnect) {
      badges.push(h('span', { class: 'gx-badge gx-badge-alert', key: 'broken', text: 'Needs reconnect' }))
    }

    return h(
      'section',
      {
        class: `card gx-acct-card${needsReconnect ? ' gx-acct-broken' : ''}`,
        key: acct.id,
        'data-google-account': acct.email || acct.id,
        'data-account-default': acct.default ? 'true' : 'false',
        'data-account-status': needsReconnect ? 'needs_reconnect' : 'connected',
        'aria-label': `Google account ${email}`,
      },
      h(
        'div',
        { class: 'gx-acct-head' },
        renderAvatar(acct.name, acct.email),
        h(
          'div',
          { class: 'gx-acct-ident' },
          h('div', { class: 'gx-acct-name', text: titleText }),
          subText ? h('div', { class: 'gx-acct-email', text: subText }) : null,
        ),
        badges.length ? h('div', { class: 'gx-acct-badges' }, ...badges) : null,
      ),

      needsReconnect
        ? h('p', {
            class: 'gx-acct-alert-copy',
            role: 'alert',
            text: acct.error_message || `Your Google connection for ${email} expired or was revoked. Reconnect it so agents can use this account again.`,
          })
        : null,

      h(
        'div',
        { class: 'gx-services', 'aria-label': `Services for ${email}` },
        ...services.map((s) => {
          const isBad = !needsReconnect && (s.status === 'disabled' || s.status === 'error')
          const cls = needsReconnect
            ? 'gx-chip gx-chip-muted'
            : isBad
              ? 'gx-chip gx-chip-warn'
              : 'gx-chip'
          const chipLabel = isBad
            ? `${s.label || s.id} · ${s.status === 'disabled' ? 'Not enabled' : 'Error'}`
            : (s.label || s.id)
          return h(
            'span',
            { class: cls, key: s.id, 'data-service': s.id, 'data-service-status': s.status || 'ok' },
            h('span', { class: 'gx-chip-dot', 'aria-hidden': 'true' }),
            chipLabel,
          )
        }),
      ),

      !needsReconnect && badServices.length > 0
        ? renderServiceIssues(acct, badServices)
        : null,

      !needsReconnect && activeSetup
        ? renderInlineSetupPrompt(activeSetup, acct)
        : null,

      showFullAccessSetup && !isConfirming
        ? h('p', { class: 'gx-setup-hint', text: setupHintText })
        : null,

      isConfirming
        ? h(
            'div',
            { class: 'gx-confirm', role: 'region', 'aria-label': `Confirm disconnecting ${email}` },
            h('p', { class: 'gx-copy', text: confirmMessage }),
            h(
              'div',
              { class: 'gx-actions' },
              h('button', {
                class: 'pillbtn primary gx-danger-btn',
                type: 'button',
                disabled: anyBusy,
                text: disconnecting ? 'Disconnecting…' : 'Yes, disconnect',
                onclick: () => confirmDisconnectNow(acct),
              }),
              h('button', {
                class: 'pillbtn account-action',
                type: 'button',
                disabled: anyBusy,
                text: 'Cancel',
                onclick: () => { st.confirmDisconnectId = null; redraw() },
              }),
            ),
          )
        : h(
            'div',
            { class: 'gx-actions' },
            needsReconnect
              ? h('button', {
                  class: 'pillbtn primary',
                  type: 'button',
                  disabled: anyBusy,
                  'aria-label': `Reconnect ${email}`,
                  text: reconnecting ? 'Opening Google…' : 'Reconnect',
                  onclick: () => startConnect({ loginHint: acct.email }),
                })
              : null,
            showFullAccessSetup
              ? h('button', {
                  class: isFreshConnect ? 'pillbtn primary' : 'pillbtn secondary',
                  type: 'button',
                  disabled: anyBusy,
                  'data-full-access-setup': email,
                  'aria-label': multi ? `${setupBtnLabel} to ${email}` : setupBtnLabel,
                  text: setupBtnLabel,
                  onclick: () => openFullAccessStep(acct, { fromConnect: false }),
                })
              : null,
            multi && !acct.default
              ? h('button', {
                  class: 'pillbtn account-action',
                  type: 'button',
                  disabled: anyBusy,
                  'aria-label': `Make ${email} default`,
                  text: settingDefault ? 'Updating…' : 'Make default',
                  onclick: () => makeDefault(acct),
                })
              : null,
            h('button', {
              class: 'pillbtn account-action',
              type: 'button',
              disabled: anyBusy,
              'aria-label': `Disconnect ${email}`,
              text: 'Disconnect',
              onclick: () => { st.confirmDisconnectId = acct.id; st.banner = null; redraw() },
            }),
          ),
    )
  }

  function renderDirectClientSetup({ isReplacing = false } = {}) {
    const redirectUri = directRedirectUri()
    const anyBusy = Boolean(st.busy)
    const saving = st.busy === 'direct-client-save'
    const fileInput = h('input', {
      type: 'file',
      accept: '.json,application/json',
      hidden: true,
      'data-direct-client-file': 'true',
      onchange: (e) => {
        const picked = e.target?.files?.[0]
        if (picked) handleClientFileUpload(picked)
        if (e.target) e.target.value = ''
      },
    })

    return h(
      'div',
      { class: 'gx-byo', 'data-direct-client-setup': 'true' },
      h('p', {
        class: 'gx-copy gx-byo-lead',
        text: isReplacing
          ? 'Paste or upload a Google Cloud OAuth Web client JSON to replace your saved credentials.'
          : 'Bring your own Google Cloud OAuth client to connect this self-hosted Loam. Any agent on this Loam can walk you through these steps:',
      }),
      h(
        'ol',
        { class: 'gx-byo-steps' },
        h(
          'li',
          {},
          'Create a project in ',
          h('a', {
            class: 'gx-inline-link',
            href: 'https://console.cloud.google.com/',
            target: '_blank',
            rel: 'noopener noreferrer',
            text: 'Google Cloud Console',
          }),
          '.',
        ),
        h(
          'li',
          {},
          'Enable the four APIs and their MCP endpoints: ',
          h('strong', { text: 'Gmail' }),
          ' (gmail.googleapis.com, gmailmcp.googleapis.com), ',
          h('strong', { text: 'Calendar' }),
          ' (calendar-json.googleapis.com, calendarmcp.googleapis.com), ',
          h('strong', { text: 'Drive' }),
          ' (drive.googleapis.com, drivemcp.googleapis.com), and ',
          h('strong', { text: 'People' }),
          ' (people.googleapis.com).',
        ),
        h(
          'li',
          {},
          'In ',
          h('strong', { text: 'Google Auth Platform › Audience' }),
          ', configure the consent screen (External) and add yourself as a test user or publish in production.',
        ),
        h(
          'li',
          {},
          'In ',
          h('strong', { text: 'Google Auth Platform › Clients' }),
          ', create an OAuth 2.0 ',
          h('strong', { text: 'Web application' }),
          ' client, tick ',
          h('strong', { text: 'Use this client for an AI-powered agent' }),
          ', and add this authorized redirect URI:',
          h(
            'div',
            { class: 'gx-uri-row' },
            h('code', { class: 'gx-uri-code', 'data-direct-redirect-uri': 'true', text: redirectUri }),
            h('button', {
              class: 'pillbtn account-action gx-copy-btn',
              type: 'button',
              text: st.copiedRedirect ? 'Copied' : 'Copy',
              onclick: () => copyRedirectUri(redirectUri),
            }),
          ),
        ),
        h(
          'li',
          {},
          'Download the client JSON and paste or upload it below.',
        ),
      ),
      h('textarea', {
        class: 'gx-byo-textarea',
        key: `direct-client-input-${st.clientFormRev}`,
        rows: 5,
        spellcheck: 'false',
        autocomplete: 'off',
        disabled: anyBusy,
        'aria-label': 'Google OAuth client JSON',
        'data-direct-client-input': 'true',
        placeholder: '{"web": {"client_id": "...", "client_secret": "...", ...}}',
        text: st.clientJsonText,
        oninput: (e) => { st.clientJsonText = e.target.value },
      }),
      fileInput,
      h(
        'div',
        { class: 'gx-actions' },
        h('button', {
          class: 'pillbtn primary',
          type: 'button',
          disabled: anyBusy,
          'data-direct-client-save': 'true',
          text: saving ? 'Saving…' : 'Save client JSON',
          onclick: () => saveDirectClient(),
        }),
        h('button', {
          class: 'pillbtn account-action',
          type: 'button',
          disabled: anyBusy,
          'data-direct-client-upload': 'true',
          text: 'Upload JSON file',
          onclick: () => fileInput.click(),
        }),
        isReplacing
          ? h('button', {
              class: 'pillbtn account-action',
              type: 'button',
              disabled: anyBusy,
              text: 'Cancel',
              onclick: () => {
                st.clientFormOpen = false
                st.clientJsonText = ''
                st.clientFormRev += 1
                redraw()
              },
            })
          : null,
      ),
    )
  }

  function renderDirectClientStatus(directClient) {
    if (!directClient?.configured) return null
    if (st.clientFormOpen) {
      return h(
        'section',
        { class: 'card gx-card', 'aria-label': 'Replace Google OAuth client' },
        h('div', { class: 'kicker', text: 'Google Cloud app' }),
        renderDirectClientSetup({ isReplacing: true }),
      )
    }
    const redirectUri = directRedirectUri()
    const summaryBits = ['Your Google Cloud app']
    if (directClient.project_id) summaryBits.push(directClient.project_id)
    const anyBusy = Boolean(st.busy)
    const removing = st.busy === 'direct-client-remove'

    return h(
      'details',
      { class: 'gx-fa-more gx-byo-details', 'data-direct-client-summary': 'true' },
      h('summary', { class: 'gx-fa-more-summary', text: summaryBits.join(' · ') }),
      h(
        'div',
        { class: 'gx-fa-more-body' },
        directClient.project_id
          ? h('p', { class: 'gx-fa-more-line' }, h('strong', { text: 'Project: ' }), directClient.project_id)
          : null,
        directClient.client_id_hint
          ? h('p', { class: 'gx-fa-more-line' }, h('strong', { text: 'Client ID: ' }), directClient.client_id_hint)
          : null,
        h('p', { class: 'gx-fa-more-line' }, h('strong', { text: 'Redirect URI: ' }), redirectUri),
        h(
          'div',
          { class: 'gx-actions' },
          h('button', {
            class: 'pillbtn account-action',
            type: 'button',
            disabled: anyBusy,
            'data-direct-client-replace': 'true',
            text: 'Replace client JSON',
            onclick: () => {
              st.clientFormOpen = true
              st.clientJsonText = ''
              st.clientFormRev += 1
              st.banner = null
              redraw()
            },
          }),
          h('button', {
            class: 'pillbtn account-action',
            type: 'button',
            disabled: anyBusy,
            'data-direct-client-remove': 'true',
            text: removing ? 'Removing…' : 'Remove',
            onclick: () => removeDirectClient(),
          }),
        ),
      ),
    )
  }

  function renderDetail() {
    if (!st.loaded && !st.loading) {
      st.checkedOnce = true
      refresh({ check: true })
    } else if (st.loaded && !st.loading && !st.checkedOnce && normalizeAccounts(st.data).some(a => a.connected)) {
      st.checkedOnce = true
      refresh({ force: true, check: true })
    }

    const data = st.data
    const status = data?.status || (st.loading ? 'loading' : 'disconnected')
    const notConfigured = status === 'not_configured'
    const isSelfHostedByo = data?.relay_configured === false
    const directClient = data?.direct_client || null
    const accounts = normalizeAccounts(data)
    const pending = Array.isArray(data?.pending_actions) ? data.pending_actions : []
    const defaultServices = data?.available_services || [
      { id: 'gmail', label: 'Gmail' },
      { id: 'calendar', label: 'Calendar' },
      { id: 'drive', label: 'Drive' },
      { id: 'contacts', label: 'Contacts' },
    ]

    let heroSub = 'Gmail, Calendar, Drive and Contacts'
    if (notConfigured) {
      heroSub = isSelfHostedByo ? 'Set up your Google Cloud app' : 'Not configured on this server'
    } else if (accounts.length === 1) {
      const only = accounts[0]
      heroSub = only.needs_reconnect
        ? (only.email ? `Needs reconnect · ${only.email}` : 'Needs reconnect')
        : (only.email ? `Connected as ${only.email}` : 'Connected')
    } else if (accounts.length > 1) {
      const brokenCount = accounts.filter(a => a.needs_reconnect).length
      const defEmail = data?.default_account || accounts.find(a => a.default)?.email || ''
      if (brokenCount > 0) {
        heroSub = `${accounts.length} accounts · ${brokenCount} ${brokenCount === 1 ? 'needs' : 'need'} reconnect`
      } else {
        heroSub = defEmail ? `${accounts.length} accounts · Default: ${defEmail}` : `${accounts.length} accounts`
      }
    }

    const multi = accounts.length > 1
    const { setupActions, queueEntries, totalCount } = groupPendingActions(pending)
    if (totalCount === 0 && st.approvalsOpen) {
      st.approvalsOpen = false
    }
    const approvalsSub = approvalsSummarySubtitle(queueEntries)
    const approvalsHeading = totalCount === 1
      ? '1 waiting for your approval'
      : `${totalCount} waiting for your approval`

    if (st.fullAccess) {
      return [
        host.settingsBack('Connections', 'connections'),
        h(
          'div',
          { class: 'gx-wrap', 'data-plugin': 'google' },
          h(
            'div',
            { class: 'gx-hero' },
            host.tile(googleMark(20), { kind: 'glyph google' }),
            h(
              'div',
              { class: 'gx-hero-copy' },
              h('div', { class: 'display sheet-title gx-hero-title', role: 'heading', 'aria-level': '2', tabindex: '-1', text: 'Google' }),
              h('p', { class: 'gx-hero-sub', text: st.fullAccess.email || heroSub }),
            ),
          ),
          renderFullAccessScreen(st.fullAccess, accounts),
          h('p', {
            class: 'gx-foot',
            text: 'Your Google sign-in stays private on your Loam. Nothing is answered until you tap above.',
          }),
        ),
      ]
    }

    const nodes = [
      host.settingsBack('Connections', 'connections'),
      h(
        'div',
        { class: 'gx-wrap', 'data-plugin': 'google' },
        h(
          'div',
          { class: 'gx-hero' },
          host.tile(googleMark(20), { kind: 'glyph google' }),
          h(
            'div',
            { class: 'gx-hero-copy' },
            h('div', { class: 'display sheet-title gx-hero-title', role: 'heading', 'aria-level': '2', tabindex: '-1', text: 'Google' }),
            h('p', { class: 'gx-hero-sub', text: heroSub }),
          ),
        ),

        st.banner ? renderNotice(st.banner.tone, st.banner.text, renderGrantDetails(st.banner.grantDetails)) : null,
        st.loadError && !data ? renderNotice('alert', st.loadError, h(
          'div',
          { class: 'gx-actions' },
          h('button', { class: 'pillbtn', type: 'button', text: 'Try again', onclick: () => refresh({ force: true, check: true }) }),
        )) : null,

        // Compact collapsible approvals bar so accounts are never pushed off the first phone screen.
        accounts.length > 0 && queueEntries.length > 0
          ? h(
              'div',
              { class: 'gx-approvals-wrap', 'data-approvals-section': 'true' },
              h(
                'button',
                {
                  class: 'gx-approvals-toggle',
                  type: 'button',
                  'aria-expanded': st.approvalsOpen ? 'true' : 'false',
                  'data-approvals-toggle': 'true',
                  onclick: () => { st.approvalsOpen = !st.approvalsOpen; redraw() },
                },
                h(
                  'span',
                  { class: 'gx-approvals-toggle-left' },
                  h('span', { class: 'gx-approvals-dot', 'aria-hidden': 'true' }),
                  h(
                    'span',
                    { class: 'gx-approvals-toggle-copy' },
                    h('span', { class: 'gx-approvals-toggle-title', text: approvalsHeading }),
                    approvalsSub ? h('span', { class: 'gx-approvals-toggle-sub', text: approvalsSub }) : null,
                  ),
                ),
                h(
                  'span',
                  { class: 'gx-approvals-toggle-right' },
                  h('span', { text: st.approvalsOpen ? 'Hide' : 'Review' }),
                  chevronMark(),
                ),
              ),
              st.approvalsOpen
                ? h(
                    'div',
                    { class: 'gx-approvals-list' },
                    ...queueEntries.map(entry => renderPendingEntry(entry, accounts)),
                  )
                : null,
            )
          : null,

        // Connected account cards (1 or many) — always visible on the first screen.
        accounts.length > 0
          ? [
              multi
                ? h(
                    'div',
                    { class: 'gx-section-head' },
                    h('h3', { class: 'kicker', text: 'Connected accounts' }),
                  )
                : null,
              h(
                'div',
                { class: 'gx-accounts' },
                ...accounts.map(acct => renderAccountCard(acct, accounts, defaultServices, setupActions)),
              ),
              !notConfigured
                ? h(
                    'div',
                    { class: 'gx-add-row' },
                    h('button', {
                      class: 'pillbtn secondary gx-add-btn',
                      type: 'button',
                      disabled: Boolean(st.busy),
                      text: st.busy === 'connect' ? 'Opening Google…' : 'Add another Google account',
                      onclick: () => startConnect({ selectAccount: true }),
                    }),
                  )
                : null,
              h(
                'section',
                { class: 'card gx-info-card', 'aria-label': 'How Google works on Loam' },
                data?.quota_today
                  ? h('div', { class: 'gx-quota-row gx-quota-top', text: quotaLine(data.quota_today) })
                  : null,
                h(
                  'ul',
                  { class: 'gx-rules gx-rules-compact' },
                  h(
                    'li',
                    {},
                    h('strong', { text: multi ? 'Default account: ' : 'Shared with every agent: ' }),
                    multi
                      ? 'Your agents use it unless you tell them which account to use.'
                      : 'Every agent on your Loam can use it, whichever AI it runs on.',
                  ),
                  h(
                    'li',
                    {},
                    h('strong', { text: 'Drafts and approvals: ' }),
                    'Agents never send, reply, forward, RSVP or share on their own. They leave a draft in Gmail, or show an inline approval card in your thread.',
                  ),
                ),
              ),
              isSelfHostedByo && directClient?.configured
                ? renderDirectClientStatus(directClient)
                : null,
              isSelfHostedByo && !directClient?.configured
                ? h(
                    'section',
                    { class: 'card gx-card', 'aria-label': 'Set up Google OAuth client' },
                    h('div', { class: 'kicker', text: 'Google Cloud app' }),
                    renderDirectClientSetup({ isReplacing: false }),
                  )
                : null,
            ]
          : [
              h(
                'section',
                { class: 'card gx-card', 'aria-label': 'Connect Google' },
                h('div', { class: 'kicker', text: 'Google Workspace' }),
                h('div', { class: 'display gx-headline', text: 'Connect your Google account' }),
                h('p', {
                  class: 'gx-copy',
                  text: 'Give every agent on this Loam access to Gmail, Calendar, Drive, and Contacts with one sign-in. You can connect more accounts later.',
                }),
                h(
                  'div',
                  { class: 'gx-services', 'aria-label': 'Services included' },
                  ...defaultServices.map(s => h(
                    'span',
                    { class: 'gx-chip gx-chip-muted', key: s.id },
                    h('span', { class: 'gx-chip-dot', 'aria-hidden': 'true' }),
                    s.label,
                  )),
                ),
                h(
                  'ul',
                  { class: 'gx-rules' },
                  h('li', {}, h('strong', { text: 'Nothing sent behind your back: ' }), 'Agents read, organize, and draft; sending, replying, forwarding, accepting invites, and sharing files wait for your approval.'),
                  h('li', {}, h('strong', { text: 'One-time Google notice: ' }), 'Until Google verifies Loam, Google shows an "unverified app" warning once during sign-in. Choose Advanced → Go to Loam to continue.'),
                ),
                notConfigured && isSelfHostedByo
                  ? renderDirectClientSetup({ isReplacing: false })
                  : notConfigured
                    ? h('p', { class: 'note warn', text: data?.error_message || 'Google sign-in is not configured on this server yet.' })
                    : h(
                        'div',
                        { class: 'gx-actions' },
                        h('button', {
                          class: 'pillbtn primary',
                          type: 'button',
                          disabled: Boolean(st.busy) || st.loading,
                          text: st.busy === 'connect' ? 'Opening Google…' : 'Connect Google',
                          onclick: () => startConnect({ selectAccount: true }),
                        }),
                      ),
              ),
              isSelfHostedByo && directClient?.configured
                ? renderDirectClientStatus(directClient)
                : null,
            ],

        h('p', {
          class: 'gx-foot',
          text: 'Your Google sign-in stays private on your Loam. It is never saved in your files or shown to agents.',
        }),
      ),
    ]
    return nodes
  }

  const reg = loam.places.settings.section.add({
    id: 'google',
    title: 'Google',
    group: 'integrations',
    icon: googleMark,
    summary: () => summaryForState(st.data, { loaded: st.loaded, loadError: st.loadError }),
    notice: () => noticeForState(st.data),
    render: () => renderDetail(),
  })

  const onSettings = loam.events.on('settings.opened', ({ page, opening } = {}) => {
    if (page === 'integration') {
      refresh({ force: true, check: true })
    } else if (opening || page === 'connections' || page === 'root') {
      refresh({ force: page === 'connections' })
    }
  })

  const onSheetChange = loam.events.on('sheet.changing', ({ sheet } = {}) => {
    st.confirmDisconnectId = null
    if (!sheet || sheet.page !== 'integration' || sheet.provider !== 'google') {
      st.banner = null
      st.justConnectedEmail = ''
      st.approvalsOpen = false
      st.setupClearedTotal = 0
      st.clientFormOpen = false
      if (st.fullAccess) {
        cancelFullAccessStep({ quiet: true })
      }
    }
  })

  let cardSyncTimer = null
  const scheduleCardSync = () => {
    if (disposed || cardSyncTimer) return
    cardSyncTimer = setTimeout(() => {
      cardSyncTimer = null
      if (!disposed && !st.busy) refresh({ force: true })
    }, 120)
  }

  const onCardUpdated = loam.events.on('card.updated', (ev) => {
    if (disposed) return
    const pluginId = ev?.card?.plugin
    if (pluginId && pluginId !== 'google') return
    scheduleCardSync()
  })

  const onVisible = () => {
    if (globalThis.document?.visibilityState === 'visible' && !st.busy) {
      refresh({ force: true })
    }
  }
  const onFocus = () => {
    if (!disposed && !st.busy) refresh({ force: true })
  }
  globalThis.document?.addEventListener?.('visibilitychange', onVisible)
  globalThis.window?.addEventListener?.('focus', onFocus)

  // Initial lightweight status load + OAuth return check.
  refresh()
  checkOAuthReturn()

  return () => {
    disposed = true
    if (cardSyncTimer) {
      clearTimeout(cardSyncTimer)
      cardSyncTimer = null
    }
    if (copiedTimer) {
      clearTimeout(copiedTimer)
      copiedTimer = null
    }
    inflight?.abort()
    fullAccessAbort?.abort()
    reg?.remove?.()
    onSettings?.remove?.()
    onSheetChange?.remove?.()
    onCardUpdated?.remove?.()
    globalThis.document?.removeEventListener?.('visibilitychange', onVisible)
    globalThis.window?.removeEventListener?.('focus', onFocus)
  }
}
