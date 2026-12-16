import test from 'node:test'
import assert from 'node:assert/strict'
import {
  activate,
  avatarInitial,
  avatarTone,
  serviceNames,
  actionAccountLabel,
  parseInlineBold,
  readableChoiceLabel,
  confirmationOptionsOf,
  hasAlwaysToolChoice,
  formatActorName,
  confirmationLeadSentence,
  remainingReadProducts,
  needsFullAccessSetup,
  groupFollowUpsByProduct,
  needsAccountReadSetup,
  needsGmailReadSetup,
  groupPendingActions,
  approvalsSummarySubtitle,
  safeGoogleConsoleUrl,
  directRedirectUri,
  summaryForState,
  noticeForState,
  actionPrimaryLabel,
  quotaLine,
} from '../../page/main.js'

test('serviceNames formats lists naturally', () => {
  assert.equal(serviceNames([]), 'Gmail, Calendar, Drive and Contacts')
  assert.equal(serviceNames([{ label: 'Gmail' }]), 'Gmail')
  assert.equal(serviceNames([{ label: 'Gmail' }, { label: 'Calendar' }]), 'Gmail and Calendar')
  assert.equal(
    serviceNames([{ label: 'Gmail' }, { label: 'Calendar' }, { label: 'Drive' }, { label: 'Contacts' }]),
    'Gmail, Calendar, Drive and Contacts',
  )
})

test('avatarInitial, avatarTone, actionAccountLabel, and safeGoogleConsoleUrl work cleanly', () => {
  assert.equal(avatarInitial('Alex Rivera', 'a@example.com'), 'A')
  assert.equal(avatarInitial('', 'work@company.com'), 'W')
  assert.equal(avatarInitial('', ''), 'G')
  assert.equal(avatarTone('a@example.com'), avatarTone('A@EXAMPLE.COM'))

  assert.equal(actionAccountLabel({ kind: 'gmail_send', account: 'work@company.com' }), 'Send from work@company.com')
  assert.equal(actionAccountLabel({ kind: 'gmail_reply', account: 'work@company.com' }), 'Reply from work@company.com')
  assert.equal(actionAccountLabel({ kind: 'calendar_rsvp', account: 'work@company.com' }), 'RSVP as work@company.com')
  assert.equal(actionAccountLabel({ kind: 'drive_share', account: 'work@company.com' }), 'Share from work@company.com')
  assert.equal(actionAccountLabel({ kind: 'google_confirmation', account: 'work@company.com' }), 'For work@company.com')
  assert.equal(actionAccountLabel({ kind: 'gmail_send' }), '')

  assert.equal(
    safeGoogleConsoleUrl('https://console.developers.google.com/apis/api/gmailmcp.googleapis.com/overview?project=123'),
    'https://console.developers.google.com/apis/api/gmailmcp.googleapis.com/overview?project=123',
  )
  assert.equal(safeGoogleConsoleUrl('https://evil.example.com/phish'), null)
  assert.equal(safeGoogleConsoleUrl('javascript:alert(1)'), null)
})

test('summaryForState and noticeForState cover single-account disconnected, connected, pending, broken, and disabled-API states', () => {
  assert.deepEqual(summaryForState({ status: 'disconnected', connected: false, accounts: [] }, { loaded: true }), {
    connected: false,
    summary: 'Not connected · Gmail, Calendar, Drive and Contacts',
  })
  assert.equal(noticeForState({ status: 'disconnected', connected: false, accounts: [] }), null)

  assert.deepEqual(
    summaryForState({ status: 'connected', connected: true, email: 'alex@example.com', pending_count: 0 }, { loaded: true }),
    { connected: true, summary: 'Connected as alex@example.com' },
  )
  assert.equal(noticeForState({ status: 'connected', connected: true, email: 'alex@example.com', pending_count: 0 }), null)

  const pendingState = { status: 'connected', connected: true, email: 'alex@example.com', pending_count: 2 }
  assert.deepEqual(summaryForState(pendingState, { loaded: true }), {
    connected: true,
    summary: '2 actions waiting for approval · alex@example.com',
  })
  assert.deepEqual(noticeForState(pendingState), { text: '2 Google actions are waiting for your approval.' })

  const broken = { status: 'needs_reconnect', connected: false, needs_reconnect: true, email: 'alex@example.com', error_message: 'Token expired.' }
  assert.deepEqual(summaryForState(broken, { loaded: true }), {
    connected: false,
    summary: 'Needs reconnect · alex@example.com',
  })
  assert.deepEqual(noticeForState(broken), { text: 'Token expired.' })

  const disabledApi = {
    status: 'connected',
    connected: true,
    default_account: 'alex@example.com',
    accounts: [
      {
        id: 'sub_1',
        email: 'alex@example.com',
        default: true,
        connected: true,
        needs_reconnect: false,
        services: [
          { id: 'gmail', label: 'Gmail', status: 'disabled' },
          { id: 'calendar', label: 'Calendar', status: 'disabled' },
          { id: 'drive', label: 'Drive', status: 'disabled' },
          { id: 'contacts', label: 'Contacts', status: 'ok' },
        ],
      },
    ],
  }
  assert.deepEqual(summaryForState(disabledApi, { loaded: true }), {
    connected: true,
    summary: 'alex@example.com · 3 services not enabled',
  })
  assert.deepEqual(noticeForState(disabledApi), {
    text: 'Gmail, Calendar and Drive need enabling in Google Cloud.',
  })
})

test('summaryForState and noticeForState handle multiple accounts cleanly', () => {
  const twoOk = {
    status: 'connected',
    connected: true,
    default_account: 'alex@example.com',
    pending_count: 0,
    accounts: [
      { id: 's1', email: 'alex@example.com', default: true, connected: true, needs_reconnect: false, services: [] },
      { id: 's2', email: 'work@company.com', default: false, connected: true, needs_reconnect: false, services: [] },
    ],
  }
  assert.deepEqual(summaryForState(twoOk, { loaded: true }), {
    connected: true,
    summary: '2 accounts · Default: alex@example.com',
  })
  assert.equal(noticeForState(twoOk), null)

  const oneBroken = {
    status: 'connected',
    connected: true,
    default_account: 'alex@example.com',
    pending_count: 0,
    accounts: [
      { id: 's1', email: 'alex@example.com', default: true, connected: true, needs_reconnect: false, services: [] },
      { id: 's2', email: 'work@company.com', default: false, connected: false, needs_reconnect: true, services: [] },
    ],
  }
  assert.deepEqual(summaryForState(oneBroken, { loaded: true }), {
    connected: true,
    summary: '2 accounts · work@company.com needs reconnect',
  })
  assert.deepEqual(noticeForState(oneBroken), {
    text: 'Google (work@company.com) needs to be reconnected.',
  })

  const twoPending = { ...twoOk, pending_count: 1 }
  assert.deepEqual(summaryForState(twoPending, { loaded: true }), {
    connected: true,
    summary: '1 action waiting for approval · 2 accounts',
  })
  assert.deepEqual(noticeForState(twoPending), {
    text: '1 Google action is waiting for your approval.',
  })
})

test('actionPrimaryLabel and quotaLine format cleanly', () => {
  assert.equal(actionPrimaryLabel('gmail_send'), 'Approve and send')
  assert.equal(actionPrimaryLabel('calendar_rsvp'), 'Approve RSVP')
  assert.equal(actionPrimaryLabel('drive_share'), 'Approve and share')

  assert.equal(quotaLine({ total_requests: 0, total_throttled: 0, products: {} }), 'Today: 0 Google requests on this Loam')
  assert.equal(
    quotaLine({
      total_requests: 15,
      total_throttled: 1,
      products: { gmail: { requests: 12 }, calendar: { requests: 3 }, drive: { requests: 0 }, people: { requests: 0 } },
    }),
    'Today: 12 Gmail · 3 Calendar · 1 throttled',
  )
})

test('parseInlineBold, confirmationOptionsOf, hasAlwaysToolChoice, and needsGmailReadSetup behave safely', () => {
  assert.deepEqual(
    parseInlineBold('This agent wants to read **"TechCrunch Daily"** from an external user.'),
    [
      { text: 'This agent wants to read ', bold: false },
      { text: '"TechCrunch Daily"', bold: true },
      { text: ' from an external user.', bold: false },
    ],
  )
  assert.deepEqual(parseInlineBold('Plain text with **unclosed marker'), [
    { text: 'Plain text with **unclosed marker', bold: false },
  ])
  assert.deepEqual(parseInlineBold('<script>alert(1)</script>'), [
    { text: '<script>alert(1)</script>', bold: false },
  ])

  const withAlways = {
    kind: 'google_confirmation',
    account: 'a@example.com',
    details: {
      options: [
        { value: 'ALLOW_ONCE', label: 'Allow once' },
        { value: 'ALLOW_RESOURCE_ALWAYS', label: 'Always allow for this email' },
        { value: 'ALLOW_TOOL_ALWAYS', label: 'Always allow this tool' },
        { value: 'DENY_ONCE', label: "Don't allow" },
      ],
    },
  }
  const opts = confirmationOptionsOf(withAlways)
  assert.equal(opts.length, 4)
  assert.equal(opts[2].is_persistent, true)
  assert.equal(opts[3].is_deny, true)
  assert.equal(hasAlwaysToolChoice(withAlways), true)

  const onceOnly = {
    kind: 'google_confirmation',
    account: 'a@example.com',
    details: {
      options: [
        { value: 'ALLOW_ONCE', label: 'Allow once' },
        { value: 'DENY_ONCE', label: "Don't allow" },
      ],
    },
  }
  assert.equal(confirmationOptionsOf(onceOnly).length, 2)
  assert.equal(hasAlwaysToolChoice(onceOnly), false)

  const acct = {
    email: 'a@example.com',
    connected: true,
    needs_reconnect: false,
    gmail_read_ready: false,
    calendar_read_ready: false,
    read_setup_ready: false,
    services: [
      { id: 'gmail', label: 'Gmail', status: 'ok' },
      { id: 'calendar', label: 'Calendar', status: 'ok' },
    ],
  }
  assert.deepEqual(remainingReadProducts(acct), ['gmail', 'calendar'])
  assert.equal(needsAccountReadSetup(acct), true)
  assert.deepEqual(remainingReadProducts({ ...acct, gmail_read_ready: true }), ['calendar'])
  assert.equal(needsAccountReadSetup({ ...acct, gmail_read_ready: true }), true)
  assert.equal(needsAccountReadSetup({ ...acct, gmail_read_ready: true, calendar_read_ready: true, read_setup_ready: true }), false)
  assert.equal(needsAccountReadSetup({ ...acct, needs_reconnect: true }), false)
  assert.deepEqual(
    remainingReadProducts({ ...acct, services: [{ id: 'gmail', status: 'disabled' }, { id: 'calendar', status: 'ok' }] }),
    ['calendar'],
  )
  assert.equal(needsGmailReadSetup(acct), true)
  assert.equal(needsGmailReadSetup({ ...acct, gmail_read_ready: true }), false)
  assert.equal(needsGmailReadSetup({ ...acct, needs_reconnect: true }), false)
  assert.equal(
    needsGmailReadSetup({ ...acct, services: [{ id: 'gmail', status: 'disabled' }] }),
    false,
  )
  // Setup stays visible even when per-item prompts are open so doing setup clears them!
  assert.equal(
    needsGmailReadSetup(acct, [
      {
        kind: 'google_confirmation',
        account: 'a@example.com',
        details: { product: 'gmail', upstream_tool: 'search_threads' },
      },
    ]),
    true,
  )
})

test('plain-words confirmation sentences, readable choice labels, and tool+account grouping', () => {
  assert.equal(formatActorName('clay'), 'Clay')
  assert.equal(formatActorName('People'), 'People')
  assert.equal(formatActorName('agent'), 'An agent')
  assert.equal(formatActorName(''), 'An agent')

  // Upgrades pre-1.2.1 live People card wording cleanly and names account
  assert.equal(
    confirmationLeadSentence({
      requested_by: 'People',
      account: 'alex@example.com',
      summary: 'Check last email with jane_doe@example.com',
      details: { product: 'gmail', upstream_tool: 'get_thread' },
    }),
    'People wants to read your last email with jane_doe@example.com in alex@example.com.',
  )
  assert.equal(
    confirmationLeadSentence({
      requested_by: 'clay',
      account: 'work@company.com',
      summary: 'Read your calendar events',
      details: { product: 'calendar', upstream_tool: 'list_events', action_phrase: 'read your calendar events' },
    }),
    'Clay wants to read your calendar events in work@company.com.',
  )
  // Strips raw snake_case tool ids while leaving emails intact
  const stripped = confirmationLeadSentence({
    requested_by: 'iris',
    account: 'a@example.com',
    summary: 'Run list_events for bob_smith@example.com',
    details: { product: 'calendar', upstream_tool: 'list_events' },
  })
  assert.equal(stripped.includes('list_events'), false)
  assert.equal(stripped.includes('bob_smith@example.com'), true)

  // Readable choice labels keep Google's readable enumNames & translate raw enums / tool ids
  assert.equal(readableChoiceLabel({ value: 'ALLOW_OWNER_ALWAYS', label: 'Always allow for these owners' }), 'Always allow for these owners')
  assert.equal(readableChoiceLabel({ value: 'ALLOW_RESOURCE_ALWAYS', label: 'ALLOW_RESOURCE_ALWAYS' }, { details: { product: 'gmail' } }), 'Always allow for this email')
  assert.equal(readableChoiceLabel({ value: 'ALLOW_TOOL_ALWAYS', label: 'Always allow get_thread' }), 'Always allow reading email threads')
  assert.equal(readableChoiceLabel({ value: 'DENY_ONCE', label: '' }), "Don't allow")

  // Groups same (account, product, upstream_tool) confirmations into one card; separates setup & never merges sends
  const grouped = groupPendingActions([
    { id: 's1', kind: 'google_confirmation', account: 'a@example.com', requested_by: 'Read setup', details: { product: 'gmail', upstream_tool: 'search_threads', setup_step: 'gmail:search_threads' } },
    { id: 'c1', kind: 'google_confirmation', account: 'a@example.com', requested_by: 'People', details: { product: 'gmail', upstream_tool: 'get_thread' } },
    { id: 'c2', kind: 'google_confirmation', account: 'a@example.com', requested_by: 'Clay', details: { product: 'gmail', upstream_tool: 'get_thread' } },
    { id: 'c3', kind: 'google_confirmation', account: 'a@example.com', requested_by: 'People', details: { product: 'calendar', upstream_tool: 'list_events' } },
    { id: 'a1', kind: 'gmail_send', account: 'a@example.com', requested_by: 'Clay', details: {} },
    { id: 'a2', kind: 'gmail_send', account: 'a@example.com', requested_by: 'Iris', details: {} },
  ])
  assert.equal(grouped.setupActions.length, 1)
  assert.equal(grouped.queueEntries.length, 4)
  assert.equal(grouped.totalCount, 5)
  assert.equal(grouped.queueEntries[0].count, 2)
  assert.equal(grouped.queueEntries[0].action.id, 'c1')
  assert.equal(grouped.queueEntries[1].count, 1)
  assert.equal(grouped.queueEntries[2].type, 'action')
  assert.equal(grouped.queueEntries[3].type, 'action')
  assert.equal(approvalsSummarySubtitle(grouped.queueEntries), 'People, Clay, Iris · Gmail and Calendar')

  // summaryForState & noticeForState ignore active inline setup cards when pending_actions is present
  const onlySetup = {
    status: 'connected',
    connected: true,
    email: 'a@example.com',
    pending_count: 1,
    pending_actions: [
      { id: 's1', kind: 'google_confirmation', account: 'a@example.com', details: { setup_step: 'gmail:search_threads' } },
    ],
  }
  assert.equal(summaryForState(onlySetup, { loaded: true }).summary, 'Connected as a@example.com')
  assert.equal(noticeForState(onlySetup), null)
})

test('needsFullAccessSetup and groupFollowUpsByProduct handle existing 1.2.1 accounts and clean labels', () => {
  const existing121 = {
    email: 'alex@example.com',
    connected: true,
    needs_reconnect: false,
    read_setup_ready: true,
    full_access_ready: false,
    services: [
      { id: 'gmail', label: 'Gmail', status: 'ok' },
      { id: 'calendar', label: 'Calendar', status: 'ok' },
      { id: 'drive', label: 'Drive', status: 'ok' },
      { id: 'contacts', label: 'Contacts', status: 'ok' },
    ],
  }
  assert.equal(needsFullAccessSetup(existing121), true)
  assert.equal(needsFullAccessSetup({ ...existing121, full_access_ready: true }), false)
  assert.equal(needsFullAccessSetup({ ...existing121, needs_reconnect: true }), false)
  assert.equal(needsFullAccessSetup({ ...existing121, connected: false }), false)
  assert.equal(
    needsFullAccessSetup({
      ...existing121,
      services: [
        { id: 'gmail', status: 'disabled' },
        { id: 'calendar', status: 'error' },
      ],
    }),
    false,
  )
  assert.equal(
    needsFullAccessSetup({
      ...existing121,
      services: [
        { id: 'gmail', status: 'disabled' },
        { id: 'contacts', status: 'ok' },
      ],
    }),
    true,
  )

  const grouped = groupFollowUpsByProduct([
    { product: 'drive', label: 'Read Drive files' },
    { product: 'gmail', label: 'Read email messages' },
    { product: 'gmail', label: 'Read email messages' },
    { product: 'calendar', label: 'Run update_event' },
    { product: 'people', label: 'Search your contacts' },
  ])
  assert.deepEqual(grouped, [
    { product: 'gmail', productLabel: 'Gmail', labels: ['Read email messages'] },
    { product: 'calendar', productLabel: 'Calendar', labels: ['Run updating calendar events'] },
    { product: 'drive', productLabel: 'Drive', labels: ['Read Drive files'] },
    { product: 'people', productLabel: 'Contacts', labels: ['Search your contacts'] },
  ])
})

test('activate refreshes Google Settings status live on card.updated SSE events', async () => {
  const listeners = new Map()
  let fetchCount = 0
  const origFetch = globalThis.fetch
  globalThis.fetch = async (url) => {
    if (String(url).startsWith('/x/google/status')) {
      fetchCount += 1
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({
          ok: true,
          status: 'connected',
          accounts: [{ id: 'a1', email: 'a@example.com', connected: true, default: true, services: [] }],
          pending_actions: fetchCount === 1 ? [{ id: 'ga_1', kind: 'gmail_send', summary: 'Send email' }] : [],
          pending_count: fetchCount === 1 ? 1 : 0,
        }),
      }
    }
    throw new Error(`Unexpected fetch ${url}`)
  }
  const loam = {
    ui: {
      h: () => null,
      host: { schedule: () => {} },
      styles: { add: () => {} },
    },
    places: {
      settings: {
        section: {
          add: () => ({ remove: () => {} }),
        },
      },
    },
    events: {
      on: (name, fn) => {
        listeners.set(name, fn)
        return { remove: () => listeners.delete(name) }
      },
    },
  }
  const dispose = activate(loam)
  try {
    await new Promise(r => setTimeout(r, 30))
    assert.equal(fetchCount, 1)
    assert.equal(typeof listeners.get('card.updated'), 'function')

    // Unrelated plugin card update should NOT force-refresh Google
    listeners.get('card.updated')({ type: 'card.updated', card: { id: 'pc-other', plugin: 'stripe', status: 'answered' } })
    await new Promise(r => setTimeout(r, 180))
    assert.equal(fetchCount, 1)

    // Google card resolution immediately triggers a fresh /status fetch
    listeners.get('card.updated')({ type: 'card.updated', card: { id: 'pc-g1', plugin: 'google', status: 'answered' } })
    await new Promise(r => setTimeout(r, 200))
    assert.equal(fetchCount, 2)
  } finally {
    dispose()
    globalThis.fetch = origFetch
  }
})


test('directRedirectUri formats self-hosted OAuth callback URL cleanly', () => {
  assert.equal(directRedirectUri('https://loam.example.org'), 'https://loam.example.org/x/google/oauth/callback')
  assert.equal(directRedirectUri('https://loam.example.org/'), 'https://loam.example.org/x/google/oauth/callback')
})
