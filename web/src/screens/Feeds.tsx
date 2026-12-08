import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Chip,
  Group,
  Modal,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import {
  IconExternalLink,
  IconInfoCircle,
  IconPlus,
  IconRefresh,
  IconTrash,
} from '@tabler/icons-react'
import { useState } from 'react'

import { useAction, useFeedCatalog, useFeedEdit, useFeeds, usePolicy, useRules } from '../api/hooks'
import type {
  Category,
  Content,
  Feed,
  FeedDef,
  Item,
  Rule,
  Source,
  Use,
} from '../api/generated/model'
import { AddRow, DurationPicker, Empty, Row, Section } from '../components/List'
import { valueControl } from '../components/listColumns'
import { Explain, LengthInput } from '../components/ui'
import { goBack, usePageHeader } from '../lib/back'
import { useTier } from '../lib/columns'
import {
  addresses,
  catalogOf,
  entries,
  networksSummary,
  USE_EFFECTS,
  USE_LABELS,
  feedUse,
  health,
  withUse,
} from '../lib/feeds'
import { ago, count, fromNow, lengthInWords } from '../lib/format'
import { href } from '../lib/router'
import { useNow } from '../lib/useNow'
import classes from './Feeds.module.css'
import { NetworksDialog, Overlap } from './FeedDetails'

const USE_COLORS: Record<Use, string> = {
  off: 'gray',
  block: 'brass',
  allow: 'green',
  data: 'blue',
}

/** What a list does, as the first word of its row's line, in its colour. */
function UseWord({ use: u, content }: { use: Use; content: Content }) {
  const word = {
    off: 'Off',
    block: 'Blocks',
    allow: 'Allows',
    data: content === 'agents' ? 'For rules' : 'Data',
  }[u]
  const color = {
    off: 'var(--ink-faint)',
    block: 'var(--accent)',
    allow: 'var(--status-good)',
    data: 'var(--mantine-color-blue-4)',
  }[u]
  return <span style={{ color, fontWeight: 600 }}>{word}</span>
}

/** The uses a list can have: a list of user agents is for rules only. */
function usesFor(content: Content): Use[] {
  return content === 'agents' ? ['off', 'data'] : ['off', 'block', 'allow', 'data']
}

function labelOf(u: Use, content: Content): string {
  return u === 'data' && content === 'agents' ? 'For rules' : USE_LABELS[u]
}

const NEW_FEED: FeedDef = {
  id: 0,
  name: '',
  url: '',
  enabled: true,
  block: false,
  allow: false,
  refreshSecs: 6 * 3_600,
  username: null,
  password: null,
  content: 'addresses',
  select: null,
  catalog: null,
  networks: [],
}

const CATEGORIES: { value: Category; title: string; description: string }[] = [
  {
    value: 'threats',
    title: 'Attacks and abuse',
    description:
      'Addresses seen attacking, scanning or abusing: to block, or to ban sooner and for longer.',
  },
  {
    value: 'bots',
    title: 'Crawlers, bots and monitors',
    description:
      'Published addresses of search engines, AI crawlers and uptime monitors, and the user agents of AI bots: to allow the ones you want, block or watch the others.',
  },
  {
    value: 'networks',
    title: 'Networks',
    description:
      'Proxies, anonymizers and hosting networks: shared by many, for allowing or for shorter bans.',
  },
]

function FeedEditor({ feed, onClose }: { feed: FeedDef; onClose: () => void }) {
  const [f, setF] = useState(feed)
  const save = useAction('feed.save', 'Saved; fetching it now')
  const set = (patch: Partial<FeedDef>) => {
    setF((x) => ({ ...x, ...patch }))
  }
  const u = feedUse({ ...f, enabled: true })
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate(f, { onSuccess: onClose })
      }}
    >
      <Stack gap="sm">
        <TextInput
          label="Name"
          description="Rules and the policy refer to it"
          value={f.name}
          onChange={(e) => {
            set({ name: e.currentTarget.value })
          }}
          required
        />
        <TextInput
          label="URL"
          value={f.url}
          onChange={(e) => {
            set({ url: e.currentTarget.value })
          }}
          required
          classNames={{ input: 'mono' }}
        />
        <Select
          label="It lists"
          data={[
            { value: 'addresses', label: 'Addresses and prefixes' },
            { value: 'networks', label: 'Networks (AS numbers)' },
            { value: 'agents', label: 'User agents' },
          ]}
          value={f.content}
          onChange={(v) => {
            if (v === null) return
            const content = v
            set(content === 'agents' ? { content, block: false, allow: false } : { content })
          }}
          allowDeselect={false}
          description={
            {
              addresses:
                'One per line (comments, CSV and JSON lines are understood), or a JSON document',
              networks:
                'AS numbers, one per line (AS13335, 13335, or a CSV’s first column): their prefixes come from the ASN database',
              agents:
                'A robots.txt’s User-agent lines, or one per line: for rules (“user agent in list”) only',
            }[f.content]
          }
        />
        {f.content === 'addresses' && (
          <TextInput
            label="In the JSON document"
            description="A JSON pointer, e.g. /services/Googlebot: only the addresses under it. Empty: all of them."
            value={f.select ?? ''}
            onChange={(e) => {
              set({ select: e.currentTarget.value === '' ? null : e.currentTarget.value })
            }}
            classNames={{ input: 'mono' }}
          />
        )}
        {feed.id === 0 && (
          <Stack gap={4}>
            <Text fz={14} fw={500}>
              What it does
            </Text>
            <SegmentedControl
              fullWidth
              value={u}
              onChange={(v) => {
                set({ block: v === 'block', allow: v === 'allow' })
              }}
              data={usesFor(f.content)
                .filter((x) => x !== 'off')
                .map((x) => ({
                  value: x,
                  label: x === 'data' && f.content === 'agents' ? 'For rules' : USE_LABELS[x],
                }))}
            />
            <Text fz={12} c="var(--ink-dim)">
              {USE_EFFECTS[u]}
            </Text>
          </Stack>
        )}
        {feed.id === 0 && (
          <LengthInput
            label="Fetch every"
            value={f.refreshSecs}
            onChange={(refreshSecs) => {
              set({ refreshSecs })
            }}
          />
        )}
        <SimpleGrid cols={{ base: 1, sm: 2 }} style={{ alignItems: 'end' }}>
          <TextInput
            label="User"
            description="For lists behind an account"
            value={f.username ?? ''}
            onChange={(e) => {
              set({ username: e.currentTarget.value === '' ? null : e.currentTarget.value })
            }}
          />
          <TextInput
            label="Password"
            type="password"
            placeholder={feed.password === null ? '' : 'unchanged'}
            value={f.password ?? ''}
            onChange={(e) => {
              set({ password: e.currentTarget.value })
            }}
          />
        </SimpleGrid>
        <Group justify="flex-end" gap="xs" wrap="nowrap">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={save.isPending}>
            {feed.id === 0 ? 'Add' : 'Save'}
          </Button>
        </Group>
      </Stack>
    </form>
  )
}

/** What a feed holds and how its fetches go: the list in use and from when, the last check, the next one, and
 * the last attempt's error. */
function FeedState({ feed: f, now }: { feed: Feed; now: number }) {
  const every = `every ${lengthInWords(f.def.refreshSecs)}`
  const space = addresses(f)
  return (
    <Stack gap={0} fz={12} mt={2}>
      <Text fz={12} c="var(--ink-dim)">
        {f.changed === null ? (
          f.def.enabled ? (
            f.error === null ? (
              'Not fetched yet'
            ) : (
              'No list yet'
            )
          ) : (
            'Off: not fetched'
          )
        ) : (
          <>
            {entries(f)}
            {f.def.content === 'networks' && ` → ${count(f.extent.prefixes)} prefixes`}
            {space !== '' && ` (${space})`} · list from {ago(f.changed, now)}
            {f.succeeded !== null && f.succeeded !== f.changed && (
              <>, unchanged when checked {ago(f.succeeded, now)}</>
            )}
          </>
        )}
      </Text>
      <Text fz={12} c="var(--ink-faint)">
        {f.next === null ? (
          `Off (${every} when on)`
        ) : f.failures > 0 ? (
          <>
            Fetched {every} · failed {f.failures === 1 ? 'once' : `${String(f.failures)} times`} in
            a row, trying again {fromNow(f.next, now)}
          </>
        ) : (
          <>
            Fetched {every} · next {fromNow(f.next, now)}
          </>
        )}
      </Text>
      {f.error !== null && (
        <Text fz={12} c="var(--status-bad)" style={{ overflowWrap: 'anywhere' }}>
          Last attempt {ago(f.fetched, now)} failed: {f.error}
          {f.changed !== null && ' · the list from before stays in use'}
        </Text>
      )}
    </Stack>
  )
}

/** The rules that use a feed (besides its own effect). */
function useUsedBy(): (name: string) => Rule[] {
  const rules = useRules()
  return (name) =>
    (rules.data ?? []).filter(
      (r) => r.conditions.listed.includes(name) || r.conditions.agents.includes(name),
    )
}

function feedHref(f: Feed): string {
  return href('settings', { tab: 'feeds', feed: String(f.def.id) })
}

/** A list in a row: its state, its name, and a line of what it does, its size and age (or its failure). Opens its
 * page. */
function FeedRow({
  feed: f,
  now,
  source,
  bySource = false,
}: {
  feed: Feed
  now: number
  source?: string | undefined
  /** In a section of lists that do the same: where it is from (`source`, if its name doesn't say) instead. */
  bySource?: boolean
}) {
  const state = health(f)
  const facts =
    state === 'off' ? (
      'not fetched'
    ) : state === 'failing' ? (
      <span style={{ color: 'var(--status-bad)' }}>fetch failed {ago(f.fetched ?? 0, now)}</span>
    ) : f.changed === null ? (
      'not fetched yet'
    ) : (
      `${entries(f)} · ${ago(f.changed, now)}`
    )
  return (
    <Row
      lead={<span className={classes.dot} data-state={state} />}
      title={f.def.name}
      sub={
        <>
          {bySource ? (
            source !== undefined && `${source} · `
          ) : (
            <>
              <UseWord use={feedUse(f.def)} content={f.def.content} />
              {' · '}
            </>
          )}
          {facts}
          {/* On a phone on a line of its own; wider, in the line, so that every row is one line high. */}
          {f.coveredBy !== null && (
            <span style={{ color: 'var(--status-warn)' }}>
              {bySource ? ' · ' : <br />}
              {f.coveredAll ? 'All' : 'Almost all'} of it is in “{f.coveredBy}” too
            </span>
          )}
        </>
      }
      href={feedHref(f)}
    />
  )
}

/** A source's lists as they are now: the feed of each item, if any. */
function current(source: Source, feeds: Feed[], catalog: Source[]): Map<string, Feed> {
  const found = new Map<string, Feed>()
  for (const f of feeds) {
    const m = catalogOf(f.def, catalog)
    if (m?.source.id === source.id) found.set(m.item.key, f)
  }
  return found
}

/** Whether a source has lists that can still be added: a source of one list at a time has none once it is used. */
function canAdd(source: Source, used: Map<string, Feed>): boolean {
  return source.pick === 'one' ? used.size === 0 : source.items.some((i) => !used.has(i.key))
}

/** Adds lists of a source: each one not used yet, on its suggested use. The ones in use are changed on their pages. */
function SourceDialog({
  source,
  feeds,
  catalog,
  onClose,
}: {
  source: Source
  feeds: Feed[]
  catalog: Source[]
  onClose: () => void
}) {
  const now = current(source, feeds, catalog)
  const one = source.pick === 'one'
  const [uses, setUses] = useState<Map<string, Use>>(
    () =>
      new Map(
        source.items.map((i): [string, Use] => [i.key, now.has(i.key) ? 'off' : i.suggested]),
      ),
  )
  // A source of one list at a time: the period, the suggested one first.
  const [period, setPeriod] = useState(
    () => (source.items.find((i) => i.suggested !== 'off') ?? source.items[0])?.key ?? '',
  )
  const [periodUse, setPeriodUse] = useState<Use>(
    () => source.items.find((i) => i.suggested !== 'off')?.suggested ?? 'block',
  )
  const [refresh, setRefresh] = useState(source.refreshSecs)
  const apply = useAction('feeds.apply', 'Added; fetching them now')
  const make = (item: Item, u: Use): FeedDef =>
    withUse(
      {
        ...NEW_FEED,
        name: item.name,
        url: item.url,
        select: item.select,
        content: item.content,
        refreshSecs: refresh,
        catalog: { source: source.id, item: item.key },
      },
      u,
    )
  const added: FeedDef[] = one
    ? (() => {
        const item = source.items.find((i) => i.key === period)
        return now.size === 0 && item !== undefined ? [make(item, periodUse)] : []
      })()
    : source.items
        .filter((i) => !now.has(i.key) && (uses.get(i.key) ?? 'off') !== 'off')
        .map((i) => make(i, uses.get(i.key) ?? 'off'))
  const inUse = (f: Feed) => (
    <Anchor
      href={feedHref(f)}
      onClick={onClose}
      fz={13}
      c="var(--ink-dim)"
      style={{ whiteSpace: 'nowrap' }}
    >
      In use · <UseWord use={feedUse(f.def)} content={f.def.content} /> ›
    </Anchor>
  )
  return (
    <Stack gap="md">
      <Text fz={13} c="var(--ink-dim)">
        {source.description}{' '}
        <Anchor href={source.homepage} target="_blank" rel="noreferrer" fz={13}>
          About the list <IconExternalLink size={12} style={{ verticalAlign: -1 }} />
        </Anchor>
      </Text>
      {source.note !== null && (
        <Alert variant="light" color="gray" icon={<IconInfoCircle size={16} />} p="xs">
          <Text fz={12.5}>{source.note}</Text>
        </Alert>
      )}
      {one ? (
        <Section
          title="List"
          footer="One period at a time: a list in use changes its period on its page."
        >
          {now.size > 0 ? (
            [...now.values()].map((f) => (
              <Row key={f.def.id} title={f.def.name} sub="The period in use" value={inUse(f)} />
            ))
          ) : (
            <>
              <Row
                title="Period"
                value={
                  <Select
                    aria-label="Period"
                    data={source.items.map((i) => ({
                      value: i.key,
                      label: `${i.label}${i.suggested === 'off' ? '' : ' (suggested)'}`,
                    }))}
                    value={period}
                    onChange={(v) => {
                      if (v !== null) setPeriod(v)
                    }}
                    allowDeselect={false}
                    w={170}
                  />
                }
              />
              <Row
                title="What it does"
                value={
                  <Select
                    aria-label="What it does"
                    data={(['block', 'allow', 'data'] as Use[]).map((u) => ({
                      value: u,
                      label: USE_LABELS[u],
                    }))}
                    value={periodUse}
                    onChange={(v) => {
                      if (v !== null) setPeriodUse(v)
                    }}
                    allowDeselect={false}
                    w={110}
                  />
                }
              />
            </>
          )}
        </Section>
      ) : (
        <Section
          title="Lists to add"
          footer={
            now.size === 0 ? undefined : (
              <>
                Already added:{' '}
                {[...now.values()].map((f, i) => (
                  <span key={f.def.id}>
                    {i > 0 && ', '}
                    <Anchor href={feedHref(f)} onClick={onClose} fz="inherit">
                      {f.def.name}
                    </Anchor>
                  </span>
                ))}
                . What a list does is changed on its page.
              </>
            )
          }
        >
          {source.items
            .filter((item) => !now.has(item.key))
            .map((item) => {
              const u = uses.get(item.key) ?? 'off'
              return (
                <Row
                  key={item.key}
                  title={item.name}
                  sub={`${item.description}${item.suggested === 'off' ? '' : ' · suggested'}`}
                  value={
                    <Select
                      aria-label={`What ${item.name} does`}
                      data={usesFor(item.content).map((x) => ({
                        value: x,
                        label: labelOf(x, item.content),
                      }))}
                      value={u}
                      onChange={(v) => {
                        if (v !== null) setUses((m) => new Map(m).set(item.key, v))
                      }}
                      allowDeselect={false}
                      w={110}
                    />
                  }
                />
              )
            })}
        </Section>
      )}
      <Text fz={12} c="var(--ink-dim)">
        {source.items.every((i) => i.content === 'agents') ? (
          <>
            <b>For rules</b>: a rule (HTTP, “User agent in list”) can ask whether a request’s user
            agent names one in it. Nothing happens by itself.
          </>
        ) : (
          <>
            <b>Block</b>: {USE_EFFECTS.block} <b>Allow</b>: {USE_EFFECTS.allow} <b>Data</b>:{' '}
            {USE_EFFECTS.data}
          </>
        )}
      </Text>
      {added.length > 0 && (
        <Section
          title="Fetch"
          footer={`${source.updates === null ? '' : `Updated upstream: ${source.updates.toLowerCase()}. `}An unchanged list costs one small request.`}
        >
          <Row
            title="Fetch every"
            sub={`Suggested: every ${lengthInWords(source.refreshSecs)}`}
            value={
              <DurationPicker aria-label="Fetch every" value={refresh} onChange={setRefresh} />
            }
          />
        </Section>
      )}
      <Group justify="flex-end" gap="xs" wrap="nowrap" className={classes.footer}>
        <Button variant="default" onClick={onClose}>
          Cancel
        </Button>
        <Button
          disabled={added.length === 0}
          loading={apply.isPending}
          onClick={() => {
            apply.mutate({ delete: [], save: added }, { onSuccess: onClose })
          }}
        >
          {added.length === 1 ? 'Add 1 list' : `Add ${String(added.length)} lists`}
        </Button>
      </Group>
    </Stack>
  )
}

/** A source of the catalog: what it is, how many of its lists are used, and the button to add them. */
function SourceCard({
  source,
  inUse,
  phone,
  onOpen,
}: {
  source: Source
  inUse: Map<string, Feed>
  phone: boolean
  onOpen: () => void
}) {
  const lists =
    source.pick === 'one'
      ? `${String(source.items.length)} periods`
      : source.items.length === 1
        ? '1 list'
        : `${String(source.items.length)} lists`
  const more = canAdd(source, inUse)
  return (
    <div className={['panel', classes.source].join(' ')}>
      <Group justify="space-between" wrap="nowrap" align="flex-start" gap="xs">
        <Text fw={650} fz={14}>
          {source.name}
        </Text>
        {inUse.size > 0 && (
          <Badge color="brass" variant="light" style={{ flexShrink: 0 }}>
            {inUse.size} in use
          </Badge>
        )}
      </Group>
      <Text fz={12.5} c="var(--ink-dim)" lineClamp={phone ? 2 : 3} mt={4}>
        {source.description}
      </Text>
      <Group justify="space-between" mt="auto" pt={8} wrap="nowrap">
        <Text fz={11.5} c="var(--ink-faint)" truncate>
          {lists}
          {source.updates !== null && ` · updated ${source.updates.toLowerCase()}`}
        </Text>
        <Button
          size="xs"
          variant={inUse.size > 0 ? 'default' : 'light'}
          onClick={onOpen}
          disabled={!more}
          style={{ flexShrink: 0 }}
        >
          {more ? (inUse.size > 0 ? 'Add more' : 'Add') : 'All in use'}
        </Button>
      </Group>
    </div>
  )
}

type Filter = 'all' | 'block' | 'allow' | 'data' | 'failing' | 'redundant'

const FILTER_LABELS: Record<Filter, string> = {
  all: 'All',
  block: 'Blocking',
  allow: 'Allowing',
  data: 'Data',
  failing: 'Failing',
  redundant: 'Redundant',
}

/** Where a list is from, unless its name says it already. */
function sourceOf(f: Feed, catalog: Source[]): string | undefined {
  const name = catalogOf(f.def, catalog)?.source.name
  if (name === undefined) return 'Added by URL'
  return f.def.name.toLowerCase().startsWith(name.toLowerCase()) ? undefined : name
}

/** Wider than a phone, the lists in use are in a section for each thing they do, as the allow and deny lists
 * are. */
const USE_SECTIONS: { use: Use; title: string }[] = [
  { use: 'block', title: 'Blocking' },
  { use: 'allow', title: 'Allowing' },
  { use: 'data', title: 'Data' },
  { use: 'off', title: 'Off' },
]

const OWN_EMPTY =
  'Any URL of addresses, networks or user agents, with HTTP basic authentication if it needs it: CrowdSec’s blocklists, for one, through a “blocklist integration” of a CrowdSec console account (its URL, user and password).'

/** The feeds, or one feed's page (`feed`, its id). */
export function FeedsTab({ feed }: { feed: number | null }) {
  return feed === null ? <FeedList /> : <FeedPage id={feed} />
}

function FeedList() {
  const feeds = useFeeds()
  const catalogQuery = useFeedCatalog()
  const now = useNow(30_000)
  const phone = useTier() === 'phone'
  const [adding, setAdding] = useState(false)
  const [opened, setOpened] = useState<Source | null>(null)
  const [chosenView, setView] = useState<'used' | 'catalog' | null>(null)
  const [filter, setFilter] = useState<Filter>('all')
  const list = feeds.data ?? []
  const catalog = catalogQuery.data ?? []
  // Until one is picked: the lists in use, or the catalog while there are none.
  const view = chosenView ?? (feeds.data !== undefined && list.length === 0 ? 'catalog' : 'used')

  const counts: Record<Filter, number> = {
    all: list.length,
    block: 0,
    allow: 0,
    data: 0,
    failing: 0,
    redundant: 0,
  }
  let blocked = 0
  for (const f of list) {
    const u = feedUse(f.def)
    if (u !== 'off') counts[u] += 1
    if (u === 'block') blocked += f.extent.prefixes
    if (health(f) === 'failing') counts.failing += 1
    if (f.coveredBy !== null) counts.redundant += 1
  }
  const matches = (f: Feed) =>
    filter === 'all' ||
    (filter === 'failing'
      ? health(f) === 'failing'
      : filter === 'redundant'
        ? f.coveredBy !== null
        : feedUse(f.def) === filter)

  // The feeds in use, by source; the ones added by hand last.
  const bySource = new Map<string, Feed[]>()
  const own: Feed[] = []
  for (const f of list) {
    const m = catalogOf(f.def, catalog)
    if (m === null) own.push(f)
    else bySource.set(m.source.id, [...(bySource.get(m.source.id) ?? []), f])
  }
  const used = catalog.filter((s) => bySource.has(s.id))

  return (
    <Stack gap="md">
      <Explain label="How feeds work">
        Lists fetched from the internet and kept up to date: each one blocks, allows, or is data for
        rules. <b>Block</b>: {USE_EFFECTS.block} <b>Allow</b>: {USE_EFFECTS.allow} <b>Data</b>:{' '}
        {USE_EFFECTS.data} Lists are fetched on their schedule; an unchanged list costs one small
        request, and lists of one URL are fetched together. A failed fetch keeps the list from
        before and is tried again after 5 minutes, then 10, 20, and so on up to the list’s schedule.
      </Explain>

      <Group justify="space-between" gap="sm">
        <SegmentedControl
          fullWidth={phone}
          style={{ alignSelf: phone ? 'stretch' : 'flex-start' }}
          value={view}
          onChange={(v) => {
            setView(v)
          }}
          data={[
            { value: 'used', label: `In use (${String(list.length)})` },
            { value: 'catalog', label: `Catalog (${String(catalog.length)})` },
          ]}
        />
        {!phone && (
          <Button
            variant="default"
            leftSection={<IconPlus size={16} />}
            onClick={() => {
              setAdding(true)
            }}
          >
            Add a list by URL
          </Button>
        )}
      </Group>

      {view === 'used' && (
        <>
          {phone && list.length > 0 && (
            <Stack gap={6}>
              <Chip.Group
                multiple={false}
                value={filter}
                onChange={(v) => {
                  setFilter(v)
                }}
              >
                <Group gap={6}>
                  {(['all', 'block', 'allow', 'data', 'failing', 'redundant'] as const)
                    .filter((k) => (k !== 'failing' && k !== 'redundant') || counts[k] > 0)
                    .map((k) => (
                      <Chip
                        key={k}
                        value={k}
                        size="xs"
                        color={k === 'failing' ? 'red' : k === 'redundant' ? 'yellow' : 'brass'}
                      >
                        {FILTER_LABELS[k]} {counts[k]}
                      </Chip>
                    ))}
                </Group>
              </Chip.Group>
              <Text fz={12} c="var(--ink-faint)">
                Blocking lists hold {count(blocked)} prefixes, here and on the edges.
              </Text>
            </Stack>
          )}

          {!phone &&
            USE_SECTIONS.map(({ use, title }) => {
              const of = list.filter((f) => feedUse(f.def) === use)
              if (of.length === 0) return null
              return (
                <Section
                  key={use}
                  title={title}
                  description={USE_EFFECTS[use]}
                  footer={
                    use === 'block'
                      ? `They hold ${count(blocked)} prefixes, here and on the edges.`
                      : undefined
                  }
                >
                  {of.map((f) => (
                    <FeedRow
                      key={f.def.id}
                      feed={f}
                      now={now}
                      source={sourceOf(f, catalog)}
                      bySource
                    />
                  ))}
                </Section>
              )
            })}

          {phone &&
            (() => {
              // Each source's lists, then the ones added by hand: on a phone a section each, with the button that
              // adds more as its last row; wider, groups of one table, the button in each group's head.
              const groups = used.flatMap((source) => {
                const shown = (bySource.get(source.id) ?? []).filter(matches)
                if (shown.length === 0) return []
                return [
                  {
                    key: source.id,
                    title: (
                      <Group gap={4} wrap="nowrap" component="span">
                        {source.name}
                        <ActionIcon
                          component="a"
                          href={source.homepage}
                          target="_blank"
                          rel="noreferrer"
                          size="sm"
                          color="gray"
                          aria-label={`About ${source.name}`}
                        >
                          <IconExternalLink size={13} />
                        </ActionIcon>
                      </Group>
                    ),
                    shown,
                    add:
                      filter === 'all' && canAdd(source, current(source, list, catalog))
                        ? {
                            label: 'Add more from this source',
                            onClick: () => {
                              setOpened(source)
                            },
                          }
                        : null,
                    empty: null as string | null,
                  },
                ]
              })
              if (filter === 'all' || own.some(matches))
                groups.push({
                  key: 'own',
                  title: <>Your own lists</>,
                  shown: own.filter(matches),
                  add:
                    filter === 'all'
                      ? {
                          label: 'Add a list by URL',
                          onClick: () => {
                            setAdding(true)
                          },
                        }
                      : null,
                  empty: own.length === 0 ? OWN_EMPTY : null,
                })
              return groups.map((g) => (
                <Section key={g.key} title={g.title}>
                  {g.empty !== null && <Empty>{g.empty}</Empty>}
                  {g.shown.map((f) => (
                    <FeedRow key={f.def.id} feed={f} now={now} />
                  ))}
                  {g.add !== null && <AddRow label={g.add.label} onClick={g.add.onClick} />}
                </Section>
              ))
            })()}

          {list.length === 0 && feeds.data !== undefined && (
            <Text fz={13} c="var(--ink-dim)">
              No lists yet: pick some from the{' '}
              <Anchor
                component="button"
                fz={13}
                onClick={() => {
                  setView('catalog')
                }}
              >
                catalog
              </Anchor>
              .
            </Text>
          )}
        </>
      )}

      {view === 'catalog' &&
        CATEGORIES.map((c) => {
          const sources = catalog.filter((s) => s.category === c.value)
          if (sources.length === 0) return null
          return (
            <Stack key={c.value} gap={6}>
              <div>
                <Text fw={620} fz={13.5}>
                  {c.title}
                </Text>
                <Text fz={12.5} c="var(--ink-dim)" maw={760}>
                  {c.description}
                </Text>
              </div>
              <SimpleGrid cols={{ base: 1, sm: 2, lg: 3 }} spacing="sm">
                {sources.map((s) => (
                  <SourceCard
                    key={s.id}
                    source={s}
                    inUse={current(s, list, catalog)}
                    phone={phone}
                    onOpen={() => {
                      setOpened(s)
                    }}
                  />
                ))}
              </SimpleGrid>
            </Stack>
          )
        })}

      <Modal
        opened={adding}
        onClose={() => {
          setAdding(false)
        }}
        title="Add a list"
        fullScreen={phone}
      >
        {adding && (
          <FeedEditor
            feed={NEW_FEED}
            onClose={() => {
              setAdding(false)
            }}
          />
        )}
      </Modal>
      <Modal
        opened={opened !== null}
        onClose={() => {
          setOpened(null)
        }}
        title={opened?.name}
        size="lg"
        fullScreen={phone}
      >
        {opened !== null && (
          <SourceDialog
            key={opened.id}
            source={opened}
            feeds={list}
            catalog={catalog}
            onClose={() => {
              setOpened(null)
            }}
          />
        )}
      </Modal>
    </Stack>
  )
}

/** Everything about one list, and the one place to change it: what it does, how often it is fetched, its networks
 * (a list of networks), its address (one added by hand), what uses it, and removing it. */
function FeedPage({ id }: { id: number }) {
  const feeds = useFeeds()
  const catalog = useFeedCatalog()
  const policy = usePolicy()
  const usedBy = useUsedBy()
  const now = useNow(30_000)
  const phone = useTier() === 'phone'
  const edit = useFeedEdit()
  const refresh = useAction('feed.refresh')
  const remove = useAction('feed.delete', 'Removed')
  const [dialog, setDialog] = useState<'networks' | 'edit' | null>(null)
  const f = feeds.data?.find((x) => x.def.id === id)
  const back = href('settings', { tab: 'feeds' })
  usePageHeader(phone ? (f?.def.name ?? 'List') : null, back)
  if (feeds.error) return <Alert color="red">{feeds.error.message}</Alert>
  if (feeds.data === undefined) return null
  if (f === undefined)
    return (
      <Text fz={13} c="var(--ink-dim)">
        There is no such list any more.{' '}
        <Anchor href={back} fz={13}>
          The lists
        </Anchor>
      </Text>
    )
  const def = f.def
  const u = feedUse(def)
  const state = health(f)
  const m = catalogOf(def, catalog.data ?? [])
  const rules = usedBy(def.name)
  const cap = policy.data?.listLengths.find((l) => l.list === def.name)
  const stateWord = {
    off: 'Off',
    failing: 'Fetching fails',
    waiting: 'Not fetched yet',
    ok: 'Up to date',
  }[state]
  const whatItDoes = (
    <Section
      title="What it does"
      footer={
        <Explain label="What these mean">
          <Stack gap={4}>
            {usesFor(def.content)
              .filter((x) => x !== 'off')
              .map((x) => (
                <div key={x}>
                  <b>{labelOf(x, def.content)}</b>: {USE_EFFECTS[x]}
                  {x === 'data' && def.content !== 'agents' && (
                    <>
                      {' '}
                      {cap === undefined
                        ? 'To keep bans of its addresses short, add it to '
                        : `Bans of its addresses last at most ${lengthInWords(cap.secs)}: `}
                      <Anchor href={href('settings', { tab: 'durations' })} fz="inherit">
                        Ban durations › Shared addresses
                      </Anchor>
                      .
                    </>
                  )}
                </div>
              ))}
          </Stack>
        </Explain>
      }
    >
      {/* Wider than a phone, the choice is as wide as its words, and what the chosen one does is beside it. */}
      <div
        style={
          phone
            ? { padding: 6 }
            : { padding: '6px 14px 6px 6px', display: 'flex', alignItems: 'center', gap: 16 }
        }
      >
        <SegmentedControl
          fullWidth={phone}
          value={u}
          color={USE_COLORS[u]}
          onChange={(v) => {
            const next = withUse(def, v)
            edit(next, def, `${def.name}: ${labelOf(v, def.content).toLowerCase()}`)
          }}
          data={usesFor(def.content).map((x) => ({ value: x, label: labelOf(x, def.content) }))}
          style={phone ? undefined : { flex: 'none' }}
        />
        {!phone && (
          <Text fz={13} c="var(--ink-dim)">
            {USE_EFFECTS[u]}
          </Text>
        )}
      </div>
    </Section>
  )
  return (
    <Stack gap="md">
      {!phone && (
        // Wider than a phone, where it is from is beside its name, as a link to the source's page.
        <Group gap={10} align="baseline" wrap="wrap">
          <Title order={2} fz={22}>
            {def.name}
          </Title>
          {m !== null && (
            <Text fz={13} c="var(--ink-dim)">
              from{' '}
              <Anchor href={m.source.homepage} target="_blank" rel="noreferrer" fz={13}>
                {m.source.name} <IconExternalLink size={12} style={{ verticalAlign: -1 }} />
              </Anchor>
            </Text>
          )}
        </Group>
      )}
      {/* Wider than a phone, what it does comes first: changing it changes the state under it, and the choice
       * itself doesn't move. */}
      {!phone && whatItDoes}
      <div className="panel" style={{ padding: 12 }}>
        <Group gap={8} wrap="nowrap" align="center">
          <span className={classes.dot} data-state={state} />
          <Text fw={600} fz={14.5} style={{ flex: 1 }}>
            {stateWord}
          </Text>
          {/* Off, it stays, disabled: the card keeps its height when the list is turned off. */}
          <Button
            size="xs"
            variant="default"
            leftSection={<IconRefresh size={14} />}
            loading={refresh.isPending}
            disabled={!def.enabled}
            onClick={() => {
              refresh.mutate({ id: def.id })
            }}
          >
            Fetch now
          </Button>
        </Group>
        <FeedState feed={f} now={now} />
        {f.coveredBy !== null && (
          <Text fz={12.5} c="var(--status-warn)" mt={4}>
            {f.coveredAll ? 'All' : 'Almost all'} of it is in “{f.coveredBy}” too, which is used the
            same way: with that list on, this one adds little.
          </Text>
        )}
      </div>

      {phone && whatItDoes}

      <Section title="Settings">
        <Row
          title="Fetch every"
          value={
            <DurationPicker
              aria-label="Fetch every"
              value={def.refreshSecs}
              durations={[900, 3_600, 6 * 3_600, 12 * 3_600, 86_400, 7 * 86_400]}
              onChange={(refreshSecs) => {
                edit(
                  { ...def, refreshSecs },
                  def,
                  `${def.name}: fetched every ${lengthInWords(refreshSecs)}`,
                )
              }}
            />
          }
        />
        {m !== null && m.source.pick === 'one' && (
          <Row
            title="Period"
            value={
              <Select
                aria-label="Period"
                data={m.source.items.map((i) => ({ value: i.key, label: i.label }))}
                value={m.item.key}
                onChange={(v) => {
                  const item = m.source.items.find((i) => i.key === v)
                  if (item === undefined) return
                  edit(
                    {
                      ...def,
                      url: item.url,
                      select: item.select,
                      catalog: { source: m.source.id, item: item.key },
                    },
                    def,
                    `${def.name}: ${item.label}`,
                  )
                }}
                allowDeselect={false}
                className={valueControl}
              />
            }
          />
        )}
        {def.content === 'networks' && (
          <Row
            title="Networks"
            sub={
              def.networks.length === 0
                ? 'Every network does what the list does'
                : `${networksSummary(def.networks)}; the others do what the list does`
            }
            onClick={() => {
              setDialog('networks')
            }}
          />
        )}
        {m === null ? (
          <Row
            title="Address and login"
            sub={
              <span className="mono" style={{ fontSize: 12 }}>
                {def.url}
              </span>
            }
            onClick={() => {
              setDialog('edit')
            }}
          />
        ) : (
          phone && (
            <Row
              title="From"
              sub={m.source.name}
              value={
                <Anchor href={m.source.homepage} target="_blank" rel="noreferrer" fz={13}>
                  About <IconExternalLink size={12} style={{ verticalAlign: -1 }} />
                </Anchor>
              }
            />
          )
        )}
      </Section>

      <Overlap
        feed={f}
        feeds={feeds.data}
        href={(other) => href('settings', { tab: 'feeds', feed: String(other) })}
      />

      {(rules.length > 0 || u === 'data') && (
        <Section title="Used by">
          {rules.length === 0 && (
            <Empty>
              No rule asks for it yet (Rules: “
              {def.content === 'agents' ? 'User agent in list' : 'Listed in'}”)
              {def.content === 'agents' ? '.' : '; address pages show it.'}
            </Empty>
          )}
          {rules.map((r) => (
            <Row
              key={r.id}
              title={`Rule “${r.name}”`}
              sub={r.enabled ? undefined : 'Off'}
              href={href('rules')}
            />
          ))}
        </Section>
      )}

      <Group>
        <Button
          variant="subtle"
          color="red"
          leftSection={<IconTrash size={16} />}
          loading={remove.isPending}
          onClick={() => {
            const warn =
              rules.length > 0
                ? `\nIt is used by ${rules.map((r) => `rule “${r.name}”`).join(', ')}: they will find nothing in it.`
                : ''
            if (window.confirm(`Remove the list “${def.name}”?${warn}`))
              remove.mutate(
                { id: def.id },
                {
                  onSuccess: () => {
                    goBack(back)
                  },
                },
              )
          }}
        >
          Remove this list
        </Button>
      </Group>

      <Modal
        opened={dialog === 'networks'}
        onClose={() => {
          setDialog(null)
        }}
        title={`Networks of “${def.name}”`}
        size="lg"
        fullScreen={phone}
      >
        {dialog === 'networks' && (
          <NetworksDialog
            feed={f}
            onClose={() => {
              setDialog(null)
            }}
          />
        )}
      </Modal>
      <Modal
        opened={dialog === 'edit'}
        onClose={() => {
          setDialog(null)
        }}
        title="Address and login"
        fullScreen={phone}
      >
        {dialog === 'edit' && (
          <FeedEditor
            key={def.id}
            feed={def}
            onClose={() => {
              setDialog(null)
            }}
          />
        )}
      </Modal>
    </Stack>
  )
}
