import { Alert, Group, SimpleGrid, Stack, Table, Text, Tooltip } from '@mantine/core'

import { useEdges, useFeeds, useGeoStatus, useLive, useMeta, useOverview } from '../api/hooks'
import type { EdgeStatus, Feed, Live } from '../api/generated/model'
import { Bars } from '../components/Bars'
import { EdgeLines } from '../components/Edges'
import { GeoSummary } from '../components/Geo'
import { Country, Panel, Stat } from '../components/ui'
import { edgeDropped } from '../lib/edges'
import { ago, compact, count, day, KIND_LABELS, remaining } from '../lib/format'
import { href, ipHref } from '../lib/router'
import { useNow } from '../lib/useNow'
import classes from './Overview.module.css'

function LiveFeed() {
  const events = useLive(40)
  const now = useNow(10_000)
  const label = (e: Live) => {
    switch (e.type) {
      case 'event':
        return (
          <>
            <span className={classes.kind}>{KIND_LABELS[e.kind]}</span>
            <a className="plain mono" href={ipHref(e.ip)}>
              {e.ip}
            </a>{' '}
            <Country code={e.country} /> <span className={classes.what}>{e.what}</span>
          </>
        )
      case 'ban':
        return (
          <>
            <span className={classes.banned}>Banned</span>
            <span className="mono">{e.ban.net}</span> — {e.ban.reason}
          </>
        )
      case 'lift':
        return <span className={classes.kind}>Ban #{e.id} lifted</span>
    }
  }
  return (
    <Panel title="Live">
      {events.length === 0 ? (
        <Text c="var(--ink-faint)" fz={13}>
          Waiting for something to happen…
        </Text>
      ) : (
        <ol className={classes.feed}>
          {events.map((e, i) => (
            <li key={String(events.length - i)}>
              {label(e)}
              {e.type === 'event' && <span className={classes.when}>{ago(e.at, now)}</span>}
            </li>
          ))}
        </ol>
      )}
    </Panel>
  )
}

/** A list that needs a look, laid out like a source: its name, then why (its error, or that it has no list yet). */
function FeedProblem({ feed: f, now }: { feed: Feed; now: number }) {
  const failing = f.error !== null
  return (
    <div className={classes.source}>
      <span className={classes.state} data-ok={false} data-warn={!failing} />
      <div style={{ minWidth: 0 }}>
        <Text fz={13} fw={600} truncate>
          {f.def.name}
        </Text>
        <Text
          fz={12}
          c={failing ? 'var(--status-bad)' : 'var(--ink-faint)'}
          truncate
          title={f.error ?? undefined}
        >
          {failing
            ? `${f.changed === null ? 'No list: ' : `List from ${ago(f.changed, now)} in use: `}${f.error ?? ''}`
            : 'Not fetched yet'}
        </Text>
      </div>
    </div>
  )
}

/** The feeds in a few lines, however many there are: how many block, allow or are data, how old the oldest copy
 * is, and by name only the lists that fail or have nothing yet (the Feeds tab has the rest). */
function FeedsSummary({ feeds, now }: { feeds: Feed[]; now: number }) {
  const on = feeds.filter((f) => f.def.enabled)
  if (feeds.length === 0) {
    return (
      <Text fz={13} c="var(--ink-dim)">
        None yet
      </Text>
    )
  }
  const blocking = on.filter((f) => f.def.block)
  const allowing = on.filter((f) => f.def.allow)
  const data = on.length - blocking.length - allowing.length
  const problems = on.filter((f) => f.error !== null || f.changed === null)
  const oldest = on.reduce<number | null>(
    (min, f) =>
      f.succeeded === null ? min : min === null ? f.succeeded : Math.min(min, f.succeeded),
    null,
  )
  const shown = problems.slice(0, 4)
  const lists = (n: number) => (n === 1 ? '1 list' : `${count(n)} lists`)
  const row = (label: string, value: string) => (
    <Group justify="space-between" wrap="nowrap">
      <span>{label}</span>
      <span className="num">{value}</span>
    </Group>
  )
  return (
    <Stack gap={6} fz={13}>
      {row('Blocking', lists(blocking.length))}
      {row('Allowing', lists(allowing.length))}
      {row('Data for rules', lists(data))}
      {feeds.length > on.length && row('Off', lists(feeds.length - on.length))}
      {oldest !== null && row('Oldest check', ago(oldest, now))}
      {problems.length === 0 ? (
        <Group gap={8} wrap="nowrap">
          <span className={classes.state} data-ok={true} style={{ marginTop: 0 }} />
          <Text fz={12.5} c="var(--ink-dim)">
            All {on.length} lists fetched
          </Text>
        </Group>
      ) : (
        <Stack gap={8} mt={4}>
          {shown.map((f) => (
            <FeedProblem key={f.def.id} feed={f} now={now} />
          ))}
          {problems.length > shown.length && (
            <Text fz={12} c="var(--ink-faint)">
              and {problems.length - shown.length} more
            </Text>
          )}
        </Stack>
      )}
    </Stack>
  )
}

/** ", since <date>" for totals counted since then (they go on across restarts and reboots). */
function since(unix: number | null): string {
  return unix === null ? '' : `, since ${day(unix)}`
}

/** What the edges' firewalls dropped: each edge's, labelled; a total only as the sum of those parts. */
function DroppedStat({ edges }: { edges: EdgeStatus[] }) {
  if (edges.length === 0) {
    return <Stat label="Dropped" value="–" hint="no edge applies the blocks" />
  }
  const parts = edges.map((e) => ({ name: e.name, dropped: edgeDropped(e) }))
  const total = parts.reduce((sum, p) => sum + (p.dropped ?? 0), 0)
  const explained = edges.map((e) => {
    const dropped = edgeDropped(e)
    return dropped === null || e.report === null
      ? `The edge ${e.name} hasn’t reported yet`
      : `Dropped by the edge ${e.name}’s firewall: ${count(dropped)}${since(e.report.droppedSince)}`
  })
  return (
    <Tooltip
      label={
        <Stack gap={2}>
          {explained.map((line) => (
            <span key={line}>{line}</span>
          ))}
        </Stack>
      }
      multiline
      w={300}
      openDelay={300}
    >
      <div className={classes.wide}>
        <Stat
          label="Dropped"
          value={count(total)}
          hint={
            <span className={classes.parts}>
              {parts.map((p, i) => (
                <span key={p.name}>
                  {i > 0 && '+ '}at {p.name} {p.dropped === null ? '?' : compact(p.dropped)}
                </span>
              ))}
            </span>
          }
        />
      </div>
    </Tooltip>
  )
}

/** Why nothing blocks, while no edge applies the hub's blocks. */
function NotBlocking({ edges }: { edges: EdgeStatus[] }) {
  if (edges.some((e) => e.connected)) return null
  return (
    <Alert color="yellow" title="Nothing blocks">
      {edges.length === 0
        ? 'No edge is configured: bans are decided and recorded, but no firewall drops them. '
        : 'No edge is connected: bans are decided and recorded, and the edges keep the blocks they had. '}
      <a href={href('settings', { tab: 'edges' })}>Edges</a>
    </Alert>
  )
}

export function OverviewScreen() {
  const overview = useOverview()
  // The rest of the screen is asked for once the overview is in, so that it doesn't wait behind them.
  const loaded = overview.data !== undefined
  const geo = useGeoStatus(loaded)
  const feeds = useFeeds(loaded)
  const meta = useMeta()
  const edgeApi = meta.data?.edgeApi === true
  const edgesQuery = useEdges(edgeApi && loaded)
  const edges = edgesQuery.data ?? []
  // Without the edge API there are none; with it, not before they are known (no alert that flashes by).
  const edgesKnown = meta.data !== undefined && (!edgeApi || edgesQuery.data !== undefined)
  const now = useNow(30_000)
  if (overview.error) return <Alert color="red">{overview.error.message}</Alert>
  const o = overview.data
  if (!o) return null
  const blocking = o.blocking
  const connected = edges.filter((e) => e.connected).length
  return (
    <Stack gap="md">
      <SimpleGrid cols={{ base: 2, sm: 3, lg: 5 }} spacing="sm">
        <Stat
          label="Bans in force"
          value={count(o.bansActive)}
          hint={`${count(o.bansToday)} today`}
        />
        <Stat label="Events today" value={count(o.eventsToday)} hint="matched by a rule" />
        <Stat label="Addresses" value={count(o.ips)} hint="seen doing something" />
        <Stat label="Trusted" value={count(o.trusted)} hint="logged in recently" />
        <DroppedStat edges={edgeApi ? edges : []} />
      </SimpleGrid>

      {edgesKnown && <NotBlocking edges={edges} />}

      <div className={classes.columns}>
        <Stack gap="md">
          <Panel title="Last 30 days">
            <Stack gap="lg">
              <Bars
                title="Bans"
                color="var(--mark-ban)"
                bars={o.days.map((d) => ({ day: d.day, value: d.bans }))}
              />
              <Bars
                title="Events"
                color="var(--mark-event)"
                bars={o.days.map((d) => ({ day: d.day, value: d.events }))}
              />
            </Stack>
          </Panel>

          <Panel
            title="Recent bans"
            right={
              <a className="panel-link" href={href('bans')}>
                All bans
              </a>
            }
          >
            <Table.ScrollContainer minWidth={420}>
              {/* A row is one line: a reason wrapped onto a second one reads worse than scrolling sideways. */}
              <Table verticalSpacing={6} fz={13} style={{ whiteSpace: 'nowrap' }}>
                <Table.Tbody>
                  {o.recent.map((b) => (
                    <Table.Tr key={b.id}>
                      <Table.Td>
                        <a className="plain mono" href={ipHref(b.ip ?? b.net)}>
                          {b.net}
                        </a>
                      </Table.Td>
                      <Table.Td>
                        <Country code={b.country} />
                      </Table.Td>
                      <Table.Td>{b.reason}</Table.Td>
                      <Table.Td c="var(--ink-dim)">{ago(b.created, now)}</Table.Td>
                      <Table.Td c="var(--ink-dim)">
                        {b.lifted === null ? remaining(b.until, now) : 'lifted'}
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          </Panel>
          <LiveFeed />
        </Stack>

        <Stack gap="md">
          <Panel
            title="Blocking"
            right={
              <a className="panel-link" href={href('settings', { tab: 'edges' })}>
                Edges
              </a>
            }
          >
            <Stack gap={4} fz={13}>
              <Group justify="space-between">
                <span>Edges connected</span>
                <span className="num">
                  {connected} of {edgeApi ? edges.length : 0}
                </span>
              </Group>
              <Group justify="space-between">
                <span>Blocked addresses and prefixes</span>
                <span className="num">{count(blocking.blocks)}</span>
              </Group>
              <Group justify="space-between">
                <span>Country and list prefixes</span>
                <span className="num">{count(blocking.listed)}</span>
              </Group>
            </Stack>
          </Panel>

          {/* Every panel that leads somewhere does it the same way: a link at the right of its title. */}
          <Panel
            title="Geolocation"
            right={
              <a className="panel-link" href={href('settings', { tab: 'geoip' })}>
                Details
              </a>
            }
          >
            <Stack gap={6}>{geo.data && <GeoSummary geo={geo.data} now={now} />}</Stack>
          </Panel>

          <Panel
            title="Feeds"
            right={
              <a className="panel-link" href={href('settings', { tab: 'feeds' })}>
                Details
              </a>
            }
          >
            {feeds.data !== undefined && <FeedsSummary feeds={feeds.data} now={now} />}
          </Panel>

          <Panel title="Sources">
            <Stack gap={8}>
              {o.sources.map((s) => (
                <div key={s.name} className={classes.source}>
                  <span className={classes.state} data-ok={s.connected} />
                  <div style={{ minWidth: 0 }}>
                    <Text fz={13} fw={600}>
                      {s.name} <span className={classes.parser}>{s.parser}</span>
                    </Text>
                    <Text fz={12} c="var(--ink-dim)" truncate>
                      {s.error ?? s.input}
                    </Text>
                    <Text fz={12} c="var(--ink-faint)">
                      {count(s.lines)} lines, {count(s.parsed)} matched · {ago(s.lastLine, now)}
                    </Text>
                  </div>
                </div>
              ))}
            </Stack>
          </Panel>

          {edgeApi && edges.length > 0 && (
            <Panel
              title="Edges"
              right={
                <a className="panel-link" href={href('settings', { tab: 'edges' })}>
                  Details
                </a>
              }
            >
              <EdgeLines edges={edges} now={now} />
            </Panel>
          )}

          <Panel title="Banned, by country">
            <Stack gap={4} fz={13}>
              {o.countries.map((c) => (
                <Group key={c.key} justify="space-between">
                  <Country code={c.key === '?' ? null : c.key} name />
                  <span className="num">{count(c.count)}</span>
                </Group>
              ))}
            </Stack>
          </Panel>

          <Panel title="Events, by rule">
            <Stack gap={4} fz={13}>
              {o.rules.map((r) => (
                <Group key={r.key} justify="space-between" wrap="nowrap">
                  <span>{r.key}</span>
                  <span className="num">{count(r.count)}</span>
                </Group>
              ))}
            </Stack>
          </Panel>
        </Stack>
      </div>
    </Stack>
  )
}
