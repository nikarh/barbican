import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Box,
  Button,
  Group,
  NumberInput,
  Select,
  SimpleGrid,
  Stack,
  Tabs,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core'
import {
  IconChevronLeft,
  IconChevronRight,
  IconCloudDownload,
  IconDatabase,
  IconHourglass,
  IconInfoCircle,
  IconMapPin,
  IconPlus,
  IconRouter,
  IconShieldCheck,
  IconWorld,
  IconX,
} from '@tabler/icons-react'
import { useEffect, useState, type ReactNode } from 'react'

import {
  useAction,
  useCoverage,
  useEdges,
  useEntries,
  useFeeds,
  useGeoStatus,
  useMeta,
  usePolicy,
} from '../api/hooks'
import type { BlockCoverage, Extent, Policy } from '../api/generated/model'
import { EdgeCard } from '../components/Edges'
import { AddPicker, EditableList } from '../components/EditableList'
import { COUNTRY_SELECT } from '../components/countrySelect'
import { GeoDatabases } from '../components/Geo'
import { CountryLabel, Explain, LengthInput, LengthSelect, Panel } from '../components/ui'
import { useTier } from '../lib/columns'
import { feedUse, health } from '../lib/feeds'
import { geoSummary } from '../lib/geo'
import {
  compact,
  CONTINENTS,
  count,
  COUNTRIES,
  countryName,
  lengthInWords,
  remaining,
  share,
} from '../lib/format'
import { href, navigate } from '../lib/router'
import { useNow } from '../lib/useNow'
import { FeedsTab } from './Feeds'
import classes from './Settings.module.css'

const COUNTRY_OPTIONS = COUNTRIES.map((c) => ({ value: c.code, label: c.name }))

/** A new ban duration of a country or network starts at this: shared addresses are better banned briefly. */
const NEW_DURATION = 3_600

/** The policy's settings a page edits: a page saves its own, and keeps the others as they are. */
type PolicyKey = keyof Policy

function pick(p: Policy, keys: PolicyKey[]): Partial<Policy> {
  return Object.fromEntries(keys.map((k) => [k, p[k]])) as Partial<Policy>
}

/** A page of the policy's settings, with its Revert and Save. */
function PolicyPage({
  keys,
  children,
}: {
  keys: PolicyKey[]
  children: (p: Policy, set: (patch: Partial<Policy>) => void, saved: Policy) => ReactNode
}) {
  const policy = usePolicy()
  if (policy.error) return <Alert color="red">{policy.error.message}</Alert>
  if (!policy.data) return null
  return (
    <PolicyForm policy={policy.data} keys={keys}>
      {children}
    </PolicyForm>
  )
}

function PolicyForm({
  policy,
  keys,
  children,
}: {
  policy: Policy
  keys: PolicyKey[]
  children: (p: Policy, set: (patch: Partial<Policy>) => void, saved: Policy) => ReactNode
}) {
  const [p, setP] = useState(policy)
  const mine = (x: Policy) => JSON.stringify(keys.map((k) => x[k]))
  // A newer saved policy (refetched, or saved elsewhere) replaces what the page shows, unless it was edited: then
  // only the settings of other pages are taken from it.
  const [base, setBase] = useState(policy)
  if (policy !== base) {
    setBase(policy)
    setP(mine(p) === mine(base) ? policy : { ...policy, ...pick(p, keys) })
  }
  const save = useAction('policy.update', 'Saved')
  const set = (patch: Partial<Policy>) => {
    setP((x) => ({ ...x, ...patch }))
  }
  const changed = mine(p) !== mine(policy)
  return (
    <Stack gap="md">
      {children(p, set, policy)}
      <Group justify="flex-end">
        <Button
          variant="default"
          disabled={!changed}
          onClick={() => {
            setP(policy)
          }}
        >
          Revert
        </Button>
        <Button
          disabled={!changed}
          loading={save.isPending}
          onClick={() => {
            save.mutate({ ...policy, ...pick(p, keys) })
          }}
        >
          Save
        </Button>
      </Group>
    </Stack>
  )
}

const ORDINALS = ['1st', '2nd', '3rd', '4th', '5th', '6th']

/** "1st ban: 3 months; 2nd: 6 months; 3rd and later: 1 year": an address's bans by the default. */
function escalation(p: Policy): string {
  if (p.repeatMultiplier <= 1 || p.maxBanSecs <= p.banSecs)
    return `Every ban of an address by the default: ${lengthInWords(p.banSecs)}.`
  const steps = [p.banSecs]
  let capped = false
  while (steps.length < ORDINALS.length) {
    const next = Math.min((steps.at(-1) ?? p.banSecs) * p.repeatMultiplier, p.maxBanSecs)
    steps.push(next)
    if (next >= p.maxBanSecs) {
      capped = true
      break
    }
  }
  const parts = steps.map((secs, i) => {
    const nth = ORDINALS[i] ?? ''
    const last = i === steps.length - 1
    return `${i === 0 ? `${nth} ban` : nth}${last && capped ? ' and later' : ''}: ${lengthInWords(secs)}`
  })
  return `An address’s bans by the default: ${parts.join('; ')}.`
}

/** A duration of its own (a country's, a network's, a feed's), as the durations page lists them. */
function OwnDuration({
  what,
  kind,
  secs,
  tab,
  warning,
  onRemove,
}: {
  what: ReactNode
  kind: string
  secs: number
  tab: string
  warning?: string
  onRemove?: () => void
}) {
  return (
    <div className={classes.own}>
      <div style={{ minWidth: 0, flex: 1 }}>
        <div>{what}</div>
        <Text fz={12} c={warning === undefined ? 'var(--ink-faint)' : 'var(--status-warn)'}>
          {warning ?? kind}
        </Text>
      </div>
      <Text fz={13} c="var(--ink-dim)" style={{ flexShrink: 0 }}>
        {lengthInWords(secs)}
      </Text>
      {onRemove === undefined ? (
        <ActionIcon component="a" href={href('settings', { tab })} aria-label={`Change in ${kind}`}>
          <IconChevronRight size={16} />
        </ActionIcon>
      ) : (
        <ActionIcon onClick={onRemove} aria-label="Remove">
          <IconX size={16} />
        </ActionIcon>
      )}
    </div>
  )
}

function DurationsPage() {
  const feeds = useFeeds()
  const feedNames = new Set((feeds.data ?? []).map((f) => f.def.name))
  return (
    <PolicyPage keys={['banSecs', 'repeatMultiplier', 'maxBanSecs', 'trustSecs', 'listLengths']}>
      {(p, set) => {
        const own = p.countryLengths.length + p.asnLengths.length + p.listLengths.length
        return (
          <>
            <Explain label="How ban durations work">
              A rule bans for a duration of its own, or for the default. A country, a network or a
              feed with a ban duration of its own replaces it: the shortest of those that apply
              counts. Each earlier ban of the address multiplies the duration, up to the longest (a
              rule’s own longer duration is kept).
            </Explain>
            <Panel title="Ban durations">
              <Stack gap="sm">
                <Group align="flex-end" wrap="wrap">
                  <LengthInput
                    label="Default"
                    description="Rules without a duration of their own"
                    value={p.banSecs}
                    onChange={(banSecs) => {
                      set({ banSecs })
                    }}
                  />
                  <NumberInput
                    label="Repeat offenders"
                    description="Each earlier ban multiplies by"
                    min={1}
                    max={10}
                    value={p.repeatMultiplier}
                    onChange={(v) => {
                      set({ repeatMultiplier: Math.max(1, Number(v) || 1) })
                    }}
                    w={{ base: '100%', sm: 180 }}
                  />
                  <LengthInput
                    label="At most"
                    description="Escalation stops here"
                    value={p.maxBanSecs}
                    onChange={(maxBanSecs) => {
                      set({ maxBanSecs })
                    }}
                  />
                </Group>
                <Text fz={12.5} c="var(--ink-dim)">
                  {escalation(p)}
                </Text>
              </Stack>
            </Panel>

            <Panel title="Durations of their own">
              {own === 0 ? (
                <Text fz={13} c="var(--ink-dim)">
                  No country, network or feed has a ban duration of its own. Give one in{' '}
                  <Anchor href={href('settings', { tab: 'places' })} fz="inherit">
                    Countries and networks
                  </Anchor>{' '}
                  or{' '}
                  <Anchor href={href('settings', { tab: 'feeds' })} fz="inherit">
                    Feeds
                  </Anchor>
                  .
                </Text>
              ) : (
                <div className={classes.owns}>
                  {p.countryLengths.map((l) => (
                    <OwnDuration
                      key={`c${l.country}`}
                      what={<CountryLabel code={l.country} />}
                      kind="Countries and networks"
                      secs={l.secs}
                      tab="places"
                    />
                  ))}
                  {p.asnLengths.map((l) => (
                    <OwnDuration
                      key={`a${String(l.asn)}`}
                      what={<span className="mono">AS{l.asn}</span>}
                      kind="Countries and networks"
                      secs={l.secs}
                      tab="places"
                    />
                  ))}
                  {p.listLengths.map((l) => {
                    const gone = feeds.data !== undefined && !feedNames.has(l.list)
                    return (
                      <OwnDuration
                        key={`l${l.list}`}
                        what={l.list}
                        kind="Feeds"
                        secs={l.secs}
                        tab="feeds"
                        {...(gone
                          ? {
                              warning: 'No feed has this name any more',
                              onRemove: () => {
                                set({ listLengths: p.listLengths.filter((x) => x !== l) })
                              },
                            }
                          : {})}
                      />
                    )
                  })}
                </div>
              )}
            </Panel>

            <Panel title="Trust">
              <LengthInput
                label="After a login"
                description="No rule acts on the address meanwhile"
                value={p.trustSecs}
                onChange={(trustSecs) => {
                  set({ trustSecs })
                }}
              />
            </Panel>
          </>
        )
      }}
    </PolicyPage>
  )
}

/** The add row of the networks' durations: an AS number, added with the button or Enter. */
function AsnAdder({ taken, onAdd }: { taken: number[]; onAdd: (asn: number) => void }) {
  const [asn, setAsn] = useState<string | number>('')
  const n = Number(asn)
  const valid = Number.isInteger(n) && n > 0 && !taken.includes(n)
  const add = () => {
    if (!valid) return
    onAdd(n)
    setAsn('')
  }
  return (
    <Group gap={8} wrap="nowrap">
      <NumberInput
        placeholder="AS number"
        prefix="AS"
        min={1}
        allowDecimal={false}
        allowNegative={false}
        hideControls
        value={asn}
        onChange={setAsn}
        onKeyDown={(e) => {
          if (e.key === 'Enter') add()
        }}
        aria-label="AS number to add"
        error={taken.includes(n) ? true : undefined}
        style={{ flex: 1 }}
        classNames={{ input: 'mono' }}
      />
      <Button
        variant="default"
        leftSection={<IconPlus size={16} />}
        disabled={!valid}
        onClick={add}
      >
        Add
      </Button>
    </Group>
  )
}

const CONTINENT_NAMES = new Map(CONTINENTS.map((c) => [c.code, c.name]))

/** A blocked country or continent. */
interface Place {
  kind: 'country' | 'continent'
  code: string
}

function placeName(place: Place): string {
  return place.kind === 'continent'
    ? (CONTINENT_NAMES.get(place.code) ?? place.code)
    : countryName(place.code)
}

function PlaceLabel({ place, sub }: { place: Place; sub?: ReactNode }) {
  if (place.kind === 'country') return <CountryLabel code={place.code} sub={sub} />
  return (
    <div className="place">
      <span className="place-flag" aria-hidden="true">
        <IconWorld size={19} stroke={1.6} />
      </span>
      <div className="place-text">
        <div className="place-name">
          <span className="place-title">{placeName(place)}</span>
          <span className="place-code mono">{place.code}</span>
        </div>
        {sub !== undefined && <div className="place-sub">{sub}</div>}
      </div>
    </div>
  )
}

const V6_HINT = 'IPv6 space counted in /48 networks, the usual allocation of one site'
const V4_ONLY_HINT = 'No edge that blocks IPv6 has connected, so only IPv4 is counted'

/** "1,234 prefixes · 343M IPv4 addresses (9.2%) · 12K IPv6 /48s" */
function ExtentLine({ extent, known }: { extent: Extent; known: Extent }) {
  return (
    <span className="num">
      {count(extent.prefixes)} {extent.prefixes === 1 ? 'prefix' : 'prefixes'} ·{' '}
      {compact(extent.v4Addresses)} IPv4 addresses ({share(extent.v4Addresses, known.v4Addresses)})
      {extent.v6Networks > 0 && (
        <>
          {' · '}
          <Tooltip label={V6_HINT} openDelay={300}>
            <span style={{ textDecoration: 'underline dotted', textUnderlineOffset: 3 }}>
              {compact(extent.v6Networks)} IPv6 /48s
            </span>
          </Tooltip>
        </>
      )}
    </span>
  )
}

/** What a blocked country or continent amounts to, under its name. */
function PlaceExtentLine({
  place,
  coverage,
}: {
  place: Place
  coverage: BlockCoverage | undefined
}) {
  if (coverage?.available === false) return null
  const list = place.kind === 'country' ? coverage?.countries : coverage?.continents
  const found = list?.find((x) => x.code === place.code)
  if (coverage === undefined || found === undefined) return <span>Counting…</span>
  const within =
    [...(found.continent === null ? [] : [found.continent]), ...found.regions].find((area) =>
      coverage.continents.some((c) => c.code === area),
    ) ?? null
  return (
    <>
      {within !== null && (
        <span style={{ color: 'var(--ink-faint)' }}>
          In {CONTINENT_NAMES.get(within) ?? within}, blocked already ·{' '}
        </span>
      )}
      <ExtentLine extent={found.extent} known={coverage.known} />
    </>
  )
}

/** All of the blocked countries and continents together. */
function CoverageTotal({
  coverage,
  stale,
  unsaved,
}: {
  coverage: BlockCoverage
  stale: boolean
  unsaved: boolean
}) {
  const t = coverage.total
  return (
    <div style={{ opacity: stale ? 0.55 : 1, transition: 'opacity 150ms' }}>
      <Group gap={8} wrap="wrap" align="baseline">
        <Text fz={13} fw={620} c="var(--ink)">
          Blocked in all
        </Text>
        {unsaved && (
          <Badge color="yellow" size="sm">
            Not saved yet
          </Badge>
        )}
      </Group>
      <Text fz={13} c="var(--ink-dim)" className="num" mt={2}>
        <b style={{ color: 'var(--ink)', fontWeight: 620 }}>{count(t.prefixes)}</b>{' '}
        {t.prefixes === 1 ? 'prefix' : 'prefixes'} in the firewall ·{' '}
        <b style={{ color: 'var(--ink)', fontWeight: 620 }}>{compact(t.v4Addresses)}</b> IPv4
        addresses ({share(t.v4Addresses, coverage.known.v4Addresses)} of all the country database
        locates)
        {t.v6Networks > 0 && (
          <>
            {' · '}
            <b style={{ color: 'var(--ink)', fontWeight: 620 }}>{compact(t.v6Networks)}</b>{' '}
            <Tooltip label={V6_HINT} openDelay={300}>
              <span style={{ textDecoration: 'underline dotted', textUnderlineOffset: 3 }}>
                IPv6 /48s
              </span>
            </Tooltip>
          </>
        )}
        {!coverage.ipv6 && (
          <>
            {' · '}
            <Tooltip label={V4_ONLY_HINT} openDelay={300}>
              <span style={{ textDecoration: 'underline dotted', textUnderlineOffset: 3 }}>
                IPv4 only
              </span>
            </Tooltip>
          </>
        )}
      </Text>
    </div>
  )
}

/** What a country is set to: blocked as a whole, or banned for a duration of its own. */
type Mode = 'blocked' | 'own'

function PlacesPage() {
  return (
    <PolicyPage keys={['blockedCountries', 'blockedContinents', 'countryLengths', 'asnLengths']}>
      {(p, set, saved) => <Places p={p} set={set} saved={saved} />}
    </PolicyPage>
  )
}

function Places({
  p,
  set,
  saved,
}: {
  p: Policy
  set: (patch: Partial<Policy>) => void
  /** The policy as saved, to say whether the counts are of what is in force. */
  saved: Policy
}) {
  const meta = useMeta()
  const coverage = useCoverage(p.blockedCountries, p.blockedContinents)
  // Countries in one list, by name, whichever they are set to: a country changed from one to the other stays put.
  const countries = [
    ...new Set([...p.blockedCountries, ...p.countryLengths.map((l) => l.country)]),
  ].toSorted((a, b) => countryName(a).localeCompare(countryName(b)))
  const places: Place[] = [
    ...p.blockedContinents.map((code) => ({ kind: 'continent' as const, code })),
    ...countries.map((code) => ({ kind: 'country' as const, code })),
  ]
  const unsaved =
    JSON.stringify([p.blockedCountries, p.blockedContinents]) !==
    JSON.stringify([saved.blockedCountries, saved.blockedContinents])
  const free = COUNTRY_OPTIONS.filter((c) => !countries.includes(c.value))
  const options = [
    {
      group: 'Block a continent',
      items: CONTINENTS.filter((c) => !p.blockedContinents.includes(c.code)).map((c) => ({
        value: `continent:${c.code}`,
        label: c.name,
      })),
    },
    {
      group: 'Block a country',
      items: free.map((c) => ({ value: `blocked:${c.value}`, label: c.label })),
    },
    {
      group: 'Give a country a ban duration',
      items: free.map((c) => ({ value: `own:${c.value}`, label: c.label })),
    },
  ]
  const setMode = (code: string, mode: Mode) => {
    const others = p.blockedCountries.filter((c) => c !== code)
    if (mode === 'blocked') {
      set({
        blockedCountries: [...others, code].toSorted(),
        countryLengths: p.countryLengths.filter((l) => l.country !== code),
      })
    } else if (p.countryLengths.some((l) => l.country === code)) {
      set({ blockedCountries: others })
    } else {
      set({
        blockedCountries: others,
        countryLengths: [...p.countryLengths, { country: code, secs: NEW_DURATION }],
      })
    }
  }
  const remove = (place: Place) => {
    if (place.kind === 'continent')
      set({ blockedContinents: p.blockedContinents.filter((c) => c !== place.code) })
    else
      set({
        blockedCountries: p.blockedCountries.filter((c) => c !== place.code),
        countryLengths: p.countryLengths.filter((l) => l.country !== place.code),
      })
  }
  const blocked = (place: Place) =>
    place.kind === 'continent' || p.blockedCountries.includes(place.code)
  return (
    <>
      <Explain label="How blocking and durations work">
        Nothing from a blocked country or continent reaches the services behind the edges; replies
        to connections made from behind them still pass. Addresses of a country or a network with a
        ban duration of its own are banned for that long instead of the rule’s duration (escalation
        still applies): shorter for your own country, where people you know share addresses, or for
        networks many people share (a VPN, Cloudflare WARP on AS13335).
      </Explain>
      <Panel title="Countries and continents">
        <Stack gap="sm">
          {meta.data?.hasCountries === false && (
            <Alert color="yellow" variant="light">
              There is no country database: no address has a country, and none of these applies.
            </Alert>
          )}
          {coverage.error && (
            <Alert color="red" variant="light">
              Couldn’t count what these block: {coverage.error.message}
            </Alert>
          )}
          <EditableList
            items={places}
            itemKey={(x) => `${x.kind}:${x.code}`}
            wide
            label={(x) => (
              <PlaceLabel
                place={x}
                {...(blocked(x)
                  ? {
                      sub: (
                        <>
                          {x.kind === 'continent' && (
                            <span style={{ color: 'var(--status-bad)' }}>Blocked · </span>
                          )}
                          <PlaceExtentLine place={x} coverage={coverage.data} />
                        </>
                      ),
                    }
                  : {})}
              />
            )}
            value={(x) =>
              x.kind === 'continent' ? null : (
                <Group gap={8} wrap="nowrap" className={classes.mode}>
                  <Select
                    aria-label={`What ${countryName(x.code)} is set to`}
                    data={[
                      { value: 'blocked', label: 'Blocked' },
                      { value: 'own', label: 'Banned for' },
                    ]}
                    value={blocked(x) ? 'blocked' : 'own'}
                    onChange={(v) => {
                      setMode(x.code, v === 'blocked' ? 'blocked' : 'own')
                    }}
                    allowDeselect={false}
                    w={130}
                    style={{ flexShrink: 0 }}
                  />
                  {!blocked(x) && (
                    <LengthInput
                      aria-label={`Ban duration for ${countryName(x.code)}`}
                      value={p.countryLengths.find((l) => l.country === x.code)?.secs ?? 0}
                      onChange={(secs) => {
                        set({
                          countryLengths: p.countryLengths.map((l) =>
                            l.country === x.code ? { ...l, secs } : l,
                          ),
                        })
                      }}
                      w={{ base: '100%', sm: 150 }}
                    />
                  )}
                </Group>
              )
            }
            onRemove={(i) => {
              const place = places[i]
              if (place !== undefined) remove(place)
            }}
            removeLabel={(x) => `Remove ${placeName(x)}`}
            empty="No country or continent is blocked or has a ban duration of its own."
            add={
              <AddPicker
                placeholder="Add a country or a continent…"
                aria-label="Add a country or a continent"
                data={options}
                {...COUNTRY_SELECT}
                onAdd={(v) => {
                  const [what = '', code = ''] = v.split(':', 2)
                  if (what === 'continent')
                    set({ blockedContinents: [...p.blockedContinents, code].toSorted() })
                  else setMode(code, what === 'blocked' ? 'blocked' : 'own')
                }}
              />
            }
            {...(places.some(blocked) && coverage.data?.available === true
              ? {
                  footer: (
                    <CoverageTotal
                      coverage={coverage.data}
                      stale={coverage.isPlaceholderData}
                      unsaved={unsaved}
                    />
                  ),
                }
              : {})}
          />
        </Stack>
      </Panel>

      <Panel title="Networks">
        <EditableList
          items={p.asnLengths}
          itemKey={(l) => String(l.asn)}
          headers={['Network', 'Ban duration']}
          label={(l) => <span className="mono">AS{l.asn}</span>}
          value={(l, i) => (
            <LengthInput
              aria-label={`Ban duration for AS${String(l.asn)}`}
              value={l.secs}
              onChange={(secs) => {
                set({ asnLengths: p.asnLengths.map((x, j) => (j === i ? { ...x, secs } : x)) })
              }}
            />
          )}
          onRemove={(i) => {
            set({ asnLengths: p.asnLengths.filter((_, j) => j !== i) })
          }}
          removeLabel={(l) => `Remove AS${String(l.asn)}`}
          empty="No network has a ban duration of its own."
          add={
            <AsnAdder
              taken={p.asnLengths.map((l) => l.asn)}
              onAdd={(asn) => {
                set({ asnLengths: [...p.asnLengths, { asn, secs: NEW_DURATION }] })
              }}
            />
          }
        />
      </Panel>
    </>
  )
}

function EventsPage() {
  return (
    <PolicyPage keys={['retentionDays']}>
      {(p, set) => (
        <Panel title="Events">
          <NumberInput
            label="Keep events"
            description="Days. Older events are deleted; bans and their addresses stay."
            min={1}
            value={p.retentionDays}
            onChange={(v) => {
              set({ retentionDays: Math.max(1, Number(v) || 1) })
            }}
            w={{ base: '100%', sm: 240 }}
          />
        </Panel>
      )}
    </PolicyPage>
  )
}

function EntriesTab() {
  const entries = useEntries()
  const now = useNow(60_000)
  const [net, setNet] = useState('')
  const [allow, setAllow] = useState(true)
  const [note, setNote] = useState('')
  const [secs, setSecs] = useState<number | null>(null)
  const save = useAction('entry.save', 'Saved')
  const remove = useAction('entry.delete', 'Removed')
  const list = entries.data ?? []
  return (
    <Stack gap="md">
      <Explain label="How allowing and denying work">
        These win over every decision: no rule acts on an allowed address, and it is let through
        even when banned or in a blocked country. A denied one is blocked whatever the rules say.
        Private networks are always allowed.
      </Explain>
      {entries.error && <Alert color="red">{entries.error.message}</Alert>}
      <EditableList
        items={list}
        itemKey={(e) => String(e.id)}
        headers={['Address or prefix', 'List']}
        wide
        label={(e) => (
          <div className="place-text">
            <div className="mono" style={{ overflowWrap: 'anywhere' }}>
              {e.net}
            </div>
            {e.note !== '' && <div className="place-sub">{e.note}</div>}
          </div>
        )}
        value={(e) => (
          <Group gap={10} wrap="nowrap">
            <Badge color={e.allow ? 'green' : 'red'} w={64}>
              {e.allow ? 'Allow' : 'Deny'}
            </Badge>
            <Text fz={12} c="var(--ink-faint)" w={72}>
              {e.until === null ? 'no end' : remaining(e.until, now)}
            </Text>
          </Group>
        )}
        onRemove={(i) => {
          const e = list[i]
          if (e !== undefined) remove.mutate({ id: e.id })
        }}
        removeLabel={(e) => `Remove ${e.net}`}
        empty={entries.isPending ? 'Loading…' : 'Nothing is allowed or denied by hand.'}
        add={
          <form
            onSubmit={(e) => {
              e.preventDefault()
              save.mutate(
                { net: net.trim(), allow, note, secs },
                {
                  onSuccess: () => {
                    setNet('')
                    setNote('')
                  },
                },
              )
            }}
          >
            <Group gap={8} align="flex-start" wrap="wrap">
              <TextInput
                placeholder="198.51.100.0/24"
                aria-label="Address or prefix"
                value={net}
                onChange={(e) => {
                  setNet(e.currentTarget.value)
                }}
                required
                classNames={{ input: 'mono' }}
                flex={{ base: '1 1 100%', sm: '2 1 180px' }}
              />
              <Select
                aria-label="List"
                data={[
                  { value: 'allow', label: 'Allow' },
                  { value: 'deny', label: 'Deny' },
                ]}
                value={allow ? 'allow' : 'deny'}
                onChange={(v) => {
                  setAllow(v !== 'deny')
                }}
                allowDeselect={false}
                flex={{ base: '1 1 100%', sm: '0 0 100px' }}
              />
              <TextInput
                placeholder="Note"
                aria-label="Note"
                value={note}
                onChange={(e) => {
                  setNote(e.currentTarget.value)
                }}
                flex={{ base: '1 1 100%', sm: '2 1 140px' }}
              />
              <Box flex={{ base: '1 1 100%', sm: '1 1 130px' }}>
                <LengthSelect label="For" hideLabel value={secs} onChange={setSecs} />
              </Box>
              <Button
                type="submit"
                variant="default"
                loading={save.isPending}
                leftSection={<IconPlus size={16} />}
              >
                Add
              </Button>
            </Group>
          </form>
        }
      />
    </Stack>
  )
}

function EdgesTab() {
  const edges = useEdges()
  const meta = useMeta()
  const now = useNow(10_000)
  const list = edges.data ?? []
  return (
    <Stack gap="md">
      <Explain label="What edges are">
        Routers that follow this hub with barbican-edge, and what they report: whether they apply
        the blocks, how many they hold, and what their own firewalls dropped (for the bans and lists
        of every hub they follow). They report when something changes, and every minute.
      </Explain>
      {list.length === 0 && (
        <Text fz={13} c="var(--ink-dim)">
          No edge clients are configured (<code>[[edge.client]]</code>).
        </Text>
      )}
      <SimpleGrid cols={{ base: 1, lg: 2 }} spacing="md">
        {list.map((e) => (
          <EdgeCard key={e.name} e={e} now={now} />
        ))}
      </SimpleGrid>
      {meta.data?.edgeFingerprint != null && (
        <Text c="var(--ink-faint)" fz={12}>
          This hub’s certificate (the edges’ <code>fingerprint</code>):{' '}
          <span className="mono" style={{ wordBreak: 'break-all' }}>
            {meta.data.edgeFingerprint}
          </span>
        </Text>
      )}
    </Stack>
  )
}

function AboutPage() {
  const meta = useMeta()
  return (
    <Stack gap={6} fz={14}>
      <Text>Barbican {meta.data?.version}</Text>
      <Text c="var(--ink-dim)" fz={13}>
        Sources: {meta.data?.sources.join(', ')}. Edge API:{' '}
        {meta.data?.edgeApi === true ? 'on' : 'off'}.
      </Text>
      {meta.data?.edgeFingerprint != null && (
        <Text c="var(--ink-dim)" fz={13}>
          Edge API certificate (the edges’ <code>fingerprint</code>):{' '}
          <span className="mono" style={{ wordBreak: 'break-all' }}>
            {meta.data.edgeFingerprint}
          </span>
        </Text>
      )}
      <Text c="var(--ink-dim)" fz={13}>
        {meta.data?.hasCountries === true ? (
          <>
            IP geolocation by{' '}
            <Anchor href="https://db-ip.com" target="_blank" rel="noreferrer">
              DB-IP
            </Anchor>{' '}
            (CC BY 4.0).
          </>
        ) : (
          'No country database: countries are unknown, and none can be blocked.'
        )}
      </Text>
    </Stack>
  )
}

const PAGES = [
  { tab: 'durations', label: 'Ban durations', icon: IconHourglass },
  { tab: 'places', label: 'Countries and networks', icon: IconWorld },
  { tab: 'feeds', label: 'Feeds', icon: IconCloudDownload },
  { tab: 'lists', label: 'Allow and deny', icon: IconShieldCheck },
  { tab: 'geoip', label: 'Geolocation', icon: IconMapPin },
  { tab: 'edges', label: 'Edges', icon: IconRouter },
  { tab: 'events', label: 'Events', icon: IconDatabase },
  { tab: 'about', label: 'About', icon: IconInfoCircle },
] as const

type Page = (typeof PAGES)[number]
type Tab = Page['tab']

/** The pages before this one are about what is banned and blocked; the rest about the hub itself. */
const FIRST_OF_HUB: Tab = 'geoip'

function PageContent({ tab }: { tab: Tab }) {
  switch (tab) {
    case 'durations':
      return <DurationsPage />
    case 'places':
      return <PlacesPage />
    case 'feeds':
      return <FeedsTab />
    case 'lists':
      return <EntriesTab />
    case 'geoip':
      return <GeoDatabases />
    case 'edges':
      return <EdgesTab />
    case 'events':
      return <EventsPage />
    case 'about':
      return <AboutPage />
  }
}

/** Each page's state in a line, for the phone's menu of them. */
function useSummaries(edgeApi: boolean): Partial<Record<Tab, ReactNode>> {
  const policy = usePolicy().data
  const feeds = useFeeds().data
  const entries = useEntries().data
  const edges = useEdges(edgeApi).data
  const geo = useGeoStatus().data
  const meta = useMeta().data
  const s: Partial<Record<Tab, ReactNode>> = {}
  if (policy !== undefined) {
    s.durations =
      policy.repeatMultiplier > 1 && policy.maxBanSecs > policy.banSecs
        ? `${lengthInWords(policy.banSecs)}, ×${String(policy.repeatMultiplier)} up to ${lengthInWords(policy.maxBanSecs)}`
        : lengthInWords(policy.banSecs)
    const blocked = policy.blockedCountries.length + policy.blockedContinents.length
    const own = policy.countryLengths.length + policy.asnLengths.length
    s.places =
      blocked + own === 0
        ? 'None blocked'
        : [
            blocked > 0 && `${String(blocked)} blocked`,
            own > 0 && `${String(own)} with a ban duration`,
          ]
            .filter(Boolean)
            .join(' · ')
    s.events = `Kept for ${count(policy.retentionDays)} days`
  }
  if (feeds !== undefined) {
    const used = feeds.filter((f) => feedUse(f.def) !== 'off').length
    const failing = feeds.filter((f) => health(f) === 'failing').length
    s.feeds = (
      <>
        {used === 0 ? 'None in use' : `${String(used)} in use`}
        {failing > 0 && <span style={{ color: 'var(--status-bad)' }}> · {failing} failing</span>}
      </>
    )
  }
  if (entries !== undefined) {
    const allowed = entries.filter((e) => e.allow).length
    s.lists =
      entries.length === 0
        ? 'Nothing by hand'
        : `${String(allowed)} allowed · ${String(entries.length - allowed)} denied`
  }
  if (edges !== undefined) {
    const up = edges.filter((e) => e.connected).length
    s.edges =
      edges.length === 0 ? (
        'None configured'
      ) : (
        <span style={{ color: up < edges.length ? 'var(--status-warn)' : undefined }}>
          {up} of {edges.length} connected
        </span>
      )
  }
  if (geo !== undefined) s.geoip = geoSummary(geo)
  if (meta !== undefined) s.about = `Barbican ${meta.version}`
  return s
}

/** The phone's settings: a menu of the pages, each with its state in a line. */
function SettingsMenu({ pages, edgeApi }: { pages: Page[]; edgeApi: boolean }) {
  const summaries = useSummaries(edgeApi)
  const group = (title: string, of: Page[]) => (
    <div>
      <div className={classes.group}>{title}</div>
      <nav className={['panel', classes.menu].join(' ')} aria-label={title}>
        {of.map(({ tab, label, icon: Icon }) => (
          <a key={tab} className={classes.item} href={href('settings', { tab })}>
            <span className={classes.icon}>
              <Icon size={18} stroke={1.7} />
            </span>
            <span className={classes.text}>
              <span className={classes.label}>{label}</span>
              <span className={classes.summary}>{summaries[tab] ?? ' '}</span>
            </span>
            <IconChevronRight size={18} className={classes.chevron} />
          </a>
        ))}
      </nav>
    </div>
  )
  const hub = pages.findIndex((pg) => pg.tab === FIRST_OF_HUB)
  return (
    <Stack gap="md">
      {group('What is banned and blocked', pages.slice(0, hub))}
      {group('This hub', pages.slice(hub))}
    </Stack>
  )
}

/** Scrolls to the top when it mounts: a page opened from the phone's menu, or the menu again, starts at the top
 * as another screen would. */
function ToTop() {
  useEffect(() => {
    window.scrollTo({ top: 0 })
  }, [])
  return null
}

export function SettingsScreen({ tab }: { tab: string | null }) {
  const meta = useMeta()
  const phone = useTier() === 'phone'
  const edgeApi = meta.data?.edgeApi === true
  const pages: Page[] = PAGES.filter((pg) => pg.tab !== 'edges' || edgeApi)
  // The tab of the lengths and countries before they were pages of their own.
  const wanted = tab === 'policy' ? 'durations' : tab
  const page = pages.find((pg) => pg.tab === wanted)

  if (phone) {
    if (page === undefined)
      return (
        <>
          <ToTop key="menu" />
          <SettingsMenu pages={pages} edgeApi={edgeApi} />
        </>
      )
    return (
      <Stack gap="md">
        <ToTop key={page.tab} />
        <Group gap={4} wrap="nowrap" className={classes.pageHeader}>
          <ActionIcon component="a" href={href('settings')} size={36} aria-label="Settings">
            <IconChevronLeft size={20} />
          </ActionIcon>
          <Text fz={17} fw={650}>
            {page.label}
          </Text>
        </Group>
        <PageContent tab={page.tab} />
      </Stack>
    )
  }

  const current: Tab = page?.tab ?? 'durations'
  return (
    <Tabs
      value={current}
      onChange={(v) => {
        navigate('settings', { tab: v ?? 'durations' }, true)
      }}
      keepMounted={false}
    >
      <Tabs.List mb="md">
        {pages.map((pg) => (
          <Tabs.Tab key={pg.tab} value={pg.tab}>
            {pg.label}
          </Tabs.Tab>
        ))}
      </Tabs.List>
      {pages.map((pg) => (
        <Tabs.Panel key={pg.tab} value={pg.tab}>
          <PageContent tab={pg.tab} />
        </Tabs.Panel>
      ))}
    </Tabs>
  )
}
