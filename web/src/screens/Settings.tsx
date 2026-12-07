import {
  Alert,
  Anchor,
  Button,
  Group,
  Modal,
  Select,
  SimpleGrid,
  Stack,
  Tabs,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core'
import {
  IconArrowLeft,
  IconChevronRight,
  IconCloudDownload,
  IconDatabase,
  IconHourglass,
  IconInfoCircle,
  IconMapPin,
  IconRouter,
  IconShieldCheck,
  IconWorldOff,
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
  usePolicyEdit,
} from '../api/hooks'
import type { BlockCoverage, Entry, Extent, Feed, Policy } from '../api/generated/model'
import { EdgeCard } from '../components/Edges'
import { GeoDatabases } from '../components/Geo'
import {
  AddPicker,
  AddRow,
  DurationPicker,
  Empty,
  RemoveButton,
  Row,
  Section,
} from '../components/List'
import { Explain, LengthSelect } from '../components/ui'
import { goBack, usePageHeader } from '../lib/back'
import { savedWithUndo } from '../lib/saved'
import { useTier } from '../lib/columns'
import { feedUse, health } from '../lib/feeds'
import { geoSummary } from '../lib/geo'
import {
  compact,
  CONTINENTS,
  count,
  COUNTRIES,
  countryName,
  flag,
  lengthInWords,
  remaining,
  share,
} from '../lib/format'
import { href, navigate } from '../lib/router'
import { useNow } from '../lib/useNow'
import { FeedsTab } from './Feeds'
import classes from './Settings.module.css'

/** A new cap starts at this: shared addresses are better banned briefly. */
const NEW_CAP = 3_600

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

/** The policy, or what stands in for it while it loads or when it can't. */
function WithPolicy({ children }: { children: (p: Policy) => ReactNode }) {
  const policy = usePolicy()
  if (policy.error) return <Alert color="red">{policy.error.message}</Alert>
  if (!policy.data) return null
  return <Stack gap="md">{children(policy.data)}</Stack>
}

/** A country's name after its flag. */
function CountryTitle({ code }: { code: string }) {
  return (
    <>
      <span aria-hidden="true">{flag(code)}</span> {countryName(code)}
    </>
  )
}

/** Why a list's cap doesn't count, or `null` when it does: only an enabled data list's does. */
function capUnused(list: string, feeds: Feed[] | undefined): string | null {
  if (feeds === undefined) return null
  const f = feeds.find((x) => x.def.name === list)
  if (f === undefined) return 'No list has this name'
  switch (feedUse(f.def)) {
    case 'block':
      return 'It blocks now'
    case 'allow':
      return 'It allows now'
    case 'off':
      return 'It is off'
    case 'data':
      return null
  }
}

const REPEATS = [1, 2, 3, 4, 5, 10]

function DurationsPage() {
  const feeds = useFeeds()
  const edit = usePolicyEdit()
  return (
    <WithPolicy>
      {(p) => {
        // A list's cap counts only while the list is an enabled data list; the others wait apart.
        const unused = p.listLengths.flatMap((l) => {
          const why = capUnused(l.list, feeds.data)
          return why === null ? [] : [{ ...l, why }]
        })
        const used = p.listLengths.filter((l) => !unused.some((u) => u.list === l.list))
        const caps = p.countryLengths.length + p.asnLengths.length + used.length
        const capped = new Set(p.listLengths.map((l) => l.list))
        const dataLists = (feeds.data ?? []).filter(
          (f) => feedUse(f.def) === 'data' && f.def.content !== 'agents' && !capped.has(f.def.name),
        )
        const countries = COUNTRIES.filter(
          (c) => !p.countryLengths.some((l) => l.country === c.code),
        )
        return (
          <>
            <Section title="Ban duration" footer={escalation(p)}>
              <Row
                title="Default"
                sub="Rules without a duration of their own"
                value={
                  <DurationPicker
                    aria-label="Default ban duration"
                    value={p.banSecs}
                    onChange={(banSecs) => {
                      edit({ banSecs }, `Default ban duration: ${lengthInWords(banSecs)}`)
                    }}
                  />
                }
              />
              <Row
                title="Repeat offenders"
                sub="Each earlier ban of the address multiplies it"
                value={
                  <Select
                    aria-label="Repeat offenders"
                    data={[...new Set([...REPEATS, p.repeatMultiplier])]
                      .toSorted((a, b) => a - b)
                      .map((n) => ({
                        value: String(n),
                        label: n === 1 ? 'Not longer' : `× ${String(n)}`,
                      }))}
                    value={String(p.repeatMultiplier)}
                    onChange={(v) => {
                      if (v === null) return
                      const repeatMultiplier = Number(v)
                      edit(
                        { repeatMultiplier },
                        repeatMultiplier === 1
                          ? 'Repeat bans no longer last longer'
                          : `Repeat bans: × ${v}`,
                      )
                    }}
                    allowDeselect={false}
                    w={132}
                  />
                }
              />
              <Row
                title="At most"
                sub="Repeat bans stop growing here"
                value={
                  <DurationPicker
                    aria-label="Longest ban"
                    value={p.maxBanSecs}
                    onChange={(maxBanSecs) => {
                      edit({ maxBanSecs }, `Bans grow to at most ${lengthInWords(maxBanSecs)}`)
                    }}
                  />
                }
              />
            </Section>

            <Section
              title="Shared addresses"
              description="Bans of these addresses never last longer than this, whatever the rule or the number of earlier bans. For addresses many people share, so one bad request doesn’t lock the others out for months."
              footer={caps > 1 ? 'If several apply to an address, the shortest counts.' : undefined}
            >
              {caps === 0 && (
                <Empty>
                  None: bans last as long as the rule says. Add your own country, a VPN’s network or
                  a data list of relay addresses.
                </Empty>
              )}
              {p.countryLengths.map((l) => (
                <Row
                  key={`c${l.country}`}
                  title={<CountryTitle code={l.country} />}
                  sub="Addresses in this country"
                  value={
                    <DurationPicker
                      aria-label={`Longest ban in ${countryName(l.country)}`}
                      value={l.secs}
                      onChange={(secs) => {
                        edit(
                          {
                            countryLengths: p.countryLengths.map((x) =>
                              x === l ? { ...x, secs } : x,
                            ),
                          },
                          `${countryName(l.country)}: bans last at most ${lengthInWords(secs)}`,
                        )
                      }}
                    />
                  }
                  action={
                    <RemoveButton
                      label={`Remove ${countryName(l.country)}`}
                      onClick={() => {
                        edit(
                          { countryLengths: p.countryLengths.filter((x) => x !== l) },
                          `${countryName(l.country)} removed from shared addresses`,
                        )
                      }}
                    />
                  }
                />
              ))}
              {p.asnLengths.map((l) => (
                <Row
                  key={`a${String(l.asn)}`}
                  title={<span className="mono">AS{l.asn}</span>}
                  sub="Addresses in this network"
                  value={
                    <DurationPicker
                      aria-label={`Longest ban in AS${String(l.asn)}`}
                      value={l.secs}
                      onChange={(secs) => {
                        edit(
                          {
                            asnLengths: p.asnLengths.map((x) => (x === l ? { ...x, secs } : x)),
                          },
                          `AS${String(l.asn)}: bans last at most ${lengthInWords(secs)}`,
                        )
                      }}
                    />
                  }
                  action={
                    <RemoveButton
                      label={`Remove AS${String(l.asn)}`}
                      onClick={() => {
                        edit(
                          { asnLengths: p.asnLengths.filter((x) => x !== l) },
                          `AS${String(l.asn)} removed from shared addresses`,
                        )
                      }}
                    />
                  }
                />
              ))}
              {used.map((l) => (
                <Row
                  key={`l${l.list}`}
                  title={l.list}
                  sub="Addresses on this data list"
                  value={
                    <DurationPicker
                      aria-label={`Longest ban of ${l.list}`}
                      value={l.secs}
                      onChange={(secs) => {
                        edit(
                          {
                            listLengths: p.listLengths.map((x) => (x === l ? { ...x, secs } : x)),
                          },
                          `${l.list}: bans last at most ${lengthInWords(secs)}`,
                        )
                      }}
                    />
                  }
                  action={
                    <RemoveButton
                      label={`Remove ${l.list}`}
                      onClick={() => {
                        edit(
                          { listLengths: p.listLengths.filter((x) => x !== l) },
                          `${l.list} removed from shared addresses`,
                        )
                      }}
                    />
                  }
                />
              ))}
              <AddPicker
                label="Add a country, network or data list"
                empty="Nothing found. A network: type its AS number."
                data={[
                  ...(dataLists.length > 0
                    ? [
                        {
                          group: 'Data lists',
                          items: dataLists.map((f) => ({
                            value: `list:${f.def.name}`,
                            label: f.def.name,
                          })),
                        },
                      ]
                    : []),
                  {
                    group: 'Countries',
                    items: countries.map((c) => ({ value: `country:${c.code}`, label: c.name })),
                  },
                ]}
                extra={(search) => {
                  const m = /^\s*(?:as)?\s*(\d{1,10})\s*$/iu.exec(search)
                  const asn = Number(m?.[1])
                  if (m === null || asn <= 0 || p.asnLengths.some((l) => l.asn === asn)) return []
                  return [{ value: `asn:${String(asn)}`, label: `Network AS${String(asn)}` }]
                }}
                onAdd={(v) => {
                  const [what = '', name = ''] = v.split(/:(.*)/su)
                  const cap = lengthInWords(NEW_CAP)
                  if (what === 'country')
                    edit(
                      {
                        countryLengths: [...p.countryLengths, { country: name, secs: NEW_CAP }],
                      },
                      `${countryName(name)}: bans last at most ${cap}`,
                    )
                  else if (what === 'asn')
                    edit(
                      { asnLengths: [...p.asnLengths, { asn: Number(name), secs: NEW_CAP }] },
                      `AS${name}: bans last at most ${cap}`,
                    )
                  else
                    edit(
                      { listLengths: [...p.listLengths, { list: name, secs: NEW_CAP }] },
                      `${name}: bans last at most ${cap}`,
                    )
                }}
              />
            </Section>

            {unused.length > 0 && (
              <Section
                title="Not used"
                description="These lists’ caps don’t apply: only a data list in use caps bans. They come back when the list is a data list again."
                footer={
                  <Button
                    variant="subtle"
                    color="red"
                    size="compact-sm"
                    onClick={() => {
                      edit(
                        { listLengths: used },
                        unused.length === 1
                          ? `${unused[0]?.list ?? ''} removed from shared addresses`
                          : `${String(unused.length)} unused caps removed`,
                      )
                    }}
                  >
                    Remove all
                  </Button>
                }
              >
                {unused.map((l) => (
                  <Row
                    key={`u${l.list}`}
                    title={l.list}
                    sub={`${l.why}. It capped bans at ${lengthInWords(l.secs)}.`}
                    action={
                      <RemoveButton
                        label={`Remove ${l.list}`}
                        onClick={() => {
                          edit(
                            { listLengths: p.listLengths.filter((x) => x.list !== l.list) },
                            `${l.list} removed from shared addresses`,
                          )
                        }}
                      />
                    }
                  />
                ))}
              </Section>
            )}

            <Section title="Trust">
              <Row
                title="After a login"
                sub="No rule acts on the address meanwhile"
                value={
                  <DurationPicker
                    aria-label="Trust after a login"
                    value={p.trustSecs}
                    onChange={(trustSecs) => {
                      edit({ trustSecs }, `Trusted for ${lengthInWords(trustSecs)} after a login`)
                    }}
                  />
                }
              />
            </Section>
          </>
        )
      }}
    </WithPolicy>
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
function CoverageTotal({ coverage, stale }: { coverage: BlockCoverage; stale: boolean }) {
  const t = coverage.total
  return (
    <div style={{ opacity: stale ? 0.55 : 1, transition: 'opacity 150ms' }}>
      <Text fz={13} fw={620} c="var(--ink)">
        Blocked in all
      </Text>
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

function BlockedPage() {
  const meta = useMeta()
  const edit = usePolicyEdit()
  return (
    <WithPolicy>
      {(p) => <Blocked p={p} hasCountries={meta.data?.hasCountries !== false} edit={edit} />}
    </WithPolicy>
  )
}

function Blocked({
  p,
  hasCountries,
  edit,
}: {
  p: Policy
  hasCountries: boolean
  edit: (patch: Partial<Policy>, message: string) => void
}) {
  const coverage = useCoverage(p.blockedCountries, p.blockedContinents)
  const places: Place[] = [
    ...p.blockedContinents.map((code) => ({ kind: 'continent' as const, code })),
    ...p.blockedCountries
      .toSorted((a, b) => countryName(a).localeCompare(countryName(b)))
      .map((code) => ({ kind: 'country' as const, code })),
  ]
  const remove = (place: Place) => {
    if (place.kind === 'continent')
      edit(
        { blockedContinents: p.blockedContinents.filter((c) => c !== place.code) },
        `${placeName(place)} no longer blocked`,
      )
    else
      edit(
        { blockedCountries: p.blockedCountries.filter((c) => c !== place.code) },
        `${placeName(place)} no longer blocked`,
      )
  }
  return (
    <>
      {!hasCountries && (
        <Alert color="yellow" variant="light">
          There is no country database: no address has a country, and none of these applies.
        </Alert>
      )}
      {coverage.error && (
        <Alert color="red" variant="light">
          Couldn’t count what these block: {coverage.error.message}
        </Alert>
      )}
      <Section
        title="Blocked"
        description="Nothing from these reaches the services behind the edges, whatever it does; replies to connections made from behind them still pass."
        footer={
          places.length > 0 && coverage.data?.available === true ? (
            <CoverageTotal coverage={coverage.data} stale={coverage.isPlaceholderData} />
          ) : undefined
        }
      >
        {places.length === 0 && <Empty>No country or continent is blocked.</Empty>}
        {places.map((place) => (
          <Row
            key={`${place.kind}:${place.code}`}
            title={
              <>
                {place.kind === 'country' ? <CountryTitle code={place.code} /> : placeName(place)}{' '}
                <span
                  className="mono"
                  style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--ink-faint)' }}
                >
                  {place.code}
                </span>
              </>
            }
            sub={<PlaceExtentLine place={place} coverage={coverage.data} />}
            action={
              <RemoveButton
                label={`Stop blocking ${placeName(place)}`}
                onClick={() => {
                  remove(place)
                }}
              />
            }
          />
        ))}
        <AddPicker
          label="Block a country or a continent"
          empty="No such country or continent"
          data={[
            {
              group: 'Continents',
              items: CONTINENTS.filter((c) => !p.blockedContinents.includes(c.code)).map((c) => ({
                value: `continent:${c.code}`,
                label: c.name,
              })),
            },
            {
              group: 'Countries',
              items: COUNTRIES.filter((c) => !p.blockedCountries.includes(c.code)).map((c) => ({
                value: `country:${c.code}`,
                label: c.name,
              })),
            },
          ]}
          onAdd={(v) => {
            const [what = '', code = ''] = v.split(':', 2)
            const place: Place = { kind: what === 'continent' ? 'continent' : 'country', code }
            if (place.kind === 'continent')
              edit(
                { blockedContinents: [...p.blockedContinents, code].toSorted() },
                `${placeName(place)} blocked`,
              )
            else
              edit(
                { blockedCountries: [...p.blockedCountries, code].toSorted() },
                `${placeName(place)} blocked`,
              )
          }}
        />
      </Section>
    </>
  )
}

const RETENTION = [7, 30, 90, 180, 365, 730]

function EventsPage() {
  const edit = usePolicyEdit()
  return (
    <WithPolicy>
      {(p) => (
        <Section title="Events">
          <Row
            title="Keep events"
            sub="Older events are deleted; bans and their addresses stay"
            value={
              <Select
                aria-label="Keep events"
                data={[...new Set([...RETENTION, p.retentionDays])]
                  .toSorted((a, b) => a - b)
                  .map((d) => ({ value: String(d), label: lengthInWords(d * 86_400) }))}
                value={String(p.retentionDays)}
                onChange={(v) => {
                  if (v === null) return
                  edit(
                    { retentionDays: Number(v) },
                    `Events kept for ${lengthInWords(Number(v) * 86_400)}`,
                  )
                }}
                allowDeselect={false}
                w={132}
              />
            }
          />
        </Section>
      )}
    </WithPolicy>
  )
}

/** Allows or denies an address or a prefix by hand. */
function EntryDialog({ allow, onClose }: { allow: boolean; onClose: () => void }) {
  const [net, setNet] = useState('')
  const [note, setNote] = useState('')
  const [secs, setSecs] = useState<number | null>(null)
  const save = useAction('entry.save', allow ? 'Allowed' : 'Denied')
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate({ net: net.trim(), allow, note, secs }, { onSuccess: onClose })
      }}
    >
      <Stack gap="sm">
        <TextInput
          label="Address or prefix"
          placeholder="198.51.100.0/24"
          value={net}
          onChange={(e) => {
            setNet(e.currentTarget.value)
          }}
          required
          data-autofocus
          classNames={{ input: 'mono' }}
        />
        <TextInput
          label="Note"
          description="Shown in the list"
          placeholder={allow ? 'Partner office' : 'Abuse report'}
          value={note}
          onChange={(e) => {
            setNote(e.currentTarget.value)
          }}
        />
        <LengthSelect label="For" value={secs} onChange={setSecs} />
        <DialogButtons>
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={save.isPending}>
            {allow ? 'Allow' : 'Deny'}
          </Button>
        </DialogButtons>
      </Stack>
    </form>
  )
}

/** A dialog's buttons: in one row at the right, the main one last. */
function DialogButtons({ children }: { children: ReactNode }) {
  return (
    <Group justify="flex-end" gap="xs" wrap="nowrap" mt="xs">
      {children}
    </Group>
  )
}

function EntriesPage() {
  const entries = useEntries()
  const now = useNow(60_000)
  const phone = useTier() === 'phone'
  const [adding, setAdding] = useState<boolean | null>(null)
  const remove = useAction('entry.delete')
  const restore = useAction('entry.save')
  const list = entries.data ?? []
  const section = (allow: boolean) => {
    const of = list.filter((e) => e.allow === allow)
    const rows = (e: Entry) => (
      <Row
        key={e.id}
        title={
          <span className="mono" style={{ fontWeight: 500 }}>
            {e.net}
          </span>
        }
        sub={[e.note, e.until === null ? 'no end' : remaining(e.until, now)]
          .filter((x) => x !== '')
          .join(' · ')}
        action={
          <RemoveButton
            label={`Remove ${e.net}`}
            onClick={() => {
              remove.mutate(
                { id: e.id },
                {
                  onSuccess: () => {
                    savedWithUndo(`${e.net} removed`, () => {
                      restore.mutate({
                        net: e.net,
                        allow: e.allow,
                        note: e.note,
                        secs: e.until === null ? null : Math.max(60, e.until - Date.now() / 1000),
                      })
                    })
                  },
                },
              )
            }}
          />
        }
      />
    )
    return (
      <Section
        title={
          <span style={{ color: allow ? 'var(--status-good)' : 'var(--status-bad)' }}>
            {allow ? 'Allowed' : 'Denied'}
          </span>
        }
        description={
          allow
            ? 'Never banned or blocked, whatever the rules or the blocked countries say.'
            : 'Always blocked, whatever the rules say.'
        }
      >
        {of.length === 0 && (
          <Empty>
            {entries.isPending ? 'Loading…' : `Nothing ${allow ? 'allowed' : 'denied'} by hand.`}
          </Empty>
        )}
        {of.map(rows)}
        <AddRow
          label={allow ? 'Allow an address' : 'Deny an address'}
          onClick={() => {
            setAdding(allow)
          }}
        />
      </Section>
    )
  }
  return (
    <Stack gap="md">
      {entries.error && <Alert color="red">{entries.error.message}</Alert>}
      {section(true)}
      {section(false)}
      <Text fz={12.5} c="var(--ink-dim)" mx={4}>
        Private networks are always allowed.
      </Text>
      <Modal
        opened={adding !== null}
        onClose={() => {
          setAdding(null)
        }}
        title={adding === false ? 'Deny an address' : 'Allow an address'}
        fullScreen={phone}
      >
        {adding !== null && (
          <EntryDialog
            allow={adding}
            onClose={() => {
              setAdding(null)
            }}
          />
        )}
      </Modal>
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
  { tab: 'blocked', label: 'Blocked countries', icon: IconWorldOff },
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

/** Tabs of earlier versions, as links and bookmarks may still have them. */
const RENAMED: Record<string, Tab> = { policy: 'durations', places: 'blocked' }

function PageContent({ tab, feed }: { tab: Tab; feed: number | null }) {
  switch (tab) {
    case 'durations':
      return <DurationsPage />
    case 'blocked':
      return <BlockedPage />
    case 'feeds':
      return <FeedsTab feed={feed} />
    case 'lists':
      return <EntriesPage />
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
    const caps = policy.countryLengths.length + policy.asnLengths.length + policy.listLengths.length
    s.durations = [
      policy.repeatMultiplier > 1 && policy.maxBanSecs > policy.banSecs
        ? `${lengthInWords(policy.banSecs)}, ×${String(policy.repeatMultiplier)} up to ${lengthInWords(policy.maxBanSecs)}`
        : lengthInWords(policy.banSecs),
      caps > 0 && `${String(caps)} shared`,
    ]
      .filter(Boolean)
      .join(' · ')
    const blocked = policy.blockedCountries.length + policy.blockedContinents.length
    s.blocked = blocked === 0 ? 'None blocked' : `${String(blocked)} blocked`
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

/** Scrolls to the top when mounted: a page opened from the phone's menu starts at its top, as another screen
 * would. Keyed by the page, so it mounts again with each. */
function ToTop() {
  useEffect(() => {
    window.scrollTo({ top: 0 })
  }, [])
  return null
}

export function SettingsScreen({ tab, feed }: { tab: string | null; feed: string | null }) {
  const meta = useMeta()
  const phone = useTier() === 'phone'
  const edgeApi = meta.data?.edgeApi === true
  const pages: Page[] = PAGES.filter((pg) => pg.tab !== 'edges' || edgeApi)
  const wanted = tab === null ? null : (RENAMED[tab] ?? tab)
  const page = pages.find((pg) => pg.tab === wanted)
  const feedId = page?.tab === 'feeds' && feed !== null ? Number(feed) : null
  // A feed's page names itself in the top bar.
  usePageHeader(
    phone && page !== undefined && feedId === null ? page.label : null,
    href('settings'),
  )

  if (phone) {
    if (page === undefined) return <SettingsMenu pages={pages} edgeApi={edgeApi} />
    return (
      <>
        <ToTop key={`${page.tab}:${String(feedId)}`} />
        <PageContent tab={page.tab} feed={feedId} />
      </>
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
          {pg.tab === 'feeds' && feedId !== null && <FeedBack />}
          <PageContent tab={pg.tab} feed={pg.tab === 'feeds' ? feedId : null} />
        </Tabs.Panel>
      ))}
    </Tabs>
  )
}

/** Above a feed's page, wider than a phone: the way back to the feeds. */
function FeedBack() {
  return (
    <Anchor
      component="button"
      fz={13}
      mb="sm"
      onClick={() => {
        goBack(href('settings', { tab: 'feeds' }))
      }}
    >
      <Group gap={4}>
        <IconArrowLeft size={14} /> Feeds
      </Group>
    </Anchor>
  )
}
