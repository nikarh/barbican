import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Group,
  Menu,
  Modal,
  MultiSelect,
  NumberInput,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core'
import {
  IconArrowDown,
  IconArrowUp,
  IconChevronDown,
  IconPencil,
  IconPlus,
  IconTrash,
} from '@tabler/icons-react'
import { useState } from 'react'

import { useAction, useFeeds, useMeta, useRules, useRulesDefaults } from '../api/hooks'
import type { Action, BanLength, Rule } from '../api/generated/model'
import { ActionCard } from '../components/ActionCard'
import { Explain, LengthInput } from '../components/ui'
import { useTier } from '../lib/columns'
import classes from './Rules.module.css'
import { formatLength, KIND_LABELS, KIND_OPTIONS } from '../lib/format'

const NEW_RULE: Rule = {
  id: 0,
  name: '',
  description: '',
  enabled: true,
  kind: 'http',
  sources: [],
  conditions: {
    path: null,
    method: null,
    status: [],
    routed: null,
    host: null,
    userAgent: null,
    user: null,
    what: null,
    listed: [],
    agents: [],
  },
  threshold: 1,
  windowSecs: 3_600,
  action: 'ban',
  ban: { type: 'default' },
  prefixV4: 32,
  prefixV6: 64,
}

function lengthLabel(ban: BanLength): string {
  switch (ban.type) {
    case 'default':
      return 'default duration'
    case 'forever':
      return 'until lifted'
    case 'secs':
      return formatLength(ban.secs)
  }
}

function summary(r: Rule): string {
  const when =
    r.threshold <= 1 ? 'at once' : `${String(r.threshold)} times in ${formatLength(r.windowSecs)}`
  if (r.action === 'allow') return 'Allows: no other rule counts what it matches'
  if (r.action === 'trust')
    return r.kind === 'http'
      ? 'Trusts the address of an authenticated request'
      : 'Trusts the address after a login'
  if (r.action === 'record') return `Records, ${when === 'at once' ? 'every match' : when}`
  const scope =
    r.prefixV4 < 32 || r.prefixV6 < 128 ? ` (/${String(r.prefixV4)}, /${String(r.prefixV6)})` : ''
  return `Bans ${when}, ${lengthLabel(r.ban)}${scope}`
}

/** An optional text field: empty is "not set". */
function optional(value: string): string | null {
  return value.trim() === '' ? null : value
}

function Editor({ rule, onClose }: { rule: Rule; onClose: () => void }) {
  const [r, setR] = useState<Rule>(rule)
  // The statuses as typed: parsing them on every key would eat a trailing comma or space.
  const [statusText, setStatusText] = useState(rule.conditions.status.join(', '))
  const meta = useMeta()
  const feeds = useFeeds()
  const save = useAction('rule.save', 'Rule saved')
  const c = r.conditions
  const set = (patch: Partial<Rule>) => {
    setR((x) => ({ ...x, ...patch }))
  }
  const cond = (patch: Partial<Rule['conditions']>) => {
    setR((x) => ({ ...x, conditions: { ...x.conditions, ...patch } }))
  }
  const http = r.kind === 'http'
  const addressLists = (feeds.data ?? [])
    .filter((f) => f.def.content !== 'agents')
    .map((f) => f.def.name)
  const agentLists = (feeds.data ?? [])
    .filter((f) => f.def.content === 'agents')
    .map((f) => f.def.name)
  const login = r.kind === 'auth_failure' || r.kind === 'auth_success' || r.kind === 'invalid_user'
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        const saved: Rule = http
          ? r
          : {
              ...r,
              conditions: {
                ...c,
                path: null,
                method: null,
                status: [],
                routed: null,
                host: null,
                userAgent: null,
                agents: [],
              },
            }
        save.mutate(saved, { onSuccess: onClose })
      }}
    >
      <Stack gap="sm">
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <TextInput
            label="Name"
            value={r.name}
            onChange={(e) => {
              set({ name: e.currentTarget.value })
            }}
            required
          />
          <Select
            label="Looks at"
            data={KIND_OPTIONS}
            value={r.kind}
            onChange={(v) => {
              if (v === null) return
              const kind = v
              // Only rules of successful logins and HTTP requests trust.
              set(
                kind !== 'auth_success' && kind !== 'http' && r.action === 'trust'
                  ? { kind, action: 'ban' }
                  : { kind },
              )
            }}
            allowDeselect={false}
          />
        </SimpleGrid>
        <Textarea
          label="Description"
          autosize
          minRows={1}
          value={r.description}
          onChange={(e) => {
            set({ description: e.currentTarget.value })
          }}
        />
        <MultiSelect
          label="Sources"
          description="Empty: every source"
          data={meta.data?.sources ?? []}
          value={r.sources}
          onChange={(v) => {
            set({ sources: v })
          }}
        />
        <Text fz={13} fw={650} mt={4}>
          Matches when
        </Text>
        <Text fz={12} c="var(--ink-dim)" mt={-8}>
          Patterns are regular expressions (anywhere in the text unless anchored); one starting with
          ! matches what the rest doesn’t.
        </Text>
        {http && (
          <>
            <TextInput
              label="Path"
              value={c.path ?? ''}
              onChange={(e) => {
                cond({ path: optional(e.currentTarget.value) })
              }}
              classNames={{ input: 'mono' }}
            />
            <SimpleGrid cols={{ base: 1, sm: 3 }}>
              <TextInput
                label="Method"
                value={c.method ?? ''}
                onChange={(e) => {
                  cond({ method: optional(e.currentTarget.value) })
                }}
                classNames={{ input: 'mono' }}
              />
              <TextInput
                label="Status"
                placeholder="401, 404"
                value={statusText}
                onChange={(e) => {
                  setStatusText(e.currentTarget.value)
                  cond({
                    status: e.currentTarget.value
                      .split(/[\s,]+/u)
                      .map(Number)
                      .filter((n) => Number.isInteger(n) && n > 0),
                  })
                }}
              />
              <Select
                label="Known host"
                data={[
                  { value: 'any', label: 'Either' },
                  { value: 'yes', label: 'Routed' },
                  { value: 'no', label: 'No route' },
                ]}
                value={c.routed === null ? 'any' : c.routed ? 'yes' : 'no'}
                onChange={(v) => {
                  cond({ routed: v === 'yes' ? true : v === 'no' ? false : null })
                }}
                allowDeselect={false}
              />
            </SimpleGrid>
            <TextInput
              label="Host"
              description="The host, or the proxy's route (app@docker) when the log has no host"
              value={c.host ?? ''}
              onChange={(e) => {
                cond({ host: optional(e.currentTarget.value) })
              }}
              classNames={{ input: 'mono' }}
            />
            <TextInput
              label="User agent"
              value={c.userAgent ?? ''}
              onChange={(e) => {
                cond({ userAgent: optional(e.currentTarget.value) })
              }}
              classNames={{ input: 'mono' }}
            />
            <MultiSelect
              label="User agent in list"
              description={
                agentLists.length === 0
                  ? 'No lists of user agents yet (Settings → Feeds: AI user agents)'
                  : 'Only requests whose user agent names one in these lists'
              }
              data={agentLists}
              value={c.agents}
              onChange={(v) => {
                cond({ agents: v })
              }}
            />
          </>
        )}
        {(login || http) && (
          <TextInput
            label="User"
            description={
              http ? 'The user name the proxy logged (Traefik: basic authentication’s)' : undefined
            }
            value={c.user ?? ''}
            onChange={(e) => {
              cond({ user: optional(e.currentTarget.value) })
            }}
            classNames={{ input: 'mono' }}
          />
        )}
        <TextInput
          label="What happened"
          description="The event as shown elsewhere, e.g. GET example.com/x → 404"
          value={c.what ?? ''}
          onChange={(e) => {
            cond({ what: optional(e.currentTarget.value) })
          }}
          classNames={{ input: 'mono' }}
        />
        <MultiSelect
          label="Listed in"
          description="Only addresses in one of these blocklists"
          data={addressLists}
          value={c.listed}
          onChange={(v) => {
            cond({ listed: v })
          }}
        />
        <Text fz={13} fw={650} mt={4}>
          Then
        </Text>
        <SegmentedControl<Action>
          data={[
            { value: 'ban', label: 'Ban' },
            { value: 'record', label: 'Record' },
            { value: 'allow', label: 'Allow' },
            ...(r.kind === 'auth_success' || http
              ? [{ value: 'trust' as const, label: 'Trust' }]
              : []),
          ]}
          value={r.action}
          fullWidth
          w={{ base: '100%', sm: 'auto' }}
          style={{ alignSelf: 'flex-start' }}
          onChange={(v) => {
            set({ action: v })
          }}
        />
        {r.action === 'allow' && (
          <Text fz={12} c="var(--ink-dim)">
            What this rule matches is recorded under it, and no other rule counts it.
          </Text>
        )}
        {r.action === 'trust' && (
          <Text fz={12} c="var(--ink-dim)">
            The address is trusted for as long as Settings → Ban durations says: no rule bans it
            meanwhile.
            {http &&
              ' Only for requests with a user to a host whose route enforces authentication (Host is required): elsewhere the client writes the user name. Requests answered 401 never trust.'}
          </Text>
        )}
        {(r.action === 'ban' || r.action === 'record') && (
          <Group align="flex-end" wrap="wrap">
            <NumberInput
              label="Times"
              min={1}
              value={r.threshold}
              onChange={(v) => {
                set({ threshold: Math.max(1, Number(v) || 1) })
              }}
              w={{ base: '100%', sm: 90 }}
            />
            <LengthInput
              label="Within"
              value={r.windowSecs}
              onChange={(windowSecs) => {
                set({ windowSecs })
              }}
            />
          </Group>
        )}
        {r.action === 'ban' && (
          <Group align="flex-end" wrap="wrap">
            <Select
              label="For"
              data={[
                { value: 'default', label: 'The default duration' },
                { value: 'secs', label: 'A duration of its own' },
                { value: 'forever', label: 'Until lifted' },
              ]}
              value={r.ban.type}
              onChange={(v) => {
                set({
                  ban:
                    v === 'secs'
                      ? { type: 'secs', secs: r.ban.type === 'secs' ? r.ban.secs : 30 * 86_400 }
                      : { type: v === 'forever' ? 'forever' : 'default' },
                })
              }}
              allowDeselect={false}
              w={{ base: '100%', sm: 200 }}
            />
            {r.ban.type === 'secs' && (
              <LengthInput
                label="Duration"
                value={r.ban.secs}
                onChange={(secs) => {
                  set({ ban: { type: 'secs', secs } })
                }}
              />
            )}
            <NumberInput
              label="IPv4 prefix"
              min={8}
              max={32}
              value={r.prefixV4}
              onChange={(v) => {
                set({ prefixV4: Number(v) || 32 })
              }}
              w={{ base: '100%', sm: 110 }}
            />
            <NumberInput
              label="IPv6 prefix"
              min={16}
              max={128}
              value={r.prefixV6}
              onChange={(v) => {
                set({ prefixV6: Number(v) || 64 })
              }}
              w={{ base: '100%', sm: 110 }}
            />
          </Group>
        )}
        {r.action === 'ban' && (
          <Text fz={12} c="var(--ink-dim)">
            A country, network or feed with a ban duration of its own sets it instead (Settings),
            and it grows for repeat offenders (Settings → Ban durations).
          </Text>
        )}
        <Group justify="flex-end" mt="sm">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={save.isPending}>
            Save
          </Button>
        </Group>
      </Stack>
    </form>
  )
}

/** A rule's buttons: move it up or down, edit it, delete it. */
function RuleActions({
  first,
  last,
  onMove,
  onEdit,
  onDelete,
}: {
  first: boolean
  last: boolean
  onMove: (by: number) => void
  onEdit: () => void
  onDelete: () => void
}) {
  return (
    <>
      <ActionIcon
        disabled={first}
        onClick={() => {
          onMove(-1)
        }}
        aria-label="Move up"
      >
        <IconArrowUp size={16} />
      </ActionIcon>
      <ActionIcon
        disabled={last}
        onClick={() => {
          onMove(1)
        }}
        aria-label="Move down"
      >
        <IconArrowDown size={16} />
      </ActionIcon>
      <ActionIcon onClick={onEdit} aria-label="Edit">
        <IconPencil size={16} />
      </ActionIcon>
      <ActionIcon color="red" onClick={onDelete} aria-label="Delete">
        <IconTrash size={16} />
      </ActionIcon>
    </>
  )
}

/** A rule's name, what it looks at and where: its title line. */
function RuleTitle({ r, fz }: { r: Rule; fz: number }) {
  return (
    <Group gap={8} style={{ rowGap: 4 }}>
      <Text fw={620} fz={fz} c={r.enabled ? 'var(--ink)' : 'var(--ink-faint)'}>
        {r.name}
      </Text>
      <Badge color="gray">{KIND_LABELS[r.kind]}</Badge>
      {r.sources.map((s) => (
        <Badge key={s} color="gray" variant="outline">
          {s}
        </Badge>
      ))}
    </Group>
  )
}

/** What a rule does, and its description. */
function RuleText({ r }: { r: Rule }) {
  return (
    <>
      <Text fz={13} c="var(--ink-dim)" mt={4}>
        {summary(r)}
      </Text>
      {r.description !== '' && (
        <Text fz={12} c="var(--ink-faint)" lineClamp={2}>
          {r.description}
        </Text>
      )}
    </>
  )
}

export function RulesScreen() {
  const rules = useRules()
  const defaults = useRulesDefaults()
  const phone = useTier() === 'phone'
  const [editing, setEditing] = useState<Rule | null>(null)
  const save = useAction('rule.save')
  const remove = useAction('rule.delete', 'Rule deleted')
  const order = useAction('rules.order')
  if (rules.error) return <Alert color="red">{rules.error.message}</Alert>
  const list = rules.data ?? []
  const move = (index: number, by: number) => {
    const ids = list.map((r) => r.id)
    const [id] = ids.splice(index, 1)
    if (id === undefined) return
    ids.splice(index + by, 0, id)
    order.mutate({ ids })
  }
  const missingDefaults = (defaults.data ?? []).filter((d) => !list.some((r) => r.name === d.name))
  const toggle = (r: Rule) => (
    <Switch
      checked={r.enabled}
      onChange={(e) => {
        save.mutate({ ...r, enabled: e.currentTarget.checked })
      }}
      aria-label={r.enabled ? `Turn ${r.name} off` : `Turn ${r.name} on`}
    />
  )
  return (
    <Stack gap="sm">
      <Group justify="space-between" align="flex-start" wrap="nowrap">
        <Stack gap={2} style={{ flex: 1, minWidth: 0 }}>
          {rules.data !== undefined && (
            <Text fz={13} c="var(--ink-dim)">
              {list.length === 1 ? '1 rule' : `${String(list.length)} rules`}, checked top to bottom
            </Text>
          )}
          <Explain label="How rules work">
            Every line of every source is matched against these, in this order. An event is recorded
            under the first rule it matches; every banning rule it matches counts it, unless an
            allow rule matches it too. Addresses on the allow list, and ones a trust rule trusts
            after a login, are never banned.
          </Explain>
        </Stack>
        <Group gap={0} wrap="nowrap">
          <Button
            leftSection={<IconPlus size={16} />}
            onClick={() => {
              setEditing(NEW_RULE)
            }}
            style={
              missingDefaults.length > 0
                ? { borderTopRightRadius: 0, borderBottomRightRadius: 0 }
                : undefined
            }
          >
            New rule
          </Button>
          {missingDefaults.length > 0 && (
            <Menu position="bottom-end">
              <Menu.Target>
                <ActionIcon
                  variant="filled"
                  color="brass"
                  size={36}
                  aria-label="Add a default rule"
                  style={{
                    borderTopLeftRadius: 0,
                    borderBottomLeftRadius: 0,
                    borderLeft: '1px solid var(--mantine-color-brass-7)',
                  }}
                >
                  <IconChevronDown size={16} />
                </ActionIcon>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Label>Add a default rule</Menu.Label>
                {missingDefaults.map((d) => (
                  <Menu.Item
                    key={d.name}
                    onClick={() => {
                      save.mutate(d)
                    }}
                  >
                    {d.name}
                  </Menu.Item>
                ))}
              </Menu.Dropdown>
            </Menu>
          )}
        </Group>
      </Group>
      {list.map((r, i) => {
        const actions = (
          <RuleActions
            first={i === 0}
            last={i === list.length - 1}
            onMove={(by) => {
              move(i, by)
            }}
            onEdit={() => {
              setEditing(r)
            }}
            onDelete={() => {
              if (window.confirm(`Delete the rule “${r.name}”?`)) remove.mutate({ id: r.id })
            }}
          />
        )
        // On a phone the text gets the card's whole width, and the switch and the buttons a row of their own
        // under it: beside them, a name would wrap in a narrow column.
        return phone ? (
          <div key={r.id} className={['panel', classes.card].join(' ')}>
            <div className={classes.body}>
              <RuleTitle r={r} fz={15} />
              <RuleText r={r} />
            </div>
            <div className={classes.footer}>
              {toggle(r)}
              <Text fz={12} c="var(--ink-faint)">
                {r.enabled ? 'On' : 'Off'}
              </Text>
              <div className={classes.actions}>{actions}</div>
            </div>
          </div>
        ) : (
          <ActionCard key={r.id} count={4} actions={actions}>
            <Group gap="sm" wrap="nowrap" align="flex-start" mih={28} pt={4}>
              {toggle(r)}
              <RuleTitle r={r} fz={14} />
            </Group>
            <RuleText r={r} />
          </ActionCard>
        )
      })}
      <Modal
        opened={editing !== null}
        onClose={() => {
          setEditing(null)
        }}
        title={editing?.id === 0 ? 'New rule' : 'Edit rule'}
        size="lg"
      >
        {editing !== null && (
          <Editor
            key={editing.id}
            rule={editing}
            onClose={() => {
              setEditing(null)
            }}
          />
        )}
      </Modal>
    </Stack>
  )
}
