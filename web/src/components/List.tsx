import { ActionIcon, Modal, Select, TextInput, Tooltip } from '@mantine/core'
import { IconChevronRight, IconPlus, IconSearch, IconWorld, IconX } from '@tabler/icons-react'
import { useState, type ReactNode } from 'react'

import { useTier } from '../lib/columns'
import { DURATIONS, flag, lengthInWords, parseLength } from '../lib/format'
import classes from './List.module.css'

// Every list of the settings is built from these. On a phone: a section's name over a card of rows, each row what it
// is (a title, and a line under it that starts with what it does), its value at the right and its button; the last
// row adds to the list; a note under the card. Wider: a heading with a hairline under it, then either labelled fields
// (a form) or a bordered box of rows whose header says how many there are and holds what adds to it.

/** A section: its name, what it is for (shown, in a sentence or two, when that isn't plain), its rows and a note.
 * Wider than a phone: `form` puts its children (`Field`s) under the heading without a box; `header` names the box's
 * contents in its header row (a count), and `add` is at the right of it (on a phone, the last row); `lone` leaves out
 * the heading, for a page of one section, which the page's own heading names. */
export function Section({
  title,
  description,
  footer,
  header,
  add,
  form = false,
  lone = false,
  children,
}: {
  title: ReactNode
  description?: ReactNode
  footer?: ReactNode
  header?: ReactNode
  add?: ReactNode
  form?: boolean
  lone?: boolean
  children?: ReactNode
}) {
  const phone = useTier() === 'phone'
  if (phone)
    return (
      <section className={classes.section}>
        <h2 className={classes.title}>{title}</h2>
        {description !== undefined && <div className={classes.description}>{description}</div>}
        <div className={classes.card}>
          {children}
          {add}
        </div>
        {footer !== undefined && <div className={classes.footer}>{footer}</div>}
      </section>
    )
  return (
    <section className={classes.wide} data-lone={lone || undefined}>
      {!lone && <h2 className={classes.subhead}>{title}</h2>}
      {description !== undefined && <div className={classes.lede}>{description}</div>}
      {form ? (
        <div className={classes.fields}>{children}</div>
      ) : (
        <div className={classes.box}>
          {(header !== undefined || add !== undefined) && (
            <div className={classes.boxHeader}>
              <div className={classes.boxTitle}>{header}</div>
              {add !== undefined && <div className={classes.boxAdd}>{add}</div>}
            </div>
          )}
          {children}
        </div>
      )}
      {footer !== undefined && <div className={classes.note}>{footer}</div>}
    </section>
  )
}

/** A single setting. On a phone, a row of its section's card, with the control at the right; wider, a labelled
 * field: the label, the control under it, and what it does under that. */
export function Field({
  label,
  help,
  children,
}: {
  label: ReactNode
  help?: ReactNode
  children: ReactNode
}) {
  const phone = useTier() === 'phone'
  if (phone) return <Row title={label} sub={help} value={children} />
  return (
    <div className={classes.field}>
      <div className={classes.fieldLabel}>{label}</div>
      <div className={classes.fieldControl}>{children}</div>
      {help !== undefined && <div className={classes.fieldHelp}>{help}</div>}
    </div>
  )
}

/** A row: what it is (`lead`, a flag or an icon; `title`; `sub`, a line under it) and, at the right, `value` and
 * `action`. With `href` or `onClick` the whole row opens something, and shows a chevron. */
export function Row({
  lead,
  title,
  sub,
  value,
  action,
  href,
  onClick,
}: {
  lead?: ReactNode
  title: ReactNode
  sub?: ReactNode
  value?: ReactNode
  action?: ReactNode
  href?: string
  onClick?: () => void
}) {
  const content = (
    <>
      {lead !== undefined && <span className={classes.lead}>{lead}</span>}
      <span className={classes.text}>
        <span className={classes.rowTitle}>{title}</span>
        {sub !== undefined && sub !== null && <span className={classes.sub}>{sub}</span>}
      </span>
      {value !== undefined && <span className={classes.value}>{value}</span>}
      {/* In a wide card, a column as wide in every row, empty or not, so the values line up. */}
      <span className={classes.slot}>
        {action}
        {(href !== undefined || onClick !== undefined) && (
          <IconChevronRight size={18} className={classes.chevron} aria-hidden="true" />
        )}
      </span>
    </>
  )
  const controls = value !== undefined || undefined
  if (href !== undefined)
    return (
      <a className={classes.row} data-link data-value={controls} href={href}>
        {content}
      </a>
    )
  if (onClick !== undefined)
    return (
      <button
        type="button"
        className={classes.row}
        data-link
        data-value={controls}
        onClick={onClick}
      >
        {content}
      </button>
    )
  return (
    <div className={classes.row} data-value={controls}>
      {content}
    </div>
  )
}

/** A row's line of facts, apart by dots: each is kept whole, and one that doesn't fit starts the next line, with no
 * dot before it. */
export function Facts({ items }: { items: ReactNode[] }) {
  return (
    <span className={classes.facts}>
      <span className={classes.factsLine}>
        {items.map((item, i) => (
          // oxlint-disable-next-line react/no-array-index-key -- the facts are a fixed line, never reordered
          <span key={i} className={[classes.fact, 'num'].join(' ')}>
            {item}
          </span>
        ))}
      </span>
    </span>
  )
}

/** A row's remove button. */
export function RemoveButton({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <Tooltip label={label} openDelay={400}>
      <ActionIcon
        className={classes.remove}
        variant="subtle"
        color="gray"
        size={32}
        onClick={onClick}
        aria-label={label}
      >
        <IconX size={16} />
      </ActionIcon>
    </Tooltip>
  )
}

/** A list's last row: adds to it, with a button that opens a dialog or a picker. */
export function AddRow({
  label,
  onClick,
  href,
}: {
  label: string
  onClick?: () => void
  href?: string
}) {
  const content = (
    <>
      <IconPlus size={16} />
      {label}
    </>
  )
  return href === undefined ? (
    <button type="button" className={classes.add} onClick={onClick}>
      {content}
    </button>
  ) : (
    <a className={classes.add} href={href}>
      {content}
    </a>
  )
}

/** What an empty list means, in its card. */
export function Empty({ children }: { children: ReactNode }) {
  return <div className={classes.empty}>{children}</div>
}

/** An option of a picker; a country's or a continent's value ends in its code (`country:CA`), which shows its flag
 * and can be searched for. */
export interface PickerOption {
  value: string
  label: string
}

function codeOf(value: string): string {
  return value.slice(value.indexOf(':') + 1)
}

/** The add row: what is picked is added at once. `extra` adds options for what was typed (an AS number, say).
 * Wider than a phone, a field in the row that lists what matches as it is typed. On a phone, a button that opens
 * the list, with a search field over it, as the whole screen; the keyboard opens only when the field is tapped. */
export function AddPicker({
  label,
  data,
  onAdd,
  extra,
  empty = 'Nothing found',
  placeholder = `${label}…`,
}: {
  label: string
  /** The field's, wider than a phone, if the label doesn't fit in it. */
  placeholder?: string
  data: { group: string; items: PickerOption[] }[]
  onAdd: (value: string) => void
  extra?: (search: string) => PickerOption[]
  empty?: string
}) {
  const [open, setOpen] = useState(false)
  const [search, setSearch] = useState('')
  const phone = useTier() === 'phone'
  const q = search.trim().toLowerCase()
  const matches = (o: PickerOption) =>
    q === '' || o.label.toLowerCase().includes(q) || codeOf(o.value).toLowerCase() === q
  const typed = extra?.(search) ?? []
  const groups = [...(typed.length > 0 ? [{ group: 'Typed', items: typed }] : []), ...data]
    .map(({ group, items }) => ({
      group,
      items: items.filter((o) => typed.includes(o) || matches(o)),
    }))
    .filter((g) => g.items.length > 0)
  const close = () => {
    setOpen(false)
    setSearch('')
  }
  if (!phone)
    return (
      <Select
        className={classes.addSearch}
        comboboxProps={{ width: 360, position: 'bottom-start' }}
        placeholder={placeholder}
        aria-label={label}
        searchable
        value={null}
        searchValue={search}
        onSearchChange={setSearch}
        data={groups}
        filter={({ options }) => options}
        nothingFoundMessage={empty}
        maxDropdownHeight={360}
        leftSection={<IconSearch size={15} />}
        renderOption={({ option }) => (
          <span className={classes.optionInline}>
            <OptionLabel value={option.value} label={option.label} />
          </span>
        )}
        onChange={(v) => {
          setSearch('')
          if (v !== null) onAdd(v)
        }}
      />
    )
  return (
    <>
      <AddRow
        label={label}
        onClick={() => {
          setOpen(true)
        }}
      />
      <Modal opened={open} onClose={close} title={label} fullScreen={phone} size="md">
        <TextInput
          placeholder="Search"
          aria-label="Search"
          leftSection={<IconSearch size={16} />}
          value={search}
          onChange={(e) => {
            setSearch(e.currentTarget.value)
          }}
          mb="sm"
        />
        {groups.length === 0 && <div className={classes.empty}>{empty}</div>}
        {groups.map((g) => (
          <div key={g.group} className={classes.pickerGroup}>
            <div className={classes.title}>{g.group}</div>
            <div className={classes.card}>
              {g.items.map((o) => {
                return (
                  <button
                    key={o.value}
                    type="button"
                    className={classes.option}
                    onClick={() => {
                      close()
                      onAdd(o.value)
                    }}
                  >
                    <OptionLabel value={o.value} label={o.label} />
                  </button>
                )
              })}
            </div>
          </div>
        ))}
      </Modal>
    </>
  )
}

/** An option to pick: a country's or a continent's after its flag, with its code at the right. */
function OptionLabel({ value, label }: PickerOption) {
  const code = codeOf(value)
  const place = /^(country|continent):/u.test(value)
  return (
    <>
      {place && (
        <span className={classes.optionFlag} aria-hidden="true">
          {value.startsWith('continent:') ? <IconWorld size={17} stroke={1.6} /> : flag(code)}
        </span>
      )}
      <span className={classes.optionLabel}>{label}</span>
      {place && <span className={classes.optionCode}>{code}</span>}
    </>
  )
}

const OTHER = 'other'

/** A duration picked from a few, or another one typed ("90d", "2 weeks") after picking "Other…". With `remove`, the
 * button that removes its row: on a phone in it, where its arrow would be, so the picker is as wide as the others;
 * wider, beside it, at the right edge of the row like the other rows' buttons. */
export function DurationPicker({
  value,
  onChange,
  'aria-label': ariaLabel,
  durations = DURATIONS,
  remove,
}: {
  value: number
  onChange: (secs: number) => void
  'aria-label': string
  durations?: readonly number[]
  remove?: { label: string; onClick: () => void }
}) {
  const [typing, setTyping] = useState<string | null>(null)
  const phone = useTier() === 'phone'
  if (!phone && remove !== undefined)
    return (
      <>
        <DurationPicker
          value={value}
          onChange={onChange}
          aria-label={ariaLabel}
          durations={durations}
        />
        <RemoveButton label={remove.label} onClick={remove.onClick} />
      </>
    )
  if (typing !== null) {
    const parsed = parseLength(typing)
    const done = () => {
      if (parsed !== null && parsed > 0 && parsed !== value) onChange(parsed)
      setTyping(null)
    }
    return (
      <TextInput
        aria-label={ariaLabel}
        value={typing}
        // Opened by picking "Other…": typing starts at once.
        ref={(input) => {
          input?.focus()
        }}
        placeholder="e.g. 90d, 12h, 2 weeks"
        error={parsed === null && typing.trim() !== ''}
        onChange={(e) => {
          setTyping(e.currentTarget.value)
        }}
        onBlur={done}
        onKeyDown={(e) => {
          if (e.key === 'Enter') done()
          if (e.key === 'Escape') setTyping(null)
        }}
        className={classes.duration}
      />
    )
  }
  const secs = durations.includes(value)
    ? [...durations]
    : [...durations, value].toSorted((a, b) => a - b)
  return (
    <Select
      aria-label={ariaLabel}
      data={[
        ...secs.map((s) => ({ value: String(s), label: lengthInWords(s) })),
        { value: OTHER, label: 'Other…' },
      ]}
      value={String(value)}
      onChange={(v) => {
        if (v === OTHER) setTyping('')
        else if (v !== null && Number(v) !== value) onChange(Number(v))
      }}
      allowDeselect={false}
      className={classes.duration}
      comboboxProps={{ position: 'bottom-end' }}
      {...(remove === undefined
        ? {}
        : {
            rightSection: (
              <Tooltip label={remove.label} openDelay={400}>
                <ActionIcon
                  className={classes.remove}
                  variant="subtle"
                  color="gray"
                  size={24}
                  onClick={remove.onClick}
                  aria-label={remove.label}
                >
                  <IconX size={14} />
                </ActionIcon>
              </Tooltip>
            ),
            rightSectionPointerEvents: 'all' as const,
          })}
    />
  )
}
