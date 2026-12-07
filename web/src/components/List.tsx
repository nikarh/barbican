import { ActionIcon, Select, TextInput, Tooltip, type SelectProps } from '@mantine/core'
import { IconChevronRight, IconPlus, IconX } from '@tabler/icons-react'
import { useState, type ReactNode } from 'react'

import { DURATIONS, lengthInWords, parseLength } from '../lib/format'
import classes from './List.module.css'

// Every list of the settings is built from these: a section's name over a card of rows, each row what it is (a
// title, and a line under it that starts with what it does), its value at the right and its button; the last row
// adds to the list; a note under the card.

/** A section: its name, what it is for (shown, in a sentence or two, when that isn't plain), its card and a note. */
export function Section({
  title,
  description,
  footer,
  children,
}: {
  title: ReactNode
  description?: ReactNode
  footer?: ReactNode
  children: ReactNode
}) {
  return (
    <section className={classes.section}>
      <h2 className={classes.title}>{title}</h2>
      {description !== undefined && <div className={classes.description}>{description}</div>}
      <div className={classes.card}>{children}</div>
      {footer !== undefined && <div className={classes.footer}>{footer}</div>}
    </section>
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
      {action}
      {(href !== undefined || onClick !== undefined) && (
        <IconChevronRight size={18} className={classes.chevron} aria-hidden="true" />
      )}
    </>
  )
  if (href !== undefined)
    return (
      <a className={classes.row} data-link href={href}>
        {content}
      </a>
    )
  if (onClick !== undefined)
    return (
      <button type="button" className={classes.row} data-link onClick={onClick}>
        {content}
      </button>
    )
  return <div className={classes.row}>{content}</div>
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

/** A list's last row: adds to it, with a button (that opens a dialog) or, as `children`, a picker or an input. */
export function AddRow({
  label,
  onClick,
  href,
  children,
}: {
  label?: string
  onClick?: () => void
  href?: string
  children?: ReactNode
}) {
  if (children !== undefined) return <div className={classes.addPicker}>{children}</div>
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

/** The add row's picker: what is picked is added at once, and the picker is empty again. `extra` adds options for
 * what was typed (an AS number, say). */
export function AddPicker({
  onAdd,
  extra,
  data,
  ...props
}: Omit<SelectProps, 'value' | 'onChange' | 'searchValue' | 'onSearchChange' | 'data'> & {
  /** The options, in groups. */
  data: { group: string; items: { value: string; label: string }[] }[]
  onAdd: (value: string) => void
  extra?: (search: string) => { value: string; label: string }[]
}) {
  const [search, setSearch] = useState('')
  const more = extra?.(search) ?? []
  const all = more.length === 0 ? data : [{ group: 'Typed', items: more }, ...data]
  return (
    <Select
      leftSection={<IconPlus size={16} />}
      value={null}
      searchable
      searchValue={search}
      onSearchChange={setSearch}
      data={all}
      onChange={(v) => {
        if (v === null) return
        setSearch('')
        onAdd(v)
      }}
      maxDropdownHeight={320}
      comboboxProps={{ position: 'bottom-start' }}
      variant="unstyled"
      classNames={{ input: classes.addInput }}
      {...props}
    />
  )
}

const OTHER = 'other'

/** A duration picked from a few, or another one typed ("90d", "2 weeks") after picking "Other…". */
export function DurationPicker({
  value,
  onChange,
  'aria-label': ariaLabel,
  durations = DURATIONS,
}: {
  value: number
  onChange: (secs: number) => void
  'aria-label': string
  durations?: readonly number[]
}) {
  const [typing, setTyping] = useState<string | null>(null)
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
      comboboxProps={{ position: 'bottom-end', width: 160 }}
    />
  )
}
