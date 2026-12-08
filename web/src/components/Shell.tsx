import {
  IconAdjustments,
  IconArrowLeft,
  IconGauge,
  IconListDetails,
  IconShieldX,
  IconTimeline,
  IconUsers,
} from '@tabler/icons-react'
import type { ReactNode } from 'react'

import { useConnection, useMeta } from '../api/hooks'
import { goBack, usePageHeaderShown } from '../lib/back'
import { href, type Screen } from '../lib/router'
import { useTabBarAutoHide } from '../lib/useTabBarAutoHide'
import { ConnectionBanner } from './ConnectionBanner'
import classes from './Shell.module.css'
import { Version } from './Version'

interface Tab {
  screen: Screen
  label: string
  icon: typeof IconGauge
  /** Shown in the phone's tab bar (five fit). */
  phone: boolean
}

const TABS: Tab[] = [
  { screen: 'overview', label: 'Overview', icon: IconGauge, phone: true },
  { screen: 'addresses', label: 'Addresses', icon: IconUsers, phone: true },
  { screen: 'bans', label: 'Bans', icon: IconShieldX, phone: true },
  { screen: 'events', label: 'Events', icon: IconTimeline, phone: false },
  { screen: 'rules', label: 'Rules', icon: IconListDetails, phone: true },
  { screen: 'settings', label: 'Settings', icon: IconAdjustments, phone: true },
]

export function Logo() {
  return (
    <svg viewBox="0 0 32 32" width="18" height="18" aria-hidden="true">
      <path
        d="M7 26V11l3-2v3h3V8l3-2 3 2v4h3V9l3 2v15h-6v-6a3 3 0 0 0-6 0v6z"
        fill="currentColor"
      />
    </svg>
  )
}

export function Shell({ screen, children }: { screen: Screen; children: ReactNode }) {
  const connection = useConnection()
  const meta = useMeta()
  const tabBarHidden = useTabBarAutoHide(screen)
  const page = usePageHeaderShown()
  // Not connected for a while: say so, and that what's shown isn't live. Until then it's only connecting (again).
  const offline = connection.state !== 'open' && connection.down
  let dot: 'open' | 'connecting' | 'closed' = 'open'
  let status = 'Live'
  if (offline) {
    dot = 'closed'
    status = 'Offline'
  } else if (connection.state !== 'open') {
    dot = 'connecting'
    status = 'Connecting…'
  }
  return (
    <>
      <header className={classes.header}>
        <div className={classes.headerInner} data-page={page === null ? undefined : true}>
          {/* On a phone, a page opened from another shows the way back and its name in place of the app's. */}
          {page !== null && (
            <div className={classes.page}>
              <button
                type="button"
                className={classes.back}
                aria-label="Back"
                onClick={() => {
                  goBack(page.parent)
                }}
              >
                <IconArrowLeft size={20} />
              </button>
              <h1 className={classes.pageTitle}>{page.title}</h1>
            </div>
          )}
          <a className={classes.brand} href={href('overview')}>
            <span className={classes.brandMark}>
              <Logo />
            </span>
            Barbican
          </a>
          <nav className={classes.nav} aria-label="Main">
            {TABS.map(({ screen: s, label, icon: Icon }) => (
              <a
                key={s}
                className={classes.navLink}
                href={href(s)}
                aria-current={s === screen ? 'page' : undefined}
              >
                <Icon size={16} stroke={1.8} />
                {label}
              </a>
            ))}
          </nav>
          <div className={classes.spacer} />
          {meta.data !== undefined && <Version meta={meta.data} />}
          {/* A dot, its colour the connection's state; it pulses each time the hub pushes an update. The
              remount (key) restarts the pulse. */}
          <div className={classes.connection} role="status" title={status} aria-label={status}>
            <span
              key={connection.received}
              className={classes.dot}
              data-state={dot}
              data-pulse={connection.received > 0 || undefined}
            />
          </div>
        </div>
      </header>
      <main className={classes.main}>
        {offline && <ConnectionBanner connection={connection} />}
        <div className={classes.content} data-stale={offline || undefined}>
          {children}
        </div>
      </main>
      <nav className={classes.tabbar} aria-label="Main" data-hidden={tabBarHidden}>
        {TABS.filter((t) => t.phone).map(({ screen: s, label, icon: Icon }) => (
          <a
            key={s}
            className={classes.tab}
            href={href(s)}
            aria-current={s === screen ? 'page' : undefined}
          >
            <Icon size={22} stroke={1.7} />
            {label}
          </a>
        ))}
      </nav>
    </>
  )
}
