// The header's version: the release, or the commit of a build of main. It opens the full versions of the agent and of
// the `barbican ui-proxy` that serves the UI; when they differ, it turns amber with a ⚠ and says which to update.

import { Popover } from '@mantine/core'
import { IconAlertTriangle } from '@tabler/icons-react'

import type { Meta } from '../api/generated/model'
import { older, shortVersion } from '../lib/version'
import classes from './Shell.module.css'

export function Version({ meta }: { meta: Meta }) {
  const proxy = meta.proxyVersion
  const mismatch = proxy !== null && proxy !== meta.version
  const stale = proxy === null ? null : older(meta.version, proxy)
  return (
    <Popover position="bottom-end" width={300} shadow="md" withArrow>
      <Popover.Target>
        <button
          type="button"
          className={classes.version}
          data-mismatch={mismatch || undefined}
          aria-label={
            mismatch
              ? `Version ${meta.version}: the agent and the UI proxy differ`
              : `Version ${meta.version}`
          }
        >
          {mismatch && <IconAlertTriangle size={14} stroke={2} aria-hidden />}
          {shortVersion(meta.version)}
        </button>
      </Popover.Target>
      <Popover.Dropdown className={classes.versionPopover}>
        <dl className={classes.versions}>
          <dt>Agent (host package)</dt>
          <dd>{meta.version}</dd>
          {proxy !== null && (
            <>
              <dt>UI proxy (container)</dt>
              <dd>{proxy}</dd>
            </>
          )}
        </dl>
        {mismatch && (
          <p className={classes.versionWarning}>
            The agent and the UI proxy are different builds: the UI comes from the proxy, and may
            not understand the agent. {stale === 'a' && 'Update the agent’s package on the host.'}
            {stale === 'b' && 'Update the UI proxy’s container.'}
            {stale === null && 'Run the same version of both.'}
          </p>
        )}
      </Popover.Dropdown>
    </Popover>
  )
}
