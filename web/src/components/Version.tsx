// The header's version: the release, or the commit of a build of main. It opens the full version.

import { Popover } from '@mantine/core'

import type { Meta } from '../api/generated/model'
import { shortVersion } from '../lib/version'
import classes from './Shell.module.css'

export function Version({ meta }: { meta: Meta }) {
  return (
    <Popover position="bottom-end" width={300} shadow="md" withArrow>
      <Popover.Target>
        <button type="button" className={classes.version} aria-label={`Version ${meta.version}`}>
          {shortVersion(meta.version)}
        </button>
      </Popover.Target>
      <Popover.Dropdown className={classes.versionPopover}>
        <dl className={classes.versions}>
          <dt>barbican hub</dt>
          <dd>{meta.version}</dd>
        </dl>
      </Popover.Dropdown>
    </Popover>
  )
}
