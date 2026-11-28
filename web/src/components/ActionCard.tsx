import type { CSSProperties, ReactNode } from 'react'

import classes from './ActionCard.module.css'

/**
 * A card of a list (a rule, a blocklist) with its buttons (`count` of them, action icons) in its top-right corner.
 * Only the lines beside the buttons make room for them; the rest of the content gets the card's full width, so a
 * narrow card (a phone) doesn't squeeze its text into a column between a switch and the buttons.
 */
export function ActionCard({
  actions,
  count,
  children,
}: {
  actions: ReactNode
  count: number
  children: ReactNode
}) {
  // The stylesheet sizes the space from the number of actions.
  const space: CSSProperties & Record<'--actions', number> = { '--actions': count }
  return (
    <div className={['panel', classes.card].join(' ')}>
      <div className={classes.body}>
        <div className={classes.space} style={space} />
        {children}
      </div>
      <div className={classes.actions}>{actions}</div>
    </div>
  )
}
