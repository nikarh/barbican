import classes from './List.module.css'

/** The columns of an add row, to put its fields in (see `AddInline`). */
export const addColumns = {
  title: classes.addTitle,
  sub: classes.addSub,
  value: classes.addValue,
  slot: classes.slot,
}

/** A control in a row's value: as wide as every other one (the column's width in a wide card). */
export const valueControl = classes.duration
