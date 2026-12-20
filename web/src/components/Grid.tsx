import {
  CellStyleModule,
  InfiniteRowModelModule,
  ModuleRegistry,
  RowStyleModule,
  TooltipModule,
  themeQuartz,
  type ColDef,
  type GridApi,
  type ICellRendererParams,
  type GridReadyEvent,
  type IDatasource,
  type RowClickedEvent,
} from 'ag-grid-community'
import { Button, Skeleton, Text } from '@mantine/core'
import { IconAlertTriangle, IconInbox } from '@tabler/icons-react'
import { AgGridReact } from 'ag-grid-react'
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'

import { useShown } from '../lib/shown'
import { gridSpacing, useTier } from '../lib/columns'
import classes from './Grid.module.css'

ModuleRegistry.registerModules([
  InfiniteRowModelModule,
  CellStyleModule,
  RowStyleModule,
  TooltipModule,
])

/** The grids follow the page's own colors (CSS variables), in both schemes. The variables pick their value with
 * `light-dark()`, which follows `color-scheme`: the grid inherits the page's instead of setting its own (light). */
const gridTheme = themeQuartz.withParams({
  browserColorScheme: 'inherit',
  backgroundColor: 'var(--surface)',
  foregroundColor: 'var(--ink)',
  headerBackgroundColor: 'var(--surface)',
  headerTextColor: 'var(--ink-faint)',
  headerFontWeight: 650,
  headerFontSize: 12,
  borderColor: 'var(--hairline)',
  rowHoverColor: 'var(--row-hover)',
  accentColor: 'var(--accent)',
  fontFamily: 'inherit',
  fontSize: 13.5,
  rowHeight: 40,
  headerHeight: 38,
  wrapperBorderRadius: 'var(--mantine-radius-md)',
  oddRowBackgroundColor: 'var(--surface)',
  spacing: gridSpacing('desktop'),
  // A tooltip is a plain box under the pointer, without an arrow pointing at the cell.
  tooltipArrowSize: 0,
})
/** On a phone, cells are padded less: the columns' widths (`columnsFor`) count on it. */
const phoneGridTheme = gridTheme.withParams({ spacing: gridSpacing('phone') })

export interface PageResult<T> {
  rows: T[]
  total: number
}

/** What a grid shows when there are no rows: a title, and a hint (what to change, or why it's empty). */
export interface Empty {
  title: string
  hint?: ReactNode
}

/** How the first page of the current query went. */
type FirstPage = { query: string } & (
  | { state: 'rows' }
  | { state: 'empty' }
  | { state: 'error'; message: string }
)

/** The order picked by a sortable column's header: the column (its field) and the direction. */
export interface Sort {
  column: string
  descending: boolean
}

/** Rows shown before the first page is in: as many as a tall window shows. */
const PLACEHOLDER_ROWS = 30

/** A grid that loads its rows page by page as it scrolls (ag-grid's infinite row model). `fetch` gets an offset,
 * a limit and the order picked by a sortable column's header (`null`: the default one); whenever `query` changes
 * (filters), the grid starts over. Whenever `version` changes (the data changed), and whenever its kept screen shows
 * again, it fetches its rows again and shows the new ones in place of the old, without placeholders in between.
 * Until the first page is in, its rows are placeholders in the real columns, so nothing moves when the rows come;
 * then the rows, what `empty` says, or the error. It takes the height its parent (a `.fill` screen) has left, and
 * no less than a few rows. */
export function InfiniteGrid<T>({
  columns,
  fetch,
  query,
  version = '',
  empty,
  onRowClick,
  pageSize = 100,
}: {
  columns: ColDef<T>[]
  fetch: (offset: number, limit: number, sort: Sort | null) => Promise<PageResult<T>>
  query: string
  version?: string
  empty: Empty
  onRowClick?: (row: T) => void
  pageSize?: number
}) {
  const api = useRef<GridApi<T> | null>(null)
  const fetchRef = useRef(fetch)
  useEffect(() => {
    fetchRef.current = fetch
  }, [fetch])
  // The query the grid's rows are of: an answer to an earlier one says nothing about the first page.
  const queryRef = useRef(query)
  const [first, setFirst] = useState<FirstPage | null>(null)

  const datasource = useMemo<IDatasource>(
    () => ({
      getRows: (params) => {
        const limit = params.endRow - params.startRow
        const asked = queryRef.current
        const report = (page: FirstPage) => {
          if (params.startRow === 0 && asked === queryRef.current) setFirst(page)
        }
        const by = params.sortModel[0]
        const sort = by === undefined ? null : { column: by.colId, descending: by.sort === 'desc' }
        fetchRef.current(params.startRow, limit, sort).then(
          (page) => {
            const last = params.startRow + page.rows.length >= page.total ? page.total : -1
            params.successCallback(page.rows, last)
            report({ query: asked, state: last === 0 ? 'empty' : 'rows' })
          },
          (e: unknown) => {
            params.failCallback()
            report({
              query: asked,
              state: 'error',
              message: e instanceof Error ? e.message : String(e),
            })
          },
        )
      },
    }),
    [],
  )

  useEffect(() => {
    queryRef.current = query
    api.current?.setGridOption('datasource', datasource)
  }, [query, datasource])

  // Fresh rows, in place: after the data changed, and when the screen shows again (it was kept as it was).
  const shown = useShown()
  const seen = useRef({ version, shown })
  useEffect(() => {
    const before = seen.current
    seen.current = { version, shown }
    if (shown && (version !== before.version || !before.shown)) api.current?.refreshInfiniteCache()
  }, [version, shown])

  const onReady = useCallback(
    (e: GridReadyEvent<T>) => {
      api.current = e.api
      e.api.setGridOption('datasource', datasource)
    },
    [datasource],
  )

  const onClick = useCallback(
    (e: RowClickedEvent<T>) => {
      if (e.data !== undefined) onRowClick?.(e.data)
    },
    [onRowClick],
  )

  const retry = () => {
    setFirst(null)
    api.current?.setGridOption('datasource', datasource)
  }

  const defaultColDef = useMemo<ColDef<T>>(
    () => ({
      sortable: false,
      resizable: true,
      suppressMovable: true,
      // Lists start with the most (or the latest) first.
      sortingOrder: ['desc', 'asc'],
    }),
    [],
  )
  // Until a row has its data, each cell is a placeholder.
  const columnDefs = useMemo(
    () =>
      columns.map((c) => ({
        ...c,
        cellRendererSelector: (p: ICellRendererParams<T>) =>
          p.data === undefined ? { component: Placeholder } : c.cellRendererSelector?.(p),
      })),
    [columns],
  )

  const tier = useTier()
  const state = first?.query === query ? first : null
  return (
    <div className={classes.grid}>
      <AgGridReact<T>
        theme={tier === 'phone' ? phoneGridTheme : gridTheme}
        columnDefs={columnDefs}
        defaultColDef={defaultColDef}
        rowModelType="infinite"
        cacheBlockSize={pageSize}
        maxBlocksInCache={20}
        infiniteInitialRowCount={PLACEHOLDER_ROWS}
        onGridReady={onReady}
        onRowClicked={onClick}
        {...(onRowClick ? { rowStyle: { cursor: 'pointer' } } : {})}
        suppressCellFocus
        suppressNoRowsOverlay
        // A tooltip shows under the pointer and goes after 10 seconds.
        tooltipAnchor="pointer"
        tooltipPosition="bottom-start"
        tooltipOffset={{ vertical: 18, horizontal: 0 }}
        tooltipHideDelay={10_000}
      />
      {state?.state === 'empty' && (
        <div className={classes.overlay}>
          <div className={classes.message}>
            <IconInbox size={28} stroke={1.5} className={classes.icon} />
            <Text fw={620} fz={15}>
              {empty.title}
            </Text>
            {empty.hint !== undefined && (
              <Text fz={13} c="var(--ink-dim)" maw={360}>
                {empty.hint}
              </Text>
            )}
          </div>
        </div>
      )}
      {state?.state === 'error' && (
        <div className={classes.overlay}>
          <div className={classes.message}>
            <IconAlertTriangle size={28} stroke={1.5} color="var(--status-bad)" />
            <Text fw={620} fz={15}>
              Couldn’t load this
            </Text>
            <Text fz={13} c="var(--ink-dim)" maw={420} style={{ overflowWrap: 'anywhere' }}>
              {state.message}
            </Text>
            <Button variant="default" size="xs" mt={4} onClick={retry}>
              Try again
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}

/** A cell of a row still loading: a bar of a width that varies from row to row and column to column, as text
 * does. */
function Placeholder<T>({ node, column, colDef }: ICellRendererParams<T>) {
  const row = node.rowIndex ?? 0
  const id = column?.getColId() ?? ''
  let col = 7
  for (const c of id) col = (col * 31 + (c.codePointAt(0) ?? 0)) % 997
  return (
    <div className={classes.placeholder} data-end={colDef?.type === 'rightAligned' || undefined}>
      <Skeleton height={9} radius="xl" width={`${String(40 + ((row * 7 + col * 13) % 45))}%`} />
    </div>
  )
}
