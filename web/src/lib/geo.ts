import type { GeoDatabase, GeoStatus } from '../api/generated/model'

/** In use, missing, failing or not configured. */
export function state(db: GeoDatabase): { ok: boolean; label: string } {
  if (db.path === null) return { ok: false, label: 'Not configured' }
  if (db.kind === null) return { ok: false, label: db.written === null ? 'Missing' : 'Unreadable' }
  if (db.error !== null) return { ok: false, label: 'Download failing' }
  return { ok: true, label: 'In use' }
}

/** The databases' state in a line: "Both in use", or what is wrong with them. */
export function geoSummary(geo: GeoStatus): string {
  const wrong = (
    [
      ['Countries', geo.country],
      ['Networks', geo.asn],
    ] as const
  )
    .map(([title, db]) => [title, state(db)] as const)
    .filter(([, s]) => !s.ok)
  if (wrong.length === 0) return 'Countries and networks known'
  return wrong.map(([title, s]) => `${title}: ${s.label.toLowerCase()}`).join(' · ')
}
