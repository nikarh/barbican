// Why the WebSocket fails. A browser doesn't tell a page why a WebSocket handshake failed, so after one does the UI
// asks the same path over plain HTTP, through whatever is in front of the hub: the hub refuses it (403, `forbidden`)
// when it didn't come from a trusted proxy (`ui.trusted_proxies`) naming a user (`ui.user_header`); a request it
// accepts gets the answer that a plain GET isn't a WebSocket upgrade (400).

export type Problem =
  /** Plain HTTP reaches the hub, which accepts the request, yet the WebSocket fails. */
  | { kind: 'answers' }
  /** The hub refused the request: it didn't come from a trusted proxy, or named no user. */
  | { kind: 'refused' }
  /** Something in front of Barbican answered with an error status. */
  | { kind: 'gateway'; status: number }
  /** The authenticating proxy in front wants a sign-in: it redirected, or answered 401. */
  | { kind: 'signin' }
  /** Something answered that isn't Barbican. */
  | { kind: 'foreign' }
  /** Nothing answers at all. */
  | { kind: 'server' }

const TIMEOUT_MS = 5_000

export async function diagnose(base: string): Promise<Problem> {
  let response: Response
  try {
    response = await fetch(`${base}api/ws`, {
      cache: 'no-store',
      // A redirect is a sign-in page elsewhere: followed, it would fail as a cross-origin request.
      redirect: 'manual',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    })
  } catch {
    return { kind: 'server' }
  }
  if (response.type === 'opaqueredirect' || response.status === 401) {
    return { kind: 'signin' }
  }
  const body = await response.text().catch(() => '')
  if (response.status === 403 && body === 'forbidden\n') return { kind: 'refused' }
  if (response.status === 400 && /upgrade/iu.test(body)) return { kind: 'answers' }
  if (!response.ok) return { kind: 'gateway', status: response.status }
  return { kind: 'foreign' }
}
