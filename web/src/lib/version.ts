// Versions as people read them: a release's number, a build of main's commit.

/** `0.2.0` for a release; for a build of main (`0.2.0-dev.205+abc1234`), its commit: `abc1234`. */
export function shortVersion(version: string): string {
  const commit = version.split('+')[1]
  return commit === undefined || commit === '' ? version : commit
}
