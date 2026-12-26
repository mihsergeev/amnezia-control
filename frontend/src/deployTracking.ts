import type { DeployStatus } from './api'

/** The answer to "start" was lost: the installation may or may not have begun. */
export type LostStart = { polls: number; first: string | null }

// about five minutes: a start can wait that long for another task on the node
const MAX_LOST_POLLS = 100

/** The node may still hold the log of an earlier run, so its "done" means nothing
 * until the log changes. "gone" - nothing has started, stop asking. */
export function trackLostStart(lost: LostStart, status: Pick<DeployStatus, 'state' | 'log'>): 'fresh' | 'stale' | 'gone' {
  const seen = `${status.state}\n${status.log}`
  lost.first ??= seen
  if (seen !== lost.first) return 'fresh'
  lost.polls += 1
  return lost.polls < MAX_LOST_POLLS ? 'stale' : 'gone'
}
