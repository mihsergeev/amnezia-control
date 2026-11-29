import { getSessionGeneration } from './authSession'

// Keep only run IDs in the SPA so closing a dialog leaves a sent link usable.
const savedRuns = new Map<string, string>()
let session = ''

export function clearClientDiagnosticRuns() {
  savedRuns.clear()
}

export function resumeClientDiagnostic(key: string) {
  const current = getSessionGeneration()
  if (session !== current) {
    clearClientDiagnosticRuns()
    session = current
  }
  return savedRuns.get(key) ?? null
}

export function rememberClientDiagnostic(key: string, id: string, startedIn: string) {
  if (getSessionGeneration() !== startedIn || session !== startedIn) return
  savedRuns.delete(key)
  savedRuns.set(key, id)
  if (savedRuns.size > 128) savedRuns.delete(savedRuns.keys().next().value!)
}

export function forgetClientDiagnostic(key: string, id: string) {
  if (savedRuns.get(key) === id) savedRuns.delete(key)
}
