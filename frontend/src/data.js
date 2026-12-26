// The proxy keeps the browser and FastAPI on a single local origin.
export async function api(path, body) {
  const options = body ? {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body),
  } : {}
  const response = await fetch('/api' + path, {...options, signal: AbortSignal.timeout(20000)})
  const value = await response.json().catch(() => null)
  if (!response.ok || value === null) {
    throw new Error(typeof value?.detail === 'string' ? value.detail :
      'Unable to reach GuardCrew. Check that FastAPI is running on port 8001.')
  }
  return value
}

export const ruleNames = {
  new_country: 'Unfamiliar country', new_device: 'Unrecognized device',
  recent_failures: 'Multiple failed logins', mfa_method_added: 'MFA method added',
}
export const alertName = alert => alert.rules.map(rule => ruleNames[rule] || rule).join(' · ') || 'Routine login'
export const title = value => value.toLowerCase().replaceAll('_', ' ').replace(/^./, s => s.toUpperCase())
export const countryName = code => {
  try { return new Intl.DisplayNames('en', {type: 'region'}).of(code) }
  catch { return code }
}
export const date = (value, options = {month:'short',day:'numeric'}) =>
  new Date(value).toLocaleString('en-US', { timeZone: 'UTC', ...options })
export const clock = value => date(value, {hour:'2-digit',minute:'2-digit',hourCycle:'h23'})
export const stamp = value => date(value) + ', ' + clock(value)
export const searchAlerts = (alerts, query) => {
  const term = query.trim().toLowerCase()
  return alerts.filter(a => [a.user, a.username, a.alert_id, a.ip_address, a.device, a.city,
    countryName(a.country), a.risk_level, alertName(a)].join(' ').toLowerCase().includes(term))
}

// Use the newest simulated timestamp, not the workstation's current date.
export function loginBuckets(activity, days) {
  if (!activity.length) return []
  const hour = 3600000
  const hours = days === 1 ? 1 : days === 7 ? 6 : 24
  const latest = activity.reduce((t, event) => Math.max(t, Date.parse(event.time)), 0)
  // Align the week to calendar dates. A rolling 28-day window also includes
  // the first Brisbane login, which falls on the previous date in UTC.
  const snap = days === 7 ? 24 * hour : hour
  const start = (Math.floor(latest / snap) + 1) * snap - days * 24 * hour
  const buckets = Array.from({length: days * 24 / hours}, (_, i) => ({
    time: start + i * hours * hour, success: 0, failed: 0,
  }))
  for (const item of activity) {
    const bucket = buckets[Math.floor((Date.parse(item.time) - start) / (hours * hour))]
    if (!bucket) continue
    if (item.type === 'login_success') bucket.success++
    if (item.type === 'login_failure') bucket.failed++
  }
  return buckets
}

export function download(report) {
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {type:'application/json'}))
  link.download = 'guardcrew-' + report.report_id + '.json'
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}
