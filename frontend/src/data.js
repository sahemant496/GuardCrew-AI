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
  flagged_download:'Suspicious download', malicious_file_hash:'Known malicious file',
  outbound_anomaly:'Unusual outbound traffic', vpn_approved:'Approved VPN',
}
export const alertName = alert => alert.rules.map(rule => ruleNames[rule] || rule).join(' · ') ||
  (alert.has_gaps||alert.history_status==='INSUFFICIENT_HISTORY'?'Partial evidence':'Routine login')
export const title = value => value.toLowerCase().replaceAll('_', ' ').replace(/^./, s => s.toUpperCase())

// Only attach directory details when the saved event still matches the simulation.
export function matchingHistory(report, records) {
  if (!['stream','windows'].includes(report.evidence_source)) return []
  const saved = new Map(report.evidence_events.map(event => [event.id, event]))
  return records.filter(row => {
    const event = saved.get(row.id)
    return event && Date.parse(event.time) === Date.parse(row.time) &&
      ['user','type','session','country','device'].every(key => row[key] === event[key])
  })
}
export const countryName = code => {
  if(!code)return 'Unavailable'
  try { return new Intl.DisplayNames('en', {type: 'region'}).of(code) }
  catch { return code }
}
export const date = (value, options = {month:'short',day:'numeric'}) =>
  new Date(value).toLocaleString('en-US', { timeZone: 'UTC', ...options })
export const clock = value => date(value, {hour:'2-digit',minute:'2-digit',hourCycle:'h23'})
export const seconds = value => date(value, {hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'})
export const stamp = value => date(value) + ', ' + clock(value)
export const searchAlerts = (alerts, query) => {
  const term = query.trim().toLowerCase()
  return alerts.filter(a => [a.user, a.username, a.alert_id, a.ip_address, a.device, a.city,
    countryName(a.country), a.risk_level, alertName(a)].join(' ').toLowerCase().includes(term))
}

// Never change the shared dashboard array. Ties keep the latest sign-in first.
export function orderAlerts(alerts, order) {
  return [...alerts].sort((a,b) =>
    (order==='risk' && b.score-a.score) || Date.parse(b.time)-Date.parse(a.time))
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

// The preview contains the same evidence snapshot the agents inspected.
export async function previewAlert(alert,read=api) {
  const {report,workflow,evidence_events:history} = await read('/workflows/preview/'+encodeURIComponent(alert.alert_id))
  const ids = new Set([report.alert_id,...Object.values(report.evidence).flat()])
  if(!Array.isArray(history) || history.length!==ids.size ||
      !history.every(event=>event.user===report.user&&ids.delete(event.id)) ||
      workflow.alert_id!==report.alert_id || workflow.user!==report.user ||
      ['alert_id','user','time','country','device','score','priority','history_status','risk_level']
        .some(key=>alert[key]!==report[key]) ||
      JSON.stringify(alert.rules)!==JSON.stringify(report.findings.map(item=>item.rule))) {
    throw new Error('The data changed. Refresh to reload the alert evidence.')
  }
  return {report:{...report,evidence_events:history},history,workflow}
}

// Reading audit pages creates new entries. Keep the first page's upper bound fixed.
export async function auditSnapshot(read=api) {
  const rows=[]
  while(true){
    const anchor=rows.length?'&through_id='+rows[0].id:''
    const page=await read('/audit-logs?limit=100&offset='+rows.length+anchor)
    rows.push(...page)
    if(page.length<100)return rows
  }
}

export function download(report,filename='guardcrew-' + report.report_id + '.json') {
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {type:'application/json'}))
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}
