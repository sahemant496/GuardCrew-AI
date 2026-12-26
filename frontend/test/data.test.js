import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { loginBuckets, searchAlerts, alertName } from '../src/data.js'

test('all 28 simulation days give the dataset totals, excluding MFA changes', () => {
  const events = JSON.parse(readFileSync(new URL('../../backend/data/synthetic/events.json', import.meta.url)))
  const rows = loginBuckets(events, 28)
  assert.equal(rows.length, 28)
  assert.equal(rows.reduce((sum,r)=>sum+r.success,0),560)
  assert.equal(rows.reduce((sum,r)=>sum+r.failed,0),48)
})

test('the 24-hour chart uses the simulated clock, offsets and exact hourly boundaries', () => {
  const rows = loginBuckets([
    {time:'2026-01-01T09:59:59Z',type:'login_failure'},
    {time:'2026-01-01T10:00:00Z',type:'login_success'},
    {time:'2026-01-02T14:30:00+05:30',type:'login_failure'},
  ],1)
  assert.equal(rows.length,24)
  assert.equal(rows[0].success,1)
  assert.equal(rows.at(-1).failed,1)
  assert.equal(rows.reduce((sum,r)=>sum+r.failed,0),1)
  assert.deepEqual(loginBuckets([],7),[])
})

test('alert search uses account, IP, location and rule text without scenario labels', () => {
  const alert = {user:'usr-010',username:'sim.jadeotter',country:'SG',city:'Singapore',
    ip_address:'198.51.100.35',rules:['new_device']}
  for(const term of ['JADE','198.51.100','Singapore','unrecognized device','usr-010']){
    assert.deepEqual(searchAlerts([alert],term),[alert])
  }
  assert.deepEqual(searchAlerts([alert],'uk'),[])
  assert.equal(alertName({...alert,rules:[]}), 'Routine login')
})
