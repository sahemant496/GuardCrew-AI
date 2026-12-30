import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { loginBuckets, searchAlerts, alertName, matchingHistory, orderAlerts, auditSnapshot, previewAlert } from '../src/data.js'

test('previews use one backend snapshot and reject stale or unrelated evidence', async () => {
  const alert={alert_id:'a',user:'u',score:0,risk_level:'LOW',priority:'INSUFFICIENT_HISTORY',
    history_status:'INSUFFICIENT_HISTORY',country:'GB',rules:[]}
  assert.equal(alertName(alert),'Partial evidence')
  const payload={report:{...alert,evidence:{failure_ids:['f']},findings:[]},
    workflow:{alert_id:'a',user:'u'},evidence_events:[{id:'a',user:'u'},{id:'f',user:'u'}]}
  const result=await previewAlert(alert,async path=>{
    assert.equal(path,'/workflows/preview/a')
    return payload
  })
  assert.deepEqual(result.report.evidence_events,payload.evidence_events)
  await assert.rejects(previewAlert({...alert,score:25},async()=>payload),/Refresh/)
  for(const event of [{id:'a',user:'u'},{id:'f',user:'other'},{id:'extra',user:'u'}]){
    await assert.rejects(previewAlert(alert,async()=>({...payload,
      evidence_events:[payload.evidence_events[0],event]})),/Refresh/)
  }
})

test('specialist rule labels and gaps use the backend verdict', () => {
  assert.equal(alertName({rules:[],has_gaps:true}), 'Partial evidence')
  assert.equal(alertName({rules:['flagged_download','malicious_file_hash','outbound_anomaly','vpn_approved']}),
    'Suspicious download · Known malicious file · Unusual outbound traffic · Approved VPN')
})

test('risk order breaks ties by time and leaves the original list untouched', () => {
  const alerts=[{score:0,time:'2026-12-01T01:00:00Z'},{score:25,time:'2026-11-30T00:00:00Z'},
    {score:25,time:'2026-11-30T10:00:00Z'}]
  assert.deepEqual(orderAlerts(alerts,'risk'),[alerts[2],alerts[1],alerts[0]])
  assert.deepEqual(orderAlerts(alerts,'latest'),[alerts[0],alerts[2],alerts[1]])
  assert.equal(alerts[0].score,0)
})

test('audit download anchors later pages to the initial newest record', async () => {
  const data=Array.from({length:205},(_,index)=>({id:205-index}))
  const result=await auditSnapshot(async path=>{
    const params=new URL(path,'http://localhost').searchParams
    const offset=Number(params.get('offset'))
    if(offset)assert.equal(params.get('through_id'),'205')
    return data.slice(offset,offset+Number(params.get('limit')))
  })
  assert.deepEqual(result,data)
})

test('only verified stream evidence can borrow device and location details', () => {
  const event={id:'e1',user:'demo',time:'2026-12-28T10:00:00Z',type:'login_success',session:'s1',device:'d1',country:'GB'}
  const record={...event,city:'London',time:'2026-12-28T11:00:00+01:00'}
  const report={evidence_events:[event],evidence_source:'stream'}
  assert.deepEqual(matchingHistory(report,[record]),[record])
  for(const key of Object.keys(event)){
    assert.deepEqual(matchingHistory(report,[{...record,[key]:'different'}]),[])
  }
  for(const source of ['case','unknown',undefined]){
    assert.deepEqual(matchingHistory({...report,evidence_source:source},[record]),[])
  }
})

test('all 28 simulation days give the dataset totals, excluding MFA changes', () => {
  const events = JSON.parse(readFileSync(new URL('../../backend/tests/fixtures/synthetic/events.json', import.meta.url)))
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
