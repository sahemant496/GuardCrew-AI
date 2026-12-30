import { Pipeline, ResponsePanel } from './Workflow'
import { useEffect, useRef, useState } from 'react'
import { AlertTriangle, ArrowDownToLine, BookOpenText, ChevronDown, CircleCheck, LoaderCircle, ScanSearch, X } from 'lucide-react'
import { countryName, download, ruleNames, stamp, seconds, title } from './data'
import { Risk } from './Overview'

function Timeline({items}) {
  return <ol className="timeline">{items.map(event=>
    <li key={event.id} className={event.type}>
      <div className="flex items-center justify-between gap-3">
        <strong>{event.type==='login_failure'?'Failed login':event.type==='login_success'?'Successful login':title(event.type)}</strong>
        <time>{stamp(event.time)}</time>
      </div>
      <p>{[event.id,event.city||event.country,event.device,event.ip_address,event.country==null&&event.account_activity].filter(Boolean).join(' · ')}</p>
      {event.sha256&&<small>SHA-256 · {event.sha256}</small>}
      {event.bytes_sent!=null&&<small>{event.bytes_sent} bytes sent · Baseline {event.baseline_bytes??'unavailable'}</small>}
      {event.gateway&&<small>Gateway · {event.gateway}</small>}
    </li>)}</ol>
}


function AnalystBrief({brief}) {
  if (!brief) return null
  const offline=brief.source==='offline'
  const notes={
    unavailable:'The provider was unavailable. Local guidance is shown.',
    invalid_output:'The response could not be verified. Local guidance is shown.',
    size_limit:'This case exceeded the online evidence limit. Local guidance is shown.',
    no_key:'OpenAI is not configured. Local guidance is shown.',
  }
  return <section className="analyst-brief">
    <div className="flex items-center justify-between gap-2">
      <strong className="flex items-center gap-2"><BookOpenText size={17}/>Analyst brief</strong>
      <span className="brief-source">{offline?'Offline':'OpenAI assisted'}</span>
    </div>
    <p>{brief.summary}</p>
    {notes[brief.fallback_reason]&&<small>{notes[brief.fallback_reason]}</small>}
    <details>
      <summary>Explanations and follow-up checks <ChevronDown size={14}/></summary>
      {brief.review_points.map(point=><article key={point.signal}>
        <strong>{ruleNames[point.signal]||title(point.signal)}</strong>
        <p>{point.why_it_matters}</p>
        <p><b>Possible explanation</b> {point.legitimate_explanation}</p>
        <p><b>Still unknown</b> {point.missing_evidence}</p>
        <p><b>Check next</b> {point.recommended_check}</p>
        <details><summary>Evidence IDs ({point.event_ids.length}) <ChevronDown size={13}/></summary>
          <small>{point.event_ids.join(', ')}</small>
        </details>
      </article>)}
    </details>
  </section>
}


function EventSection({name,items,history=false,active,onToggle}){
  const expanded=active===name
  return <section className="event-section">
    <button className="event-toggle" aria-label={name} aria-expanded={expanded} onClick={()=>onToggle(expanded?'':name)}>
      {name}<span>{items.length} <ChevronDown size={13}/></span>
    </button>
    {expanded?<Timeline items={items}/>:history?
      <div className="login-well">{items.slice(0,3).map(event=>
        <div key={event.id}><div><code>{[event.ip_address,event.city||event.country].filter(Boolean).join(' · ')||event.id}</code>
          <small>{stamp(event.time)} UTC</small></div><span>Success</span></div>
      )}</div>:
      <ul className="evidence-well">{items.slice(0,3).map(e=>
        <li key={e.id}><time>{seconds(e.time)} UTC</time> — {title(e.type)} · {e.id}</li>
      )}</ul>}
    {!items.length&&<small>No events available.</small>}
  </section>
}

function ReportBody({report:r,history,warning,preview,open,workflow,split,onChange}) {
  const [active,setActive]=useState('')
  const index = new Map(history.map(e=>[e.id,e]))
  const login=index.get(r.alert_id)
  const events=r.evidence_events.map(e=>({...index.get(e.id),...e})).sort((a,b)=>Date.parse(b.time)-Date.parse(a.time))
  const past=events.filter(e=>r.evidence.history_ids.includes(e.id))
  // Identity owns the comparison verdict. Prior values are for display only.
  const countries=[...new Set(past.map(e=>e.country?.trim().toUpperCase()).filter(Boolean))]
  const comparison = field => r.findings.some(item=>item.rule==='new_'+field)?'Unfamiliar':
    past.some(e=>e[field]?.trim())?'Previously seen':'Insufficient history'
  return <div className="detail-body">
    <section className="score">
      <div><h4>{r.identity_score!=null?'Combined Risk Score':'Calculated Risk Score'}</h4><strong className={r.risk_level}>{r.score}</strong> / 100</div>
      <div><Risk value={r.risk_level}/><small>{r.recent_failures} failures · 10 min</small></div>
    </section>
    {r.identity_score!=null&&<p className="notice">Identity subtotal {r.identity_score} · Combined score capped at 100.
      {' '}Correlated file signals count once.</p>}
    {warning&&<p className="notice">{warning}</p>}
    {r.country==null&&<p className="notice">Only the failed sign-in rule can score here. A low score cannot confirm a safe login.</p>}
    {r.priority!==r.risk_level&&<p className="notice">Review priority · <strong>{title(r.priority)}</strong></p>}
    {workflow&&!split&&<Pipeline flow={workflow} compact/>}
    {workflow?.report_id&&<ResponsePanel flow={workflow} onChange={onChange}/>}
    {r.country==null?<div className="facts">
      <section><h4>Account alias</h4><strong>{r.user}</strong><small>Source address alias</small><code>{login?.ip_address||'Unavailable'}</code></section>
      <section><h4>Windows Security</h4><strong>{login?.account_activity||r.alert_id}</strong><small>{stamp(r.time)} UTC</small></section>
    </div>:<div className="facts">
      <section>
        <h4>User Details</h4>
        <strong>{login?.username||r.user}</strong>
        <code>{r.user}<br/>{r.session}</code>
        <small>MFA · {login?.mfa_status?title(login.mfa_status):'Unavailable'}</small>
      </section>
      <section>
        <h4>Device Information</h4>
        <strong>{[login?.operating_system,login?.browser].filter(Boolean).join(' · ')||r.device||'Windows logon'}</strong>
        <code>{r.device||'Source device unavailable'}</code>
        <small className={comparison('device')==='Unfamiliar'?'red':''}>{comparison('device')}</small>
      </section>
      <section className="location">
        <div className="between"><h4>Location Analysis</h4><code>{login?.ip_address}</code></div>
        <p>{[login?.city,countryName(r.country.trim().toUpperCase())].filter(Boolean).join(', ')} · {comparison('country')}</p>
        <small>Prior countries · {countries.map(countryName).join(', ')||'Unavailable'}</small>
      </section>
    </div>}
    <EventSection name="Login history" items={past} history active={active} onToggle={setActive}/>
    <EventSection name="Evidence timeline" items={events} active={active} onToggle={setActive}/>
    <section className="findings">
      <h4>Investigation Findings</h4>
      {r.findings.map(item=><div className="finding" key={item.rule}>
        <div className="between"><strong>{ruleNames[item.rule]||title(item.rule)}</strong><b>{item.points>0?'+':''}{item.points} points</b></div>
        {item.agent&&<small>{item.agent} · {item.event_ids.join(', ')}</small>}
        <p>{item.reason}</p>
        {!item.agent&&<details><summary>{item.event_ids.length} supporting events <ChevronDown size={13}/></summary>{item.event_ids.join(', ')}</details>}
      </div>)}
      {!r.findings.length&&<p>No detection rule matched the supplied events.</p>}
      {r.identity_score!=null&&<h4>Specialist evidence</h4>}
      {r.identity_score!=null&&workflow?.agents.flatMap(a=>(a.checks||[]).map((c,i)=>
        <article className="signal-check" key={a.agent+i}>
          <strong>{ruleNames[c.rule]} · {title(c.result)}</strong>
          <p>{c.reason}</p><small>{c.event_ids.join(', ')}</small>
        </article>))}
      {r.gaps.length>0&&<h4>Evidence gaps</h4>}
      {r.gaps.map(gap=><p className="notice" key={gap}>{gap}</p>)}
    </section>
    <AnalystBrief brief={r.analyst_brief}/>
    <section className="next-step">
      <h4>Recommended Next Steps</h4>
      <p><CircleCheck size={14}/>{r.next_step}</p>
      {preview?<button className="investigate primary-action" onClick={()=>open(preview)}><ScanSearch size={15}/>Investigate &amp; save</button>:
        <><button className="control" onClick={()=>download(r)}><ArrowDownToLine size={14}/>Download JSON</button>
          <small className="report-meta">Report {r.report_id}<br/>Saved {stamp(r.investigated_at)} UTC · No account actions taken</small></>}
    </section>
  </div>
}

export default function Investigation({view,close,split,open,onChange}){
  const ref=useRef()
  useEffect(()=>{
    if(split)return
    const dialog=ref.current
    dialog.showModal()
    return ()=>dialog.close()
  },[split])
  const body=<div className="drawer">
    <div className="drawer-heading">
      <ScanSearch className="amber" size={16}/>
      <div className="grow"><h3>{view.person?'User history':'Investigation'} · {view.id}</h3>
        <small>{view.workflow?'Multi-agent SOC':'Identity Agent'} · {view.preview?'Read-only preview':view.report?.evidence_source==='windows'?'Windows Security':view.person?'Local events':'Saved investigation'}</small></div>
      <button aria-label="Close panel" className="icon-button" onClick={close}><X size={16}/></button>
    </div>
    {view.error?<div className="empty"><AlertTriangle size={20}/>{view.error}</div>:
      view.busy?<div className="empty"><LoaderCircle className="animate-spin"/>Retrieving evidence…</div>:
      view.person?<div className="detail-body"><h2>{view.person.username}</h2><p>{view.history.length} recorded events · UTC</p><Timeline items={view.history}/></div>:
      <ReportBody key={view.report.report_id||'preview'} {...view} split={split} onChange={onChange} open={open}/>}
  </div>
  return split?<section className="inspector panel" aria-label="Identity investigation"
    onKeyDown={e=>{if(e.key==='Escape')close()}}>{body}</section>:
    <dialog ref={ref} aria-label="Identity investigation" onCancel={close} onClick={e=>{if(e.target===ref.current)close()}}>
      {body}
    </dialog>
}
