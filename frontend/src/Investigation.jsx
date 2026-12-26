import { useEffect, useRef, useState } from 'react'
import { AlertTriangle, ArrowDownToLine, BookOpenText, ChevronDown, Fingerprint, Globe2, History,
  LoaderCircle, Monitor, ShieldCheck, ShieldQuestion, X } from 'lucide-react'
import { countryName, download, ruleNames, stamp, title } from './data'
import { Risk } from './Overview'

function Timeline({items}) {
  return <ol className="timeline">{items.map(event=>
    <li key={event.id} className={event.type}>
      <div className="flex items-center justify-between gap-3">
        <strong>{event.type==='login_failure'?'Failed login':event.type==='login_success'?'Successful login':title(event.type)}</strong>
        <time>{stamp(event.time)}</time>
      </div>
      <p>{[event.id,event.city||event.country,event.device,event.ip_address].filter(Boolean).join(' · ')}</p>
    </li>)}</ol>
}

function Fact({label,children}) {
  return <div className="fact"><span>{label}</span><strong>{children||'Unavailable'}</strong></div>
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

function ReportBody({report:r,history,warning}) {
  const [tab,setTab]=useState('Overview')
  const index = new Map(history.map(e=>[e.id,e]))
  const login=index.get(r.alert_id)
  const events=r.evidence_events.map(e=>({...index.get(e.id),...e})).sort((a,b)=>Date.parse(b.time)-Date.parse(a.time))
  const past=events.filter(e=>r.evidence.history_ids.includes(e.id))
  const countries=[...new Set(past.map(e=>e.country).filter(Boolean))].map(countryName)
  const devices=[...new Set(past.map(e=>e.device).filter(Boolean))]
  const known = (list,value) => !list.length?'Insufficient history':list.includes(value)?'Previously seen':'Unfamiliar'
  return <>
    <div className="invest-summary">
      <div className="score" style={{'--score':r.score*3.6+'deg'}}><div><strong>{r.score}</strong><span>/ 100</span></div></div>
      <div className="grow min-w-0"><div className="eyebrow">Risk score</div>
        <h2>{login?.username || r.user}</h2><p>{r.user} · {stamp(r.time)} UTC</p>
      </div>
      <Risk value={r.risk_level}/>
    </div>
    <div className="tabs">{['Overview','Evidence timeline','Login history'].map(name=>
      <button key={name} className={tab===name?'active':''} onClick={()=>setTab(name)}>{name}</button>)}</div>
    <div className="detail-body" key={tab}>
      {warning&&<p className="notice">{warning}</p>}
      {tab==='Overview'&&<>
        <AnalystBrief brief={r.analyst_brief}/>
        <div className="next-step"><ShieldCheck size={19}/><div><strong>Recommended next step</strong><p>{r.next_step}</p></div></div>
        <h3><Fingerprint/>Investigation findings</h3>
        {r.findings.map(item=><div className="finding" key={item.rule}>
          <div className="flex justify-between gap-3"><strong>{ruleNames[item.rule]||title(item.rule)}</strong><b>+{item.points} points</b></div>
          <p>{item.reason}</p>
          <details><summary>{item.event_ids.length} supporting events <ChevronDown size={13}/></summary>{item.event_ids.join(', ')}</details>
        </div>)}
        {!r.findings.length&&<p>No detection rule matched the supplied events.</p>}
        {r.gaps.map(gap=><p className="notice" key={gap}>{gap}</p>)}
        <h3><ShieldQuestion/>User details</h3>
        <div className="facts">
          <Fact label="User ID">{r.user}</Fact><Fact label="Session">{r.session}</Fact>
          <Fact label="MFA status">{login?.mfa_status&&title(login.mfa_status)}</Fact>
          <Fact label="Recent failures">{String(r.recent_failures)}</Fact>
        </div>
        <h3><Monitor/>Device information</h3>
        <div className="facts"><Fact label="Device ID">{r.device}</Fact>
          <Fact label="Device history">{known(devices,r.device)}</Fact>
          <Fact label="Operating system">{login?.operating_system}</Fact><Fact label="Browser">{login?.browser}</Fact>
        </div>
        <h3><Globe2/>Location analysis</h3>
        <div className="facts"><Fact label="Login location">{[...new Set([login?.city,countryName(r.country)].filter(Boolean))].join(', ')}</Fact>
          <Fact label="Source IP">{login?.ip_address}</Fact>
          <Fact label="Country history">{known(countries,countryName(r.country))}</Fact>
          <Fact label="Previous countries">{countries.join(', ')}</Fact>
        </div>
      </>}
      {tab==='Evidence timeline'&&<><h3><History/>Evidence timeline · {events.length}</h3>
        <p>Events used in this report, newest first. All times are UTC.</p>
        <Timeline items={events}/></>}
      {tab==='Login history'&&<><h3><History/>Login history</h3>
        <p>{r.history_count} prior successful logins in 30 days · {title(r.history_status)}. Times in UTC.</p>
        <Timeline items={past}/></>}
      <div className="report-meta">Report {r.report_id}<br/>Saved {stamp(r.investigated_at)} UTC · No account actions taken</div>
      <button className="control" onClick={()=>download(r)}><ArrowDownToLine size={15}/>Download JSON</button>
    </div>
  </>
}

export default function Investigation({view,close}) {
  const ref=useRef()
  useEffect(()=>{
    const dialog=ref.current
    dialog.showModal()
    return ()=>dialog.close()
  },[])
  return <dialog ref={ref} aria-label="Identity investigation" onCancel={close}
    onClick={e=>{if(e.target===ref.current)close()}}>
    <div className="drawer">
      <div className="drawer-heading">
        <div><span className="eyebrow cyan">Simulation mode</span><h2>{view.person?'User history':'Investigation'} · {view.id}</h2></div>
        <button aria-label="Close panel" className="icon-button" onClick={close}><X size={20}/></button>
      </div>
      {view.error?<div className="empty"><AlertTriangle size={23}/>{view.error}</div>:
      view.busy?<div className="empty"><LoaderCircle className="animate-spin"/>Retrieving evidence…</div>:
      view.person?<div className="detail-body"><h2>{view.person.username}</h2><p>{view.history.length} recorded events · UTC</p><Timeline items={view.history}/></div>:
      <ReportBody report={view.report} history={view.history} warning={view.warning}/>}
    </div>
  </dialog>
}
