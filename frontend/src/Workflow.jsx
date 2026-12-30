import { useEffect, useState } from 'react'
import { ArrowLeft, ArrowRight, ChevronDown, ChevronRight, CircleCheck, Fingerprint,
  Monitor, Network, Radar, ShieldCheck, Workflow } from 'lucide-react'
import { api, download, seconds, stamp, title } from './data'

const icons={Master:Workflow,Identity:Fingerprint,Endpoint:Monitor,Network:Network,
  'Threat Intel':Radar,Response:ShieldCheck}
const tone={review:'amber',complete:'green',limited:'muted',pending:'amber',
  approved:'amber',executed:'amber',verified:'green',failed:'red'}
const labels={not_required:'No proposal',pending:'Awaiting approval',executed:'Awaiting verification',
  failed:'Verification failed · Review needed',review:'Review',limited:'Limited data',complete:'Complete'}
const status=value=>labels[value]||title(value)

// Each node opens the corresponding execution snapshot, including the original IDs.
export function Pipeline({flow,compact=false}){
  const [active,setActive]=useState(null)
  const chosen=flow.agents.find(a=>a.agent===active)
  return <section className={'pipeline panel'+(compact?' compact-flow':'')} aria-label="Investigation workflow">
    <div className="between flex-wrap">
      <h3 className="flex items-center gap-2"><Workflow size={17} className="amber"/>Investigation workflow</h3>
      <small>{flow.report_id?'Saved run':'Preview'} · {flow.alert_id} · {seconds(flow.agents[0].finished_at)} UTC</small>
    </div>
    <div className="nodes">
      {flow.agents.map(a=>{
        const Icon=icons[a.agent]
        const state=a.status
        return <button type="button" key={a.agent} aria-expanded={active===a.agent}
          onClick={()=>setActive(active===a.agent?null:a.agent)}>
          <span className="agent-icon"><Icon size={18}/></span>
          <span><strong>{a.agent}</strong><small className={tone[state]}><i/>{status(state)}</small></span>
          <ChevronRight className="link-node" size={14}/>
        </button>
      })}
    </div>
    {chosen&&<div className="agent-detail">
      <strong>{chosen.agent==='Threat Intel'?'Threat Intelligence':chosen.agent} Agent</strong>
      <small>{seconds(chosen.started_at)} UTC · {Math.max(0,Date.parse(chosen.finished_at)-Date.parse(chosen.started_at))||'<1'} ms · Investigation snapshot</small>
      <p>{chosen.summary}</p>
      {chosen.checks?.map((c,i)=><p key={i}>{title(c.result)} · {c.reason} {c.event_ids.join(', ')}</p>)}
      {chosen.agent==='Master'&&flow.evidence_requests?.map((item,i)=><p key={i} className="amber">{item}</p>)}
      <details><summary>Source events ({chosen.event_ids.length}) <ChevronDown size={13}/></summary>
        <code>{chosen.event_ids.join(', ')}</code></details>
    </div>}
  </section>
}

const operations={pending:['approve','reject'],approved:['execute'],executed:['verify']}
const buttonText={approve:'Approve',reject:'Reject',execute:'Run simulation',verify:'Verify response'}

// No effect or timer dispatches a command. Every step needs a fresh confirmation.
export function ResponsePanel({flow,onChange}){
  const [operator,setOperator]=useState('')
  const [confirmed,setConfirmed]=useState(false)
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const options=operations[flow.state]
  async function act(operation){
    setBusy(true)
    setError('')
    try{
      const next=await api('/workflows/'+flow.report_id+'/'+operation,
        {action:flow.action,session:flow.session,operator,confirmed})
      setConfirmed(false)
      onChange(next)
    }catch(err){setError(err.message)}
    finally{setBusy(false)}
  }
  return <section className="response-box">
    <div className="between flex-wrap"><strong className="flex items-center gap-2"><ShieldCheck size={16}/>Response</strong>
      <small className={tone[flow.state]} role="status">{flow.session?status(flow.state):'Read only'}</small></div>
    {flow.state==='failed'&&<p role="alert" className="red">Unresolved. Review the simulated session and investigate again.</p>}
    {flow.action&&<>
      <p>{flow.agents.find(run=>run.agent==='Response').summary}</p>
      <p>Target · <code>{flow.user}</code> on <code>{flow.session}</code>. Simulation only.</p>
      {flow.transitions.map(t=><div className="step-log" key={t.operation}>
        <small>{title(t.operation)} · {t.operator} · {stamp(t.at)} UTC</small>{t.result}
      </div>)}
      {options&&<details className="decision" key={flow.state} open={flow.state!=='pending'}>
        <summary>{flow.state==='pending'?'Review proposal':flow.state==='approved'?'Simulate response':'Response verification'} <ChevronDown size={14}/></summary>
        <label>Operator alias
          <input placeholder="e.g. analyst-1" maxLength={40} value={operator}
            onChange={e=>{setOperator(e.target.value);setConfirmed(false)}}/>
        </label>
        <small>2–40 letters, numbers, dots, underscores or dashes</small>
        <label className="flex gap-2 items-center"><input type="checkbox" checked={confirmed}
          onChange={e=>setConfirmed(e.target.checked)}/>I confirm this action and session.</label>
        <div className="flex gap-2">
          {options.map(op=><button key={op} type="button" className={op==='reject'?'control':'investigate primary-action'}
            disabled={busy||!confirmed||!/^[a-zA-Z0-9_.-]{2,40}$/.test(operator)}
            onClick={()=>act(op)}>{buttonText[op]}</button>)}
        </div>
        {error&&<p className="red" role="alert">{error}</p>}
      </details>}
    </>}
    <button className="text-button" onClick={()=>download(flow,'workflow-'+flow.report_id+'.json')}>Download workflow</button>
  </section>
}

// Use the same saved workflows for the execution log and the human decision queue.
export function ActivityLog({approvals,open}){
  const [offset,setOffset]=useState(0)
  const [rows,setRows]=useState(null)
  const [error,setError]=useState('')
  useEffect(()=>{
    let active=true
    setRows(null)
    api('/workflows?limit=21&offset='+offset+'&requests_only='+approvals)
      .then(data=>{if(active)setRows(data)})
      .catch(err=>{if(active)setError(err.message)})
    return ()=>{active=false}
  },[offset,approvals])
  if(error||!rows)return <div className="empty panel">{error||'Loading agent runs…'}</div>
  return <section className="panel activity-log">
    <div className="panel-heading"><h2>{approvals?'Response requests':'Investigation history'}</h2>
      <small>{approvals?'Pending decisions first':'Latest runs first'} · UTC</small></div>
    {!rows.length&&<div className="empty"><CircleCheck size={18}/>
      {approvals?'No response requests.':'Investigate an alert to save your first workflow.'}</div>}
    {rows.slice(0,20).map(flow=><article key={flow.report_id}>
      <div className="between gap-3 flex-wrap">
        <div className="grow"><strong>{flow.alert_id}</strong> · <code>{flow.user}{flow.session&&' / '+flow.session}</code>
          <small>{stamp(flow.agents[0].finished_at)} UTC · {flow.report_id.slice(0,8)}</small></div>
        <span className={tone[flow.state]}>{status(flow.state)}</span>
        <button className="investigate" onClick={()=>open(flow,'report')}>Open report <ChevronRight size={13}/></button>
      </div>
      {approvals?<p>Require a fresh sign-in · {flow.transitions.at(-1)?.result||'Human decision required.'}</p>:
        <Pipeline flow={flow}/>}
    </article>)}
    {(offset>0||rows.length>20)&&<div className="pager">
      <button className="control" disabled={!offset} onClick={()=>setOffset(offset-20)}><ArrowLeft size={14}/>Previous</button>
      Page {1+offset/20}
      <button className="control" disabled={rows.length<=20} onClick={()=>setOffset(offset+20)}>Next<ArrowRight size={14}/></button>
    </div>}
  </section>
}
