import { Pipeline } from './Workflow'
import { useState } from 'react'
import { Copy, Terminal, MonitorCheck, ChevronDown, ClipboardList, Shield, TriangleAlert, ShieldCheck,
  ScanSearch, Search, ChartNoAxesCombined, CheckCheck } from 'lucide-react'
import { ResponsiveContainer, AreaChart, Area, CartesianGrid, XAxis, YAxis, Tooltip } from 'recharts'
import { alertName, clock, date, loginBuckets, searchAlerts, stamp, title, orderAlerts, seconds } from './data'

export function Risk({value}) {
  return <span className={'risk '+value}>{title(value)}</span>
}

function Select({label,value,change,children}){
  return <div className="select"><select aria-label={label} value={value} onChange={e=>change(e.target.value)}>
    {children}</select><ChevronDown size={14}/></div>
}

function Metric({label,value,Icon,tone,action,hint}){
  return <button className={'metric panel '+tone} onClick={action}>
    <span className="metric-title">{label}<Icon size={17}/></span>
    <span className="metric-value"><strong>{value}</strong><small>{hint}</small></span>
  </button>
}

function ActivityChart({activity}) {
  const [days,setDays]=useState(7)
  const rows=loginBuckets(activity,days)
  const ticks=rows.filter((_,i)=>i%(days===7?8:6)===0).map(row=>row.time)
  const series=[['success','Successful','#5cdda8'],['failed','Failed','#ffb4ab']]
  return <section className="panel chart">
    <div className="panel-heading"><h2>Login activity</h2>
      <Select label="Activity period" value={days} change={v=>setDays(Number(v))}>
        <option value="1">Last 24 hours</option><option value="7">Last 7 days</option>
        <option value="28">Last 28 days</option>
      </Select>
    </div>
    <div className="legend">{series.map(([key,label,color])=>
      <span key={key}><i style={{color}}/>{label}<b>{rows.reduce((sum,row)=>sum+row[key],0)}</b></span>
    )}</div>
    <div className="plot" aria-label="Login counts by UTC time">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={rows} margin={{left:0,right:12,top:8,bottom:0}}>
          <defs>{series.map(([id,,color])=>
            <linearGradient key={id} id={id} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={color} stopOpacity=".31"/>
              <stop offset="100%" stopColor={color} stopOpacity=".01"/>
            </linearGradient>)}</defs>
          <CartesianGrid stroke="#524435" strokeDasharray="3 5" vertical={false}/>
          <XAxis dataKey="time" ticks={ticks} tickFormatter={days===1?clock:v=>date(v)}
            tick={{fill:'#d7c3af',fontSize:11}} axisLine={false} tickLine={false} tickMargin={11} minTickGap={8}/>
          <YAxis allowDecimals={false} width={28} tick={{fill:'#d7c3af',fontSize:11}} axisLine={false} tickLine={false}/>
          <Tooltip labelFormatter={t=>stamp(t)+' UTC'} cursor={{stroke:'#65819d',strokeDasharray:'3 4'}}
            contentStyle={{background:'#0d0e10',border:'1px solid #524435',borderRadius:9,fontSize:12}}/>
          {series.map(([key,label,color])=><Area key={key} type="monotone" name={label}
            dataKey={key} stroke={color} strokeWidth={2} fill={'url(#'+key+')'}
            activeDot={{r:4}} isAnimationActive={false}/>)}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  </section>
}


const levels=['HIGH','MEDIUM','LOW']
function Distribution({alerts,filter}) {
  const total=alerts.length
  const average=total?Math.round(alerts.reduce((sum,a)=>sum+a.score,0)/total):0
  const counts=levels.map(level=>({level,count:alerts.filter(a=>a.risk_level===level).length}))
  return <section className="panel distribution">
    <div className="module-title"><div><h3>Risk Distribution</h3><small>{total} alerts by severity</small></div><code>AVG {average}</code></div>
    <div className="bar" aria-hidden="true">{counts.map(({level,count})=>count>0&&
      <span className={level} style={{flex:count}} key={level}/>)}</div>
    <div className="breakdown">{counts.map(({level,count})=>
      <button key={level} onClick={()=>filter(level)} title={'Show '+title(level)+' risk alerts'}>
        <i className={level}/>{title(level)}<b>{count}</b>
      </button>)}</div>
  </section>
}

function Recent({data,open}){
  const [trends,setTrends]=useState(false)
  return <section className="panel recent">
    <div className="module-title"><div><h3>Recent Login Activity</h3><small>Latest alerted sign-ins · UTC</small></div>
      <button className="icon-button" aria-label="Login activity trends" aria-expanded={trends} title="Login activity trends" onClick={()=>setTrends(!trends)}>
        <ChartNoAxesCombined size={16}/>
      </button>
    </div>
    {trends?<ActivityChart activity={data.activity}/>:orderAlerts(data.alerts,'latest').slice(0,3).map(a=>
      <button key={a.alert_id} className="recent-row" onClick={()=>open(a,'preview')} title={'Preview '+a.alert_id}>
        <span>{a.username}<code>{[a.ip_address,a.city].filter(Boolean).join(' · ')||a.activity_label}</code></span><time>{seconds(a.time)}</time>
      </button>
    )}
  </section>
}

export function AlertsTable({alerts,open,all=false,initial='ALL',query='',setQuery,view}) {
  const [risk,setRisk]=useState(initial)
  const [status,setStatus]=useState('All')
  const [order,setOrder]=useState('latest')
  const matches=searchAlerts(alerts,query).filter(a=>risk==='ALL'||a.risk_level===risk)
  const rows=orderAlerts(matches.filter(a=>status==='All'||a.investigated===(status==='Reviewed')),order)
  function reset(){
    setRisk('ALL');setStatus('All')
    if(all)setQuery('')
  }
  return <section className={'alerts-card '+(all?'expanded':'compact')}>
    <div className="table-heading">
      {all?<label className="field"><Search size={16}/><input placeholder="Search alerts, users or IPs" aria-label="Search alerts" value={query} onChange={e=>setQuery(e.target.value)}/></label>:
        <div className="table-title"><h2>Security Alerts</h2><small>Showing {rows.length} of {alerts.length}</small></div>}
      <div className="filters" role="group" aria-label="Risk filter">
        {['ALL',...levels].map(level=><button key={level} aria-pressed={risk===level} onClick={()=>setRisk(level)}>{title(level)}</button>)}
      </div>
    </div>
    {all&&<div className="alert-tools">
      <div className="filters" role="group" aria-label="Review status">
        {['All','Pending','Reviewed'].map(label=><button key={label} aria-pressed={status===label} onClick={()=>setStatus(label)}>{label}</button>)}
      </div>
      <Select label="Sort alerts" value={order} change={setOrder}>
        <option value="latest">Latest first</option><option value="risk">Highest risk</option>
      </Select>
    </div>}
    <div className="table-wrap panel">
      <table className="alerts" aria-label="Security alerts"><thead><tr>
        <th>{alerts[0]?.country===null?'Record':'Alert ID'}</th><th>Identity &amp; Anomaly</th>{all&&<><th>{alerts[0]?.country===null?'Logon':'Location'}</th><th>Time (UTC)</th></>}
        <th>Severity</th><th>Risk</th><th>Action</th>
      </tr></thead>
      <tbody>{rows.map(a=><tr key={a.alert_id} className={view?.id===a.alert_id?'selected':''}>
        <td className="alert-id"><code title={a.alert_id}>{a.country==null?'#'+a.alert_id.split('-')[1]:a.alert_id}</code></td>
        <td className="identity"><button title="Preview evidence without saving" onClick={()=>open(a,'preview')}>
          <span>{a.username}{a.investigated&&<CheckCheck className="green" size={14} aria-label="Reviewed"/>}</span>
          <small>{a.country==null?stamp(a.time)+' UTC · ':''}{alertName(a)}</small></button></td>
        {all&&<><td className="city">{a.country?[a.city,a.country].join(', '):a.activity_label}</td><td className="time">{stamp(a.time)}</td></>}
        <td className="severity"><Risk value={a.risk_level}/>{a.history_status==='INSUFFICIENT_HISTORY'&&<small>Partial</small>}</td>
        <td className="points"><code className={a.risk_level}>{a.score}</code></td>
        <td className="action"><button className="investigate" onClick={()=>open(a)} disabled={view?.busy&&view.id===a.alert_id&&!view.automatic}
          aria-label={'Investigate '+a.username} title={a.investigated?'Save another investigation':'Investigate and save report'}>
          <ScanSearch size={14}/>Investigate</button></td>
      </tr>)}</tbody></table>
      {!rows.length&&<div className="empty" role="status">No matching alerts.<button className="text-button" onClick={reset}>Clear filters</button></div>}
    </div>
  </section>
}

const importCommand=String.raw`.\.venv\Scripts\python.exe -m backend.import_windows`

function ImportGuide({data}){
  const [message,setMessage]=useState('')
  async function copy(){
    try{await navigator.clipboard.writeText(importCommand);setMessage('Copied')}
    catch{setMessage('Select the command to copy')}
  }
  const imported=data.imported_at
  return <section className="panel windows-source">
    <div className="between flex-wrap">
      <h2 className="flex gap-2 items-center"><MonitorCheck size={20} className="amber"/>
        {imported?'Windows Security snapshot':'Import Windows sign-ins'}</h2>
      <small>{imported?new Date(imported).toLocaleString()+' · Local time':'No snapshot imported'}</small>
    </div>
    {imported&&<p>{data.successes} successful · {data.failures} failed · Showing the latest {data.alerts.length} successful sign-ins for review.
      {data.truncated&&' Only the newest 2,000 matching records were scanned.'}</p>}
    {imported&&<small>Partial evidence · Only the failed sign-in rule can add points. Account and network labels are local aliases.</small>}
    <details open={!imported}>
      <summary className="amber">{imported?'Update this snapshot':'How to get started'}</summary>
      <p>1. Open PowerShell in your GuardCrew project folder. Use a Windows account allowed to read this PC’s Security log.</p>
      <p>2. Run this command to import up to 30 days of interactive logons and unlocks.</p>
      <div className="between flex-wrap"><Terminal size={16} className="amber"/><code className="grow">{importCommand}</code>
        <button className="control" onClick={copy}><Copy size={14}/>{message||'Copy command'}</button></div>
      <p>3. Click Refresh in the top bar. Select a sign-in to preview it or choose Investigate to save a local report.</p>
      <small>The import runs once. No passwords, raw usernames or raw IPs are saved. No account actions or external AI calls are enabled.</small>
    </details>
  </section>
}

export default function Overview({data,open,go,view,inspector}){
  const alerts=data.alerts
  const windows=data.source==='windows'
  const show=risk=>go('alerts',risk)
  const high=alerts.filter(a=>a.risk_level==='HIGH').length
  const pending=alerts.filter(a=>!a.investigated).length
  return <>
    {windows&&<ImportGuide data={data}/>}
    <section className="metrics" aria-label="Key security metrics">
      {windows?<Metric label="Successful Sign-ins" value={data.successes} tone="total" Icon={Shield} action={()=>show('ALL')} hint="Imported"/>:
      <Metric label="Total Alerts" value={alerts.length} tone="total" Icon={Shield} action={()=>show('ALL')} hint="Simulation"/>}
      {windows?<Metric label="Failed Sign-ins" value={data.failures} tone="red" Icon={TriangleAlert} action={()=>go('identity')} hint="Imported"/>:
      <Metric label="High-Risk Alerts" value={high} tone="red" Icon={TriangleAlert} action={()=>show('HIGH')} hint="High severity"/>}
      <Metric label="Completed Investigations" value={data.completed} tone="green" Icon={ShieldCheck} action={()=>go('reports')} hint="Saved reports"/>
      <Metric label="Pending Reviews" value={pending} tone="amber" Icon={ClipboardList} action={()=>go('investigations')} hint={'Of '+alerts.length+' alerts'}/>
    </section>
    {windows&&!alerts.length?<div className="panel empty">{data.failures?<><span>No successful logons in this snapshot.</span><button className="text-button" onClick={()=>go('identity')}>View failed logons</button></>:'No sign-ins available for review.'}</div>:<>
    {view?.workflow?<Pipeline flow={view.workflow} key={view.workflow.report_id||view.id}/>:
      <div className="panel between px-4 py-3"><h3>Investigation workflow</h3>
        {view?.busy?<small>Retrieving agent results…</small>:alerts.length>0&&
          <button className="text-button" onClick={()=>open(alerts[0],'preview')}>Preview latest alert</button>}</div>}
    <div className={'dashboard-grid '+(inspector?'split':'')}>
      <div className="primary">
        <AlertsTable alerts={alerts} open={open} view={view}/>
        <div className="analytics">
          <Distribution alerts={alerts} filter={show}/>
          <Recent data={data} open={open}/>
        </div>
      </div>
      {inspector}
    </div>
    </>}
  </>
}
