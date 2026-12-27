import { useEffect, useRef, useState } from 'react'
import { ArrowLeft, ArrowRight, ChevronRight, UserRound, ScanSearch } from 'lucide-react'
import { api, stamp, alertName, orderAlerts } from './data'
import { Risk } from './Overview'

export function Queue({alerts,open}) {
  const pending=orderAlerts(alerts.filter(a=>!a.investigated),'risk')
  return <section className="panel">
    <div className="panel-heading"><h2>Pending reviews · {pending.length}</h2><small>Highest score first</small></div>
    {pending.map(a=><div className="queue-row" key={a.alert_id}>
      <div className="grow"><strong>{alertName(a)}</strong><small>{a.username} · {a.country?[a.city,a.country].join(', '):a.activity_label} · {a.alert_id}</small></div>
      <strong>{a.score}<span className="muted"> / 100</span></strong>
      <Risk value={a.risk_level}/><button className="investigate" onClick={()=>open(a)}><ScanSearch size={15}/>Investigate</button>
    </div>)}
    {!pending.length&&<div className="empty">{alerts.length?'All alerts have a saved investigation.':'No successful sign-ins imported.'}</div>}
  </section>
}

export function Records({page,open}) {
  const [offset,setOffset]=useState(0)
  // Every audit read records itself. Hold the newest ID steady until Refresh.
  const throughId=useRef(null)
  const [rows,setRows]=useState(null)
  const [error,setError]=useState('')
  const people=page==='identity', reports=page==='reports'
  useEffect(()=>{
    let active=true
    setError(''); setRows(null)
    const anchor=throughId.current?'&through_id='+throughId.current:''
    api(people?'/users':'/'+page+'?limit=21&offset='+offset+anchor)
      .then(data=>{
        if(!active)return
        if(page==='audit-logs'&&data.length)throughId.current??=data[0].id
        setRows(data)
      })
      .catch(err=>{if(active)setError(err.message)})
    return ()=>{active=false}
  },[page,offset])
  if (error||!rows) return <div className="panel empty">{error||'Loading records…'}</div>
  if(people) return <section className="panel">
    <div className="panel-heading"><h2>Monitored accounts · {rows.length}</h2></div>
    {!rows.length&&<div className="empty">No imported accounts.</div>}
    <div className="people">{rows.map(user=><button key={user.user} onClick={()=>open(user,'user')}>
      <span className="item-icon amber"><UserRound size={17}/></span>
      <div className="grow"><strong>{user.username}</strong><small>{user.user}</small></div><ChevronRight size={16}/>
    </button>)}</div>
  </section>
  return <section className={'panel records '+(reports?'saved-reports':'audit-rows')}>
    <div className="panel-heading"><h2>{reports?'Saved investigations':'API request history'}</h2><span className="muted">UTC</span></div>
    <div className="table-wrap"><table>
      <thead><tr>{(reports?['Saved','Alert ID','User','Priority','Score','Report']:['Recorded','Method','Route','Status','Report ID']).map(h=><th key={h}>{h}</th>)}</tr></thead>
      <tbody>{rows.slice(0,20).map(row=>reports?<tr key={row.report_id}>
        <td>{stamp(row.investigated_at)}</td><td>{row.alert_id}</td><td>{row.user}</td>
        <td><Risk value={row.priority}/></td><td>{row.score}/100</td>
        <td><button className="text-button" onClick={()=>open(row,'report')}>Open <ChevronRight size={15}/></button></td>
      </tr>:<tr key={row.id}><td>{stamp(row.recorded_at)}</td><td>{row.method}</td>
        <td><code>{row.route}</code></td><td className={row.status_code<400?'green':'red'}>{row.status_code}</td>
        <td>{row.report_id&&row.status_code===200?<button className="text-button" onClick={()=>open(row,'report')}>{row.report_id.slice(0,8)}…</button>:'—'}</td>
      </tr>)}</tbody>
    </table></div>
    {!rows.length&&<div className="empty">No saved records yet.</div>}
    <div className="pager"><button className="control" disabled={!offset} onClick={()=>setOffset(offset-20)}><ArrowLeft size={14}/>Previous</button>
      Page {1+offset/20}<button className="control" disabled={rows.length<=20} onClick={()=>setOffset(offset+20)}>Next<ArrowRight size={14}/></button>
    </div>
  </section>
}
