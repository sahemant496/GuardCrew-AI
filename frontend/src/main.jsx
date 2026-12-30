import { useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Activity, BellRing, ChartColumn, Download, Fingerprint, FlaskConical, LayoutDashboard,
  Workflow, ShieldCheck, Menu, RefreshCw, ScanSearch, ScrollText, Search, X } from 'lucide-react'
import '@fontsource-variable/archivo'
import '@fontsource-variable/commissioner'
import '@fontsource-variable/source-code-pro'
import './style.css'
import './workflow.css'
import { ActivityLog } from './Workflow'
import { api, clock, matchingHistory, previewAlert, auditSnapshot, download } from './data'
import Overview, { AlertsTable } from './Overview'
import Investigation from './Investigation'
import { Queue, Records } from './Pages'

const navigation=[
  ['dashboard','Dashboard',LayoutDashboard,'Multi-agent sign-in investigation'],
  ['alerts','Security Alerts',BellRing,'Search and filter local sign-ins'],
  ['agents','Agent Activity',Workflow,'Execution history and evidence from all six agents'],
  ['identity','Identity Agent',Fingerprint,'Monitored accounts and login history'],
  ['investigations','Investigations',ScanSearch,'Pending reviews ordered by risk score'],
  ['approvals','Human Approvals',ShieldCheck,'Review proposals and verify simulated responses'],
  ['reports','Reports',ChartColumn,'Saved investigation reports and supporting evidence'],
  ['audit-logs','Audit Logs',ScrollText,'Local API activity and investigation records'],
]

function Sidebar({page,go,online,count,close,fixtures}) {
  return <aside>
    <div className="brand"><img src="/guard.svg" alt=""/><div>GuardCrew AI<small>SOC Command</small></div>
      <button onClick={close} className="mobile-only icon-button ml-auto" aria-label="Close navigation"><X/></button></div>
    <nav aria-label="Main">
      {navigation.filter(([key])=>fixtures||key!=='approvals').map(([key,name,Icon])=>
        <button key={key} className="nav-item" aria-current={page===key?'page':undefined} title={name} onClick={()=>go(key)}>
          <Icon size={16}/>{name}{key==='alerts'&&count!=null&&<b>{count}</b>}
        </button>)}
    </nav>
    <div className="side-bottom">
      <div className="connection">
        <strong><i/>{fixtures?'Simulation Mode':'Windows Security'}</strong>
        <p>{online?fixtures?'Local test data.':'Local snapshot · Read only':'Local API unavailable.'}</p>
      </div>
      <div className="analyst"><div className="avatar">SA</div><div><strong>SOC Analyst</strong><small>Local workspace</small></div></div>
    </div>
  </aside>
}

function Header({page,toggle,refresh,loading,updated,search,fixtures}) {
  const [,name,,subtitle]=navigation.find(item=>item[0]===page)
  const [exporting,setExporting]=useState(false)
  const [error,setError]=useState('')
  async function exportAudit(){
    setExporting(true)
    setError('')
    try{
      download(await auditSnapshot(),'guardcrew-audit-'+new Date().toISOString().slice(0,10)+'.json')
    }catch(err){setError(err.message)}
    finally{setExporting(false)}
  }
  return <>
    <header className="topbar">
      <button className="icon-button mobile-only" aria-label="Toggle navigation" onClick={toggle}><Menu size={20}/></button>
      <div className="page-title"><h1>{page==='dashboard'?'Security Operations Overview':name}</h1>
        <small>{subtitle}</small>
      </div>
      <div className="top-actions">
        <button className="icon-button" aria-label="Open alert search" title="Search alerts (Ctrl K)" onClick={search}><Search size={16}/></button>
        <button className="icon-button" title={updated?'Refresh · Updated '+clock(updated)+' UTC':'Refresh'} disabled={loading} onClick={refresh}>
          <RefreshCw size={15} className={loading?'animate-spin':''}/><span className="sr-only">Refresh</span>
        </button>
        <div className="simulation">{fixtures?<><FlaskConical size={13}/><span>Simulation mode</span></>:<><ShieldCheck size={13}/><span>Read only</span><span className="telemetry">· Windows Security</span></>}</div>
        <button className="control export" disabled={exporting} onClick={exportAudit}><Download size={14}/>{exporting?'Exporting…':'Export Audit'}</button>
      </div>
    </header>
    {error&&<div className="notice" role="alert">{error} <button onClick={()=>setError('')}>Dismiss</button></div>}
  </>
}

function App() {
  const [page,setPage]=useState('dashboard')
  const [mobile,setMobile]=useState(false)
  const [query,setQuery]=useState('')
  const [risk,setRisk]=useState('ALL')
  const [state,setState]=useState({loading:true})
  const [view,setView]=useState(null)
  const [wide,setWide]=useState(()=>window.matchMedia('(min-width: 1200px)').matches)
  const sequence=useRef(0), ticket=useRef(0), autoPreview=useRef(true)
  const {data,error,loading,updated}=state
  const fixtures=data?.source==='fixtures'
  const split=wide&&page==='dashboard'
  async function refresh(){
    const id=++sequence.current
    setState(s=>({...s,loading:true}))
    try {
      const data=await api('/dashboard')
      if(id===sequence.current)setState({data,updated:Date.now(),loading:false})
    } catch(err) {
      if(id===sequence.current)setState({error:err.message,loading:false})
    }
  }

  useEffect(()=>{
    refresh()
    const media=window.matchMedia('(min-width: 1200px)')
    const resize=()=>setWide(media.matches)
    const keys=e=>{
      if(e.key==='Escape')setMobile(false)
      if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&!document.querySelector('dialog[open]')){
        e.preventDefault()
        search()
      }
    }
    media.addEventListener('change',resize)
    window.addEventListener('keydown',keys)
    return ()=>{media.removeEventListener('change',resize);window.removeEventListener('keydown',keys)}
  },[])
  // The first desktop row opens a read-only preview. Never save a report on page load.
  useEffect(()=>{
    if(!loading&&page==='dashboard'&&autoPreview.current&&data?.alerts.length&&!view)open(data.alerts[0],'preview',true)
  },[page,data,view,loading])
  function close(){
    autoPreview.current=false
    ticket.current++
    setView(null)
  }
  function go(key,level='ALL'){
    close()
    autoPreview.current=key==='dashboard'
    setPage(key);setRisk(level);setQuery('');setMobile(false)
    window.scrollTo(0,0)
  }
  function search(){
    go('alerts')
    requestAnimationFrame(()=>document.querySelector('.field input')?.focus())
  }
  async function open(row,kind='alert',automatic=false){
    const id=row.alert_id||row.user||row.report_id.slice(0,8)
    const token=++ticket.current
    autoPreview.current=false
    setView({busy:true,id,automatic})
    try{
      if(kind==='preview'){
        const evidence=await previewAlert(row)
        if(token===ticket.current)setView({id,...evidence,preview:row,automatic})
        return
      }
      if(kind==='user'){
        const history=await api('/users/'+encodeURIComponent(row.user)+'/history')
        if(token===ticket.current)setView({person:row,history,id})
        return
      }
      // Only an explicit investigation creates a report. Reopening a report is read-only.
      const report=kind==='alert'?await api('/investigate',{alert_id:row.alert_id}):await api('/reports/'+row.report_id)
      if(kind==='alert')refresh()
      let history=report.evidence_events, warning=''
      // Older reports saved core events without the verified directory fields.
      if(['stream','windows'].includes(report.evidence_source)&&!history.some(e=>e.username)){
        try{
          const records=await api('/users/'+encodeURIComponent(report.user)+'/history')
          history=matchingHistory(report,records)
          if(history.length!==report.evidence_events.length)warning='Some directory details could not be verified.'
        }catch{warning='Directory details unavailable. Showing the saved report evidence.'}
      }
      let workflow
      try{ workflow=await api('/workflows/'+report.report_id) }
      catch(err){warning=[warning,err.message].filter(Boolean).join(' ')}
      if(token===ticket.current)setView({id:report.alert_id,report,history,warning,workflow})
    }catch(err){if(token===ticket.current)setView({id,error:err.message})}
  }

  function updateFlow(workflow){
    setView(prev=>prev?.report?.report_id===workflow.report_id?{...prev,workflow}:prev)
    refresh()
  }

  const inspector=view&&<Investigation key={view.id} view={view} onChange={updateFlow} close={close} split={split} open={open}/>
  return <div className={mobile?'mobile-open':''}>
    {mobile&&<button className="backdrop" aria-label="Close navigation" onClick={()=>setMobile(false)}/>}
    <Sidebar fixtures={fixtures} page={page} go={go} count={data?.alerts.length} online={!!data} close={()=>setMobile(false)}/>
    <div className="workspace">
      <Header fixtures={fixtures} page={page} toggle={()=>setMobile(!mobile)} search={search} refresh={()=>{close();autoPreview.current=page==='dashboard';refresh()}} updated={updated} loading={loading}/>
      <main>
        {error?<div className="panel empty" role="alert">{error}<button className="text-button" onClick={refresh}>Try again</button></div>:
          !data?<div className="panel empty" role="status"><Activity size={18}/>Loading local activity…</div>:
          page==='dashboard'?<Overview data={data} open={open} go={go} view={view} inspector={split&&inspector}/>:
          page==='alerts'?<AlertsTable key={risk} alerts={data.alerts} all open={open} initial={risk} query={query} setQuery={setQuery}/>:
          (page==='agents'||page==='approvals')?<ActivityLog key={page+updated} approvals={page==='approvals'} open={open}/>:
          page==='investigations'?<Queue alerts={data.alerts} open={open}/>:
          <Records key={page+updated} page={page} open={open}/>}
      </main>
    </div>
    {!split&&!view?.automatic&&inspector}
  </div>
}

createRoot(document.getElementById('root')).render(<App/>)
