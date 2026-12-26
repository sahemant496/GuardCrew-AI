import { useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Activity, BellRing, ChartColumn, Download, Fingerprint, FlaskConical, LayoutDashboard,
  Menu, RefreshCw, ScanSearch, ScrollText, Search, X } from 'lucide-react'
import '@fontsource-variable/archivo'
import '@fontsource-variable/commissioner'
import '@fontsource-variable/source-code-pro'
import './style.css'
import { api, clock, matchingHistory, previewAlert, auditSnapshot, download } from './data'
import Overview, { AlertsTable } from './Overview'
import Investigation from './Investigation'
import { Queue, Records } from './Pages'

const navigation=[
  ['dashboard','Dashboard',LayoutDashboard,'Identity threat triage and automated investigation'],
  ['alerts','Security Alerts',BellRing,'Search and filter simulated sign-ins'],
  ['identity','Identity Agent',Fingerprint,'Monitored accounts and login history'],
  ['investigations','Investigations',ScanSearch,'Pending reviews ordered by risk score'],
  ['reports','Reports',ChartColumn,'Saved investigation reports and supporting evidence'],
  ['audit-logs','Audit Logs',ScrollText,'Local API activity and investigation records'],
]

function Sidebar({page,go,online,count,close}) {
  return <aside>
    <div className="brand"><img src="/guard.svg" alt=""/><div>GuardCrew AI<small>SOC Command</small></div>
      <button onClick={close} className="mobile-only icon-button ml-auto" aria-label="Close navigation"><X/></button></div>
    <nav aria-label="Main">
      {navigation.map(([key,name,Icon])=>
        <button key={key} className="nav-item" aria-current={page===key?'page':undefined} title={name} onClick={()=>go(key)}>
          <Icon size={16}/>{name}{key==='alerts'&&count!=null&&<b>{count}</b>}
        </button>)}
    </nav>
    <div className="side-bottom">
      <div className="connection">
        <strong><i/>Simulation Mode</strong>
        <p>{online?'FastAPI Identity Agent connected to synthetic SOC feed.':'Identity Agent feed unavailable.'}</p>
      </div>
      <div className="analyst"><div className="avatar">SA</div><div><strong>SOC Analyst</strong><small>Local workspace</small></div></div>
    </div>
  </aside>
}

function Header({page,toggle,refresh,loading,updated,search}) {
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
        <div className="simulation"><FlaskConical size={13}/><span>Simulation mode</span><span className="telemetry">· Sandbox telemetry</span></div>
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
    if(split&&autoPreview.current&&data?.alerts.length&&!view)open(data.alerts[0],'preview',true)
  },[split,data,view])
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
      let history=[], warning=''
      if(report.evidence_source==='stream'){
        try{
          const records=await api('/users/'+encodeURIComponent(report.user)+'/history')
          history=matchingHistory(report,records)
          if(history.length!==report.evidence_events.length)warning='Some directory details could not be verified.'
        }catch{warning='Directory details unavailable. Showing the saved report evidence.'}
      }
      if(token===ticket.current)setView({id:report.alert_id,report,history,warning})
    }catch(err){if(token===ticket.current)setView({id,error:err.message})}
  }

  const inspector=view&&<Investigation key={view.id} view={view} close={close} split={split} open={open}/>
  return <div className={mobile?'mobile-open':''}>
    {mobile&&<button className="backdrop" aria-label="Close navigation" onClick={()=>setMobile(false)}/>}
    <Sidebar page={page} go={go} count={data?.alerts.length} online={!!data} close={()=>setMobile(false)}/>
    <div className="workspace">
      <Header page={page} toggle={()=>setMobile(!mobile)} search={search} refresh={refresh} updated={updated} loading={loading}/>
      <main>
        {error?<div className="panel empty" role="alert">{error}<button className="text-button" onClick={refresh}>Try again</button></div>:
          !data?<div className="panel empty" role="status"><Activity size={18}/>Loading simulated activity…</div>:
          page==='dashboard'?<Overview data={data} open={open} go={go} view={split?view:null} inspector={split&&inspector}/>:
          page==='alerts'?<AlertsTable key={risk} alerts={data.alerts} all open={open} initial={risk} query={query} setQuery={setQuery}/>:
          page==='investigations'?<Queue alerts={data.alerts} open={open}/>:
          <Records key={page+updated} page={page} open={open}/>}
      </main>
    </div>
    {!split&&!view?.automatic&&inspector}
  </div>
}

createRoot(document.getElementById('root')).render(<App/>)
