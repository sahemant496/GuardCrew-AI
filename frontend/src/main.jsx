import { useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Activity, Bell, ChevronRight, FileText, Fingerprint,
  FlaskConical, LayoutDashboard, PanelLeft, RefreshCw, ScanSearch,
  ScrollText, Search, ShieldAlert, X } from 'lucide-react'
import '@fontsource-variable/inter/index.css'
import './style.css'
import { api, clock, searchAlerts, alertName } from './data'
import Overview, { AlertsTable } from './Overview'
import Investigation from './Investigation'
import { Queue, Records } from './Pages'

const navigation=[
  ['dashboard','Dashboard',LayoutDashboard],['alerts','Security Alerts',ShieldAlert],
  ['identity','Identity Agent',Fingerprint],['investigations','Investigations',ScanSearch],
  ['reports','Reports',FileText],['audit-logs','Audit Logs',ScrollText],
]

function Sidebar({page,go,online,count,close}) {
  return <aside>
    <div className="brand"><img src="/guard.svg" alt=""/><span>GuardCrew <em>AI</em></span>
      <button onClick={close} className="mobile-only icon-button ml-auto" aria-label="Close navigation"><X/></button></div>
    <nav aria-label="Main">
      {navigation.map(([key,name,Icon],i)=><div key={key}>
        {(i===0||i===3)&&<div className="nav-label">{i===0?'Monitoring':'Operations'}</div>}
        <button className={'nav-item '+(page===key?'current':'')} aria-current={page===key?'page':undefined} title={name} onClick={()=>go(key)}>
          <Icon size={19}/><span>{name}</span>{i===1&&count!=null&&<b>{count}</b>}
        </button>
      </div>)}
    </nav>
    <div className="side-bottom">
      <div className="connection">
        <Activity size={19} className={online?'green':'amber'}/>
        <div><strong>System status</strong><span><i className={online?'green':'amber'}/>{online?'API connected':'API unavailable'}</span></div>
      </div>
      <div className="analyst"><div className="avatar">SA</div><div><strong>SOC Analyst</strong><small>Local workspace</small></div></div>
    </div>
  </aside>
}

function Header({toggle,data,go,open}) {
  const [popup,setPopup]=useState('')
  const [term,setTerm]=useState('')
  const input=useRef()
  const ref=useRef()
  useEffect(()=>{
    function dismiss(e){if(!ref.current.contains(e.target))setPopup('')}
    function hotkey(e){
      if(e.key==='Escape') {setPopup(''); input.current.blur()}
      if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&!document.querySelector('dialog[open]')){
        e.preventDefault();input.current.focus(); setPopup('search')
      }
    }
    document.addEventListener('pointerdown',dismiss)
    window.addEventListener('keydown',hotkey)
    return ()=>{document.removeEventListener('pointerdown',dismiss);window.removeEventListener('keydown',hotkey)}
  },[])
  const pending=data?.alerts.filter(a=>!a.investigated)||[]
  const options=popup==='search'?searchAlerts(data?.alerts||[],term):pending
  function seeAll(){go(popup==='search'?'alerts':'investigations','ALL',popup==='search'?term:''); setPopup('');setTerm('');input.current.blur()}
  return <header ref={ref}>
    <button className="icon-button" aria-label="Toggle navigation" onClick={toggle}><PanelLeft size={19}/></button>
    <img className="mobile-only mobile-logo" src="/guard.svg" alt="GuardCrew AI"/>
    <span className="divider"/>
    <label className="global-search">
      <Search size={17}/><input ref={input} placeholder="Search alerts, users, IPs..." aria-label="Search alerts, users, IPs"
        onFocus={()=>setPopup('search')} onClick={()=>setPopup('search')} value={term}
        onChange={e=>{setTerm(e.target.value); setPopup('search')}} onKeyDown={e=>{if(e.key==='Enter')seeAll()}}/>
      <kbd>Ctrl K</kbd>
    </label>
    <div className="simulation"><FlaskConical size={14}/>Simulation mode</div>
    <span className="divider"/>
    <button className="icon-button bell" aria-label="Pending notifications" onClick={()=>setPopup(popup==='bell'?'':'bell')}><Bell size={19}/>{!!pending.length&&<i/>}</button>
    {popup&&<section className={'panel popover '+popup}>
      <h3>{popup==='search'?'Matching alerts':'Pending reviews'}</h3>
      {options.map(a=><button key={a.alert_id} className="pop-row" onClick={()=>{setPopup('');setTerm('');open(a)}}>
        <div><strong>{alertName(a)}</strong><small>{a.username} · {a.alert_id}</small></div>
        <ScanSearch size={16}/> Investigate</button>)}
      {!options.length&&<p className="empty">{popup==='search'?'No matching alerts':'No reviews pending'}</p>}
      <button className="text-button" onClick={seeAll}>{popup==='search'?'Show search results':'Open investigations'} <ChevronRight size={15}/></button>
    </section>}
  </header>
}

function App() {
  const [page,setPage]=useState('dashboard')
  const [collapsed,setCollapsed]=useState(false)
  const [mobile,setMobile]=useState(false)
  const [query,setQuery]=useState('')
  const [risk,setRisk]=useState('ALL')
  const [state,setState]=useState({loading:true})
  const [view,setView]=useState(null)
  const sequence=useRef(0), ticket=useRef(0)
  const {data,error,loading,updated}=state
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
  useEffect(()=>{refresh()},[])
  function go(key,level='ALL',term=''){
    setPage(key);setRisk(level);setQuery(term);setMobile(false)
    window.scrollTo(0,0)
  }
  function toggle(){
    if(window.matchMedia('(max-width: 900px)').matches)setMobile(!mobile)
    else setCollapsed(!collapsed)
  }
  async function open(row,kind='alert'){
    const id=row.alert_id||row.user||row.report_id.slice(0,8)
    const token=++ticket.current
    setView({busy:true,id})
    try{
      if(kind==='user'){
        const history=await api('/users/'+encodeURIComponent(row.user)+'/history')
        if(token===ticket.current)setView({person:row,history,id})
        return
      }
      // Only an explicit investigation creates a report. Reopening a report is read-only.
      const report=kind==='alert'?await api('/investigate',{alert_id:row.alert_id}):await api('/reports/'+row.report_id)
      if(kind==='alert')refresh()
      let history=[], warning=''
      try{
        const records=await api('/users/'+encodeURIComponent(report.user)+'/history')
        history=records.filter(e=>e.user===report.user)
      }catch{warning='Directory details unavailable. Showing the saved report evidence.'}
      if(token===ticket.current)setView({id:report.alert_id,report,history,warning})
    }catch(err){if(token===ticket.current)setView({id,error:err.message})}
  }
  const heading=page==='dashboard'?'Security overview':navigation.find(item=>item[0]===page)[1]
  return <div className={(collapsed?'collapsed ':'')+(mobile?'mobile-open':'')}>
    {mobile&&<button className="backdrop" aria-label="Close navigation" onClick={()=>setMobile(false)}/>}
    <Sidebar page={page} go={go} count={data?.alerts.length} online={!!data} close={()=>setMobile(false)}/>
    <div className="workspace">
      <Header toggle={toggle} data={data} go={go} open={open}/>
      <main>
        <div className="titlebar"><h1>{heading}</h1><div className="controls">
          {updated&&<span className="updated">Updated {clock(updated)} UTC</span>}
          <button className="control" disabled={loading} onClick={refresh}><RefreshCw size={15} className={loading?'animate-spin':''}/>Refresh</button>
        </div></div>
        {error?<div className="panel empty" role="alert">{error}<button className="text-button" onClick={refresh}>Try again</button></div>:
          !data?<div className="panel empty" role="status"><Activity className="cyan animate-pulse"/>Loading simulated activity…</div>:
          page==='dashboard'?<Overview data={data} open={open} go={go}/>:
          page==='alerts'?<AlertsTable key={risk} alerts={data.alerts} all open={open} initial={risk} query={query} setQuery={setQuery}/>:
          page==='investigations'?<Queue alerts={data.alerts} open={open}/>:
          <Records key={page} page={page} open={open} refresh={updated}/>}
      </main>
    </div>
    {view&&<Investigation view={view} close={()=>{ticket.current++;setView(null)}}/>}
  </div>
}

createRoot(document.getElementById('root')).render(<App/>)
