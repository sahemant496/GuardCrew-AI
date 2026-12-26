import { useState } from 'react'
import { ArrowUpRight, ChevronDown, CircleCheckBig, Clock3, ShieldAlert, TriangleAlert,
  Earth, Fingerprint, MonitorSmartphone, KeyRound, ScanSearch, MapPin, ShieldCheck,
  SlidersHorizontal, Search } from 'lucide-react'
import { ResponsiveContainer, AreaChart, Area, CartesianGrid, XAxis, YAxis, Tooltip } from 'recharts'
import { alertName, clock, countryName, date, loginBuckets, searchAlerts, stamp, title } from './data'

export function Risk({value}) {
  return <span className={'risk ' + value}><i/>{title(value)}</span>
}

export function Select({label, value, change, children}) {
  return <div className="select"><select aria-label={label} value={value} onChange={e=>change(e.target.value)}>
    {children}</select><ChevronDown size={14}/></div>
}

function Metric({label, value, Icon, tone, action, index}) {
  // Decorative contour lines are deliberately separate from measured activity.
  return <button className={'panel metric ' + tone} onClick={action}>
    <span className="metric-title">{label}</span>
    <span className="metric-icon"><Icon size={19}/></span>
    <strong>{value}</strong>
    <svg className="contour" viewBox="0 0 165 65" preserveAspectRatio="none" aria-hidden="true">
      {Array.from({length:14},(_,i)=><path key={i}
        d={`M-4 ${54+i*1.5} C42 ${58-i*3+index*3},57 ${8+i*4+index*6},92 ${28+i*2} S138 ${5+i*4},176 ${2+i*3}`}
        stroke="currentColor" strokeWidth=".85" fill="none" opacity={.63-i*.027}/>)}
    </svg>
  </button>
}

function ActivityChart({activity}) {
  const [days,setDays]=useState(7)
  const rows = loginBuckets(activity, days)
  const labels = rows.filter((_,i)=>i%4===0).map(item=>item.time)
  return <section className="panel chart">
    <div className="panel-heading"><h2>Recent login activity</h2>
      <Select label="Activity period" value={days} change={v=>setDays(Number(v))}>
        <option value="1">Last 24 hours</option><option value="7">Last 7 days</option>
        <option value="28">Last 28 days</option>
      </Select>
    </div>
    <div className="legend"><span><i className="cyan"/>Successful</span><span><i className="red"/>Failed</span></div>
    <div className="plot" aria-label="Login counts by simulated UTC time">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={rows} margin={{left:0,right:14,top:8,bottom:0}}>
          <defs>{[['success','#27d3f2'],['failed','#ff707e']].map(([id,color])=>
            <linearGradient key={id} id={id} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={color} stopOpacity=".29"/>
              <stop offset="100%" stopColor={color} stopOpacity=".01"/>
            </linearGradient>)}</defs>
          <CartesianGrid stroke="#263347" strokeDasharray="3 5" vertical={false}/>
          <XAxis dataKey="time" ticks={labels} tickFormatter={days===1?clock:v=>date(v)}
            tick={{fill:'#91a3ba',fontSize:11}} axisLine={false} tickLine={false} tickMargin={11} minTickGap={13}/>
          <YAxis allowDecimals={false} width={27} tick={{fill:'#91a3ba',fontSize:11}} axisLine={false} tickLine={false}/>
          <Tooltip labelFormatter={t=>stamp(t)+' UTC'} cursor={{stroke:'#65819d',strokeDasharray:'3 4'}}
            contentStyle={{background:'#101e30',border:'1px solid #32445b',borderRadius:9,fontSize:12}}/>
          {['success','failed'].map((key,i)=><Area key={key} type="monotone" name={i?'Failed':'Successful'}
            dataKey={key} stroke={i?'#ff7185':'#22d3ee'} strokeWidth={2.3} fill={'url(#'+key+')'}
            activeDot={{r:4}} isAnimationActive={false}/>)}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  </section>
}

const levels=['HIGH','MEDIUM','LOW']
function Distribution({alerts,filter}) {
  const total=alerts.length
  let start=0
  const values=levels.map(level=>{
    const count=alerts.filter(a=>a.risk_level===level).length
    const percent=total?count*100/total:0
    const item={level,count,percent,start}
    start+=percent
    return item
  })
  return <section className="panel distribution">
    <div className="panel-heading"><h2>Risk distribution</h2></div>
    <div className="distribution-body">
      <div className="risk-ring">
        <svg viewBox="0 0 120 120" aria-hidden="true">
          <circle cx="60" cy="60" r="50" fill="none" stroke="#1c2b41" strokeWidth="12"/>
          {values.map(({level,start,percent})=>percent>0&&
            <circle className={level} key={level} cx="60" cy="60" r="50" pathLength="100" fill="none"
              stroke="currentColor" strokeWidth="12" transform="rotate(-90 60 60)"
              strokeDasharray={Math.max(.1,percent-(percent===100?0:1.15))+' 100'} strokeDashoffset={-start}/>)}
        </svg>
        <div><strong>{total}</strong><span>Total alerts</span></div>
      </div>
      <div className="risk-list">{values.map(({level,count,percent})=>
        <button key={level} onClick={()=>filter(level)} title={'Show '+title(level)+' risk alerts'}>
          <i className={level}/>{title(level)}<b>{count}</b><span>{Math.round(percent)}%</span>
        </button>)}</div>
    </div>
  </section>
}

const icons={new_country: Earth, new_device: MonitorSmartphone, recent_failures:KeyRound, mfa_method_added:Fingerprint}
export function AlertsTable({alerts,open,all,initial='ALL',query='',setQuery}) {
  const [risk,setRisk]=useState(initial)
  const [pending,setPending]=useState(false)
  const rows=searchAlerts(alerts,query).filter(a=>(risk==='ALL'||a.risk_level===risk)&&(!pending||!a.investigated))
  return <section className="panel alerts-card">
    <div className="panel-heading table-heading">
      {all?<label className="field"><Search size={16}/><input placeholder="Search alerts" aria-label="Search alerts" value={query} onChange={e=>setQuery(e.target.value)}/></label>:
      <h2>Security alerts</h2>}
      <div className="controls">
        {all&&<button className={'control '+(pending?'selected':'')} onClick={()=>setPending(!pending)} aria-pressed={pending}>
          <SlidersHorizontal size={14}/>Pending</button>}
        <Select label="Risk filter" value={risk} change={setRisk}><option value="ALL">All risks</option>
          {levels.map(l=><option key={l} value={l}>{title(l)}</option>)}</Select>
        {!all&&<button className="text-button" onClick={()=>setQuery(risk)}>View all <ArrowUpRight size={15}/></button>}
      </div>
    </div>
    <div className="table-wrap">
      <table className="alerts"><thead><tr>
        <th>Alert type</th><th>User</th><th>Location</th><th>Risk level</th><th>Time (UTC)</th><th>Action</th>
      </tr></thead>
      <tbody>{rows.map(a=>{
        const Icon=icons[a.rules[0]]||ShieldCheck
        return <tr key={a.alert_id}>
          <td className="type-cell"><div className="flex items-center gap-3">
            <span className={'item-icon '+(a.rules[0]||'green')}><Icon size={17}/></span>
            <div><strong>{alertName(a)}</strong><small>{a.alert_id}</small></div>
          </div></td>
          <td className="user-cell">{a.username}</td>
          <td className="location-cell"><span className="inline-flex items-center gap-1.5" title={countryName(a.country)}>
            <MapPin size={14}/>{a.city}, {a.country}</span></td>
          <td className="level-cell"><Risk value={a.risk_level}/></td>
          <td className="time-cell">{stamp(a.time)}</td>
          <td className="action-cell"><button className="investigate" onClick={()=>open(a)}
            aria-label={'Investigate '+a.username}><ScanSearch size={15}/>Investigate</button></td>
        </tr>})}</tbody></table>
    </div>
    {!rows.length&&<div className="empty">No alerts match your filters.</div>}
  </section>
}

export default function Overview({data,open,go}) {
  const alerts=data.alerts
  const show=risk=>go('alerts',risk)
  return <>
    <div className="metrics">
      <Metric label="Total alerts" value={alerts.length} tone="cyan" Icon={ShieldAlert} index={0} action={()=>show('ALL')}/>
      <Metric label="High-risk alerts" value={alerts.filter(a=>a.risk_level==='HIGH').length} tone="red" Icon={TriangleAlert} index={2} action={()=>show('HIGH')}/>
      <Metric label="Completed investigations" value={data.completed} tone="green" Icon={CircleCheckBig} index={1} action={()=>go('reports')}/>
      <Metric label="Pending reviews" value={alerts.filter(a=>!a.investigated).length} tone="amber" Icon={Clock3} index={3} action={()=>go('investigations')}/>
    </div>
    <div className="charts">
      <ActivityChart activity={data.activity}/><Distribution alerts={alerts} filter={show}/>
    </div>
    <AlertsTable alerts={alerts} open={open} setQuery={show}/>
  </>
}
