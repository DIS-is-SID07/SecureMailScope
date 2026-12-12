import React, { useEffect, useMemo, useState } from 'react'
import { createRoot } from 'react-dom/client'
import {
  Activity, ArrowDownRight, ArrowRight, ArrowUpRight, Bell, Check, ChevronDown,
  CircleHelp, Clock3, Download, FileText, Globe2, LayoutDashboard, LockKeyhole,
  Mail, Menu, Plus, RefreshCw, Search, Settings2, Shield, ShieldAlert, ShieldCheck,
  SlidersHorizontal, Sparkles, UploadCloud, X, Zap
} from 'lucide-react'
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis
} from 'recharts'
import './style.css'

const API = import.meta.env.VITE_API_URL || (import.meta.env.DEV ? 'http://127.0.0.1:8000' : '')
const nav = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'scanner', label: 'Domain scanner', icon: Globe2 },
  { id: 'email', label: 'Email analysis', icon: Mail },
  { id: 'monitoring', label: 'Monitoring', icon: Activity },
]
const fmtDate = value => value ? new Date(value).toLocaleString() : '—'
const statusTone = state => {
  if (['strong','hard','ok','reject','quarantine','enforce','present','valid','tls12','tls13','signed'].includes(String(state).toLowerCase())) return 'good'
  if (['soft','testing','weak','none','expiring'].includes(String(state).toLowerCase())) return 'warn'
  if (['missing','invalid','exceeded','unsigned','old'].includes(String(state).toLowerCase())) return 'bad'
  return 'unknown'
}
function App() {
  const [page,setPage] = useState('overview')
  const [domain,setDomain] = useState('gmail.com')
  const [report,setReport] = useState(null)
  const [raw,setRaw] = useState(null)
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const [apiState,setApiState] = useState('checking')
  const [mxProbe,setMxProbe] = useState(false)
  const [selectors,setSelectors] = useState('google, selector1, selector2, default, k1, s1, s2, mail')
  const [watchlist,setWatchlist] = useState([])
  const [emailReport,setEmailReport] = useState(null)
  const [emailFile,setEmailFile] = useState(null)
  const [emailBusy,setEmailBusy] = useState(false)
  const [toast,setToast] = useState('')

  async function request(path, options={}) {
    const response = await fetch(`${API}${path}`,options)
    const data = await response.json().catch(()=>({detail:'Unexpected server response'}))
    if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`)
    return data
  }
  async function checkApi() {
    try { await request('/api/health'); setApiState('online') }
    catch { setApiState('offline') }
  }
  async function loadWatchlist() {
    try { const data=await request('/api/monitor/domains'); setWatchlist(data.domains || []) } catch {}
  }
  useEffect(()=>{ checkApi(); loadWatchlist() },[])
  useEffect(()=>{ if(!toast) return; const t=setTimeout(()=>setToast(''),3200); return ()=>clearTimeout(t) },[toast])

  async function runScan(e) {
    e?.preventDefault()
    setBusy(true); setError(''); setReport(null); setRaw(null)
    try {
      const data = await request('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
        domain, selectors:selectors.split(',').map(x=>x.trim()).filter(Boolean), include_mx_tls:mxProbe, scorer:'rules'
      })})
      setReport(data.report); setRaw(data.raw); setPage('scanner')
    } catch(err) { setError(err.message) }
    finally { setBusy(false) }
  }
  async function addWatch() {
    try { const data=await request('/api/monitor/domains',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({domain})}); setToast(data.message); loadWatchlist() }
    catch(err) { setError(err.message) }
  }
  async function analyzeEmail(e) {
    e.preventDefault()
    if(!emailFile) return
    setEmailBusy(true); setError(''); setEmailReport(null)
    try {
      const fd=new FormData(); fd.append('file',emailFile)
      const data=await request('/api/email/analyze',{method:'POST',body:fd})
      setEmailReport(data)
    } catch(err) { setError(err.message) }
    finally { setEmailBusy(false) }
  }
  async function removeWatch(domainName) {
    try { await request(`/api/monitor/domains/${encodeURIComponent(domainName)}`,{method:'DELETE'}); loadWatchlist(); setToast('Domain removed from monitoring.') }
    catch(err) { setError(err.message) }
  }

  const score=report?.score
  const tier=report?.tier
  const checks=report?.checks || []
  const scored=checks.filter(c=>c.role==='scored')
  const diagnostics=checks.filter(c=>c.role==='bonus')
  const findings=report?.findings || []
  const scoredEarned=scored.reduce((a,c)=>a+(c.earned ?? 0),0)
  const scoreTone=score>=80?'good':score>=55?'warn':'bad'

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><ShieldCheck size={22}/></div><div><div className="brand-name">securemail<span>scope</span></div><div className="brand-sub">EMAIL SECURITY INTELLIGENCE</div></div></div>
      <div className="workspace"><div className="workspace-dot"/> LOCAL WORKSPACE <ChevronDown size={13}/></div>
      <div className="nav-label">WORKSPACE</div>
      <nav>{nav.map(item=>{const Icon=item.icon;return <button key={item.id} className={`nav-item ${page===item.id?'active':''}`} onClick={()=>{setPage(item.id);setError('')}}><Icon size={17}/><span>{item.label}</span>{item.id==='monitoring'&&watchlist.length>0&&<em>{watchlist.length}</em>}</button>})}</nav>
      <div className="sidebar-bottom">
        <div className="help-card"><div className="help-icon"><CircleHelp size={17}/></div><strong>Need a hand?</strong><p>Review scan results and learn what each signal means.</p><button onClick={()=>setToast('Help guide: start with the overview, then open each check for its meaning.')}>Open quick guide <ArrowRight size={13}/></button></div>
        <div className="user-row"><div className="avatar">SM</div><div><strong>SecureMailScope</strong><small>Developer workspace</small></div><Settings2 size={16} className="muted"/></div>
      </div>
    </aside>

    <main className="main">
      <header className="topbar">
        <div className="breadcrumbs"><span>Workspace</span><b>/</b><strong>{nav.find(n=>n.id===page)?.label || 'Overview'}</strong></div>
        <div className="top-actions"><div className={`api-pill ${apiState}`}><span/>{apiState==='online'?'API connected':apiState==='offline'?'API offline':'Connecting'}</div><button className="icon-btn" title="Notifications" onClick={()=>setToast('No new notifications.')}><Bell size={17}/></button><div className="top-avatar">S</div></div>
      </header>

      <div className="content">
        {error&&<div className="alert error"><ShieldAlert size={17}/><span>{error}</span><button onClick={()=>setError('')}><X size={16}/></button></div>}
        {page==='overview'&&<section>
          <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-dot"/> SECURITY OPERATIONS</div><h1>Good to see you.</h1><p>Your email security posture, at a glance.</p></div><button className="btn btn-primary" onClick={()=>setPage('scanner')}><Plus size={16}/> New assessment</button></div>
          <form className="scan-bar" onSubmit={runScan}><div className="scan-symbol"><Search size={19}/></div><input value={domain} onChange={e=>setDomain(e.target.value)} placeholder="Enter a domain, e.g. example.com"/><button className="btn btn-primary" disabled={busy||apiState!=='online'}>{busy?<><RefreshCw className="spin" size={15}/> Scanning</>:<>Run scan <ArrowRight size={15}/></>}</button></form>
          <div className="section-title-row"><div><h2>Posture overview</h2><p>Latest assessment summary</p></div><span className="live-label"><span/> LIVE WORKSPACE</span></div>
          {report?<div className="overview-grid">
            <div className="panel score-panel"><div className="panel-top"><span className="panel-kicker">OFFICIAL POSTURE SCORE</span><span className="tag">RULE-BASED</span></div><div className="score-main"><div className={`score-ring ${scoreTone}`} style={{'--score':`${score||0}%`}}><div><strong>{score??'—'}</strong><small>/100</small></div></div><div className="score-copy"><h3>{report.domain}</h3><span className={`status-chip ${scoreTone}`}>{tier||'Unknown'} posture</span><p>{report.summary}</p></div></div><div className="score-foot"><div><small>Evidence coverage</small><strong>{report.evidence_coverage}%</strong></div><div className="mini-track"><i style={{width:`${report.evidence_coverage}%`}}/></div><span className="muted tiny">{report.assessment_status==='complete'?'Complete assessment':'Incomplete assessment'}</span></div></div>
            <div className="panel stat-panel"><div className="panel-kicker">CHECKS WITH EVIDENCE</div><div className="stat-big">{scored.filter(c=>c.state!==null&&c.state!=='unknown').length}<span>/{scored.length}</span></div><p>Scored controls returned a result.</p><div className="stat-bottom"><ShieldCheck size={15}/> {report.evidence_coverage}% weighted coverage</div></div>
            <div className="panel stat-panel"><div className="panel-kicker">ACTIONABLE FINDINGS</div><div className="stat-big">{findings.length}</div><p>Items identified by the rule engine.</p><div className="finding-counts"><span className="sev-dot high"/> {findings.filter(f=>f.severity==='high').length} high <span className="sev-dot medium"/> {findings.filter(f=>f.severity==='medium').length} medium <span className="sev-dot low"/> {findings.filter(f=>f.severity==='low').length} low</div></div>
          </div>:<div className="empty-hero panel"><div className="empty-orb"><Shield size={30}/></div><h2>Your security overview starts here</h2><p>Run your first domain assessment to see authentication, transport policy and DNS security signals in one place.</p><button className="btn btn-primary" onClick={runScan} disabled={busy||apiState!=='online'}>{busy?'Scanning…':'Assess '+domain} <ArrowRight size={15}/></button><small>Scans run locally through your Python security engine.</small></div>}
          {report&&<div className="two-col section-gap"><div className="panel"><div className="panel-heading"><div><h3>Security controls</h3><p>Core checks that contribute to the official score</p></div><button className="text-btn" onClick={()=>setPage('scanner')}>View details <ArrowRight size={14}/></button></div><div className="control-list">{scored.map(c=><ControlRow key={c.key} item={c}/>)}</div></div><div className="panel"><div className="panel-heading"><div><h3>Priority findings</h3><p>Recommended next steps</p></div><span className="count-pill">{findings.length}</span></div>{findings.length?findings.slice(0,4).map((f,i)=><div className="finding-row" key={i}><span className={`finding-icon ${f.severity}`}><ShieldAlert size={15}/></span><div><div className="finding-title">{f.issue}</div><p>{f.fix}</p></div></div>):<div className="empty-small"><Check size={18}/> No findings in verified checks.</div>}</div></div>}
          {report&&<div className="panel section-gap"><div className="panel-heading"><div><h3>Advanced diagnostics</h3><p>Informational signals; these do not affect the official score</p></div><span className="tag subtle-tag">ZERO-WEIGHT</span></div><div className="diagnostic-grid">{diagnostics.map(c=><div className="diagnostic-card" key={c.key}><div className="diag-name">{c.label}</div><Status state={c.state}/></div>)}</div></div>}
        </section>}

        {page==='scanner'&&<section>
          <div className="page-heading"><div><div className="eyebrow">DOMAIN INTELLIGENCE</div><h1>Domain scanner</h1><p>Assess the email security configuration of a domain.</p></div></div>
          <div className="panel scan-form-panel"><form onSubmit={runScan}><label>DOMAIN NAME</label><div className="input-wrap"><Globe2 size={17}/><input value={domain} onChange={e=>setDomain(e.target.value)} placeholder="example.com"/></div><label>DKIM SELECTORS <span className="label-help">Comma-separated names to discover public keys</span></label><input className="plain-input" value={selectors} onChange={e=>setSelectors(e.target.value)}/><label className="check-option"><input type="checkbox" checked={mxProbe} onChange={e=>setMxProbe(e.target.checked)}/><span><strong>Run SMTP TLS / certificate diagnostics</strong><small>Uses outbound port 25. Leave off if your network blocks SMTP.</small></span></label><div className="form-actions"><button className="btn btn-primary" disabled={busy||apiState!=='online'}>{busy?<><RefreshCw size={15} className="spin"/> Running checks…</>:<>Start assessment <ArrowRight size={15}/></>}</button><span className="muted tiny">Rule-based score is the official result.</span></div></form></div>
          {report&&<><div className="section-title-row section-gap"><div><h2>Assessment results</h2><p>{report.domain} · {fmtDate(raw?.checked_at)}</p></div><div className="heading-actions"><button className="btn btn-secondary" onClick={addWatch}><Plus size={15}/> Add to monitoring</button><button className="btn btn-secondary" onClick={()=>{const blob=new Blob([JSON.stringify({report,raw},null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=`${report.domain}_posture.json`;a.click();URL.revokeObjectURL(a.href)}}><Download size={15}/> Export JSON</button></div></div>
          <div className="result-summary panel"><div className="result-score"><strong>{report.score??'—'}</strong><span>/100</span></div><div className="result-info"><h3>{report.domain}</h3><p>{report.summary}</p><div className="result-tags"><span className="tag">{report.assessment_status}</span><span className="tag">{report.evidence_coverage}% evidence coverage</span><span className="tag">Official: rules</span></div></div></div>
          <div className="panel section-gap"><div className="panel-heading"><div><h3>Check-by-check breakdown</h3><p>Unknown means insufficient evidence, not a confirmed failure.</p></div></div><div className="table-wrap"><table><thead><tr><th>CONTROL</th><th>RESULT</th><th>POINTS</th><th>TYPE</th></tr></thead><tbody>{checks.map(c=><tr key={c.key}><td><strong>{c.label}</strong><small>{c.key}</small></td><td><Status state={c.state}/></td><td>{c.earned===null?'—':`${c.earned} / ${c.weight}`}</td><td>{c.role==='scored'?'Scored':'Diagnostic'}</td></tr>)}</tbody></table></div></div>
          {findings.length>0&&<div className="panel section-gap"><div className="panel-heading"><div><h3>Findings & recommendations</h3><p>Generated by the transparent rule engine</p></div></div>{findings.map((f,i)=><div className="finding-row detailed" key={i}><span className={`finding-icon ${f.severity}`}><ShieldAlert size={15}/></span><div><div className="finding-title">{f.issue}</div><p>{f.fix}</p></div><span className={`severity-label ${f.severity}`}>{f.severity}</span></div>)}</div>}
          </>}
        </section>}

        {page==='email'&&<section>
          <div className="page-heading"><div><div className="eyebrow">MESSAGE INSPECTION</div><h1>Email analysis</h1><p>Inspect a real email for suspicious signals and authentication evidence.</p></div></div>
          <div className="panel upload-panel"><form onSubmit={analyzeEmail}><div className="upload-icon"><UploadCloud size={25}/></div><h3>Upload an email message</h3><p>Choose an original .eml or .txt file with its full headers.</p><label className="file-picker"><input type="file" accept=".eml,.txt,message/rfc822" onChange={e=>setEmailFile(e.target.files?.[0]||null)}/><FileText size={16}/>{emailFile?emailFile.name:'Choose email file'}</label><button className="btn btn-primary" disabled={!emailFile||emailBusy}>{emailBusy?'Analyzing…':'Analyze message'} <ArrowRight size={15}/></button><small>Files are processed locally and are not saved by this interface.</small></form></div>
          {emailReport&&<div className="panel section-gap"><div className="panel-heading"><div><h3>Message assessment</h3><p>{emailReport.subject||'Email message'}</p></div><span className={`status-chip ${emailReport.verdict==='low risk'?'good':emailReport.verdict==='suspicious'?'warn':'bad'}`}>{emailReport.verdict}</span></div><div className="email-metrics"><div><small>Risk score</small><strong>{emailReport.risk_score}/100</strong></div><div><small>Authentication results</small><strong>{emailReport.authentication_verified?'Present':'Missing'}</strong></div><div><small>Independent DKIM</small><strong>{emailReport.dkim_verification?.status||'Unknown'}</strong></div></div><p className="summary-text">{emailReport.summary}</p>{emailReport.findings?.map((f,i)=><div className="finding-row" key={i}><span className={`finding-icon ${f.severity}`}><ShieldAlert size={15}/></span><div><div className="finding-title">{f.issue}</div><p>{f.advice}</p></div></div>)}</div>}
        </section>}

        {page==='monitoring'&&<section>
          <div className="page-heading"><div><div className="eyebrow">CONTINUOUS VISIBILITY</div><h1>Monitoring</h1><p>Keep a local watchlist and review recorded scan history.</p></div><button className="btn btn-secondary" onClick={loadWatchlist}><RefreshCw size={15}/> Refresh</button></div>
          <div className="panel"><div className="panel-heading"><div><h3>Domain watchlist</h3><p>Domains added to your existing SQLite monitoring database</p></div><span className="count-pill">{watchlist.length}</span></div><div className="watch-add"><input value={domain} onChange={e=>setDomain(e.target.value)} placeholder="example.com"/><button className="btn btn-primary" onClick={addWatch}><Plus size={14}/> Add domain</button></div>{watchlist.length?<div className="table-wrap"><table><thead><tr><th>DOMAIN</th><th>SCORE</th><th>POSTURE</th><th>LAST SCAN</th><th></th></tr></thead><tbody>{watchlist.map(w=><tr key={w.domain}><td><strong>{w.domain}</strong></td><td>{w.score===null?'Not scanned':`${w.score}/100`}</td><td>{w.tier||'—'}</td><td>{fmtDate(w.scanned_at)}</td><td><button className="icon-btn danger-hover" onClick={()=>removeWatch(w.domain)} title="Remove"><X size={15}/></button></td></tr>)}</tbody></table></div>:<div className="empty-small">Your watchlist is empty. Add a domain from the scanner page using “Add to monitoring” in a future update.</div>}</div>
          <div className="notice section-gap"><CircleHelp size={17}/><div><strong>How monitoring works</strong><p>The existing Python scheduler performs recurring scans. This dashboard currently displays the watchlist and stored history; scheduled scanning is started separately with <code>python monitor.py run --every 60</code>.</p></div></div>
        </section>}
      </div>
      <footer><span>SECUREMAILSCOPE <b>·</b> LOCAL SECURITY WORKSPACE</span><span>Built for transparent email posture assessment</span></footer>
    </main>
    {toast&&<div className="toast"><Check size={16}/>{toast}</div>}
  </div>
}
function Status({state}) {
  const tone=statusTone(state)
  const label=state===null||state===undefined?'Unknown':String(state).replaceAll('_',' ')
  return <span className={`status ${tone}`}><i/>{label}</span>
}
function ControlRow({item}) {
  return <div className="control-row"><div className="control-left"><span className={`control-symbol ${statusTone(item.state)}`}><LockKeyhole size={15}/></span><div><strong>{item.label}</strong><small>{item.key}</small></div></div><div className="control-right"><Status state={item.state}/><span className="points">{item.earned===null?'—':`${item.earned}/${item.weight}`}</span></div></div>
}
createRoot(document.getElementById('root')).render(<App/>)
