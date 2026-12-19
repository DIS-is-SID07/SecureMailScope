import React, { useEffect, useMemo, useState } from 'react'
import { createRoot } from 'react-dom/client'
import {
  Activity, ArrowDownRight, ArrowRight, ArrowUpRight, Bell, Check, ChevronDown,
  CircleHelp, Clock3, Download, FileText, Globe2, LayoutDashboard, LockKeyhole,
  Mail, Menu, Plus, RefreshCw, Search, Settings2, Shield, ShieldAlert, ShieldCheck,
  SlidersHorizontal, Sparkles, UploadCloud, X, Zap, Server, Route, Fingerprint, FileSearch, AlertTriangle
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

const postureLabel = tier => ({
  low: 'Strong security posture',
  medium: 'Moderate security posture',
  high: 'Weak security posture',
  unknown: 'Posture unknown'
}[String(tier || 'unknown').toLowerCase()] || 'Posture unknown')

function SummaryText({ text }) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n')
  const inline = value => value.split(/(\*\*[^*]+\*\*)/g).map((part, i) =>
    part.startsWith('**') && part.endsWith('**')
      ? <strong key={i}>{part.slice(2, -2)}</strong>
      : part
  )
  const blocks = []
  let bullets = []
  const flushBullets = () => {
    if (bullets.length) {
      blocks.push(<ul className="summary-list" key={`list-${blocks.length}`}>
        {bullets.map((item, i) => <li key={i}>{inline(item)}</li>)}
      </ul>)
      bullets = []
    }
  }
  lines.forEach((raw, index) => {
    const line = raw.trim()
    if (!line) { flushBullets(); return }
    const bullet = line.match(/^(?:[-*•]|\d+[.)])\s+(.+)$/)
    if (bullet) { bullets.push(bullet[1]); return }
    flushBullets()
    const heading = line.match(/^\*\*(.+)\*\*:?$/) || line.match(/^(Overall posture|Verified findings|What remains unknown|Recommended next steps):?$/i)
    if (heading) {
      blocks.push(<h4 className="summary-heading" key={`heading-${index}`}>{heading[1]}</h4>)
    } else {
      blocks.push(<p className="summary-paragraph" key={`paragraph-${index}`}>{inline(line.replace(/\*\*/g, ''))}</p>)
    }
  })
  flushBullets()
  return <div className="summary-content">{blocks}</div>
}

// Read-only browser-side extraction for the route visualization. The existing
// /api/email/analyze request and its payload remain unchanged.
function parseMailTrace(source) {
  const normalized = String(source || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n')
  const headerBlock = normalized.split('\n\n', 1)[0] || ''
  const unfolded = headerBlock.replace(/\n[\t ]+/g, ' ')
  const headers = unfolded.split('\n')
  const fromLine = headers.find(line => /^From:/i.test(line)) || ''
  const fromValue = fromLine.replace(/^From:\s*/i, '').trim()
  const emailMatch = fromValue.match(/[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})/i)
  const senderDomain = emailMatch?.[1]?.toLowerCase() || (fromValue.match(/@([A-Z0-9.-]+\.[A-Z]{2,})/i)?.[1] || 'Sender domain unavailable')
  const received = headers.filter(line => /^Received:/i.test(line)).reverse()
  const hops = received.map((line, index) => {
    const value = line.replace(/^Received:\s*/i, '').trim()
    const from = value.match(/\bfrom\s+([^\s()[\];]+)/i)?.[1] || ''
    const by = value.match(/\bby\s+([^\s()[\];]+)/i)?.[1] || ''
    const ips = value.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []
    const bracketIp = value.match(/\[([0-9a-f:]{3,})\]/i)?.[1]
    const host = by || from || `Unresolved relay ${index + 1}`
    return { id: index + 1, host, from, by, ip: ips[0] || bracketIp || '', detail: value }
  })
  return { senderDomain, fromValue: fromValue || 'From header unavailable', hops, receivedCount: received.length }
}
function MatrixRain() {
  useEffect(() => {
    const canvas = document.getElementById('matrix-rain')
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const chars = 'アァカサタナハマヤャラワン012345789アイウエオ<>/{}[]01'
    let width = 0
    let height = 0
    let drops = []
    let frame = 0
    let raf = 0

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.25)
      width = window.innerWidth
      height = window.innerHeight
      canvas.width = Math.floor(width * dpr)
      canvas.height = Math.floor(height * dpr)
      canvas.style.width = `${width}px`
      canvas.style.height = `${height}px`
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      const columns = Math.ceil(width / 22)
      drops = Array.from({ length: columns }, () => Math.random() * -height / 18)
      ctx.clearRect(0, 0, width, height)
    }

    const draw = () => {
      frame++
      // Draw every third frame for a slower, quieter animation.
      if (frame % 3 === 0) {
        ctx.fillStyle = 'rgba(5, 9, 6, 0.10)'
        ctx.fillRect(0, 0, width, height)
        ctx.font = '12px monospace'
        drops.forEach((drop, i) => {
          const char = chars[Math.floor(Math.random() * chars.length)]
          const x = i * 22
          const y = drop * 18
          ctx.fillStyle = `rgba(91, 190, 112, ${0.18 + Math.random() * 0.22})`
          ctx.fillText(char, x, y)
          if (y > height && Math.random() > 0.985) drops[i] = 0
          else drops[i] += 0.34 + Math.random() * 0.22
        })
      }
      raf = window.requestAnimationFrame(draw)
    }

    resize()
    const onResize = () => resize()
    window.addEventListener('resize', onResize)
    if (!reducedMotion) raf = window.requestAnimationFrame(draw)

    return () => {
      window.cancelAnimationFrame(raf)
      window.removeEventListener('resize', onResize)
    }
  }, [])

  return <canvas id="matrix-rain" className="matrix-rain" aria-hidden="true" />
}

const statusTone = state => {
  if (['strong','hard','ok','reject','quarantine','enforce','present','valid','tls12','tls13','signed'].includes(String(state).toLowerCase())) return 'good'
  if (['soft','testing','weak','none','expiring'].includes(String(state).toLowerCase())) return 'warn'
  if (['missing','invalid','exceeded','unsigned','old'].includes(String(state).toLowerCase())) return 'bad'
  return 'unknown'
}
function App() {
  const [page,setPage] = useState('overview')
  const [domain,setDomain] = useState('')
  const [report,setReport] = useState(null)
  const [raw,setRaw] = useState(null)
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const [apiState,setApiState] = useState('checking')
  const [mxProbe,setMxProbe] = useState(false)
  const [selectors,setSelectors] = useState('google, selector1, selector2, default, k1, s1, s2, mail')
  const [watchlist,setWatchlist] = useState([])
  const [monitorSettings,setMonitorSettings] = useState({enabled:false, interval_minutes:60, last_run:null, next_run:null, running:false})
  const [monitorBusy,setMonitorBusy] = useState(false)
  const [emailReport,setEmailReport] = useState(null)
  const [emailFile,setEmailFile] = useState(null)
  const [emailTrace,setEmailTrace] = useState(null)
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
  async function loadMonitorSettings() {
    try { const data=await request('/api/monitor/settings'); setMonitorSettings(data) } catch {}
  }
  async function saveMonitorSettings(patch) {
    setMonitorBusy(true); setError('')
    try {
      const data=await request('/api/monitor/settings',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({...monitorSettings,...patch})})
      setMonitorSettings(data); setToast(data.enabled?'Automatic monitoring enabled.':'Automatic monitoring paused.')
    } catch(err) { setError(err.message) }
    finally { setMonitorBusy(false) }
  }
  async function runMonitorNow() {
    setMonitorBusy(true); setError('')
    try {
      const data=await request('/api/monitor/scan',{method:'POST'})
      setToast(`Monitoring scan completed for ${data.results?.length || 0} domain(s).`)
      await Promise.all([loadWatchlist(),loadMonitorSettings()])
    } catch(err) { setError(err.message) }
    finally { setMonitorBusy(false) }
  }
  useEffect(()=>{ checkApi(); loadWatchlist(); loadMonitorSettings() },[])
  useEffect(()=>{ if(!toast) return; const t=setTimeout(()=>setToast(''),3200); return ()=>clearTimeout(t) },[toast])

  async function runScan(e) {
    e?.preventDefault()
    setBusy(true); setError(''); setReport(null); setRaw(null)
    try {
      const data = await request('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
        domain, selectors:selectors.split(',').map(x=>x.trim()).filter(Boolean), include_mx_tls:mxProbe, scorer:'model'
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
    setEmailBusy(true); setError(''); setEmailReport(null); setEmailTrace(null)
    try {
      const rawEmail = await emailFile.text()
      setEmailTrace(parseMailTrace(rawEmail))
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

  return <><MatrixRain/><div className="app-shell">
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

      <div className={`content command-layout ${page!=='overview' ? 'no-intel-rail' : ''}`}>
        <div className="primary-workspace">
        {error&&<div className="alert error"><ShieldAlert size={17}/><span>{error}</span><button onClick={()=>setError('')}><X size={16}/></button></div>}
        {page==='overview'&&<section>
          <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-dot"/> SECURITY OPERATIONS</div><h1>Good to see you.</h1><p>Your email security posture, at a glance.</p></div><button className="btn btn-primary" onClick={()=>setPage('scanner')}><Plus size={16}/> New assessment</button></div>
          <form className="scan-bar" onSubmit={runScan}><div className="scan-symbol"><Search size={19}/></div><input value={domain} onChange={e=>setDomain(e.target.value)} placeholder="Enter a domain, e.g. example.com"/><button className="btn btn-primary" disabled={busy||apiState!=='online'}>{busy?<><RefreshCw className="spin" size={15}/> Scanning</>:<>Run scan <ArrowRight size={15}/></>}</button></form>
          <div className="section-title-row"><div><h2>Posture overview</h2><p>Latest assessment summary</p></div><span className="live-label"><span/> LIVE WORKSPACE</span></div>
          {report?<div className="overview-grid">
            <div className="panel score-panel"><div className="panel-top"><span className="panel-kicker">OFFICIAL POSTURE SCORE</span><span className="tag">RULE-BASED</span></div><div className="score-main"><div className={`score-ring ${scoreTone}`} style={{'--score':`${score||0}%`}}><div><strong>{score??'—'}</strong><small>/100</small></div></div><div className="score-copy"><h3>{report.domain}</h3><span className={`status-chip ${scoreTone}`}>{postureLabel(tier)}</span><p>{report.summary}</p></div></div><div className="score-foot"><div><small>Evidence coverage</small><strong>{report.evidence_coverage}%</strong></div><div className="mini-track"><i style={{width:`${report.evidence_coverage}%`}}/></div><span className="muted tiny">{report.assessment_status==='complete'?'Complete assessment':'Incomplete assessment'}</span></div></div>
            <div className="panel stat-panel"><div className="panel-kicker">CHECKS WITH EVIDENCE</div><div className="stat-big">{scored.filter(c=>c.state!==null&&c.state!=='unknown').length}<span>/{scored.length}</span></div><p>Scored controls returned a result.</p><div className="stat-bottom"><ShieldCheck size={15}/> {report.evidence_coverage}% weighted coverage</div></div>
            <div className="panel stat-panel"><div className="panel-kicker">ACTIONABLE FINDINGS</div><div className="stat-big">{findings.length}</div><p>Items identified by the rule engine.</p><div className="finding-counts"><span className="sev-dot high"/> {findings.filter(f=>f.severity==='high').length} high <span className="sev-dot medium"/> {findings.filter(f=>f.severity==='medium').length} medium <span className="sev-dot low"/> {findings.filter(f=>f.severity==='low').length} low</div></div>
          </div>:<div className="empty-hero panel"><div className="empty-orb"><Shield size={30}/></div><h2>Your security overview starts here</h2><p>Run your first domain assessment to see authentication, transport policy and DNS security signals in one place.</p><button className="btn btn-primary" onClick={runScan} disabled={busy||apiState!=='online'}>{busy?'Scanning…':'Assess '+domain} <ArrowRight size={15}/></button><small>Scans run locally through your Python security engine.</small></div>}
          {report&&<div className="two-col section-gap"><div className="panel"><div className="panel-heading"><div><h3>Security controls</h3><p>Core checks that contribute to the official score</p></div><button className="text-btn" onClick={()=>setPage('scanner')}>View details <ArrowRight size={14}/></button></div><div className="control-list">{scored.map(c=><ControlRow key={c.key} item={c}/>)}</div></div><div className="panel"><div className="panel-heading"><div><h3>Priority findings</h3><p>Recommended next steps</p></div><span className="count-pill">{findings.length}</span></div>{findings.length?findings.slice(0,4).map((f,i)=><div className="finding-row" key={i}><span className={`finding-icon ${f.severity}`}><ShieldAlert size={15}/></span><div><div className="finding-title">{f.issue}</div><p>{f.fix}</p></div></div>):<div className="empty-small"><Check size={18}/> No findings in verified checks.</div>}</div></div>}
          {report&&<div className="panel section-gap"><div className="panel-heading"><div><h3>Advanced diagnostics</h3><p>Informational signals; these do not affect the official score</p></div><span className="tag subtle-tag">ZERO-WEIGHT</span></div><div className="diagnostic-grid">{diagnostics.map(c=><div className="diagnostic-card" key={c.key}><div className="diag-name">{c.label}</div><Status state={c.state}/></div>)}</div></div>}
        </section>}

        {page==='scanner'&&<section>
          <div className="page-heading"><div><div className="eyebrow">DOMAIN INTELLIGENCE</div><h1>Domain scanner</h1><p>Assess the email security configuration of a domain.</p></div></div>
          <div className="panel scan-form-panel"><form onSubmit={runScan}><label>DOMAIN NAME</label><div className="input-wrap"><Globe2 size={17}/><input value={domain} onChange={e=>setDomain(e.target.value)} placeholder="example.com"/></div><label>DKIM SELECTORS <span className="label-help">Comma-separated names to discover public keys</span></label><input className="plain-input" value={selectors} onChange={e=>setSelectors(e.target.value)}/>
            <div className="scoring-engine-note"><span className="tag ml-tag">MACHINE LEARNING ACTIVE</span><strong>Primary scoring engine</strong><p>The trained Random Forest calculates the main posture score. Rule-based checks provide supporting evidence and remediation guidance.</p></div>
            <label className="check-option"><input type="checkbox" checked={mxProbe} onChange={e=>setMxProbe(e.target.checked)}/><span><strong>Run SMTP TLS / certificate diagnostics</strong><small>Uses outbound port 25. Leave off if your network blocks SMTP.</small></span></label><div className="form-actions"><button className="btn btn-primary" disabled={busy||apiState!=='online'}>{busy?<><RefreshCw size={15} className="spin"/> Running checks…</>:<>Start assessment <ArrowRight size={15}/></>}</button><span className="muted tiny">Machine-learning model provides the primary score.</span></div></form></div>
          {report&&<><div className="section-title-row section-gap"><div><h2>Assessment results</h2><p>{report.domain} · {fmtDate(raw?.checked_at)}</p></div><div className="heading-actions"><button className="btn btn-secondary" onClick={addWatch}><Plus size={15}/> Add to monitoring</button><button className="btn btn-secondary" onClick={()=>{const blob=new Blob([JSON.stringify({report,raw},null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=`${report.domain}_posture.json`;a.click();URL.revokeObjectURL(a.href)}}><Download size={15}/> Export JSON</button></div></div>
          <div className="result-summary panel"><div className="result-score"><strong>{report.score??'—'}</strong><span>/100</span></div><div className="result-info"><div className="panel-kicker">PRIMARY MACHINE-LEARNING SCORE</div><h3>{report.domain}</h3><div className={`status-chip ${report.tier==='low'?'good':report.tier==='medium'?'warn':'bad'}`}>{postureLabel(report.tier)}</div><div className="result-tags"><span className="tag">{report.assessment_status}</span><span className="tag">{report.evidence_coverage}% evidence coverage</span><span className="tag">Random Forest</span></div></div></div>
          <section className="ai-explanation-panel panel section-gap"><div className="ai-explanation-heading"><div><span className="panel-kicker">AI SECURITY ANALYST</span><h3>Assessment explanation</h3><p>What the findings mean and what to improve next.</p></div><span className="tag">{report.summary_source==='ollama'?'OLLAMA AI':'SYSTEM SUMMARY'}</span></div><div className="ai-explanation-body"><SummaryText text={report.summary}/></div></section>
          <div className="ml-comparison-panel panel section-gap"><div className="ml-comparison-heading"><div><span className="panel-kicker">SUPPORTING VERIFICATION</span><h3>Rule-engine cross-check</h3><p>Transparent rubric score retained for comparison with the primary model result.</p></div><span className="tag">VERIFICATION</span></div><div className="ml-comparison-values"><div className="ml-value"><small>Primary ML score</small><strong>{report.score??'—'}<span>/100</span></strong><em>{postureLabel(report.tier)}</em></div><div className="ml-value"><small>Rule-engine reference</small><strong>{report.rule_score??'—'}<span>/100</span></strong><em>{postureLabel(report.rule_tier)}</em></div><div className="ml-value ml-delta"><small>Difference</small><strong>{report.score==null||report.rule_score==null?'—':Math.abs(report.score-report.rule_score)}<span> pts</span></strong><em>Model vs rubric</em></div></div><p className="ml-disclaimer">Training labels in the supplied dataset are derived from this project's scoring rubric. The model learns to approximate that rubric; it is not an independently validated predictor of real-world attacks. Evidence coverage is not model confidence.</p></div>
          <div className="scan-results-grid section-gap">
            <section className="panel scan-checks-panel">
              <div className="panel-heading"><div><span className="panel-kicker">01 / VERIFICATION</span><h3>Security check results</h3><p>Unknown means insufficient evidence, not a confirmed failure.</p></div><span className="count-pill">{checks.length} checks</span></div>
              <div className="table-wrap"><table><thead><tr><th>CONTROL</th><th>RESULT</th><th>POINTS</th><th>TYPE</th></tr></thead><tbody>{checks.map(c=><tr key={c.key}><td><strong>{c.label}</strong><small>{c.key}</small></td><td><Status state={c.state}/></td><td>{c.earned===null?'—':`${c.earned} / ${c.weight}`}</td><td>{c.role==='scored'?'Scored':'Diagnostic'}</td></tr>)}</tbody></table></div>
              <div className="checks-footnote"><ShieldCheck size={14}/> Scores are calculated by the existing rule-based engine.</div>
            </section>
            <section className="panel mitigation-panel">
              <div className="panel-heading"><div><span className="panel-kicker">02 / REMEDIATION</span><h3>Mitigation priorities</h3><p>Recommended actions from verified findings.</p></div><span className="count-pill">{findings.length} items</span></div>
              {findings.length ? <div className="mitigation-list">{findings.map((f,i)=><article className={`mitigation-card ${String(f.severity||'low').toLowerCase()}`} key={`${f.issue}-${i}`}>
                <div className="mitigation-card-top"><span className="mitigation-index">ACTION {String(i+1).padStart(2,'0')}</span><span className={`severity-label ${f.severity}`}>{f.severity||'Review'}</span></div>
                <h4>{f.issue}</h4><p>{f.fix}</p>
              </article>)}</div> : <div className="mitigation-empty"><Check size={22}/><strong>No actionable findings</strong><span>No remediation items were returned by the verified checks in this assessment.</span></div>}
            </section>
          </div>
          </>}
        </section>}

        {page==='email'&&<section className="email-workspace">
          <div className="page-heading email-page-heading"><div><div className="eyebrow"><span className="eyebrow-dot"/> MESSAGE FORENSICS</div><h1>Email analysis</h1><p>Trace the message route, inspect authentication evidence and review suspicious signals.</p></div><div className="email-heading-tag"><Route size={14}/> HEADER-BASED ROUTE TRACE</div></div>

          <div className="email-intake-grid">
            <div className="panel email-upload-card"><form onSubmit={analyzeEmail}>
              <div className="email-card-kicker">01 / INGEST MESSAGE</div><div className="upload-icon"><UploadCloud size={24}/></div>
              <h3>Drop into the investigation</h3><p>Upload the original message with its full headers for the best route reconstruction.</p>
              <label className="email-dropzone"><input type="file" accept=".eml,.txt,message/rfc822" onChange={e=>{setEmailFile(e.target.files?.[0]||null);setEmailReport(null);setEmailTrace(null)}}/><FileSearch size={21}/><strong>{emailFile?emailFile.name:'Choose an email file'}</strong><span>{emailFile?`${(emailFile.size/1024).toFixed(1)} KB · Ready to inspect`:'Supported formats: .eml and .txt'}</span></label>
              <button className="btn btn-primary email-analyze-btn" disabled={!emailFile||emailBusy}>{emailBusy?<><RefreshCw size={15} className="spin"/> Analyzing message…</>:'Run forensic analysis'} {!emailBusy&&<ArrowRight size={15}/>}</button>
              <small className="email-privacy-note"><LockKeyhole size={12}/> File is submitted to your configured SecureMailScope API for analysis.</small>
            </form></div>
            <div className="panel email-intake-aside"><div className="email-card-kicker">WHAT YOU'LL SEE</div><h3>From origin to inbox.</h3><p className="email-aside-copy">A readable investigation view that connects the message headers with the security checks returned by SecureMailScope.</p>
              <div className="email-feature-row"><span><Route size={16}/></span><div><strong>Mail route</strong><small>Received-header relay sequence</small></div></div>
              <div className="email-feature-row"><span><Fingerprint size={16}/></span><div><strong>Authentication</strong><small>SPF, DKIM and DMARC evidence</small></div></div>
              <div className="email-feature-row"><span><AlertTriangle size={16}/></span><div><strong>Threat findings</strong><small>Severity and recommended actions</small></div></div>
              <div className="email-aside-foot"><ShieldCheck size={14}/> Header-derived evidence only · no invented route hops</div>
            </div>
          </div>

          {emailBusy&&<div className="panel email-scanning-state"><div className="scan-pulse"><Activity size={20}/></div><div><strong>Inspecting message evidence</strong><p>Analyzing the uploaded message and assembling its visible header route…</p></div><span className="scan-state-label">IN PROGRESS</span></div>}

          {emailReport&&<div className="email-report-stack section-gap">
            <div className="panel email-verdict-panel"><div className="email-verdict-main"><div className="email-card-kicker">02 / ASSESSMENT SUMMARY</div><h2>{emailReport.verdict||'Message analyzed'}</h2><p>{emailReport.subject||'Email message'} · {emailTrace?.fromValue||'Sender details unavailable'}</p></div><div className="email-risk-score"><span>RISK SCORE</span><strong>{emailReport.risk_score??'—'}<small>/100</small></strong></div></div>
            <div className="email-metrics email-metrics-refined"><div><small>Authentication results</small><strong>{emailReport.authentication_verified?'Present':'Not verified'}</strong><span>{emailReport.authentication_verified?'Evidence detected':'Review message headers'}</span></div><div><small>Independent DKIM</small><strong>{emailReport.dkim_verification?.status||'Unknown'}</strong><span>Signature verification</span></div><div><small>Received hops</small><strong>{emailTrace?.receivedCount??0}</strong><span>Extracted from message headers</span></div></div>

            <div className="email-analysis-grid">
              <div className="panel email-route-panel"><div className="panel-heading"><div><div className="email-card-kicker">03 / TRANSPORT TRACE</div><h3>Message route</h3><p>Reconstructed from the message's Received headers, in apparent chronological order.</p></div><span className="route-count">{emailTrace?.receivedCount??0} HOPS</span></div>
                <div className="route-origin"><span className="route-node-icon"><Mail size={17}/></span><div><small>FROM ADDRESS / SENDER DOMAIN</small><strong>{emailTrace?.senderDomain||'Unavailable'}</strong><span>{emailTrace?.fromValue||'From header not found'}</span></div><span className="route-evidence-badge">HEADER</span></div>
                {emailTrace?.hops?.length?<div className="route-timeline">{emailTrace.hops.map((hop,i)=><div className="route-hop" key={`${hop.id}-${hop.host}`}><div className="route-hop-track"><span className="route-hop-dot"><Server size={13}/></span>{i<emailTrace.hops.length-1&&<i/>}</div><div className="route-hop-content"><div className="route-hop-top"><strong>{hop.host}</strong><span>HOP {String(i+1).padStart(2,'0')}</span></div><p>{hop.from?`Received from ${hop.from}`:'Relay identified from header'}</p><div className="route-hop-meta">{hop.ip&&<code>{hop.ip}</code>}{hop.by&&<span>Delivered to {hop.by}</span>}</div><details><summary>View raw header evidence</summary><code>{hop.detail}</code></details></div></div>)}</div>:<div className="route-empty"><Route size={22}/><strong>No Received hops found</strong><span>This file may not include full transport headers. The route cannot be reconstructed from the available evidence.</span></div>}
                <div className="route-disclaimer"><CircleHelp size={13}/> Server names and IPs are header evidence. They do not prove physical location or guarantee that every relay is visible.</div>
              </div>

              <div className="email-side-results"><div className="panel email-auth-panel"><div className="panel-heading"><div><div className="email-card-kicker">04 / TRUST SIGNALS</div><h3>Authentication status</h3><p>Results returned by the existing analyzer.</p></div></div><div className="email-auth-list">{[{name:'Authentication-Results',value:emailReport.authentication_verified?'Present':'Not verified',ok:!!emailReport.authentication_verified},{name:'Independent DKIM',value:emailReport.dkim_verification?.status||'Unknown',ok:String(emailReport.dkim_verification?.status||'').toLowerCase().includes('pass')||String(emailReport.dkim_verification?.status||'').toLowerCase().includes('valid')}].map((item,i)=><div className="email-auth-row" key={item.name}><span className={item.ok?'auth-icon good':'auth-icon neutral'}>{item.ok?<Check size={14}/>:<CircleHelp size={14}/>}</span><div><strong>{item.name}</strong><small>{item.value}</small></div></div>)}</div></div>
                <div className="panel email-summary-panel"><div className="panel-heading"><div><div className="email-card-kicker">05 / ANALYST NOTES</div><h3>Message summary</h3></div></div><p>{emailReport.summary||'No summary was returned for this message.'}</p></div></div>
            </div>

            <div className="panel email-findings-panel"><div className="panel-heading"><div><div className="email-card-kicker">06 / INVESTIGATION OUTPUT</div><h3>Threat findings & recommended actions</h3><p>Prioritized observations from the existing email analyzer.</p></div><span className="count-pill">{emailReport.findings?.length||0} findings</span></div>{emailReport.findings?.length?emailReport.findings.map((f,i)=><article className="email-threat-row" key={`${f.issue}-${i}`}><span className={`finding-icon ${String(f.severity||'low').toLowerCase()}`}><ShieldAlert size={16}/></span><div className="email-threat-copy"><div className="email-threat-title">{f.issue||'Finding'}</div><p>{f.advice||'No recommendation supplied.'}</p></div><span className={`severity-label ${String(f.severity||'low').toLowerCase()}`}>{f.severity||'INFO'}</span></article>):<div className="email-no-findings"><Check size={19}/><strong>No findings returned</strong><span>The analyzer did not report any actionable findings for this message.</span></div>}</div>
          </div>}
        </section>}

        {page==='monitoring'&&<section>
          <div className="page-heading"><div><div className="eyebrow">CONTINUOUS VISIBILITY</div><h1>Monitoring</h1><p>Schedule recurring posture checks and review changes from this dashboard.</p></div><div className="heading-actions"><button className="btn btn-secondary" onClick={()=>{loadWatchlist();loadMonitorSettings()}}><RefreshCw size={15}/> Refresh</button><button className="btn btn-primary" onClick={runMonitorNow} disabled={monitorBusy||!watchlist.length}><Zap size={15}/> {monitorBusy?'Scanning…':'Scan all now'}</button></div></div>
          <div className="monitor-grid">
            <div className="panel monitor-settings-panel">
              <div className="panel-heading"><div><h3>Automatic monitoring</h3><p>Runs inside this FastAPI process; no separate monitor terminal.</p></div><span className={`monitor-state ${monitorSettings.enabled?'active':'paused'}`}>{monitorSettings.enabled?'ACTIVE':'PAUSED'}</span></div>
              <div className="monitor-settings-body">
                <label className="monitor-toggle"><span><strong>Scheduled scans</strong><small>Automatically recheck every watched domain.</small></span><input type="checkbox" checked={!!monitorSettings.enabled} disabled={monitorBusy} onChange={e=>saveMonitorSettings({enabled:e.target.checked})}/></label>
                <label className="monitor-interval-label">CHECK INTERVAL</label>
                <select className="plain-input" value={String(monitorSettings.interval_minutes||60)} disabled={monitorBusy} onChange={e=>saveMonitorSettings({interval_minutes:Number(e.target.value)})}>
                  <option value="15">Every 15 minutes</option><option value="30">Every 30 minutes</option><option value="60">Every 60 minutes</option><option value="180">Every 3 hours</option><option value="360">Every 6 hours</option><option value="720">Every 12 hours</option><option value="1440">Every 24 hours</option>
                </select>
                <div className="monitor-meta"><span>Last run</span><strong>{fmtDate(monitorSettings.last_run)}</strong></div>
                <div className="monitor-meta"><span>Next scheduled run</span><strong>{monitorSettings.enabled?'After the selected interval':'Paused'}</strong></div>
                <p className="monitor-footnote">The computer and API must stay running. The first automatic pass runs after the selected interval; use “Scan all now” for an immediate check.</p>
              </div>
            </div>
            <div className="panel monitor-watch-panel">
              <div className="panel-heading"><div><h3>Domain watchlist</h3><p>Domains stored in your local SQLite monitoring database</p></div><span className="count-pill">{watchlist.length}</span></div>
              <div className="watch-add"><input value={domain} onChange={e=>setDomain(e.target.value)} placeholder="example.com"/><button className="btn btn-primary" onClick={addWatch}><Plus size={14}/> Add domain</button></div>
              {watchlist.length?<div className="table-wrap"><table><thead><tr><th>DOMAIN</th><th>SCORE</th><th>POSTURE</th><th>LAST SCAN</th><th>ACTION</th></tr></thead><tbody>{watchlist.map(w=><tr key={w.domain}><td><strong>{w.domain}</strong></td><td>{w.score===null?'Not scanned':`${w.score}/100`}</td><td>{w.tier ? postureLabel(w.tier) : '—'}</td><td>{fmtDate(w.scanned_at)}</td><td><button className="btn btn-secondary monitor-scan-one" disabled={monitorBusy} onClick={async()=>{setMonitorBusy(true);try{await request('/api/monitor/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({domain:w.domain})});await loadWatchlist();setToast(`Scanned ${w.domain}.`)}catch(err){setError(err.message)}finally{setMonitorBusy(false)}}}><RefreshCw size={13}/> Scan</button><button className="icon-btn danger-hover" onClick={()=>removeWatch(w.domain)} title="Remove"><X size={15}/></button></td></tr>)}</tbody></table></div>:<div className="empty-small">Your watchlist is empty. Add a domain to start monitoring.</div>}
            </div>
          </div>
          <div className="notice section-gap"><CircleHelp size={17}/><div><strong>How monitoring works</strong><p>Scheduled scans run automatically while this local application is running. Regressions are checked again before alerts are recorded. The history uses the official rule-based score so results remain comparable.</p></div></div>
        </section>}
        </div>
        {page==='overview'&&<aside className="intel-rail" aria-label="Security operations status">
          <div className="rail-heading"><span className="rail-live-dot"/> LIVE SYSTEMS <span className="rail-code">SYS.01</span></div>
          <div className="rail-card api-rail"><div className="rail-card-label">API CONNECTION</div><div className={`rail-status ${apiState}`}><i/>{apiState==='online'?'CONNECTED':apiState==='offline'?'OFFLINE':'CHECKING'}</div><p>{apiState==='online'?'Security engine responding normally.':'Waiting for the local security engine.'}</p></div>
          <div className="rail-card"><div className="rail-card-label">MONITORED DOMAINS</div><div className="rail-metric">{watchlist.length.toString().padStart(2,'0')}<span> / WATCHLIST</span></div><button className="rail-link" onClick={()=>setPage('monitoring')}>Open monitoring <ArrowRight size={13}/></button></div>
          <div className="rail-card"><div className="rail-card-label">LATEST ASSESSMENT</div>{report?<><div className="rail-domain">{report.domain}</div><div className="rail-score">{report.score ?? '—'}<small>/100</small></div><div className="rail-meter"><i style={{width:`${Math.max(0,Math.min(100,Number(report.score)||0))}%`}}/></div><span className="rail-note">{report.assessment_status==='complete'?'ASSESSMENT COMPLETE':'ASSESSMENT INCOMPLETE'}</span></>:<><div className="rail-empty">NO SCAN DATA</div><button className="rail-link" onClick={()=>setPage('scanner')}>Start a scan <ArrowRight size={13}/></button></>}</div>
          <div className="rail-card"><div className="rail-card-label">MESSAGE INSPECTION</div>{emailReport?<><div className="rail-domain">{emailReport.verdict || 'Analyzed'}</div><span className={`rail-verdict ${emailReport.verdict==='low risk'?'good':emailReport.verdict==='suspicious'?'warn':'bad'}`}>RISK {emailReport.risk_score ?? '—'} / 100</span></>:<><div className="rail-empty">AWAITING INPUT</div><button className="rail-link" onClick={()=>setPage('email')}>Analyze an email <ArrowRight size={13}/></button></>}</div>
          <div className="rail-footer"><span>SECUREMAILSCOPE</span><span>LOCAL NODE · ENCRYPTED UI</span></div>
        </aside>}
      </div>
      <footer><span>SECUREMAILSCOPE <b>·</b> LOCAL SECURITY WORKSPACE</span><span>Built for transparent email posture assessment</span></footer>
    </main>
    {toast&&<div className="toast"><Check size={16}/>{toast}</div>}
  </div></>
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
