import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  Shield, ShieldAlert, ShieldCheck, Layers, Server, AppWindow, Terminal,
  Plus, Play, Pause, Trash2, ClipboardPaste, FileUp, RefreshCw,
  Activity, FolderOpen, Search, Zap, Download, Lock, AlertTriangle,
  Settings, PowerOff, CheckCircle2, Globe, Route, RotateCcw, ListFilter, Edit3, Info,
  KeyRound, Sliders, ArrowDownRight
} from 'lucide-react'
import { api } from './bridge'
import Sparkline from './components/Sparkline'
import ManualServerModal from './components/ManualServerModal'
import CreatePoolModal from './components/CreatePoolModal'
import ZapretPanel from './components/ZapretPanel'
import AboutPanel from './components/AboutPanel'
import SidebarShieldControl from './components/SidebarShieldControl'
import AutoHomePanel from './components/AutoHomePanel'
import NetworkMonitorPanel from './components/NetworkMonitorPanel'
import { KillSwitchHeaderPill, KillSwitchAlertBanner } from './components/KillSwitchHeaderBar'

const COLOR_STYLES = {
  cyan: {
    border: 'border-cyan-400/35',
    badge: 'bg-cyan-500/15 text-cyan-300 border-cyan-400/30',
    glow: 'shadow-cyan-500/10',
    dot: 'bg-cyan-400',
  },
  violet: {
    border: 'border-violet-400/35',
    badge: 'bg-violet-500/15 text-violet-300 border-violet-400/30',
    glow: 'shadow-violet-500/10',
    dot: 'bg-violet-400',
  },
  emerald: {
    border: 'border-emerald-400/35',
    badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-400/30',
    glow: 'shadow-emerald-500/10',
    dot: 'bg-emerald-400',
  },
  amber: {
    border: 'border-amber-400/35',
    badge: 'bg-amber-500/15 text-amber-300 border-amber-400/30',
    glow: 'shadow-amber-500/10',
    dot: 'bg-amber-400',
  },
}

function formatBytes(n) {
  if (!n || n <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  let i = 0
  let v = n
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

function basename(p) {
  const parts = String(p || '').split(/[\\/]/)
  return parts[parts.length - 1] || p
}

export default function App() {
  const [tab, setTab] = useState('auto')
  const [state, setState] = useState(null)
  const modeInitRef = useRef(false)
  const [apps, setApps] = useState({ running: [], installed: [] })
  const [appsLoading, setAppsLoading] = useState(false)
  const [appSubTab, setAppSubTab] = useState('installed')
  const [appQuery, setAppQuery] = useState('')
  const [srvQuery, setSrvQuery] = useState('')
  const [protoFilter, setProtoFilter] = useState('all')
  const [subUrlInput, setSubUrlInput] = useState('')
  const [pasteBox, setPasteBox] = useState('')
  const [logs, setLogs] = useState('')
  const [toast, setToast] = useState(null)
  const [busyAction, setBusyAction] = useState('')
  const [showManual, setShowManual] = useState(false)
  const [showCreatePool, setShowCreatePool] = useState(false)
  const [confirmDeactivate, setConfirmDeactivate] = useState(false)
  const [zoneInput, setZoneInput] = useState('')
  const [zoneTarget, setZoneTarget] = useState('direct')
  const [siteInput, setSiteInput] = useState('')
  const [siteTarget, setSiteTarget] = useState('pool1')
  const [testHost, setTestHost] = useState('')
  const [testMatch, setTestMatch] = useState(null)
  const [groupEditor, setGroupEditor] = useState(null) // null | { id, name, description, target, enabled, domainsText, builtIn }
  const [showAllWlApps, setShowAllWlApps] = useState(false)

  const prevTrafficRef = useRef({})
  const [historyMap, setHistoryMap] = useState({})
  const [rateMap, setRateMap] = useState({})
  const [demoKS, setDemoKS] = useState(false)
  const demoTimerRef = useRef(null)

  const triggerDemoKS = () => {
    if (demoTimerRef.current) {
      clearTimeout(demoTimerRef.current)
      demoTimerRef.current = null
    }
    setDemoKS((cur) => {
      const next = !cur
      if (next) {
        demoTimerRef.current = setTimeout(() => {
          setDemoKS(false)
          demoTimerRef.current = null
        }, 6000)
      }
      return next
    })
  }

  const dismissDemoKS = () => {
    if (demoTimerRef.current) {
      clearTimeout(demoTimerRef.current)
      demoTimerRef.current = null
    }
    setDemoKS(false)
  }

  const notify = (msg, kind = 'info') => {
    setToast({ msg, kind, id: Date.now() })
    setTimeout(() => setToast((cur) => (cur && Date.now() - cur.id >= 4000 ? null : cur)), 4200)
  }

  const refreshState = async () => {
    try {
      const s = await api.getDashboardState()
      setState(s)
      if (!modeInitRef.current && s?.ui_mode) {
        modeInitRef.current = true
        if (s.ui_mode === 'expert') {
          setTab((cur) => (cur === 'auto' ? 'pools' : cur))
        }
      }
      const nextRates = {}
      const totalVpnDeltaBytes = (s.pools || []).reduce((acc, pool) => {
        const total = (pool.tx_bytes || 0) + (pool.rx_bytes || 0)
        const old = prevTrafficRef.current[pool.id]
        if (old === undefined || total < old) return acc
        return acc + (total - old)
      }, 0)

      setHistoryMap((prev) => {
        const next = { ...prev }
        for (const pool of s.pools || []) {
          const total = (pool.tx_bytes || 0) + (pool.rx_bytes || 0)
          const old = prevTrafficRef.current[pool.id]
          const deltaBytes = old === undefined || total < old ? 0 : total - old
          const deltaKB = Math.max(0, Math.round(deltaBytes / 1024))
          prevTrafficRef.current[pool.id] = total
          nextRates[pool.id] = Math.round(deltaKB / 2)
          const arr = next[pool.id] ? [...next[pool.id], deltaKB] : [0, 0, 0, deltaKB]
          next[pool.id] = arr.slice(-18)
        }

        const nh = s.network_health
        if (nh && nh.uplink_online) {
          const rawTotal = (nh.uplink_tx_bytes || 0) + (nh.uplink_rx_bytes || 0)
          const prevRaw = prevTrafficRef.current.__directRaw
          let directDelta = 0
          if (prevRaw !== undefined && rawTotal >= prevRaw) {
            const rawDelta = rawTotal - prevRaw
            directDelta = s.service_running ? Math.max(0, rawDelta - totalVpnDeltaBytes) : rawDelta
          }
          prevTrafficRef.current.__directRaw = rawTotal
          const directKB = Math.max(0, Math.round(directDelta / 1024))
          nextRates.__direct = Math.round(directKB / 2)
          const arr = next.__direct ? [...next.__direct, directKB] : [0, 0, 0, directKB]
          next.__direct = arr.slice(-18)
        } else {
          nextRates.__direct = 0
        }
        return next
      })
      setRateMap(nextRates)
    } catch (e) {
      // ignore offline preview
    }
  }

  const refreshApps = async (alsoRescanWhitelist = false) => {
    setAppsLoading(true)
    try {
      const a = await api.listApps()
      setApps(a || { running: [], installed: [] })
      if (alsoRescanWhitelist) {
        await api.rescanWhitelistApps().catch(() => {})
        await refreshState()
      }
    } catch {
    } finally {
      setAppsLoading(false)
    }
  }

  useEffect(() => {
    refreshState()
    refreshApps()
    const timer = setInterval(refreshState, 2000)
    return () => {
      clearInterval(timer)
      if (demoTimerRef.current) clearTimeout(demoTimerRef.current)
    }
  }, [])

  useEffect(() => {
    if (tab === 'apps' || showCreatePool) {
      refreshApps(true)
    }
  }, [tab, appSubTab, showCreatePool])

  useEffect(() => {
    const onFocus = () => {
      if (tab === 'apps' || showCreatePool) {
        refreshApps(true)
      }
    }
    window.addEventListener('focus', onFocus)
    return () => window.removeEventListener('focus', onFocus)
  }, [tab, showCreatePool])

  useEffect(() => {
    if (tab === 'logs') {
      api.getSanitizedLogs().then(setLogs).catch(() => {})
    }
  }, [tab, state?.wfp?.total_snc_filters])

  useEffect(() => {
    const q = testHost.trim()
    if (!q) {
      setTestMatch(null)
      return
    }
    api.testDomainMatch(q).then(setTestMatch).catch(() => {})
  }, [testHost, state?.domain_routing])

  const runAction = async (label, fn) => {
    setBusyAction(label)
    try {
      const res = await fn()
      if (res && res.pools) setState(res)
      else await refreshState()
      return res
    } catch (e) {
      notify(e?.message || String(e), 'error')
    } finally {
      setBusyAction('')
    }
  }

  const appPoolMap = useMemo(() => {
    const m = {}
    for (const a of state?.direct_apps || []) m[a.toLowerCase()] = 'direct'
    for (const a of state?.zapret?.apps || []) m[a.toLowerCase()] = 'dpi-direct'
    for (const p of state?.pools || []) {
      for (const a of p.apps || []) m[a.toLowerCase()] = p.id
    }
    return m
  }, [state])

  const assignedRows = useMemo(() => {
    const out = []
    for (const p of state?.pools || []) {
      for (const a of p.apps || []) out.push({ name: basename(a), exe_path: a, pool: p.id, category: 'assigned' })
    }
    for (const a of state?.direct_apps || []) out.push({ name: basename(a), exe_path: a, pool: 'direct', category: 'assigned' })
    for (const a of state?.zapret?.apps || []) out.push({ name: basename(a), exe_path: a, pool: 'dpi-direct', category: 'assigned' })
    return out
  }, [state])

  const visibleApps = useMemo(() => {
    let base = appSubTab === 'running' ? apps.running : appSubTab === 'assigned' ? assignedRows : apps.installed
    const q = appQuery.trim().toLowerCase()
    if (!q) return base || []
    return (base || []).filter(
      (x) => (x.name || '').toLowerCase().includes(q) || (x.exe_path || '').toLowerCase().includes(q),
    )
  }, [apps, assignedRows, appSubTab, appQuery])

  const visibleServers = useMemo(() => {
    const q = srvQuery.trim().toLowerCase()
    return (state?.servers || []).filter((s) => {
      if (protoFilter !== 'all' && s.protocol !== protoFilter) return false
      if (!q) return true
      return s.name.toLowerCase().includes(q) || s.protocol.toLowerCase().includes(q) || s.engine.toLowerCase().includes(q)
    })
  }, [state?.servers, srvQuery, protoFilter])

  const wfp = state?.wfp || {}
  const uiMode = state?.ui_mode || 'auto'
  const isAuto = uiMode === 'auto'
  const vpnEnabled = state?.vpn_enabled ?? true
  const shieldActive = !!state?.service_running || (wfp.boottime_filters || 0) > 0 || (wfp.persistent_filters || 0) > 0
  const hasPools = (state?.pools || []).length > 0
  const sysWide = state?.system_wide_default ?? true
  const wlTarget = (state?.whitelist_target || 'direct').toLowerCase()

  const handleSwitchMode = (nextMode) => {
    if (nextMode === uiMode) return
    runAction('Переключение режима...', () => api.setUIMode(nextMode)).then(() => {
      if (nextMode === 'auto') {
        if (!['auto', 'monitor', 'zapret', 'about'].includes(tab)) setTab('auto')
        notify('Включён режим «Авто» (настройки сохранены под капотом)')
      } else {
        if (tab === 'auto') setTab('pools')
        notify('Включён «Экспертный» режим')
      }
    })
  }

  const handleActivateShield = () => {
    runAction('Активация защиты...', () => api.applyAndStart()).then((res) => {
      if (!res) return
      if (res.dpi_direct_only_active) {
        notify('Защита активна: запущен автономный DPI-Direct (без VPN)')
      } else if (res.zapret?.running) {
        notify('Защита активна: VPN-пулы + DPI-Direct запущены')
      } else {
        notify('Защита активна: политика WFP применена, VPN-пулы запущены')
      }
    })
  }

  const handleDeactivateShield = () => {
    runAction('Отключение защиты...', () => api.deactivateClient()).then((res) => {
      if (res) notify('Защита отключена: служба остановлена, штатная сеть Windows активна')
    })
  }

  const activeMonitorBadge = state?.kill_switch?.triggered || demoKS
    ? 'KS!'
    : state?.service_running
      ? 'LIVE'
      : undefined

  const navItems = isAuto
    ? [
        { id: 'auto', label: 'Подключение', icon: KeyRound, count: vpnEnabled ? (state?.servers?.length || undefined) : 'OFF' },
        { id: 'monitor', label: 'Сетевой монитор', icon: Activity, count: activeMonitorBadge },
        { id: 'zapret', label: 'DPI-Direct', icon: Zap, count: state?.zapret?.update?.update_available ? 'UPD' : state?.zapret?.enabled ? 'ON' : undefined },
        { id: 'about', label: 'О программе', icon: Info, count: state?.app_update?.update_available ? 'UPD' : undefined },
      ]
    : [
        { id: 'pools', label: 'Пулы и щит', icon: Layers, count: vpnEnabled ? state?.pools?.length : 'OFF' },
        { id: 'monitor', label: 'Сетевой монитор', icon: Activity, count: activeMonitorBadge },
        { id: 'zapret', label: 'DPI-Direct (Zapret)', icon: Zap, count: state?.zapret?.update?.update_available ? 'UPD' : state?.zapret?.enabled ? 'ON' : (state?.zapret?.domains?.length || 0) },
        { id: 'servers', label: 'Серверы и протоколы', icon: Server, count: state?.servers?.length },
        { id: 'apps', label: 'Приложения в пулах', icon: AppWindow, count: assignedRows.length },
        { id: 'domains', label: 'Домены и сайты', icon: Globe, count: (state?.domain_routing?.groups?.length || 0) + (state?.domain_routing?.zone_rules?.length || 0) + (state?.domain_routing?.site_rules?.length || 0) },
        { id: 'logs', label: 'Диагностика и логи', icon: Terminal },
        { id: 'settings', label: 'Настройки', icon: Settings },
        { id: 'about', label: 'О программе', icon: Info, count: state?.app_update?.update_available ? 'UPD' : undefined },
      ]

  return (
    <div className="h-screen w-screen flex flex-col overflow-hidden text-slate-100">
      {/* Top holographic header */}
      <header className="h-16 shrink-0 px-5 flex items-center justify-between border-b border-slate-800/80 glass-panel">
        <div className="flex items-center gap-3.5">
          <div className={`w-10 h-10 rounded-xl flex items-center justify-center border overflow-hidden transition ${
            shieldActive
              ? 'border-emerald-400/65 shadow-lg shadow-emerald-500/25'
              : 'border-slate-700/80 opacity-85'
          }`}>
            <img src="/favicon.png" alt="Z Open" className="w-full h-full object-cover" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-bold tracking-wider text-base bg-gradient-to-r from-cyan-300 via-sky-200 to-violet-300 bg-clip-text text-transparent">
                Z OPEN
              </span>
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded-md bg-slate-900/90 border border-slate-700 text-slate-300">
                v{state?.app_version || '1.0.2'}
              </span>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full border flex items-center gap-1.5 ${
                state?.service_running
                  ? 'bg-emerald-500/15 border-emerald-400/45 text-emerald-200'
                  : 'bg-slate-900/90 border-slate-700 text-slate-400'
              }`}>
                <span className={`w-1.5 h-1.5 rounded-full ${state?.service_running ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'}`} />
                {state?.service_running
                  ? state?.dpi_direct_only_active
                    ? 'ЗАЩИТА АКТИВНА · DPI-DIRECT'
                    : 'ЗАЩИТА АКТИВНА'
                  : 'ЗАЩИТА ВЫКЛЮЧЕНА'}
              </span>
              {!isAuto && (
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-800/90 border border-slate-700 text-cyan-300">
                  {sysWide ? 'ГЛОБАЛЬНЫЙ VPN · ПРИ СТАРТЕ ОС' : 'ТОЧЕЧНЫЙ РЕЖИМ · ПО ПРИЛОЖЕНИЯМ'}
                </span>
              )}
            </div>
            {!isAuto ? (
              <div className="text-xs text-slate-400 flex items-center gap-3 font-mono">
                <span>BOOTTIME={wfp.boottime_filters || 0}</span>
                <span>PERSISTENT={wfp.persistent_filters || 0}</span>
                <span>TUNNEL={wfp.tunnel_filters || 0}</span>
                <span className={!hasPools && !state?.dpi_direct_only_active ? 'text-slate-400' : state?.service_running ? 'text-emerald-400' : 'text-amber-300'}>
                  {!hasPools && !state?.dpi_direct_only_active ? 'ДЕАКТИВИРОВАНО · НЕТ ПУЛОВ' : `SVC=${state?.service_running ? 'RUNNING' : state?.service_exists ? 'STOPPED' : 'NOT_INSTALLED'}`}
                </span>
              </div>
            ) : (
              <div className="text-xs text-slate-400">
                Режим «Авто» · управление защитой и переключением режимов
              </div>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <KillSwitchHeaderPill
            killSwitch={state?.kill_switch}
            demoTriggered={demoKS}
            onClick={() => setTab('monitor')}
          />

          {state && !state.elevated && (
            <button
              onClick={() => api.relaunchElevated().catch((e) => notify(e.message, 'error'))}
              className="px-3 py-1.5 rounded-xl bg-amber-500/15 border border-amber-400/40 text-amber-200 text-xs font-medium flex items-center gap-1.5 hover:bg-amber-500/25"
            >
              <AlertTriangle className="w-3.5 h-3.5" /> Права администратора
            </button>
          )}

          {/* Auto / Expert Segmented Switch */}
          <div className="p-1 rounded-xl bg-slate-950/85 border border-slate-800 flex items-center gap-1">
            <button
              type="button"
              disabled={!!busyAction}
              onClick={() => handleSwitchMode('auto')}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition ${
                isAuto
                  ? 'bg-gradient-to-r from-cyan-500/25 to-blue-500/20 border border-cyan-400/45 text-cyan-100 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Zap className="w-3.5 h-3.5" /> Авто
            </button>
            <button
              type="button"
              disabled={!!busyAction}
              onClick={() => handleSwitchMode('expert')}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition ${
                !isAuto
                  ? 'bg-gradient-to-r from-violet-500/25 to-cyan-500/20 border border-violet-400/45 text-violet-100 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Sliders className="w-3.5 h-3.5" /> Экспертный
            </button>
          </div>

          <button
            type="button"
            onClick={() => api.hideToTray().catch((e) => notify(e?.message || String(e), 'error'))}
            title="Свернуть в системный трей"
            aria-label="Свернуть в системный трей"
            className="w-9 h-9 rounded-full bg-slate-900/90 hover:bg-cyan-500/20 border border-slate-700/85 hover:border-cyan-400/60 text-slate-300 hover:text-cyan-200 flex items-center justify-center transition-all duration-200 shadow-sm hover:shadow-[0_0_16px_rgba(34,211,238,0.28)] active:scale-95 shrink-0"
          >
            <ArrowDownRight className="w-4 h-4" />
          </button>
        </div>
      </header>

      {/* Top WFP Kill-Switch Triggered Banner */}
      <KillSwitchAlertBanner
        state={state}
        demoTriggered={demoKS}
        onDismissDemo={dismissDemoKS}
        onRecover={handleActivateShield}
        onDeactivate={handleDeactivateShield}
        busyAction={busyAction}
        onOpenMonitor={() => setTab('monitor')}
      />

      {/* Z Open App Update Offer Banner on Startup */}
      {state?.app_update?.update_available && tab !== 'about' && (
        <div className="px-5 py-2 bg-cyan-950/70 border-b border-cyan-400/40 flex items-center justify-between text-xs text-cyan-100">
          <div className="flex items-center gap-2">
            <Download className="w-3.5 h-3.5 text-cyan-300" />
            Доступна новая версия Z Open: <span className="font-mono font-semibold">v{state.app_update.current_version} → {state.app_update.latest_version}</span>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setTab('about')}
              className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium"
            >
              Подробнее
            </button>
            <button
              disabled={!!busyAction || state.app_update.downloading}
              onClick={() => runAction('Обновление Z Open...', () => api.downloadAndInstallAppUpdate())}
              className="px-3 py-1 rounded-lg bg-cyan-400 text-slate-950 font-semibold hover:bg-cyan-300 disabled:opacity-50"
            >
              Установить обновление
            </button>
          </div>
        </div>
      )}

      {/* Zapret Update Offer Banner on Startup */}
      {state?.zapret?.update?.update_available && tab !== 'zapret' && (
        <div className="px-5 py-2 bg-amber-950/60 border-b border-amber-500/35 flex items-center justify-between text-xs text-amber-100">
          <div className="flex items-center gap-2">
            <Zap className="w-3.5 h-3.5 text-amber-400" />
            Доступно обновление компонента Zapret (Flowseal): <span className="font-mono font-semibold">{state.zapret.update.current_version} → {state.zapret.update.latest_version}</span>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setTab('zapret')}
              className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium"
            >
              Открыть DPI-Direct
            </button>
            <button
              disabled={!!busyAction || state.zapret.downloading}
              onClick={() => runAction('Обновление Zapret...', () => api.installOrUpdateZapret()).then(() => notify('Zapret (Flowseal) обновлён'))}
              className="px-3 py-1 rounded-lg bg-amber-400 text-slate-950 font-semibold hover:bg-amber-300 disabled:opacity-50"
            >
              Обновить сейчас
            </button>
          </div>
        </div>
      )}

      {/* Pending banner */}
      {state?.pending_apply && state?.service_running && (
        <div className="px-5 py-2 bg-cyan-950/60 border-b border-cyan-500/30 flex items-center justify-between text-xs text-cyan-200">
          <div className="flex items-center gap-2">
            <Lock className="w-3.5 h-3.5 text-cyan-400" />
            Есть несохранённые в службе изменения (состав пулов, ключи или режимы). Нажмите «Применить», чтобы обновить конфигурацию.
          </div>
          <button
            onClick={handleActivateShield}
            className="px-3 py-1 rounded-lg bg-cyan-400 text-slate-950 font-semibold hover:bg-cyan-300"
          >
            Применить сейчас
          </button>
        </div>
      )}

      {/* Main layout */}
      <div className="flex-1 flex min-h-0">
        {/* Cyber sidebar */}
        <aside className="w-64 shrink-0 border-r border-slate-800/80 glass-panel p-3.5 flex flex-col justify-between">
          <div>
            <SidebarShieldControl
              state={state}
              busyAction={busyAction}
              onActivate={handleActivateShield}
              onDeactivate={handleDeactivateShield}
              onReapply={handleActivateShield}
            />

            <nav className="space-y-1.5">
              {navItems.map((item) => {
                const Icon = item.icon
                const active = tab === item.id
                return (
                  <button
                    key={item.id}
                    onClick={() => setTab(item.id)}
                    className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-sm transition ${
                      active
                        ? 'bg-gradient-to-r from-cyan-500/20 to-violet-500/10 border border-cyan-400/40 text-white shadow-md shadow-cyan-500/10'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className={`w-4 h-4 ${active ? 'text-cyan-300' : ''}`} />
                      {item.label}
                    </span>
                    {item.count !== undefined && (
                      <span className="text-[11px] font-mono px-1.5 py-0.5 rounded-md bg-slate-900/90 text-slate-300">
                        {item.count}
                      </span>
                    )}
                  </button>
                )
              })}
            </nav>
          </div>

          {!isAuto && (
            <div className="glass-card rounded-xl p-3 space-y-2 text-[11px] text-slate-400">
              <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-cyan-400" /> Движки изоляции
              </div>
              <div className="grid grid-cols-2 gap-1 font-mono text-[10px]">
                <span className={state?.engines?.xray_present ? 'text-emerald-400' : 'text-rose-400'}>xray.exe</span>
                <span className={state?.engines?.singbox_present ? 'text-emerald-400' : 'text-amber-300'}>snc-singbox</span>
                <span className={state?.engines?.wintun_present ? 'text-emerald-400' : 'text-rose-400'}>wintun.dll</span>
                <span className={state?.engines?.env_guard_present ? 'text-emerald-400' : 'text-rose-400'}>env-guard</span>
                <span className={state?.engines?.zapret_present ? 'text-amber-300' : 'text-slate-500'}>zapret/winws</span>
              </div>
            </div>
          )}
        </aside>

        {/* View Content */}
        <main className="flex-1 overflow-y-auto p-6 space-y-5">
          {(state?.stale_shield_apps || []).length > 0 && (
            <div className="rounded-xl border border-amber-400/50 bg-amber-500/15 px-4 py-3 flex items-start gap-3 text-xs text-amber-100">
              <AlertTriangle className="w-5 h-5 text-amber-300 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <div className="font-semibold text-amber-200">
                  Требуется перезапуск приложений после обновления модуля snc-env-guard
                </div>
                <div className="text-amber-100/90 leading-relaxed">
                  В памяти процессов <span className="font-mono font-semibold text-white">{state.stale_shield_apps.join(', ')}</span> остаётся старая версия DLL-изоляции, из-за чего переключение пула и исключения Белого списка могут блокироваться WFP. Полностью закройте и заново откройте указанные программы один раз.
                </div>
              </div>
            </div>
          )}
          {tab === 'auto' && (
            <AutoHomePanel
              state={state}
              runAction={runAction}
              notify={notify}
              busyAction={busyAction}
              setTab={setTab}
            />
          )}

          {tab === 'monitor' && (
            <NetworkMonitorPanel
              state={state}
              historyMap={historyMap}
              rateMap={rateMap}
              busyAction={busyAction}
              onTogglePool={(poolId, start) => runAction('Переключение пула...', () => api.togglePool(poolId, start))}
              onNavigate={(targetTab) => setTab(targetTab)}
              onTriggerDemoKS={triggerDemoKS}
              demoTriggered={demoKS}
            />
          )}

          {tab === 'zapret' && (
            <ZapretPanel
              state={state}
              runAction={runAction}
              notify={notify}
              refreshState={refreshState}
              busyAction={busyAction}
              uiMode={uiMode}
            />
          )}

          {tab === 'about' && (
            <AboutPanel
              state={state}
              notify={notify}
              refreshState={refreshState}
              setTab={setTab}
            />
          )}

          {tab === 'pools' && (
            <>
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-xl font-semibold text-white">Изолированные сетевые пулы</h2>
                  <p className="text-xs text-slate-400">
                    {sysWide
                      ? 'При загрузке Windows весь трафик системы автоматически идёт через pool1; Белый список РФ и DIRECT — напрямую (если Белый список не направлен в пул)'
                      : 'Точечный режим: каждый VPN-пул изолирует выбранные приложения через собственный Wintun-адаптер и fail-closed WFP'}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={!!busyAction}
                    onClick={() => runAction('Переключение VPN...', () => api.setVPNEnabled(!vpnEnabled)).then((res) => {
                      if (res) notify(!vpnEnabled ? 'VPN-пулы включены' : 'VPN-пулы выключены (возможен автономный DPI-Direct)')
                    })}
                    className={`px-3.5 py-2 rounded-xl border text-xs font-semibold flex items-center gap-1.5 transition ${
                      vpnEnabled
                        ? 'bg-cyan-500/20 border-cyan-400/45 text-cyan-100 hover:bg-cyan-500/30'
                        : 'bg-slate-800 border-slate-700 text-slate-300 hover:text-white'
                    }`}
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    {vpnEnabled ? 'VPN-пулы: ВКЛ' : 'VPN-пулы: ВЫКЛ'}
                  </button>
                  <button
                    onClick={() => setShowCreatePool(true)}
                    className="px-4 py-2 rounded-xl bg-violet-500/20 hover:bg-violet-500/30 border border-violet-400/40 text-violet-100 text-xs font-semibold flex items-center gap-1.5"
                  >
                    <Plus className="w-4 h-4" /> Добавить пул
                  </button>
                </div>
              </div>

              {!hasPools ? (
                <div className="glass-card rounded-2xl p-6 border border-cyan-400/35 space-y-5">
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div>
                      <div className="text-base font-semibold text-white">Слоты пулов пока пусты — клиент деактивирован</div>
                      <p className="text-xs text-slate-300 mt-1 max-w-2xl">
                        Службы изоляции и фильтры WFP не активны, сеть Windows работает в обычном штатном режиме. Создайте первый пул в пошаговом мастере: после активации весь трафик Windows при загрузке сразу пойдёт через VPN-туннель, а Белый список РФ и DIRECT останутся в обход (если вы не направите Белый список в пул).
                      </p>
                    </div>
                    <button
                      onClick={() => setShowCreatePool(true)}
                      className="px-5 py-2.5 rounded-xl bg-gradient-to-r from-cyan-400 to-violet-500 hover:from-cyan-300 hover:to-violet-400 text-slate-950 font-bold text-xs flex items-center gap-2 shadow-lg shadow-cyan-500/20"
                    >
                      <Plus className="w-4 h-4" /> Настроить и создать первый пул
                    </button>
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    {[1, 2, 3, 4].map((slot) => (
                      <div
                        key={slot}
                        onClick={() => setShowCreatePool(true)}
                        className="cursor-pointer rounded-xl border border-dashed border-slate-700 hover:border-cyan-400/50 bg-slate-950/50 p-4 text-center space-y-1 transition"
                      >
                        <div className="text-xs font-mono text-slate-400">POOL{slot} · 10.240.{slot - 1}.2</div>
                        <div className="text-xs text-slate-500">Слот свободен</div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {(state?.pools || []).map((p) => {
                  const st = COLOR_STYLES[p.color] || COLOR_STYLES.cyan
                  return (
                    <div key={p.id} className={`glass-card rounded-2xl p-5 border ${st.border} shadow-xl ${st.glow} flex flex-col gap-3.5`}>
                      <div className="flex items-start justify-between">
                        <div>
                          <div className="flex items-center gap-2">
                            <span className={`w-2.5 h-2.5 rounded-full ${p.up ? 'bg-emerald-400 animate-pulse' : p.paused ? 'bg-amber-400' : 'bg-slate-500'}`} />
                            <h3 className="font-semibold text-base text-white">{p.display_name || p.id}</h3>
                            <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full border ${st.badge}`}>
                              {p.id.toUpperCase()} · {p.tun_name}
                            </span>
                            {p.strict_vpn && (
                              <span className="text-[10px] font-mono px-2 py-0.5 rounded-full border bg-emerald-500/15 border-emerald-400/45 text-emerald-200">
                                100% VPN
                              </span>
                            )}
                          </div>
                          <div className="text-xs font-mono text-slate-400 mt-1">
                            {p.address_cidr} · Метрика {p.metric} {p.up ? `· PID ${p.xray_pid} · if=${p.if_index}` : ''}
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5">
                          {state?.service_running && (
                            <button
                              onClick={() => runAction('Переключение пула...', () => api.togglePool(p.id, !p.up))}
                              className={`p-2 rounded-xl border text-xs ${
                                p.up
                                  ? 'bg-amber-500/15 border-amber-400/40 text-amber-200 hover:bg-amber-500/25'
                                  : 'bg-emerald-500/15 border-emerald-400/40 text-emerald-200 hover:bg-emerald-500/25'
                              }`}
                              title={p.up ? 'Поставить на паузу (fail-closed)' : 'Запустить пул'}
                            >
                              {p.up ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4" />}
                            </button>
                          )}
                          {(p.id !== 'pool1' || (state?.pools || []).length === 1) && (
                            <button
                              onClick={() => runAction('Удаление пула...', () => api.deletePool(p.id))}
                              className="p-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-rose-300 hover:border-rose-500/40"
                              title="Удалить пул"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="grid grid-cols-5 gap-3 items-center bg-slate-950/55 rounded-xl p-3 border border-slate-800/80">
                        <div className="col-span-3">
                          <label className="block text-[10px] uppercase tracking-wider text-slate-400 mb-1">VPN-ключ / протокол</label>
                          <select
                            value={p.server_id || ''}
                            onChange={(e) => runAction('Смена ключа...', () => api.updatePool(p.id, p.display_name, p.color, e.target.value))}
                            className="w-full rounded-lg bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-xs focus:border-cyan-400 outline-none"
                          >
                            <option value="">— Выберите сервер —</option>
                            {(state?.servers || []).map((s) => (
                              <option key={s.id} value={s.id}>
                                {s.name} ({s.protocol.toUpperCase()} · {s.engine})
                              </option>
                            ))}
                          </select>
                        </div>
                        <div className="col-span-2">
                          <div className="flex justify-between text-[10px] font-mono text-slate-400 mb-0.5">
                            <span>TX {formatBytes(p.tx_bytes)}</span>
                            <span>RX {formatBytes(p.rx_bytes)}</span>
                          </div>
                          <Sparkline points={historyMap[p.id]} color={p.color} />
                        </div>
                      </div>

                      <div>
                        <div className="flex items-center justify-between mb-1.5">
                          <span className="text-xs text-slate-400">
                            {sysWide && p.id === 'pool1'
                              ? `Весь трафик Windows при старте (+ явных привязок: ${(p.apps || []).length})`
                              : `Приложения в пуле (${(p.apps || []).length})`}
                          </span>
                          <button
                            onClick={() => {
                              setTab('apps')
                              setAppSubTab('installed')
                            }}
                            className="text-xs text-cyan-300 hover:text-cyan-200 flex items-center gap-1"
                          >
                            <Plus className="w-3.5 h-3.5" /> Назначить приложение
                          </button>
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {sysWide && p.id === 'pool1' && (
                            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-xs font-mono text-cyan-200">
                              <Globe className="w-3.5 h-3.5" /> Вся система (0.0.0.0/1 + 128.0.0.0/1)
                            </span>
                          )}
                          {(p.apps || []).length === 0 ? (
                            !(sysWide && p.id === 'pool1') && (
                              <span className="text-xs text-slate-500 italic">Нет назначенных приложений — добавьте во вкладке «Приложения»</span>
                            )
                          ) : (
                            (p.apps || []).map((exe) => (
                              <span
                                key={exe}
                                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900/90 border border-slate-700/80 text-xs font-mono text-slate-200"
                                title={exe}
                              >
                                {basename(exe)}
                                <button
                                  onClick={() => runAction('Снятие...', () => api.assignAppToPool(exe, 'none'))}
                                  className="text-slate-500 hover:text-rose-300"
                                >
                                  ×
                                </button>
                              </span>
                            ))
                          )}
                        </div>
                      </div>

                      {/* Per-pool White List routing switch */}
                      <div className="pt-2.5 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="flex items-center gap-2 min-w-0">
                          <Globe className={`w-3.5 h-3.5 shrink-0 ${wlTarget === p.id ? 'text-cyan-300' : 'text-emerald-400'}`} />
                          <span className="text-slate-400">Белый список РФ:</span>
                          <span className={`font-mono font-semibold ${wlTarget === p.id ? 'text-cyan-200' : 'text-emerald-300'}`}>
                            {wlTarget === p.id
                              ? 'В этом пуле (при старте → VPN)'
                              : wlTarget === 'direct'
                                ? 'DIRECT (по умолчанию)'
                                : `в ${wlTarget}`}
                          </span>
                        </div>
                        {wlTarget === p.id ? (
                          <button
                            type="button"
                            disabled={!!busyAction}
                            onClick={() => runAction('Возврат Белого списка...', () => api.setWhitelistTarget('direct')).then(() => notify('Белый список РФ возвращён в DIRECT (примените политику)'))}
                            className="px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-400/40 text-emerald-200 text-[11px] font-medium"
                          >
                            Вернуть в DIRECT
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={!!busyAction}
                            onClick={() => runAction('Направление Белого списка...', () => api.setWhitelistTarget(p.id)).then(() => notify(`Белый список РФ направлен в ${p.id} (при старте пойдёт в VPN)`))}
                            className="px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/40 text-cyan-200 text-[11px] font-medium"
                          >
                            Пустить Белый список в этот пул
                          </button>
                        )}
                      </div>

                      {/* Per-pool Strict 100% VPN switch (disables DIRECT & DPI-Direct inside this pool only) */}
                      <div className="pt-2.5 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <Lock className={`w-3.5 h-3.5 shrink-0 ${p.strict_vpn ? 'text-emerald-300' : 'text-slate-400'}`} />
                            <span className="text-slate-300 font-medium">Строгий VPN-пул (без DIRECT и DPI-Direct)</span>
                          </div>
                          <div className="text-[11px] text-slate-500 mt-0.5">
                            {p.strict_vpn
                              ? '100% трафика и DNS этого пула идут только в VPN; DPI-Direct продолжает обслуживать DIRECT-браузеры'
                              : 'Внутри пула действуют .ru → DIRECT и YouTube/Discord → DPI-Direct'}
                          </div>
                        </div>
                        <button
                          type="button"
                          disabled={!!busyAction}
                          onClick={() => runAction('Настройка строгости пула...', () => api.setPoolStrictVPN(p.id, !p.strict_vpn)).then(() => {
                            notify(!p.strict_vpn
                              ? `${p.id}: включён строгий 100% VPN (примените изменения)`
                              : `${p.id}: возвращены правила DIRECT / DPI-Direct (примените изменения)`)
                          })}
                          className={`px-3 py-1 rounded-lg border text-[11px] font-mono font-semibold shrink-0 transition ${
                            p.strict_vpn
                              ? 'bg-emerald-500/20 border-emerald-400/50 text-emerald-100 hover:bg-emerald-500/30'
                              : 'bg-slate-900 border-slate-700 text-slate-300 hover:text-white'
                          }`}
                        >
                          {p.strict_vpn ? 'СТРОГИЙ: ВКЛ' : 'ОБЫЧНЫЙ'}
                        </button>
                      </div>
                    </div>
                  )
                })}

                {/* DIRECT card */}
                <div className="glass-card rounded-2xl p-5 border border-slate-700/70 flex flex-col gap-3">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="w-2.5 h-2.5 rounded-full bg-emerald-400" />
                        <h3 className="font-semibold text-base text-white">DIRECT (Прямая сеть без VPN)</h3>
                      </div>
                      <p className="text-xs text-slate-400 mt-0.5">
                        {wlTarget === 'direct'
                          ? 'По умолчанию сюда сразу при старте идут Белый список РФ (.ru, .рф, Госуслуги, банки) и выбранные ниже приложения напрямую через физический интерфейс'
                          : `Белый список РФ сейчас направлен в ${wlTarget}. Выбранные ниже приложения всё равно выходят напрямую через физический канал`}
                      </p>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {wlTarget === 'direct' && (
                      <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-400/35 text-xs font-mono text-emerald-200">
                        <Globe className="w-3.5 h-3.5" /> Белый список РФ + .ru / .рф (по умолч.)
                      </span>
                    )}
                    {wlTarget === 'direct' && state?.whitelist_apps_enabled && (
                      <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-violet-500/15 border border-violet-400/35 text-xs font-mono text-violet-200">
                        <AppWindow className="w-3.5 h-3.5" /> Пресет приложений РФ ({(state?.whitelist_apps || []).filter((x) => x.installed && !x.excluded).length} акт.)
                      </span>
                    )}
                    {(state?.direct_apps || []).length === 0 ? (
                      wlTarget !== 'direct' && <span className="text-xs text-slate-500 italic">Не назначено ни одного приложения-исключения</span>
                    ) : (
                      (state?.direct_apps || []).map((exe) => (
                        <span key={exe} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono">
                          {basename(exe)}
                          <button onClick={() => runAction('Снятие...', () => api.assignAppToPool(exe, 'none'))} className="text-slate-500 hover:text-rose-300">×</button>
                        </span>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </>
          )}

          {tab === 'servers' && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-xl font-semibold text-white">Библиотека протоколов и серверов</h2>
                  <p className="text-xs text-slate-400">Поддержка VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard, AmneziaWG 1.0/2.0, SOCKS5, HTTP</p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => runAction('Чтение буфера...', () => api.importFromClipboard()).then((r) => r && notify(r.message))}
                    className="px-3.5 py-2 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/40 text-cyan-100 text-xs font-semibold flex items-center gap-1.5"
                  >
                    <ClipboardPaste className="w-4 h-4" /> Вставить из буфера
                  </button>
                  <button
                    onClick={() => runAction('Импорт файла...', () => api.importFromFile()).then((r) => r && notify(r.message))}
                    className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium flex items-center gap-1.5"
                  >
                    <FileUp className="w-4 h-4" /> Импорт .conf / файла
                  </button>
                  <button
                    onClick={() => setShowManual(true)}
                    className="px-3.5 py-2 rounded-xl bg-violet-500/20 hover:bg-violet-500/30 border border-violet-400/40 text-violet-100 text-xs font-semibold flex items-center gap-1.5"
                  >
                    <Plus className="w-4 h-4" /> Вручную
                  </button>
                </div>
              </div>

              {/* Subscription & multi-import bar */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                <div className="glass-card rounded-xl p-3 flex gap-2">
                  <input
                    value={subUrlInput}
                    onChange={(e) => setSubUrlInput(e.target.value)}
                    placeholder="HTTPS ссылка подписки..."
                    className="flex-1 rounded-lg bg-slate-950/80 border border-slate-800 px-3 py-1.5 text-xs font-mono focus:border-cyan-400 outline-none"
                  />
                  <button
                    onClick={() => {
                      if (!subUrlInput.trim()) return
                      runAction('Загрузка подписки...', () => api.importFromText(subUrlInput)).then((r) => {
                        if (r) {
                          setSubUrlInput('')
                          notify(r.message)
                        }
                      })
                    }}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium flex items-center gap-1"
                  >
                    <Download className="w-3.5 h-3.5" /> Подписка
                  </button>
                </div>
                <div className="glass-card rounded-xl p-3 flex gap-2">
                  <input
                    value={pasteBox}
                    onChange={(e) => setPasteBox(e.target.value)}
                    placeholder="Вставить vless:// hy2:// awg:// wg:// tuic:// ss:// vmess:// ..."
                    className="flex-1 rounded-lg bg-slate-950/80 border border-slate-800 px-3 py-1.5 text-xs font-mono focus:border-cyan-400 outline-none"
                  />
                  <button
                    onClick={() => {
                      if (!pasteBox.trim()) return
                      runAction('Импорт...', () => api.importFromText(pasteBox)).then((r) => {
                        if (r) {
                          setPasteBox('')
                          notify(r.message)
                        }
                      })
                    }}
                    className="px-3 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/30 text-cyan-200 hover:bg-cyan-500/30 text-xs font-medium"
                  >
                    Импорт
                  </button>
                </div>
              </div>

              {(state?.subscriptions || []).length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {(state?.subscriptions || []).map((sub) => (
                    <div key={sub.id} className="glass-card rounded-xl px-3 py-2 flex items-center gap-3 text-xs">
                      <span className="font-medium text-white">{sub.name}</span>
                      <span className="font-mono text-slate-400">{sub.count} узлов</span>
                      <button
                        onClick={() => runAction('Обновление подписки...', () => api.refreshSubscription(sub.id)).then((r) => r && notify(r.message))}
                        className="text-cyan-300 hover:text-cyan-200 flex items-center gap-1"
                      >
                        <RefreshCw className="w-3.5 h-3.5" /> Обновить
                      </button>
                    </div>
                  ))}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {['all', 'vless', 'hysteria2', 'amneziawg', 'wireguard', 'tuic', 'trojan', 'vmess', 'shadowsocks'].map((pf) => (
                    <button
                      key={pf}
                      onClick={() => setProtoFilter(pf)}
                      className={`px-2.5 py-1 rounded-lg text-xs font-mono border transition ${
                        protoFilter === pf
                          ? 'bg-cyan-500/20 border-cyan-400 text-cyan-100'
                          : 'bg-slate-900/70 border-slate-800 text-slate-400 hover:text-white'
                      }`}
                    >
                      {pf === 'all' ? 'ВСЕ' : pf.toUpperCase()}
                    </button>
                  ))}
                </div>
                <div className="relative w-64">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
                  <input
                    value={srvQuery}
                    onChange={(e) => setSrvQuery(e.target.value)}
                    placeholder="Поиск сервера..."
                    className="w-full rounded-xl bg-slate-950/80 border border-slate-800 pl-8 pr-3 py-1.5 text-xs outline-none focus:border-cyan-400"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                {visibleServers.map((s) => (
                  <div key={s.id} className="glass-card rounded-xl p-4 flex flex-col justify-between gap-3 border border-slate-800 hover:border-cyan-400/40 transition">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-semibold text-sm text-white truncate">{s.name}</div>
                        <div className="text-[11px] font-mono text-slate-400 truncate mt-0.5">{s.redacted_summary}</div>
                      </div>
                      <span className={`shrink-0 text-[10px] font-mono px-2 py-0.5 rounded-md border ${
                        s.engine === 'singbox' ? 'bg-violet-500/15 border-violet-400/30 text-violet-300' : 'bg-cyan-500/15 border-cyan-400/30 text-cyan-300'
                      }`}>
                        {s.engine}
                      </span>
                    </div>
                    <div className="flex items-center justify-between pt-2 border-t border-slate-800/80 text-xs">
                      <button
                        onClick={() => api.pingServer(s.id).then((ms) => { refreshState(); notify(`Пинг ${s.name}: ${ms} ms`) }).catch((e) => { refreshState(); notify(`Пинг недоступен: ${e.message}`, 'error') })}
                        className="font-mono text-slate-300 hover:text-cyan-300 flex items-center gap-1"
                      >
                        <Activity className="w-3.5 h-3.5" />
                        {s.latency_ms >= 0 ? `${s.latency_ms} ms` : 'Пинг'}
                      </button>
                      <div className="flex items-center gap-1.5">
                        <select
                          value=""
                          onChange={(e) => {
                            if (!e.target.value) return
                            const targetPool = (state?.pools || []).find((p) => p.id === e.target.value)
                            runAction('Назначение...', () => api.updatePool(targetPool.id, targetPool.display_name, targetPool.color, s.id))
                              .then(() => notify(`Ключ назначен в ${targetPool.id}`))
                          }}
                          className="rounded-lg bg-slate-900 border border-slate-700 px-2 py-1 text-[11px]"
                        >
                          <option value="">В пул...</option>
                          {(state?.pools || []).map((p) => (
                            <option key={p.id} value={p.id}>{p.display_name || p.id}</option>
                          ))}
                        </select>
                        <button
                          onClick={() => runAction('Удаление...', () => api.deleteServer(s.id))}
                          className="p-1.5 rounded-lg text-slate-500 hover:text-rose-300 hover:bg-slate-800"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}

          {tab === 'apps' && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-xl font-semibold text-white">Выбор и изоляция приложений в пулах</h2>
                  <p className="text-xs text-slate-400">Выберите установленные или запущенные программы и назначьте им нужный VPN-пул либо DIRECT</p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    disabled={appsLoading}
                    onClick={() => refreshApps(true)}
                    className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs flex items-center gap-1.5 disabled:opacity-60"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${appsLoading ? 'animate-spin text-cyan-300' : ''}`} />
                    {appsLoading ? 'Сканирование...' : 'Обновить список'}
                  </button>
                  <button
                    onClick={() => api.browseExeFile().then((p) => { if (p) runAction('Назначение...', () => api.assignAppToPool(p, 'pool1')) }).catch((e) => notify(e.message, 'error'))}
                    className="px-3.5 py-2 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/40 text-cyan-100 text-xs font-semibold flex items-center gap-1.5"
                  >
                    <FolderOpen className="w-4 h-4" /> Выбрать .exe вручную...
                  </button>
                </div>
              </div>

              {/* Unified Russian White List Apps Preset Card */}
              {(() => {
                const wlApps = state?.whitelist_apps || []
                const wlAppsOn = state?.whitelist_apps_enabled ?? true
                const installedWl = wlApps.filter((x) => x.installed)
                const shownWl = showAllWlApps ? wlApps : (installedWl.length > 0 ? installedWl : wlApps.slice(0, 6))
                const catLabels = {
                  messenger: 'Связь',
                  ecosystem: 'Экосистема',
                  work: 'Работа/ЭЦП',
                  game: 'Игры',
                  media: 'Медиа',
                  custom: 'Своё',
                }
                return (
                  <div className="glass-card rounded-2xl p-4 border border-violet-400/35 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="text-sm font-semibold text-white">Единый пресет: Приложения Белого списка РФ</h3>
                          <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full border ${
                            wlTarget === 'direct'
                              ? 'bg-emerald-500/15 text-emerald-200 border-emerald-400/40'
                              : 'bg-cyan-500/15 text-cyan-200 border-cyan-400/40'
                          }`}>
                            Направление: {wlTarget === 'direct' ? 'DIRECT (по умолчанию)' : wlTarget}
                          </span>
                          <span className="text-[11px] font-mono text-slate-400">
                            Найдено на ПК: {installedWl.length} из {wlApps.length}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-400 mt-0.5">
                          MAX, VK Мессенджер, Яндекс (Браузер/Музыка/Диск/Телемост), 2ГИС, КриптоПро, Контур, СБИС, 1С, Р7/МойОфис, Сбер, VK Play, Lesta целиком (включая звонки и UDP). Правила вшиты в службу — новые, портативные версии и установщики подхватываются на лету из любой папки по имени и подписи издателя.
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {state?.pending_apply && (
                          <button
                            type="button"
                            onClick={() => runAction('Применение изменений...', () => api.applyAndStart()).then(() => notify('Изменения пресета применены к службе'))}
                            className="px-2.5 py-1.5 rounded-xl bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/50 text-amber-100 text-xs font-semibold flex items-center gap-1"
                          >
                            <Zap className="w-3.5 h-3.5" /> Применить
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => runAction('Переключение пресета...', () => api.setWhitelistAppsEnabled(!wlAppsOn))}
                          className={`px-3 py-1.5 rounded-xl border text-xs font-semibold transition ${
                            wlAppsOn
                              ? 'bg-violet-500/20 border-violet-400/45 text-violet-100 hover:bg-violet-500/30'
                              : 'bg-slate-800 border-slate-700 text-slate-400 hover:text-white'
                          }`}
                        >
                          {wlAppsOn ? 'Пресет: ВКЛ' : 'Пресет: ВЫКЛ'}
                        </button>
                        <button
                          type="button"
                          onClick={() => runAction('Сканирование ПК...', () => api.rescanWhitelistApps()).then(() => notify('Список приложений Белого списка обновлён'))}
                          className="px-2.5 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs flex items-center gap-1"
                        >
                          <RefreshCw className="w-3.5 h-3.5" /> Сканировать
                        </button>
                        <button
                          type="button"
                          onClick={() => api.browseExeFile().then((p) => { if (p) runAction('Добавление в пресет...', () => api.addCustomWhitelistApp(p)).then(() => notify('Добавлено в пресет Белого списка')) }).catch((e) => notify(e.message, 'error'))}
                          className="px-2.5 py-1.5 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-400/35 text-emerald-200 text-xs flex items-center gap-1"
                        >
                          <Plus className="w-3.5 h-3.5" /> В пресет (.exe)
                        </button>
                        <button
                          type="button"
                          onClick={() => runAction('Сброс исключений...', () => api.resetWhitelistAppOverrides()).then(() => notify('Точечные исключения пресета сброшены'))}
                          title="Сбросить точечные исключения пресета"
                          className="p-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2">
                      {shownWl.map((item) => {
                        const toggleKey = item.custom ? item.exe_path : item.id
                        return (
                          <div
                            key={item.id}
                            className={`rounded-xl border px-3 py-2 flex items-center justify-between gap-2 text-xs ${
                              item.installed
                                ? (item.excluded || !wlAppsOn ? 'bg-slate-950/50 border-slate-800 text-slate-400' : 'bg-slate-950/80 border-violet-400/35 text-slate-100')
                                : 'bg-slate-950/35 border-slate-800/70 text-slate-500'
                            }`}
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <span className="font-medium truncate">{item.name}</span>
                                <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-400 shrink-0">
                                  {catLabels[item.category] || item.category}
                                </span>
                              </div>
                              <div className="text-[10px] font-mono truncate text-slate-500" title={item.exe_path || 'Не обнаружено на этом ПК'}>
                                {item.installed ? item.exe_path : 'Не установлено (подхватится автоматически)'}
                              </div>
                            </div>
                            <div className="flex items-center gap-1 shrink-0">
                              {item.installed && (
                                <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${
                                  item.effective_pool === 'direct'
                                    ? 'bg-emerald-500/15 text-emerald-300 border-emerald-400/35'
                                    : item.effective_pool === 'auto'
                                      ? (sysWide && hasPools
                                        ? 'bg-cyan-500/15 text-cyan-200 border-cyan-400/35'
                                        : 'bg-slate-800 text-slate-400 border-slate-700')
                                      : 'bg-cyan-500/15 text-cyan-200 border-cyan-400/35'
                                }`}>
                                  {item.effective_pool === 'direct'
                                    ? 'DIRECT'
                                    : item.effective_pool === 'auto'
                                      ? (sysWide && hasPools ? 'VPN (pool1)' : 'Авто')
                                      : item.effective_pool}
                                </span>
                              )}
                              <button
                                type="button"
                                onClick={() => runAction('Корректировка...', () => api.setWhitelistAppExcluded(toggleKey, !item.excluded)).then((res) => {
                                  if (!res) return
                                  if (!item.excluded) {
                                    notify(`${item.name}: исключено из пресета -> пойдёт через ${sysWide ? 'VPN (pool1)' : 'общий режим'}. Нажмите «Применить».`)
                                  } else {
                                    notify(`${item.name}: возвращено в пресет Белого списка (${wlTarget === 'direct' ? 'DIRECT' : wlTarget}). Нажмите «Применить».`)
                                  }
                                })}
                                className={`px-2 py-0.5 rounded-lg text-[10px] font-mono border transition ${
                                  item.excluded
                                    ? 'bg-amber-500/15 border-amber-400/40 text-amber-200 hover:bg-amber-500/25'
                                    : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-violet-400'
                                }`}
                                title={item.excluded ? 'Вернуть приложение в пресет' : 'Исключить из пресета Белого списка (пойдёт в VPN в глобальном режиме)'}
                              >
                                {item.excluded ? 'Вернуть' : 'Исключить'}
                              </button>
                              {item.custom && (
                                <button
                                  type="button"
                                  onClick={() => runAction('Удаление...', () => api.removeCustomWhitelistApp(item.exe_path))}
                                  className="p-0.5 text-slate-500 hover:text-rose-300"
                                  title="Удалить из пресета"
                                >
                                  <Trash2 className="w-3 h-3" />
                                </button>
                              )}
                            </div>
                          </div>
                        )
                      })}
                    </div>

                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-slate-400">
                        Для явного закрепления за другим пулом выберите программу в списке ниже — ручное назначение всегда имеет приоритет выше пресета.
                      </span>
                      <button
                        type="button"
                        onClick={() => setShowAllWlApps(!showAllWlApps)}
                        className="text-cyan-300 hover:text-cyan-200 font-mono shrink-0 ml-2"
                      >
                        {showAllWlApps ? 'Свернуть список' : `Показать весь пресет (${wlApps.length})`}
                      </button>
                    </div>
                  </div>
                )
              })()}

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex gap-1.5 bg-slate-900/80 p-1 rounded-xl border border-slate-800">
                  {[
                    { id: 'installed', label: `Установленные (${(apps.installed || []).length})` },
                    { id: 'running', label: `Запущенные сейчас (${(apps.running || []).length})` },
                    { id: 'assigned', label: `Назначенные (${assignedRows.length})` },
                  ].map((st) => (
                    <button
                      key={st.id}
                      onClick={() => setAppSubTab(st.id)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                        appSubTab === st.id ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/30' : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      {st.label}
                    </button>
                  ))}
                </div>
                <div className="relative w-72">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
                  <input
                    value={appQuery}
                    onChange={(e) => setAppQuery(e.target.value)}
                    placeholder="Поиск по имени или пути .exe..."
                    className="w-full rounded-xl bg-slate-950/80 border border-slate-800 pl-8 pr-3 py-1.5 text-xs outline-none focus:border-cyan-400"
                  />
                </div>
              </div>

              <div className="glass-card rounded-2xl divide-y divide-slate-800/80 overflow-hidden">
                {visibleApps.slice(0, 80).map((item) => {
                  const curPool = appPoolMap[item.exe_path.toLowerCase()] || 'none'
                  return (
                    <div key={item.exe_path} className="px-4 py-3 flex items-center justify-between gap-4 hover:bg-slate-900/40">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-medium text-sm text-white truncate">{item.name}</span>
                          {item.pid ? (
                            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-400/30">
                              PID {item.pid}
                            </span>
                          ) : null}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 truncate">{item.exe_path}</div>
                      </div>
                      <div className="flex items-center gap-1 shrink-0 bg-slate-950/80 p-1 rounded-xl border border-slate-800">
                        <button
                          onClick={() => runAction('Снятие...', () => api.assignAppToPool(item.exe_path, 'none'))}
                          className={`px-2.5 py-1 rounded-lg text-[11px] transition ${
                            curPool === 'none' ? 'bg-slate-700 text-white' : 'text-slate-400 hover:text-white'
                          }`}
                        >
                          {sysWide ? 'Авто (pool1)' : 'Не изол.'}
                        </button>
                        {(state?.pools || []).map((p) => (
                          <button
                            key={p.id}
                            onClick={() => runAction('Назначение...', () => api.assignAppToPool(item.exe_path, p.id))}
                            className={`px-2.5 py-1 rounded-lg text-[11px] font-mono transition ${
                              curPool === p.id
                                ? 'bg-cyan-500/25 text-cyan-100 border border-cyan-400/50'
                                : 'text-slate-400 hover:text-white'
                            }`}
                          >
                            {p.id}
                          </button>
                        ))}
                        <button
                          onClick={() => runAction('Назначение DIRECT...', () => api.assignAppToPool(item.exe_path, 'direct'))}
                          className={`px-2.5 py-1 rounded-lg text-[11px] font-mono transition ${
                            curPool === 'direct'
                              ? 'bg-emerald-500/25 text-emerald-100 border border-emerald-400/50'
                              : 'text-slate-400 hover:text-white'
                          }`}
                        >
                          DIRECT
                        </button>
                        <button
                          onClick={() => runAction('Назначение DPI-Direct...', () => api.assignAppToPool(item.exe_path, 'dpi-direct'))}
                          className={`px-2.5 py-1 rounded-lg text-[11px] font-mono transition ${
                            curPool === 'dpi-direct'
                              ? 'bg-amber-500/25 text-amber-100 border border-amber-400/50'
                              : 'text-slate-400 hover:text-white'
                          }`}
                        >
                          DPI-Direct
                        </button>
                      </div>
                    </div>
                  )
                })}
                {visibleApps.length === 0 && (
                  <div className="p-8 text-center text-xs text-slate-500">Приложения не найдены</div>
                )}
              </div>
            </>
          )}

          {tab === 'domains' && (() => {
            const dr = state?.domain_routing || { enabled: true, default_target: 'pool1', zone_rules: [], site_rules: [] }
            const poolList = state?.pools || [{ id: 'pool1', display_name: 'Основной VPN-пул' }]
            const targetBadge = (tgt) => (
              tgt === 'direct'
                ? 'bg-emerald-500/20 text-emerald-200 border-emerald-400/40'
                : tgt === 'dpi-direct'
                  ? 'bg-amber-500/20 text-amber-200 border-amber-400/40'
                  : tgt === 'pool1'
                    ? 'bg-cyan-500/20 text-cyan-200 border-cyan-400/40'
                    : 'bg-violet-500/20 text-violet-200 border-violet-400/40'
            )
            const handleZoneSubmit = async (e) => {
              e?.preventDefault()
              if (!zoneInput.trim()) return
              try {
                const res = await api.upsertZoneRule(zoneInput, zoneTarget)
                notify(res.message)
                setZoneInput('')
                refreshState()
              } catch (err) {
                notify(err?.message || String(err), 'error')
              }
            }
            const handleSiteSubmit = async (e) => {
              e?.preventDefault()
              if (!siteInput.trim()) return
              try {
                const res = await api.upsertSiteRule(siteInput, siteTarget)
                notify(res.message)
                setSiteInput('')
                refreshState()
              } catch (err) {
                notify(err?.message || String(err), 'error')
              }
            }
            return (
              <div className="space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-xl font-semibold text-white">Фильтр доменных зон и исключений сайтов</h2>
                    <p className="text-xs text-slate-400">
                      По умолчанию <span className="font-mono text-emerald-300">.ru, .рф, localhost → DIRECT</span>, остальные домены → <span className="font-mono text-cyan-300">{dr.default_target || 'pool1'}</span>. Дублирование между пулами исключается автоматически.
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => runAction('Переключение фильтра...', () => api.setDomainRoutingEnabled(!dr.enabled))}
                      className={`px-3.5 py-2 rounded-xl border text-xs font-semibold flex items-center gap-1.5 transition ${
                        dr.enabled
                          ? 'bg-cyan-500/20 border-cyan-400/45 text-cyan-100 hover:bg-cyan-500/30'
                          : 'bg-slate-800 border-slate-700 text-slate-400 hover:text-white'
                      }`}
                    >
                      <Globe className="w-3.5 h-3.5" />
                      {dr.enabled ? 'Фильтр доменов: ВКЛ' : 'Фильтр доменов: ВЫКЛ'}
                    </button>
                    <button
                      onClick={() => runAction('Сброс правил...', () => api.resetDomainRoutingDefaults()).then(() => notify('Сброшено по умолчанию (.ru, .рф, localhost → DIRECT; остальное → pool1)'))}
                      className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs flex items-center gap-1.5 text-slate-200"
                    >
                      <RotateCcw className="w-3.5 h-3.5" /> Сбросить по умолчанию
                    </button>
                  </div>
                </div>

                {/* Route tester bar */}
                <div className="glass-card rounded-2xl p-3.5 border border-slate-800 flex flex-wrap items-center gap-3">
                  <div className="flex items-center gap-2 text-xs text-slate-300 font-medium">
                    <Route className="w-4 h-4 text-cyan-400" />
                    Проверка маршрута:
                  </div>
                  <input
                    value={testHost}
                    onChange={(e) => setTestHost(e.target.value)}
                    placeholder="Введите домен или URL (например vk.com, yastatic.net, gosuslugi.ru, youtube.com)..."
                    className="flex-1 min-w-[260px] rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-1.5 text-xs font-mono outline-none focus:border-cyan-400"
                  />
                  {testMatch ? (
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className={`px-2.5 py-1 rounded-lg font-mono border font-semibold ${targetBadge(testMatch.target)}`}>
                        → {testMatch.target === 'direct' ? 'DIRECT' : testMatch.target === 'dpi-direct' ? 'DPI-Direct' : testMatch.target}
                      </span>
                      <span className="text-slate-400 font-mono text-[11px]">
                        [{testMatch.matched_by}: {testMatch.rule_display}{testMatch.normalized && testMatch.normalized !== testHost.trim().toLowerCase() ? ` · ${testMatch.normalized}` : ''}]
                      </span>
                    </div>
                  ) : (
                    <span className="text-[11px] font-mono text-slate-400">
                      Split-DNS: DIRECT → 77.88.8.8 | VPN → 1.1.1.1
                    </span>
                  )}
                </div>

                {/* Domain Groups Section */}
                <div className="glass-card rounded-2xl p-4 border border-slate-800 space-y-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                        <ListFilter className="w-4 h-4 text-emerald-400" />
                        Группы доменов (Белый список РФ и пользовательские списки)
                      </h3>
                      <p className="text-[11px] text-slate-400">
                        Приоритет: <span className="text-violet-300 font-mono">1. Точечные сайты</span> → <span className="text-emerald-300 font-mono">2. Группы</span> → <span className="text-cyan-300 font-mono">3. Доменные зоны</span> → <span className="text-slate-300 font-mono">4. {dr.default_target || 'pool1'}</span>
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => api.importDomainGroupFromFile('direct').then((s) => { setState(s); notify('Группа доменов импортирована из файла') }).catch((e) => notify(e.message, 'error'))}
                        className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs flex items-center gap-1.5 text-slate-200"
                      >
                        <FileUp className="w-3.5 h-3.5" /> Импорт списка (.txt)
                      </button>
                      <button
                        type="button"
                        onClick={() => setGroupEditor({ id: '', name: '', description: '', target: 'direct', enabled: true, domainsText: '', builtIn: false })}
                        className="px-3 py-1.5 rounded-xl bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-400/40 text-emerald-100 text-xs font-semibold flex items-center gap-1.5"
                      >
                        <Plus className="w-3.5 h-3.5" /> Создать группу
                      </button>
                    </div>
                  </div>

                  {groupEditor && (
                    <div className="rounded-xl border border-cyan-400/35 bg-slate-950/85 p-4 space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold text-cyan-200">
                          {groupEditor.id ? `Редактирование группы «${groupEditor.name}»` : 'Новая группа доменов'}
                        </span>
                        <button
                          type="button"
                          onClick={() => setGroupEditor(null)}
                          className="text-xs text-slate-400 hover:text-white"
                        >
                          Закрыть
                        </button>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                        <input
                          value={groupEditor.name}
                          onChange={(e) => setGroupEditor({ ...groupEditor, name: e.target.value })}
                          placeholder="Название группы..."
                          className="rounded-xl bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs outline-none focus:border-cyan-400"
                        />
                        <input
                          value={groupEditor.description}
                          onChange={(e) => setGroupEditor({ ...groupEditor, description: e.target.value })}
                          placeholder="Описание (необязательно)..."
                          className="rounded-xl bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs outline-none focus:border-cyan-400"
                        />
                        <select
                          value={groupEditor.target}
                          onChange={(e) => setGroupEditor({ ...groupEditor, target: e.target.value })}
                          className="rounded-xl bg-slate-900 border border-slate-800 px-2.5 py-1.5 text-xs font-mono outline-none focus:border-cyan-400"
                        >
                          <option value="direct">DIRECT</option>
                          <option value="dpi-direct">DPI-Direct (Zapret)</option>
                          {poolList.map((p) => (
                            <option key={p.id} value={p.id}>{p.id}</option>
                          ))}
                        </select>
                      </div>
                      <textarea
                        rows={6}
                        value={groupEditor.domainsText}
                        onChange={(e) => setGroupEditor({ ...groupEditor, domainsText: e.target.value })}
                        placeholder="Домены по одному на строке (или через запятую), например: vk.com, yastatic.net, sberbank.ru..."
                        className="w-full rounded-xl bg-slate-900 border border-slate-800 p-3 text-xs font-mono outline-none focus:border-cyan-400"
                      />
                      <div className="flex justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => setGroupEditor(null)}
                          className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs text-slate-300"
                        >
                          Отмена
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            runAction('Сохранение группы...', () =>
                              api.upsertDomainGroup(groupEditor.id, groupEditor.name, groupEditor.description, groupEditor.target, groupEditor.enabled, groupEditor.domainsText)
                            ).then((st) => {
                              if (st) {
                                setGroupEditor(null)
                                notify('Группа доменов сохранена')
                              }
                            })
                          }}
                          className="px-4 py-1.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs"
                        >
                          Сохранить группу
                        </button>
                      </div>
                    </div>
                  )}

                  <div className="space-y-2.5">
                    {(dr.groups || []).map((g) => (
                      <div key={g.id} className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2 min-w-0">
                            <button
                              type="button"
                              onClick={() => runAction('Переключение группы...', () => api.setDomainGroupEnabled(g.id, !g.enabled))}
                              className={`px-2 py-0.5 rounded-md text-[10px] font-mono font-semibold border ${
                                g.enabled
                                  ? 'bg-emerald-500/20 text-emerald-200 border-emerald-400/40'
                                  : 'bg-slate-800 text-slate-400 border-slate-700'
                              }`}
                            >
                              {g.enabled ? 'ВКЛ' : 'ВЫКЛ'}
                            </button>
                            <span className="font-semibold text-sm text-white">{g.name}</span>
                            {g.built_in && (
                              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-400/30">
                                Встроенная
                              </span>
                            )}
                            <span className="text-[11px] font-mono text-slate-400">{(g.domains || []).length} доменов</span>
                          </div>

                          <div className="flex flex-wrap items-center gap-1 shrink-0">
                            <button
                              type="button"
                              onClick={() => runAction('Назначение группы...', () => api.setDomainGroupTarget(g.id, 'direct'))}
                              className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                                g.target === 'direct' ? 'bg-emerald-500/25 text-emerald-100 border-emerald-400/50' : 'border-slate-800 text-slate-400 hover:text-white'
                              }`}
                            >
                              DIRECT
                            </button>
                            <button
                              type="button"
                              onClick={() => runAction('Назначение группы...', () => api.setDomainGroupTarget(g.id, 'dpi-direct'))}
                              className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                                g.target === 'dpi-direct' ? 'bg-amber-500/25 text-amber-100 border-amber-400/50' : 'border-slate-800 text-slate-400 hover:text-white'
                              }`}
                            >
                              DPI-Direct
                            </button>
                            {poolList.map((p) => (
                              <button
                                key={p.id}
                                type="button"
                                onClick={() => runAction('Назначение группы...', () => api.setDomainGroupTarget(g.id, p.id))}
                                className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                                  g.target === p.id ? 'bg-cyan-500/25 text-cyan-100 border-cyan-400/50' : 'border-slate-800 text-slate-400 hover:text-white'
                                }`}
                              >
                                {p.id}
                              </button>
                            ))}
                            <button
                              type="button"
                              onClick={() => setGroupEditor({
                                id: g.id,
                                name: g.name,
                                description: g.description || '',
                                target: g.target,
                                enabled: g.enabled,
                                domainsText: (g.domains || []).join('\n'),
                                builtIn: !!g.built_in,
                              })}
                              title="Редактировать список доменов группы"
                              className="p-1.5 rounded text-slate-400 hover:text-cyan-200"
                            >
                              <Edit3 className="w-3.5 h-3.5" />
                            </button>
                            {g.built_in ? (
                              <button
                                type="button"
                                onClick={() => runAction('Сброс списка...', () => (g.id === 'ru-whitelist' ? api.resetBuiltInWhitelist() : api.resetZapretPreset(g.id))).then(() => notify(`Встроенный пресет «${g.name}» восстановлен по умолчанию`))}
                                title="Восстановить стандартный список доменов пресета"
                                className="p-1.5 rounded text-slate-400 hover:text-amber-200"
                              >
                                <RotateCcw className="w-3.5 h-3.5" />
                              </button>
                            ) : (
                              <button
                                type="button"
                                onClick={() => runAction('Удаление группы...', () => api.deleteDomainGroup(g.id))}
                                title="Удалить пользовательскую группу"
                                className="p-1.5 rounded text-slate-400 hover:text-rose-300"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </div>
                        </div>
                        {g.description && <div className="text-[11px] text-slate-400">{g.description}</div>}
                        <div className="flex flex-wrap gap-1 pt-0.5">
                          {(g.domains || []).slice(0, 14).map((d) => (
                            <span key={d} className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800/90 text-[10px] font-mono text-slate-300">
                              {d}
                            </span>
                          ))}
                          {(g.domains || []).length > 14 && (
                            <span className="px-1.5 py-0.5 text-[10px] font-mono text-slate-500">
                              + ещё {(g.domains || []).length - 14}
                            </span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                  {/* Card 1: Domain Zones */}
                  <div className="glass-card rounded-2xl p-4 border border-slate-800 flex flex-col gap-3.5">
                    <div className="flex items-center justify-between">
                      <div>
                        <h3 className="text-sm font-semibold text-white">Доменные зоны (TLD)</h3>
                        <p className="text-[11px] text-slate-400">Все зоны, кроме перечисленных ниже, автоматически идут в {dr.default_target || 'pool1'}</p>
                      </div>
                      <span className="text-[11px] font-mono text-slate-400">{(dr.zone_rules || []).length} переопр.</span>
                    </div>

                    <form onSubmit={handleZoneSubmit} className="flex gap-2">
                      <input
                        value={zoneInput}
                        onChange={(e) => setZoneInput(e.target.value)}
                        placeholder="Зона: .de, .com, рф, .co.uk..."
                        className="flex-1 rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-1.5 text-xs font-mono outline-none focus:border-cyan-400"
                      />
                      <select
                        value={zoneTarget}
                        onChange={(e) => setZoneTarget(e.target.value)}
                        className="rounded-xl bg-slate-950/80 border border-slate-800 px-2.5 py-1.5 text-xs font-mono outline-none focus:border-cyan-400"
                      >
                        <option value="direct">DIRECT</option>
                        <option value="dpi-direct">DPI-Direct</option>
                        {poolList.map((p) => (
                          <option key={p.id} value={p.id}>{p.id}</option>
                        ))}
                      </select>
                      <button
                        type="submit"
                        className="px-3.5 py-1.5 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/40 text-cyan-100 text-xs font-semibold shrink-0"
                      >
                        Назначить
                      </button>
                    </form>

                    <div className="flex flex-wrap gap-1.5">
                      {['.ru', '.рф', 'localhost', '.by', '.kz', '.com', '.org', '.net', '.de', '.us', '.ai', '.io'].map((z) => (
                        <button
                          key={z}
                          type="button"
                          onClick={() => setZoneInput(z)}
                          className="px-2 py-0.5 rounded-md bg-slate-900/90 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-slate-300"
                        >
                          {z}
                        </button>
                      ))}
                    </div>

                    <div className="rounded-xl border border-cyan-500/25 bg-cyan-950/20 px-3 py-2 flex items-center justify-between text-xs">
                      <div>
                        <span className="font-mono font-semibold text-cyan-200">* (все остальные доменные зоны)</span>
                        <span className="text-[11px] text-slate-400 ml-2">базовое правило</span>
                      </div>
                      <span className="px-2 py-0.5 rounded-md font-mono text-[11px] bg-cyan-500/20 text-cyan-200 border border-cyan-400/40">
                        {dr.default_target || 'pool1'} (по умолч.)
                      </span>
                    </div>

                    <div className="divide-y divide-slate-800/80 rounded-xl border border-slate-800/80 overflow-hidden bg-slate-950/40">
                      {(dr.zone_rules || []).map((r) => (
                        <div key={r.pattern} className="px-3 py-2 flex items-center justify-between gap-2 hover:bg-slate-900/40">
                          <div className="min-w-0">
                            <span className="font-mono text-xs font-semibold text-white">{r.display}</span>
                            {r.pattern !== r.display.replace(/^\./, '') && (
                              <span className="ml-2 text-[10px] font-mono text-slate-500">{r.pattern}</span>
                            )}
                          </div>
                          <div className="flex items-center gap-1 shrink-0">
                            <button
                              onClick={() => api.upsertZoneRule(r.pattern, 'direct').then((res) => { notify(res.message); refreshState() }).catch((e) => notify(e.message, 'error'))}
                              className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                                r.target === 'direct' ? 'bg-emerald-500/25 text-emerald-100 border-emerald-400/50' : 'border-slate-800 text-slate-400 hover:text-white'
                              }`}
                            >
                              DIRECT
                            </button>
                            <button
                              onClick={() => api.upsertZoneRule(r.pattern, 'dpi-direct').then((res) => { notify(res.message); refreshState() }).catch((e) => notify(e.message, 'error'))}
                              className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                                r.target === 'dpi-direct' ? 'bg-amber-500/25 text-amber-100 border-amber-400/50' : 'border-slate-800 text-slate-400 hover:text-white'
                              }`}
                            >
                              DPI-Direct
                            </button>
                            {poolList.map((p) => (
                              <button
                                key={p.id}
                                onClick={() => api.upsertZoneRule(r.pattern, p.id).then((res) => { notify(res.message); refreshState() }).catch((e) => notify(e.message, 'error'))}
                                className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                                  r.target === p.id ? 'bg-cyan-500/25 text-cyan-100 border-cyan-400/50' : 'border-slate-800 text-slate-400 hover:text-white'
                                }`}
                              >
                                {p.id}
                              </button>
                            ))}
                            <button
                              onClick={() => runAction('Удаление зоны...', () => api.deleteZoneRule(r.pattern))}
                              title="Удалить переопределение (вернётся в pool1)"
                              className="p-1 rounded text-slate-500 hover:text-rose-300"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                      ))}
                      {(dr.zone_rules || []).length === 0 && (
                        <div className="p-4 text-center text-xs text-slate-500">Переопределений зон нет — всё идёт в {dr.default_target || 'pool1'}</div>
                      )}
                    </div>
                  </div>

                  {/* Card 2: Per-Site Exceptions */}
                  <div className="glass-card rounded-2xl p-4 border border-slate-800 flex flex-col gap-3.5">
                    <div className="flex items-center justify-between">
                      <div>
                        <h3 className="text-sm font-semibold text-white">Исключения для отдельных сайтов</h3>
                        <p className="text-[11px] text-slate-400">Приоритет выше доменных зон и базового пула (включая все поддомены)</p>
                      </div>
                      <span className="text-[11px] font-mono text-slate-400">{(dr.site_rules || []).length} сайтов</span>
                    </div>

                    <form onSubmit={handleSiteSubmit} className="flex gap-2">
                      <input
                        value={siteInput}
                        onChange={(e) => setSiteInput(e.target.value)}
                        placeholder="Домен или URL: youtube.com, special.ru, сайт.рф..."
                        className="flex-1 rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-1.5 text-xs font-mono outline-none focus:border-violet-400"
                      />
                      <select
                        value={siteTarget}
                        onChange={(e) => setSiteTarget(e.target.value)}
                        className="rounded-xl bg-slate-950/80 border border-slate-800 px-2.5 py-1.5 text-xs font-mono outline-none focus:border-violet-400"
                      >
                        <option value="direct">DIRECT</option>
                        <option value="dpi-direct">DPI-Direct</option>
                        {poolList.map((p) => (
                          <option key={p.id} value={p.id}>{p.id}</option>
                        ))}
                      </select>
                      <button
                        type="submit"
                        className="px-3.5 py-1.5 rounded-xl bg-violet-500/20 hover:bg-violet-500/30 border border-violet-400/40 text-violet-100 text-xs font-semibold shrink-0"
                      >
                        Добавить
                      </button>
                    </form>

                    <div className="rounded-xl border border-slate-800 bg-slate-900/50 px-3 py-2 text-[11px] text-slate-400">
                      Пример: <span className="font-mono text-slate-200">special.ru → pool1</span> пропустит этот сайт через VPN при <span className="font-mono text-emerald-300">.ru → DIRECT</span>; а <span className="font-mono text-slate-200">localbank.com → DIRECT</span> пустит в обход при <span className="font-mono text-cyan-300">* → pool1</span>.
                    </div>

                    <div className="divide-y divide-slate-800/80 rounded-xl border border-slate-800/80 overflow-hidden bg-slate-950/40">
                      {(dr.site_rules || []).map((r) => (
                        <div key={r.pattern} className="px-3 py-2 flex items-center justify-between gap-2 hover:bg-slate-900/40">
                          <div className="min-w-0">
                            <span className="font-mono text-xs font-semibold text-white truncate block">{r.display}</span>
                            {r.pattern !== r.display && (
                              <span className="text-[10px] font-mono text-slate-500">{r.pattern}</span>
                            )}
                          </div>
                          <div className="flex items-center gap-1 shrink-0">
                            <button
                              onClick={() => api.upsertSiteRule(r.pattern, 'direct').then((res) => { notify(res.message); refreshState() }).catch((e) => notify(e.message, 'error'))}
                              className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                                r.target === 'direct' ? 'bg-emerald-500/25 text-emerald-100 border-emerald-400/50' : 'border-slate-800 text-slate-400 hover:text-white'
                              }`}
                            >
                              DIRECT
                            </button>
                            <button
                              onClick={() => api.upsertSiteRule(r.pattern, 'dpi-direct').then((res) => { notify(res.message); refreshState() }).catch((e) => notify(e.message, 'error'))}
                              className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                                r.target === 'dpi-direct' ? 'bg-amber-500/25 text-amber-100 border-amber-400/50' : 'border-slate-800 text-slate-400 hover:text-white'
                              }`}
                            >
                              DPI-Direct
                            </button>
                            {poolList.map((p) => (
                              <button
                                key={p.id}
                                onClick={() => api.upsertSiteRule(r.pattern, p.id).then((res) => { notify(res.message); refreshState() }).catch((e) => notify(e.message, 'error'))}
                                className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                                  r.target === p.id ? 'bg-violet-500/25 text-violet-100 border-violet-400/50' : 'border-slate-800 text-slate-400 hover:text-white'
                                }`}
                              >
                                {p.id}
                              </button>
                            ))}
                            <button
                              onClick={() => runAction('Удаление исключения...', () => api.deleteSiteRule(r.pattern))}
                              className="p-1 rounded text-slate-500 hover:text-rose-300"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                      ))}
                      {(dr.site_rules || []).length === 0 && (
                        <div className="p-6 text-center text-xs text-slate-500">
                          Исключений для отдельных сайтов пока нет — маршрутизация следует доменным зонам.
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            )
          })()}

          {tab === 'logs' && (
            <>
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-xl font-semibold text-white">Диагностика WFP и журнал работы</h2>
                  <p className="text-xs text-slate-400">Все секреты, ключи и внешние адреса автоматически скрываются перед отображением</p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => api.getSanitizedLogs().then(setLogs)}
                    className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs flex items-center gap-1.5"
                  >
                    <RefreshCw className="w-3.5 h-3.5" /> Обновить
                  </button>
                  <button
                    onClick={() => api.exportLogsZip().then((p) => p && notify('Отчёт сохранён: ' + p)).catch((e) => notify(e.message, 'error'))}
                    className="px-3.5 py-2 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/40 text-cyan-100 text-xs font-semibold flex items-center gap-1.5"
                  >
                    <Download className="w-3.5 h-3.5" /> Выгрузить ZIP
                  </button>
                  <button
                    onClick={() => runAction('Снятие WFP...', () => api.uninstallAndClearWFP()).then(() => notify('Служба удалена и SNC WFP-барьеры сняты'))}
                    className="px-3.5 py-2 rounded-xl bg-rose-950/60 hover:bg-rose-900/70 border border-rose-500/40 text-rose-200 text-xs font-semibold flex items-center gap-1.5"
                  >
                    <ShieldAlert className="w-3.5 h-3.5" /> Удалить службу и снять WFP (D09)
                  </button>
                </div>
              </div>
              <pre className="glass-card rounded-2xl p-4 font-mono text-xs text-slate-300 h-[56vh] overflow-auto whitespace-pre-wrap select-text">
                {logs || 'Журнал пока пуст.'}
              </pre>
            </>
          )}

          {tab === 'settings' && (() => {
            const isCleanStandard = !state?.service_exists && !state?.service_running && (wfp.total_snc_filters || 0) === 0
            return (
              <div className="space-y-5 max-w-4xl">
                <div>
                  <h2 className="text-xl font-semibold text-white">Настройки системы и режим работы Windows</h2>
                  <p className="text-xs text-slate-400">
                    Полная деактивация службы, WFP-барьеров и Wintun-туннелей для штатной работы и обычной перезагрузки ОС
                  </p>
                </div>

                {isCleanStandard ? (
                  <div className="rounded-2xl border border-emerald-400/40 bg-emerald-950/35 p-4 flex flex-wrap items-center justify-between gap-4">
                    <div className="flex items-start gap-3">
                      <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
                      <div>
                        <div className="font-semibold text-sm text-emerald-200">
                          Клиент полностью деактивирован — перезапуск Windows пройдёт в штатном режиме
                        </div>
                        <div className="text-xs text-emerald-300/80 mt-0.5">
                          Служба SNCNetworkController не установлена, фильтры WFP равны 0, штатные сетевые драйверы и маршруты активны. Настройки пулов и ключи в vault.json сохранены.
                        </div>
                      </div>
                    </div>
                    <button
                      disabled={!!busyAction}
                      onClick={() => runAction('Запуск щита...', () => api.applyAndStart()).then(() => notify('Щит и пулы снова активированы'))}
                      className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs flex items-center gap-1.5 disabled:opacity-50"
                    >
                      <Zap className="w-4 h-4" /> Снова активировать щит и пулы
                    </button>
                  </div>
                ) : null}

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div className="glass-card rounded-2xl p-4 border border-slate-800">
                    <div className="text-[11px] font-mono text-slate-400">РЕЖИМ СИСТЕМЫ</div>
                    <div className={`text-sm font-semibold mt-1 ${isCleanStandard ? 'text-emerald-300' : 'text-cyan-300'}`}>
                      {isCleanStandard ? 'Штатный режим Windows' : 'Активна изоляция SNC'}
                    </div>
                  </div>
                  <div className="glass-card rounded-2xl p-4 border border-slate-800">
                    <div className="text-[11px] font-mono text-slate-400">СЛУЖБА SNCNetworkController</div>
                    <div className="text-sm font-mono font-semibold mt-1 text-white">
                      {state?.service_running ? 'RUNNING (Авто)' : state?.service_exists ? 'STOPPED (Установлена)' : 'НЕ УСТАНОВЛЕНА'}
                    </div>
                  </div>
                  <div className="glass-card rounded-2xl p-4 border border-slate-800">
                    <div className="text-[11px] font-mono text-slate-400">ФИЛЬТРЫ ЯДРА WFP</div>
                    <div className="text-sm font-mono font-semibold mt-1 text-white">
                      Всего={wfp.total_snc_filters || 0} (BOOT={wfp.boottime_filters || 0}, PERS={wfp.persistent_filters || 0}, TUN={wfp.tunnel_filters || 0})
                    </div>
                  </div>
                </div>

                <div className="glass-card rounded-2xl p-5 border border-cyan-500/35 space-y-3.5">
                  <div>
                    <h3 className="text-base font-semibold text-white flex items-center gap-2">
                      <Globe className="w-4 h-4 text-cyan-400" />
                      Режим перехвата трафика при загрузке Windows
                    </h3>
                    <p className="text-xs text-slate-400 mt-1">
                      Определяет, работает ли VPN сразу на всю систему при старте ОС или только на явно добавленные приложения.
                    </p>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <button
                      type="button"
                      disabled={!!busyAction}
                      onClick={() => !sysWide && runAction('Переключение режима...', () => api.setSystemWideDefault(true)).then(() => notify('Включён глобальный режим: весь ПК → pool1 (примените политику)'))}
                      className={`text-left rounded-xl p-4 border transition ${
                        sysWide
                          ? 'bg-cyan-500/15 border-cyan-400/55 text-white'
                          : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700'
                      }`}
                    >
                      <div className="font-semibold text-sm flex items-center justify-between">
                        <span>Глобальный режим (по умолчанию)</span>
                        {sysWide && <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-400/20 text-cyan-200">АКТИВЕН</span>}
                      </div>
                      <p className="text-xs text-slate-300 mt-1.5 leading-relaxed">
                        При загрузке Windows весь трафик системы сразу идёт через <span className="font-mono text-cyan-300">pool1</span>. Белый список РФ и приложения <span className="font-mono text-emerald-300">DIRECT</span> идут напрямую, если в настройках пула не включён перенос Белого списка в VPN.
                      </p>
                    </button>
                    <button
                      type="button"
                      disabled={!!busyAction}
                      onClick={() => sysWide && runAction('Переключение режима...', () => api.setSystemWideDefault(false)).then(() => notify('Включён точечный режим по приложениям (примените политику)'))}
                      className={`text-left rounded-xl p-4 border transition ${
                        !sysWide
                          ? 'bg-violet-500/15 border-violet-400/55 text-white'
                          : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700'
                      }`}
                    >
                      <div className="font-semibold text-sm flex items-center justify-between">
                        <span>Точечный режим (только приложения)</span>
                        {!sysWide && <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-violet-400/20 text-violet-200">АКТИВЕН</span>}
                      </div>
                      <p className="text-xs text-slate-300 mt-1.5 leading-relaxed">
                        Система работает напрямую, а через VPN-туннель проходят исключительно приложения, явно добавленные в <span className="font-mono text-violet-300">pool1..pool4</span>.
                      </p>
                    </button>
                  </div>

                  {/* Global IPv6 Protection + Strict Kill-Switch */}
                  <div className="pt-3 border-t border-slate-800/80 grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="rounded-xl p-3.5 bg-slate-950/60 border border-emerald-500/30 flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-emerald-200 flex items-center gap-1.5">
                          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                          Защита от утечек IPv6 (WFP)
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          {sysWide
                            ? 'В глобальном режиме весь внешний IPv6 заблокирован на уровне ядра Windows (BOOTTIME+PERSISTENT).'
                            : 'В точечном режиме IPv6 блокируется для всех приложений внутри VPN-пулов.'}
                        </div>
                      </div>
                      <span className="px-2.5 py-1 rounded-lg bg-emerald-500/20 border border-emerald-400/40 text-[10px] font-mono text-emerald-200 shrink-0">
                        АКТИВНА
                      </span>
                    </div>

                    <div className={`rounded-xl p-3.5 border flex items-center justify-between gap-3 transition ${
                      state?.system_wide_strict_kill_switch
                        ? 'bg-emerald-950/25 border-emerald-400/45'
                        : 'bg-slate-950/60 border-slate-800'
                    }`}>
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-white flex items-center gap-1.5">
                          <Lock className={`w-4 h-4 shrink-0 ${state?.system_wide_strict_kill_switch ? 'text-emerald-300' : 'text-slate-400'}`} />
                          Строгий глобальный Kill-Switch (WFP)
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          {sysWide
                            ? 'Блокирует любой не-LAN IPv4 мимо туннеля при старте ОС и падении VPN (Белый список РФ и DIRECT работают напрямую).'
                            : 'Действует только в Глобальном режиме (в точечном у каждого пула уже есть встроенный fail-closed).'}
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={!!busyAction || !sysWide}
                        onClick={() => runAction('Настройка Kill-Switch...', () => api.setSystemWideStrictKillSwitch(!state?.system_wide_strict_kill_switch)).then(() => {
                          notify(!state?.system_wide_strict_kill_switch
                            ? 'Строгий глобальный Kill-Switch включён (примените изменения)'
                            : 'Строгий глобальный Kill-Switch выключен (примените изменения)')
                        })}
                        className={`px-3 py-1.5 rounded-lg border text-[11px] font-mono font-semibold shrink-0 transition disabled:opacity-45 ${
                          state?.system_wide_strict_kill_switch
                            ? 'bg-emerald-500/20 border-emerald-400/50 text-emerald-100 hover:bg-emerald-500/30'
                            : 'bg-slate-800 border-slate-700 text-slate-300 hover:text-white'
                        }`}
                      >
                        {state?.system_wide_strict_kill_switch ? 'ВКЛ' : 'ВЫКЛ'}
                      </button>
                    </div>
                  </div>
                </div>

                <div className="glass-card rounded-2xl p-5 border border-rose-500/35 space-y-4">
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <h3 className="text-base font-semibold text-white flex items-center gap-2">
                        <PowerOff className="w-4 h-4 text-rose-400" />
                        Деактивация клиента и возврат в штатный режим Windows
                      </h3>
                      <p className="text-xs text-slate-300 mt-1.5 leading-relaxed">
                        В отличие от кнопки «Стоп» (которая оставляет барьеры <span className="font-mono text-amber-300">BOOTTIME/PERSISTENT WFP</span> и автозапуск службы при перезагрузке), полная деактивация:
                      </p>
                      <ul className="text-xs text-slate-400 mt-2 space-y-1 list-disc list-inside">
                        <li>останавливает и удаляет службу <span className="font-mono text-slate-200">SNCNetworkController</span> (после перезагрузки служба не стартует);</li>
                        <li>закрывает процессы <span className="font-mono text-slate-200">xray.exe</span> / <span className="font-mono text-slate-200">snc-singbox.exe</span> клиента и адаптеры <span className="font-mono text-slate-200">SNC-Pool*-TUN</span> с активными маршрутами;</li>
                        <li>полностью удаляет только WFP-фильтры, провайдер и подслой SNC (<span className="font-mono text-slate-200">0</span> фильтров);</li>
                        <li>не затрагивает родные сетевые драйверы, маршруты шлюза, Брандмауэр Windows и ваши сохранённые профили в <span className="font-mono text-slate-200">vault.json</span>.</li>
                      </ul>
                    </div>
                  </div>

                  <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
                    <div className="text-xs text-slate-400 font-mono">
                      Профиль: серверов={state?.servers?.length || 0}, пулов={state?.pools?.length || 0} (сохранятся)
                    </div>
                    {!confirmDeactivate ? (
                      <button
                        disabled={!!busyAction || !state?.elevated}
                        onClick={() => setConfirmDeactivate(true)}
                        className="px-4 py-2.5 rounded-xl bg-rose-600/85 hover:bg-rose-500 text-white font-semibold text-xs flex items-center gap-2 shadow-lg shadow-rose-900/30 disabled:opacity-45"
                      >
                        <PowerOff className="w-4 h-4" /> Деактивировать клиент (штатный режим)
                      </button>
                    ) : (
                      <div className="flex items-center gap-2">
                        <button
                          disabled={!!busyAction}
                          onClick={() => {
                            setConfirmDeactivate(false)
                            runAction('Полная деактивация...', () => api.deactivateClient())
                              .then(() => notify('Клиент деактивирован: служба удалена, WFP=0, штатная сеть восстановлена'))
                          }}
                          className="px-4 py-2 rounded-xl bg-rose-500 hover:bg-rose-400 text-slate-950 font-bold text-xs flex items-center gap-1.5"
                        >
                          <ShieldAlert className="w-4 h-4" /> Подтвердить деактивацию
                        </button>
                        <button
                          onClick={() => setConfirmDeactivate(false)}
                          className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs"
                        >
                          Отмена
                        </button>
                      </div>
                    )}
                  </div>
                </div>

                <div className="glass-card rounded-2xl p-5 border border-slate-800 space-y-3">
                  <h3 className="text-sm font-semibold text-white">Состояние модулей и хранилища</h3>
                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs font-mono">
                    {[
                      { label: 'xray.exe', ok: state?.engines?.xray_present },
                      { label: 'snc-singbox.exe', ok: state?.engines?.singbox_present },
                      { label: 'snc-service.exe', ok: state?.engines?.service_present },
                      { label: 'wintun.dll', ok: state?.engines?.wintun_present },
                      { label: 'snc-env-guard', ok: state?.engines?.env_guard_present },
                    ].map((eng) => (
                      <div key={eng.label} className={`px-3 py-2 rounded-xl border ${eng.ok ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-300' : 'border-rose-500/30 bg-rose-950/20 text-rose-300'}`}>
                        {eng.label}: {eng.ok ? 'OK' : 'НЕТ'}
                      </div>
                    ))}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400">
                    Хранилище DPAPI: C:\ProgramData\SNC-Client\vault.json
                  </div>
                </div>
              </div>
            )
          })()}
        </main>
      </div>

      {showManual && (
        <ManualServerModal
          onClose={() => setShowManual(false)}
          onSave={(input) => runAction('Сохранение ключа...', () => api.addManualServer(input)).then((r) => r && notify(r.message))}
        />
      )}

      {showCreatePool && (
        <CreatePoolModal
          isFirstPool={!hasPools}
          existingPoolCount={(state?.pools || []).length}
          systemWideDefault={sysWide}
          elevated={!!state?.elevated}
          servers={state?.servers || []}
          runningApps={apps.running}
          installedApps={apps.installed}
          onClose={() => setShowCreatePool(false)}
          onStateUpdated={(nextState) => { if (nextState) setState(nextState) }}
          onToast={(msg, kind) => notify(msg, kind)}
        />
      )}

      {toast && (
        <div className={`fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-xl border text-xs font-medium shadow-2xl backdrop-blur-md ${
          toast.kind === 'error'
            ? 'bg-rose-950/90 border-rose-500/50 text-rose-100'
            : 'bg-slate-900/95 border-cyan-400/40 text-cyan-100'
        }`}>
          {toast.msg}
        </div>
      )}
    </div>
  )
}
