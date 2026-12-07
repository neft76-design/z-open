import React, { useEffect, useState } from 'react'
import { Shield, ShieldAlert, Lock, RefreshCw, PowerOff, Activity, X } from 'lucide-react'

function formatDurationMMSS(totalSec) {
  const s = Math.max(0, Math.floor(totalSec || 0))
  const m = Math.floor(s / 60)
  const r = s % 60
  return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`
}

function useElapsedSeconds(active) {
  const [startedAt, setStartedAt] = useState(null)
  const [elapsed, setElapsed] = useState(0)

  useEffect(() => {
    if (!active) {
      setStartedAt(null)
      setElapsed(0)
      return
    }
    const base = Date.now()
    setStartedAt(base)
    setElapsed(0)
    const id = setInterval(() => {
      setElapsed(Math.floor((Date.now() - base) / 1000))
    }, 1000)
    return () => clearInterval(id)
  }, [active])

  return startedAt ? elapsed : 0
}

export function KillSwitchHeaderPill({ killSwitch, demoTriggered, onClick }) {
  const realTriggered = Boolean(killSwitch?.triggered)
  const isDegraded = !demoTriggered && killSwitch?.mode === 'degraded'
  const isTriggered = realTriggered || Boolean(demoTriggered)
  const isDemoOnly = Boolean(demoTriggered) && !realTriggered
  const elapsed = useElapsedSeconds(isTriggered)
  const isArmed = !isTriggered && Boolean(killSwitch?.active)
  const scope = killSwitch?.scope || 'none'

  if (isTriggered) {
    return (
      <button
        type="button"
        onClick={onClick}
        title={killSwitch?.reason || 'Сработал WFP Kill-Switch — утечка трафика заблокирована'}
        className={`relative px-3 py-1.5 rounded-xl border text-[11px] font-mono font-bold flex items-center gap-2 transition overflow-visible shrink-0 ${
          isDegraded
            ? 'bg-amber-500/20 border-amber-400/70 text-amber-100 shadow-[0_0_20px_rgba(245,158,11,0.35)] hover:bg-amber-500/30'
            : 'bg-rose-500/20 border-rose-400/70 text-rose-100 shadow-[0_0_20px_rgba(244,63,94,0.38)] hover:bg-rose-500/30'
        }`}
      >
        <span className="relative flex items-center justify-center w-4 h-4">
          <span className={`absolute inset-0 rounded-full ks-pulse-wave ${isDegraded ? 'bg-amber-500/50' : 'bg-rose-500/50'}`} />
          <ShieldAlert className={`w-4 h-4 relative z-10 animate-pulse ${isDegraded ? 'text-amber-300' : 'text-rose-300'}`} />
        </span>
        <span>{isDegraded ? 'СБОЙ ТУННЕЛЯ' : 'KILL-SWITCH СРАБОТАЛ'}</span>
        <span className={`px-1.5 py-0.5 rounded border text-[10px] ${
          isDegraded
            ? 'bg-amber-950/80 border-amber-400/40 text-amber-200'
            : 'bg-rose-950/80 border-rose-400/40 text-rose-200'
        }`}>
          {formatDurationMMSS(elapsed)}
        </span>
        {isDemoOnly && (
          <span className="px-1.5 py-0.5 rounded bg-amber-400/20 border border-amber-300/50 text-[9px] text-amber-200">
            ДЕМО
          </span>
        )}
      </button>
    )
  }

  if (isArmed) {
    const label = scope === 'strict_global' ? 'KILL-SWITCH: ГОТОВ' : 'WFP-ЩИТ: ГОТОВ'
    return (
      <button
        type="button"
        onClick={onClick}
        title={killSwitch?.reason || 'WFP Kill-Switch активен и защищает соединения'}
        className="px-2.5 py-1.5 rounded-xl bg-emerald-500/12 border border-emerald-400/40 text-emerald-200 text-[11px] font-mono font-semibold flex items-center gap-1.5 hover:bg-emerald-500/20 transition shrink-0"
      >
        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
        <Lock className="w-3.5 h-3.5 text-emerald-300" />
        <span>{label}</span>
      </button>
    )
  }

  return (
    <button
      type="button"
      onClick={onClick}
      title="WFP Kill-Switch отключён (нет статических фильтров блокировки)"
      className="px-2.5 py-1.5 rounded-xl bg-slate-900/90 border border-slate-700/90 text-slate-400 text-[11px] font-mono flex items-center gap-1.5 hover:text-slate-200 hover:border-slate-600 transition shrink-0"
    >
      <Shield className="w-3.5 h-3.5 text-slate-500" />
      <span>KILL-SWITCH: ВЫКЛ</span>
    </button>
  )
}

export function KillSwitchAlertBanner({
  state,
  demoTriggered,
  onDismissDemo,
  onRecover,
  onDeactivate,
  busyAction,
  onOpenMonitor,
}) {
  const ks = state?.kill_switch || {}
  const realTriggered = Boolean(ks.triggered)
  const isDegraded = !demoTriggered && ks.mode === 'degraded'
  const visible = realTriggered || Boolean(demoTriggered)
  const isDemoOnly = Boolean(demoTriggered) && !realTriggered
  const elapsed = useElapsedSeconds(visible)

  if (!visible) return null

  const blockedList =
    (ks.blocked_pools && ks.blocked_pools.length > 0 && ks.blocked_pools) ||
    (isDemoOnly ? ['pool1'] : [])

  const headline = isDemoOnly
    ? 'ДЕМО-СРАБАТЫВАНИЕ WFP KILL-SWITCH — УТЕЧКА ТРАФИКА ЗАБЛОКИРОВАНА'
    : isDegraded
      ? 'СБОЙ ТУННЕЛЯ — АКТИВИРОВАНА БЛОКИРОВКА УТЕЧКИ WFP'
      : 'СРАБОТАЛ WFP KILL-SWITCH — УТЕЧКА ТРАФИКА ЗАБЛОКИРОВАНА'

  const reason = realTriggered
    ? ks.reason
    : 'Демонстрация защиты: при обрыве туннеля или остановке службы ядро Windows (WFP) мгновенно блокирует исходящий не-LAN трафик мимо VPN'

  const bootCount = ks.boot_filters ?? state?.wfp?.boottime_filters ?? 0
  const persistCount = ks.persist_filters ?? state?.wfp?.persistent_filters ?? 0

  return (
    <div className={`relative overflow-hidden border-b px-5 py-2.5 ks-banner-glow shrink-0 ${
      isDegraded
        ? 'border-amber-500/60 bg-gradient-to-r from-amber-950/85 via-[#26140a]/95 to-rose-950/90'
        : 'border-rose-500/60 bg-gradient-to-r from-rose-950/90 via-[#1f0a17]/95 to-rose-950/90'
    }`}>
      {/* Animated top laser scanline */}
      <div className={`pointer-events-none absolute top-0 left-0 right-0 h-[2px] overflow-hidden ${isDegraded ? 'bg-amber-500/20' : 'bg-rose-500/20'}`}>
        <div className={`w-1/3 h-full bg-gradient-to-r from-transparent ${isDegraded ? 'via-amber-300' : 'via-rose-300'} to-transparent ks-scanline`} />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3.5 min-w-0">
          {/* Pulsing Radar Shield-Lock Orb */}
          <div className="relative w-10 h-10 shrink-0 flex items-center justify-center">
            <span className={`absolute inset-0 rounded-full border ks-pulse-wave ${
              isDegraded ? 'border-amber-400/70 bg-amber-500/20' : 'border-rose-400/70 bg-rose-500/20'
            }`} />
            <span className={`relative z-10 w-9 h-9 rounded-xl border flex items-center justify-center shadow-lg ${
              isDegraded ? 'bg-amber-500/25 border-amber-400/65 shadow-amber-500/25' : 'bg-rose-500/25 border-rose-400/65 shadow-rose-500/25'
            }`}>
              <ShieldAlert className={`w-5 h-5 animate-pulse ${isDegraded ? 'text-amber-200' : 'text-rose-200'}`} />
            </span>
          </div>

          <div className="min-w-0 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`text-xs sm:text-sm font-bold tracking-wide ${isDegraded ? 'text-amber-100' : 'text-rose-100'}`}>
                {headline}
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-rose-900/80 border border-rose-400/50 text-rose-200">
                {formatDurationMMSS(elapsed)}
              </span>
              {isDemoOnly && (
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-amber-500/20 border border-amber-400/50 text-amber-200">
                  ПРЕДПРОСМОТР АНИМАЦИИ
                </span>
              )}
              {blockedList.map((pid) => (
                <span
                  key={pid}
                  className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-rose-500/25 border border-rose-400/55 text-rose-100"
                >
                  БЛОК: {pid.toUpperCase()}
                </span>
              ))}
              <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-950/75 border border-rose-400/30 text-rose-200/90">
                WFP BOOT={bootCount} · PERSIST={persistCount}
              </span>
            </div>
            <div className="text-xs text-rose-200/90 truncate">
              {reason}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {realTriggered ? (
            <>
              <button
                type="button"
                disabled={!!busyAction}
                onClick={onRecover}
                className="px-3 py-1.5 rounded-xl bg-gradient-to-r from-emerald-400 to-cyan-400 hover:from-emerald-300 hover:to-cyan-300 text-slate-950 text-xs font-bold flex items-center gap-1.5 shadow-md shadow-emerald-500/20 disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${busyAction ? 'animate-spin' : ''}`} />
                Восстановить туннель
              </button>
              <button
                type="button"
                disabled={!!busyAction}
                onClick={onDeactivate}
                className="px-3 py-1.5 rounded-xl bg-rose-950/90 hover:bg-rose-900/90 border border-rose-400/45 text-rose-100 text-xs font-medium flex items-center gap-1.5 disabled:opacity-50"
              >
                <PowerOff className="w-3.5 h-3.5" />
                Снять барьер
              </button>
              <button
                type="button"
                onClick={onOpenMonitor}
                className="px-3 py-1.5 rounded-xl bg-slate-900/85 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium flex items-center gap-1.5"
              >
                <Activity className="w-3.5 h-3.5 text-cyan-300" />
                Сетевой монитор
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={onDismissDemo}
              className="px-3 py-1.5 rounded-xl bg-slate-900/90 hover:bg-slate-800 border border-rose-400/40 text-rose-100 text-xs font-medium flex items-center gap-1.5"
            >
              <X className="w-3.5 h-3.5" />
              Закрыть предпросмотр
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
