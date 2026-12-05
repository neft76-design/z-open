import React from 'react'
import { Shield, ShieldCheck, Power, RefreshCw, Zap, Lock } from 'lucide-react'

export default function SidebarShieldControl({
  state,
  busyAction,
  onActivate,
  onDeactivate,
  onReapply,
}) {
  const isRunning = !!state?.service_running
  const isDPIOnly = !!state?.dpi_direct_only_active
  const vpnEnabled = state?.vpn_enabled ?? true
  const hasBoundPool = (state?.pools || []).some((p) => !!p.server_id)
  const dpiReadyAndOn = !!state?.zapret?.installed && !!state?.zapret?.enabled
  const pendingApply = !!state?.pending_apply && isRunning

  const willRunVPN = vpnEnabled && hasBoundPool
  const canActivate = willRunVPN || dpiReadyAndOn
  const isBusy = !!busyAction

  const modeBadge = isRunning
    ? isDPIOnly
      ? 'Только DPI-Direct'
      : state?.zapret?.enabled && state?.zapret?.running
        ? 'VPN + DPI-Direct'
        : 'VPN-щит'
    : willRunVPN && dpiReadyAndOn
      ? 'Режим: VPN + DPI-Direct'
      : willRunVPN
        ? 'Режим: VPN-щит'
        : dpiReadyAndOn
          ? 'Режим: Только DPI-Direct'
          : 'Нужен ключ или DPI-Direct'

  const handleClick = () => {
    if (isBusy) return
    if (isRunning) {
      onDeactivate?.()
    } else if (canActivate) {
      onActivate?.()
    }
  }

  return (
    <div className="mb-3">
      <button
        type="button"
        disabled={isBusy || (!isRunning && !canActivate)}
        onClick={handleClick}
        title={
          isRunning
            ? 'Нажмите, чтобы отключить защиту и вернуть штатную сеть Windows'
            : canActivate
              ? 'Нажмите, чтобы активировать защиту'
              : 'Сначала добавьте VPN-ключ или включите DPI-Direct'
        }
        className={`group relative w-full rounded-2xl p-3.5 border text-left overflow-hidden transition-all duration-300 active:scale-[0.985] ${
          isBusy
            ? 'bg-slate-900/90 border-cyan-400/50 shadow-lg shadow-cyan-500/15 cursor-wait'
            : isRunning
              ? 'bg-gradient-to-br from-emerald-950/75 via-slate-900/90 to-cyan-950/65 border-emerald-400/55 hover:border-rose-400/60 shadow-xl shadow-emerald-500/15'
              : canActivate
                ? 'bg-gradient-to-br from-slate-900/90 via-slate-900/80 to-cyan-950/40 border-slate-700/85 hover:border-cyan-400/65 hover:shadow-lg hover:shadow-cyan-500/15'
                : 'bg-slate-950/70 border-slate-800/80 opacity-65 cursor-not-allowed'
        }`}
      >
        {/* Subtle animated cyber sheen */}
        <div
          className={`pointer-events-none absolute inset-0 transition-opacity duration-500 ${
            isRunning
              ? 'bg-[radial-gradient(circle_at_24%_36%,rgba(16,185,129,0.20),transparent_65%)] opacity-100 group-hover:opacity-75'
              : 'bg-[radial-gradient(circle_at_24%_36%,rgba(34,211,238,0.16),transparent_65%)] opacity-0 group-hover:opacity-100'
          }`}
        />

        <div className="relative flex items-center gap-3">
          {/* Interactive animated shield orb */}
          <div className="relative w-12 h-12 shrink-0 flex items-center justify-center">
            {isRunning && !isBusy && (
              <>
                <span className="shield-radar-ring pointer-events-none absolute inset-0 rounded-full border border-emerald-400/55 group-hover:border-rose-400/60" />
                <span className="shield-radar-ring-delay pointer-events-none absolute inset-0 rounded-full border border-cyan-400/45 group-hover:border-rose-400/45" />
              </>
            )}

            {isBusy && (
              <span
                className="shield-spin-ring pointer-events-none absolute inset-[-2px] rounded-full"
                style={{
                  background: 'conic-gradient(from 0deg, rgba(34,211,238,0.95), rgba(16,185,129,0.15), rgba(139,92,246,0.9), rgba(34,211,238,0.95))',
                  WebkitMask: 'radial-gradient(farthest-side, transparent calc(100% - 3px), #000 calc(100% - 2px))',
                  mask: 'radial-gradient(farthest-side, transparent calc(100% - 3px), #000 calc(100% - 2px))',
                }}
              />
            )}

            <div
              className={`relative w-11 h-11 rounded-full flex items-center justify-center border transition-all duration-300 ${
                isBusy
                  ? 'bg-slate-900 border-cyan-400/60 text-cyan-300'
                  : isRunning
                    ? 'shield-active-orb bg-gradient-to-br from-emerald-500/25 to-cyan-500/25 border-emerald-300/70 text-emerald-200 group-hover:from-rose-500/25 group-hover:to-amber-500/20 group-hover:border-rose-400/70 group-hover:text-rose-200'
                    : canActivate
                      ? 'bg-slate-900/95 border-slate-600/80 text-slate-300 group-hover:border-cyan-400/80 group-hover:text-cyan-200 group-hover:shadow-[0_0_20px_rgba(34,211,238,0.3)]'
                      : 'bg-slate-950 border-slate-800 text-slate-500'
              }`}
            >
              {isBusy ? (
                <RefreshCw className="w-5 h-5 animate-spin" />
              ) : isRunning ? (
                <>
                  <ShieldCheck className="w-5 h-5 transition-transform duration-300 group-hover:scale-0 group-hover:opacity-0" />
                  <Power className="w-5 h-5 absolute transition-all duration-300 scale-0 opacity-0 group-hover:scale-100 group-hover:opacity-100" />
                </>
              ) : canActivate ? (
                <>
                  <Shield className="w-5 h-5 transition-transform duration-300 group-hover:scale-0 group-hover:opacity-0" />
                  <Power className="w-5 h-5 absolute transition-all duration-300 scale-0 opacity-0 group-hover:scale-105 group-hover:opacity-100" />
                </>
              ) : (
                <Lock className="w-4 h-4" />
              )}
            </div>
          </div>

          {/* Status text + action hint */}
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${
                  isBusy
                    ? 'bg-cyan-400 animate-pulse'
                    : isRunning
                      ? 'bg-emerald-400 animate-pulse group-hover:bg-rose-400'
                      : canActivate
                        ? 'bg-slate-500 group-hover:bg-cyan-400'
                        : 'bg-slate-600'
                }`}
              />
              <span className="text-xs font-bold tracking-wide text-white truncate">
                {isBusy
                  ? 'Выполнение...'
                  : isRunning
                    ? 'Защита активна'
                    : 'Защита выключена'}
              </span>
            </div>

            <div className="text-[11px] mt-0.5 truncate">
              {isBusy ? (
                <span className="text-cyan-300 font-mono">{busyAction}</span>
              ) : isRunning ? (
                <>
                  <span className="text-emerald-300/90 group-hover:hidden">Нажмите для отключения</span>
                  <span className="hidden group-hover:inline text-rose-200 font-medium">Отключить защиту</span>
                </>
              ) : canActivate ? (
                <span className="text-cyan-300/85 group-hover:text-cyan-200">Нажмите для активации</span>
              ) : (
                <span className="text-slate-500">Добавьте ключ или DPI-Direct</span>
              )}
            </div>

            <div className="mt-1.5 inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono bg-slate-950/75 border border-slate-800/90 text-slate-300 max-w-full truncate">
              <Zap className={`w-2.5 h-2.5 shrink-0 ${isRunning ? 'text-emerald-400' : dpiReadyAndOn ? 'text-amber-300' : 'text-cyan-300'}`} />
              <span className="truncate">{modeBadge}</span>
            </div>
          </div>
        </div>
      </button>

      {pendingApply && (
        <button
          type="button"
          disabled={isBusy}
          onClick={() => onReapply?.()}
          className="mt-2 w-full px-3 py-1.5 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/45 text-cyan-100 text-[11px] font-semibold flex items-center justify-center gap-1.5 transition disabled:opacity-50"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Применить изменения
        </button>
      )}
    </div>
  )
}
