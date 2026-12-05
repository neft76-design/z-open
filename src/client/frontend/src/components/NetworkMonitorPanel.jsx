import React, { useMemo } from 'react'
import {
  Activity,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Lock,
  Globe,
  Server,
  Zap,
  Play,
  Pause,
  Wifi,
  WifiOff,
  Monitor,
  Layers,
  Settings,
  Sparkles,
} from 'lucide-react'
import Sparkline from './Sparkline'

const ROW_H = 104
const ROW_GAP = 14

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

function formatRate(kbps) {
  const v = Number(kbps || 0)
  if (v <= 0) return '0 KB/s'
  if (v >= 1024) return `${(v / 1024).toFixed(1)} MB/s`
  return `${Math.round(v)} KB/s`
}

const POOL_COLOR_HEX = {
  cyan: '#22d3ee',
  violet: '#a78bfa',
  emerald: '#34d399',
  amber: '#fbbf24',
}

function getStatusMeta(status) {
  switch (status) {
    case 'active':
      return {
        label: 'АКТИВЕН',
        pill: 'bg-emerald-500/15 text-emerald-200 border-emerald-400/45',
        dot: 'bg-emerald-400 animate-pulse',
        cardBorder: 'border-cyan-400/40 shadow-[0_0_24px_rgba(34,211,238,0.08)]',
      }
    case 'blocked':
      return {
        label: 'WFP БЛОК',
        pill: 'bg-rose-500/20 text-rose-200 border-rose-400/60',
        dot: 'bg-rose-400 animate-ping',
        cardBorder: 'border-rose-500/60 shadow-[0_0_24px_rgba(244,63,94,0.16)]',
      }
    case 'unavailable':
      return {
        label: 'НЕДОСТУПЕН',
        pill: 'bg-rose-500/15 text-rose-300 border-rose-400/40',
        dot: 'bg-rose-400',
        cardBorder: 'border-rose-500/40',
      }
    default:
      return {
        label: 'ОЖИДАНИЕ',
        pill: 'bg-slate-800/90 text-slate-400 border-slate-700',
        dot: 'bg-slate-500',
        cardBorder: 'border-slate-800/90 opacity-85',
      }
  }
}

export default function NetworkMonitorPanel({
  state,
  historyMap = {},
  rateMap = {},
  busyAction = '',
  onTogglePool,
  onNavigate,
  onTriggerDemoKS,
  demoTriggered = false,
}) {
  const sysWide = state?.system_wide_default ?? true
  const vpnEnabled = state?.vpn_enabled ?? true
  const svcRunning = Boolean(state?.service_running)
  const dpiOnly = Boolean(state?.dpi_direct_only_active)
  const uplink = state?.network_uplink || { online: false }
  const ks = state?.kill_switch || { mode: 'off', scope: 'none' }
  const wlTarget = (state?.whitelist_target || 'direct').toLowerCase()
  const z = state?.zapret || {}
  const wfp = state?.wfp || {}

  const realTriggered = Boolean(ks.triggered)
  const effectiveKSTriggered = realTriggered || Boolean(demoTriggered)
  const blockedPoolSet = new Set(
    (ks.blocked_pools || []).map((x) => String(x).toLowerCase()),
  )
  if (demoTriggered && !realTriggered) {
    blockedPoolSet.add('pool1')
  }

  const routes = useMemo(() => {
    const list = []
    const pools = state?.pools || []

    if (pools.length > 0) {
      for (const p of pools) {
        const pid = (p.id || 'pool1').toLowerCase()
        const isFirst = pid === 'pool1'
        const isKSHit =
          effectiveKSTriggered &&
          (blockedPoolSet.has(pid) || blockedPoolSet.has('system') || (ks.scope === 'strict_global' && isFirst))

        let status = 'standby'
        let subStatus = 'Отключён'

        if (!uplink.online) {
          status = isKSHit ? 'blocked' : 'unavailable'
          subStatus = isKSHit ? 'Kill-Switch заблокировал утечку' : 'Нет физического канала'
        } else if (isKSHit) {
          status = 'blocked'
          subStatus = demoTriggered && !realTriggered
            ? 'Демо: утечка мимо туннеля заблокирована WFP'
            : p.paused
              ? 'Пауза пула · WFP fail-closed активен'
              : 'Туннель недоступен · трафик заблокирован WFP'
        } else if (dpiOnly || !vpnEnabled) {
          status = 'standby'
          subStatus = dpiOnly ? 'Режим «Только DPI-Direct»' : 'VPN-пулы отключены'
        } else if (svcRunning && p.up && !p.paused) {
          status = 'active'
          subStatus = sysWide && isFirst ? 'Вся система → TUN' : `${(p.apps || []).length} прил. → TUN`
        } else if (svcRunning && (!p.up || p.paused)) {
          status = ks.active ? 'blocked' : 'unavailable'
          subStatus = p.paused ? 'На паузе (fail-closed)' : 'Туннель не поднялся'
        } else if ((wfp.boottime_filters || 0) > 0 || (wfp.persistent_filters || 0) > 0) {
          status = 'blocked'
          subStatus = 'Служба остановлена · WFP держит барьер'
        } else {
          status = p.server_id ? 'standby' : 'unavailable'
          subStatus = p.server_id ? 'Готов к запуску' : 'Сервер не выбран'
        }

        const rateKBps = status === 'active' ? Number(rateMap[p.id] || 0) : 0
        const accent = POOL_COLOR_HEX[p.color] || '#22d3ee'
        const scopeLabel =
          sysWide && isFirst
            ? 'Вся система + зарубежные узлы'
            : `Точечно: ${(p.apps || []).length} прил.`

        list.push({
          id: p.id,
          kind: 'vpn',
          pool: p,
          title: p.display_name || p.id.toUpperCase(),
          badge: `${(p.id || '').toUpperCase()} · ${p.tun_name || 'Wintun'}`,
          meta: `${(p.server_protocol || 'vpn').toUpperCase()} · ${p.server_engine || 'xray'} · ${scopeLabel}`,
          subStatus,
          status,
          rateKBps,
          totalBytes: (p.tx_bytes || 0) + (p.rx_bytes || 0),
          txBytes: p.tx_bytes || 0,
          rxBytes: p.rx_bytes || 0,
          history: historyMap[p.id] || [0, 0, 0, 0],
          endpointTitle: `VPN-сервер · ${p.server_name || 'Зарубежный узел'}`,
          endpointSub: status === 'active'
            ? (p.strict_vpn ? 'Зарубежный IP · 100% VPN' : 'Зарубежный IP · туннель')
            : status === 'blocked'
              ? 'Доступ заблокирован WFP'
              : status === 'unavailable'
                ? 'Узел недоступен'
                : 'Туннель выключен',
          colorHex: status === 'blocked' || status === 'unavailable' ? '#f43f5e' : status === 'active' ? accent : '#64748b',
          strictVpn: Boolean(p.strict_vpn),
        })
      }
    } else {
      list.push({
        id: 'pool-empty',
        kind: 'vpn-empty',
        title: 'VPN-пул не настроен',
        badge: 'NO POOL',
        meta: 'Добавьте ключ в «Подключение» или «Пулы и щит»',
        subStatus: 'Не сконфигурирован',
        status: 'standby',
        rateKBps: 0,
        endpointTitle: 'VPN-сервер',
        endpointSub: 'Не подключён',
        colorHex: '#64748b',
      })
    }

    // Route 2: DIRECT / Russian White List
    const wlActiveApps = (state?.whitelist_apps || []).filter(
      (a) => a.installed && !a.excluded && a.effective_pool === 'direct',
    ).length
    const directAppsCount = (state?.direct_apps || []).length
    const strictKSBlockedDirect =
      effectiveKSTriggered &&
      ks.scope === 'strict_global' &&
      wlActiveApps === 0 &&
      directAppsCount === 0

    let directStatus = 'standby'
    let directSub = ''
    let directEndpointSub = ''

    if (!uplink.online) {
      directStatus = 'unavailable'
      directSub = 'Нет физического канала'
      directEndpointSub = 'Сеть РФ недоступна'
    } else if (strictKSBlockedDirect) {
      directStatus = 'blocked'
      directSub = 'Строгий Kill-Switch без DIRECT-правил'
      directEndpointSub = 'Блокировано WFP'
    } else if (!svcRunning || wlTarget === 'direct' || directAppsCount > 0 || !sysWide) {
      directStatus = 'active'
      directSub = svcRunning
        ? `.ru / .рф · прил. РФ: ${wlActiveApps + directAppsCount}`
        : 'Штатный прямой выход Windows'
      directEndpointSub = 'Прямой канал (РФ IP)'
    } else {
      directStatus = 'standby'
      directSub = `Белый список направлен в ${wlTarget.toUpperCase()}`
      directEndpointSub = `Идёт через ${wlTarget.toUpperCase()}`
    }

    list.push({
      id: 'direct-ru',
      kind: 'direct',
      title: 'DIRECT · Белый список РФ',
      badge: uplink.name ? `NIC: ${uplink.name}` : 'Физический канал',
      meta: directSub,
      subStatus: directStatus === 'active' ? 'Прямой обход мимо TUN' : directSub,
      status: directStatus,
      rateKBps: directStatus === 'active' ? 4 : 0,
      endpointTitle: 'Российские сервисы (РФ / .ru)',
      endpointSub: directEndpointSub,
      colorHex: directStatus === 'active' ? '#10b981' : directStatus === 'blocked' || directStatus === 'unavailable' ? '#f43f5e' : '#64748b',
    })

    // Route 3: DPI-Direct (Zapret / Flowseal)
    const dpiRunning = Boolean(z.runtime?.running)
    const dpiDomainsCount = (z.domains || []).length
    const dpiHasError = Boolean(z.runtime?.last_error) || (z.enabled && !z.installed)
    let dpiStatus = 'standby'
    let dpiMeta = ''
    let dpiEndSub = ''

    if (!uplink.online && z.enabled) {
      dpiStatus = 'unavailable'
      dpiMeta = 'Нет физического канала для --wf-iface'
      dpiEndSub = 'Канал недоступен'
    } else if (dpiRunning) {
      dpiStatus = 'active'
      dpiMeta = `${z.runtime?.strategy_name || z.strategy_id || 'Flowseal'} · доменов: ${dpiDomainsCount}`
      dpiEndSub = `Обход DPI активен (${z.installed_version || 'Zapret'})`
    } else if (dpiHasError || (svcRunning && z.enabled && !dpiRunning)) {
      dpiStatus = 'unavailable'
      dpiMeta = z.runtime?.last_error || (!z.installed ? 'Компонент Zapret не скачан' : 'WinDivert/winws не запущен')
      dpiEndSub = 'DPI-контур недоступен'
    } else {
      dpiStatus = 'standby'
      dpiMeta = z.installed ? 'Отключён — трафик идёт через VPN' : 'Компонент Zapret не скачан'
      dpiEndSub = z.installed ? 'Выключен' : 'Не установлен'
    }

    list.push({
      id: 'dpi-direct',
      kind: 'dpi',
      title: 'DPI-Direct (Zapret / Flowseal)',
      badge: z.installed_version ? `Flowseal ${z.installed_version}` : 'WinDivert',
      meta: dpiMeta,
      subStatus: dpiStatus === 'active' ? 'Параллельный канал без VPN' : dpiMeta,
      status: dpiStatus,
      rateKBps: dpiStatus === 'active' ? 6 : 0,
      endpointTitle: 'YouTube · Discord (Обход DPI)',
      endpointSub: dpiEndSub,
      colorHex: dpiStatus === 'active' ? '#f59e0b' : dpiStatus === 'unavailable' ? '#f43f5e' : '#64748b',
    })

    return list
  }, [state, rateMap, historyMap, uplink, ks, effectiveKSTriggered, demoTriggered, realTriggered, svcRunning, dpiOnly, vpnEnabled, sysWide, wlTarget, z, wfp])

  const totalSvgHeight = routes.length * ROW_H + Math.max(0, routes.length - 1) * ROW_GAP
  const pcY = totalSvgHeight / 2

  const activeCount = routes.filter((r) => r.status === 'active').length
  const totalVpnRateKBps = routes
    .filter((r) => r.kind === 'vpn' && r.status === 'active')
    .reduce((acc, r) => acc + (r.rateKBps || 0), 0)
  const totalTxRx = routes
    .filter((r) => r.kind === 'vpn')
    .reduce((acc, r) => ({ tx: acc.tx + (r.txBytes || 0), rx: acc.rx + (r.rxBytes || 0) }), { tx: 0, rx: 0 })

  const renderSvgConnectors = (side) => (
    <svg
      viewBox={`0 0 120 ${totalSvgHeight}`}
      preserveAspectRatio="none"
      className="w-full h-full overflow-visible"
    >
      <defs>
        <filter id={`glow-${side}`} x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="2.5" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      {routes.map((r, idx) => {
        const cy = idx * (ROW_H + ROW_GAP) + ROW_H / 2
        const y1 = side === 'left' ? pcY : cy
        const y2 = side === 'left' ? cy : cy
        const d =
          side === 'left'
            ? `M 0 ${y1} C 58 ${y1}, 62 ${y2}, 120 ${y2}`
            : `M 0 ${y2} C 50 ${y2}, 70 ${y2}, 120 ${y2}`

        if (r.status === 'active') {
          const flowClass =
            r.rateKBps > 40 ? 'route-flow-fast' : r.rateKBps > 5 ? 'route-flow-normal' : 'route-flow-slow'
          const packetDur = r.rateKBps > 40 ? '1.2s' : r.rateKBps > 5 ? '2.0s' : '3.0s'

          return (
            <g key={`${side}-${r.id}`}>
              <path
                d={d}
                fill="none"
                stroke={r.colorHex}
                strokeOpacity="0.22"
                strokeWidth="6"
                strokeLinecap="round"
              />
              <path
                d={d}
                fill="none"
                stroke={r.colorHex}
                strokeOpacity="0.88"
                strokeWidth="2.2"
                strokeDasharray="8 10"
                strokeLinecap="round"
                className={flowClass}
                filter={`url(#glow-${side})`}
              />
              <circle r="3.6" fill="#ffffff" filter={`url(#glow-${side})`}>
                <animateMotion path={d} dur={packetDur} repeatCount="indefinite" />
              </circle>
              <circle r="2.6" fill={r.colorHex}>
                <animateMotion path={d} dur={packetDur} begin={`${parseFloat(packetDur) / 2}s`} repeatCount="indefinite" />
              </circle>
            </g>
          )
        }

        if (r.status === 'blocked') {
          const blockD =
            side === 'left'
              ? `M 0 ${y1} C 42 ${y1}, 50 ${y2}, 86 ${y2}`
              : `M 0 ${y2} L 54 ${y2}`
          const wallX = side === 'left' ? 88 : 58
          const wallY = y2
          return (
            <g key={`${side}-${r.id}`} className="route-error-pulse">
              <path
                d={d}
                fill="none"
                stroke="#f43f5e"
                strokeOpacity="0.22"
                strokeWidth="2"
                strokeDasharray="4 6"
              />
              <path
                d={blockD}
                fill="none"
                stroke="#fb7185"
                strokeOpacity="0.9"
                strokeWidth="2.4"
                strokeLinecap="round"
              />
              <circle cx={wallX} cy={wallY} r="10" fill="#4c0519" stroke="#fb7185" strokeWidth="2" />
              <line x1={wallX - 3.5} y1={wallY - 3.5} x2={wallX + 3.5} y2={wallY + 3.5} stroke="#ffe4e6" strokeWidth="2" strokeLinecap="round" />
              <line x1={wallX + 3.5} y1={wallY - 3.5} x2={wallX - 3.5} y2={wallY + 3.5} stroke="#ffe4e6" strokeWidth="2" strokeLinecap="round" />
            </g>
          )
        }

        if (r.status === 'unavailable') {
          const midX = 60
          const midY = (y1 + y2) / 2
          return (
            <g key={`${side}-${r.id}`} className="route-error-pulse">
              <path
                d={d}
                fill="none"
                stroke="#f43f5e"
                strokeOpacity="0.65"
                strokeWidth="2"
                strokeDasharray="5 6"
                strokeLinecap="round"
              />
              <circle cx={midX} cy={midY} r="7" fill="#1e1b2e" stroke="#fb7185" strokeWidth="1.6" />
              <line x1={midX - 2.5} y1={midY - 2.5} x2={midX + 2.5} y2={midY + 2.5} stroke="#fecdd3" strokeWidth="1.5" strokeLinecap="round" />
              <line x1={midX + 2.5} y1={midY - 2.5} x2={midX - 2.5} y2={midY + 2.5} stroke="#fecdd3" strokeWidth="1.5" strokeLinecap="round" />
            </g>
          )
        }

        return (
          <path
            key={`${side}-${r.id}`}
            d={d}
            fill="none"
            stroke="#475569"
            strokeOpacity="0.45"
            strokeWidth="1.6"
            strokeDasharray="4 6"
          />
        )
      })}
    </svg>
  )

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5">
            <h2 className="text-xl font-semibold text-white flex items-center gap-2">
              <Activity className="w-5 h-5 text-cyan-400" />
              Сетевой монитор
            </h2>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-400/40 text-emerald-200 flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              LIVE · 2с
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Живая карта маршрутизации от вашего ПК через VPN-пулы, прямой канал РФ (DIRECT) и обход DPI к внешним направлениям
          </p>
        </div>

        <button
          type="button"
          onClick={onTriggerDemoKS}
          className={`px-3.5 py-2 rounded-xl border text-xs font-medium flex items-center gap-1.5 transition ${
            demoTriggered
              ? 'bg-rose-500/20 border-rose-400/60 text-rose-100'
              : 'bg-slate-900/85 hover:bg-slate-800 border-slate-700 text-slate-200'
          }`}
        >
          <Sparkles className="w-3.5 h-3.5 text-rose-300" />
          {demoTriggered ? 'Остановить тест Kill-Switch' : 'Тест анимации Kill-Switch (6с)'}
        </button>
      </div>

      {/* 4 KPI Summary Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="glass-card rounded-2xl p-3.5 border border-slate-800 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center justify-between">
            <span>Физический канал ПК</span>
            {uplink.online ? <Wifi className="w-3.5 h-3.5 text-emerald-400" /> : <WifiOff className="w-3.5 h-3.5 text-rose-400" />}
          </div>
          <div className={`text-sm font-semibold truncate ${uplink.online ? 'text-emerald-300' : 'text-rose-300'}`}>
            {uplink.online ? (uplink.name || `Адаптер #${uplink.if_index}`) : 'Офлайн / не найден'}
          </div>
          <div className="text-[10px] font-mono text-slate-400">
            {sysWide ? 'Глобальный VPN · 0.0.0.0/1' : 'Точечный режим по приложениям'}
          </div>
        </div>

        <div className="glass-card rounded-2xl p-3.5 border border-slate-800 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center justify-between">
            <span>Активные маршруты</span>
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="text-sm font-semibold font-mono text-white">
            {activeCount} <span className="text-slate-500">/ {routes.length}</span>
          </div>
          <div className="flex items-center gap-1.5 pt-0.5">
            {routes.map((r) => (
              <span
                key={`kpi-dot-${r.id}`}
                title={`${r.title}: ${getStatusMeta(r.status).label}`}
                className={`w-2 h-2 rounded-full ${
                  r.status === 'active'
                    ? 'bg-emerald-400 animate-pulse'
                    : r.status === 'blocked' || r.status === 'unavailable'
                      ? 'bg-rose-400'
                      : 'bg-slate-600'
                }`}
              />
            ))}
          </div>
        </div>

        <div className="glass-card rounded-2xl p-3.5 border border-slate-800 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center justify-between">
            <span>Поток через VPN</span>
            <Activity className="w-3.5 h-3.5 text-violet-300" />
          </div>
          <div className="text-sm font-semibold font-mono text-cyan-200">
            {formatRate(totalVpnRateKBps)}
          </div>
          <div className="text-[10px] font-mono text-slate-400">
            TX {formatBytes(totalTxRx.tx)} · RX {formatBytes(totalTxRx.rx)}
          </div>
        </div>

        <div className={`glass-card rounded-2xl p-3.5 border space-y-1 ${
          effectiveKSTriggered
            ? 'border-rose-500/60 bg-rose-950/30'
            : ks.active
              ? 'border-emerald-500/35'
              : 'border-slate-800'
        }`}>
          <div className="text-[11px] text-slate-400 flex items-center justify-between">
            <span>Защита Kill-Switch</span>
            {effectiveKSTriggered ? (
              <ShieldAlert className="w-3.5 h-3.5 text-rose-400 animate-pulse" />
            ) : ks.active ? (
              <Lock className="w-3.5 h-3.5 text-emerald-400" />
            ) : (
              <Shield className="w-3.5 h-3.5 text-slate-500" />
            )}
          </div>
          <div className={`text-sm font-semibold font-mono ${
            effectiveKSTriggered ? 'text-rose-200' : ks.active ? 'text-emerald-200' : 'text-slate-400'
          }`}>
            {effectiveKSTriggered ? 'СРАБОТАЛ БЛОК' : ks.active ? 'НА СТРАЖЕ' : 'ВЫКЛЮЧЕН'}
          </div>
          <div className="text-[10px] font-mono text-slate-400">
            BOOT={wfp.boottime_filters || 0} · PERSIST={wfp.persistent_filters || 0} · TUN={wfp.tunnel_filters || 0}
          </div>
        </div>
      </div>

      {/* Animated Topology Canvas */}
      <div className="glass-card rounded-2xl p-5 border border-slate-800/90 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400 uppercase tracking-wider">
          <span>Источник · Ваш ПК</span>
          <span>Контуры маршрутизации (Пулы / DIRECT / DPI)</span>
          <span>Конечные точки</span>
        </div>

        <div className="overflow-x-auto pb-1">
          <div
            className="min-w-[820px] grid items-center"
            style={{
              gridTemplateColumns: '170px 100px minmax(260px, 1fr) 100px 210px',
              height: `${totalSvgHeight}px`,
            }}
          >
            {/* Left Column: PC Source Hub */}
            <div className="h-full flex items-center justify-center">
              <div className={`w-full rounded-2xl p-4 border glass-panel flex flex-col items-center text-center gap-2 transition ${
                effectiveKSTriggered
                  ? 'border-rose-400/60 shadow-[0_0_24px_rgba(244,63,94,0.2)]'
                  : uplink.online
                    ? 'border-cyan-400/45 shadow-[0_0_24px_rgba(34,211,238,0.12)]'
                    : 'border-rose-500/40'
              }`}>
                <div className="relative w-11 h-11 rounded-2xl bg-slate-900/90 border border-slate-700 flex items-center justify-center">
                  <Monitor className={`w-6 h-6 ${uplink.online ? 'text-cyan-300' : 'text-rose-300'}`} />
                  <span className={`absolute -top-1 -right-1 w-3 h-3 rounded-full border-2 border-slate-950 ${
                    uplink.online ? 'bg-emerald-400 animate-pulse' : 'bg-rose-500'
                  }`} />
                </div>
                <div>
                  <div className="text-xs font-bold text-white">Этот ПК</div>
                  <div className="text-[10px] font-mono text-slate-400 truncate max-w-[140px]">
                    {uplink.online ? (uplink.name || 'Сеть активна') : 'Нет сети'}
                  </div>
                </div>
                <span className={`text-[9px] font-mono px-2 py-0.5 rounded-full border ${
                  svcRunning
                    ? 'bg-emerald-500/15 border-emerald-400/40 text-emerald-200'
                    : 'bg-slate-800 border-slate-700 text-slate-400'
                }`}>
                  {svcRunning ? 'SNC ЩИТ ВКЛ' : 'ШТАТНАЯ СЕТЬ'}
                </span>
              </div>
            </div>

            {/* Connector 1: PC -> Routes */}
            <div className="h-full">{renderSvgConnectors('left')}</div>

            {/* Center Column: Route Cards (Pools, DIRECT, DPI) */}
            <div className="flex flex-col" style={{ gap: `${ROW_GAP}px` }}>
              {routes.map((r) => {
                const sm = getStatusMeta(r.status)
                const Icon =
                  r.kind === 'vpn' || r.kind === 'vpn-empty'
                    ? ShieldCheck
                    : r.kind === 'direct'
                      ? Globe
                      : Zap

                return (
                  <div
                    key={`route-${r.id}`}
                    style={{ height: `${ROW_H}px` }}
                    className={`rounded-2xl px-4 py-2.5 border glass-panel flex flex-col justify-between transition ${sm.cardBorder}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <Icon className="w-4 h-4 shrink-0" style={{ color: r.colorHex }} />
                        <span className="text-xs font-semibold text-white truncate">{r.title}</span>
                        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-900/90 border border-slate-700/80 text-slate-300 shrink-0">
                          {r.badge}
                        </span>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        {r.kind === 'vpn' && svcRunning && onTogglePool && (
                          <button
                            type="button"
                            disabled={!!busyAction}
                            onClick={() => onTogglePool(r.pool.id, !r.pool.up)}
                            title={r.pool.up ? 'Поставить на паузу (проверка Kill-Switch)' : 'Возобновить пул'}
                            className={`p-1 rounded-lg border text-[10px] transition ${
                              r.pool.up
                                ? 'bg-amber-500/15 border-amber-400/40 text-amber-200 hover:bg-amber-500/25'
                                : 'bg-emerald-500/15 border-emerald-400/40 text-emerald-200 hover:bg-emerald-500/25'
                            }`}
                          >
                            {r.pool.up ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
                          </button>
                        )}
                        <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full border flex items-center gap-1.5 ${sm.pill}`}>
                          <span className={`w-1.5 h-1.5 rounded-full ${sm.dot}`} />
                          {sm.label}
                        </span>
                      </div>
                    </div>

                    <div className="text-[11px] text-slate-300 truncate">{r.meta}</div>

                    <div className="flex items-center justify-between gap-3">
                      <span className="text-[10px] font-mono text-slate-400 truncate">
                        {r.subStatus}
                      </span>
                      {r.kind === 'vpn' ? (
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="text-[10px] font-mono text-cyan-300">
                            {formatRate(r.rateKBps)}
                          </span>
                          <div className="w-20">
                            <Sparkline points={r.history} color={r.pool.color || 'cyan'} />
                          </div>
                        </div>
                      ) : (
                        <span className="text-[10px] font-mono text-slate-500 shrink-0">
                          {r.kind === 'direct' ? 'Физический uplink' : 'WinDivert L3'}
                        </span>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>

            {/* Connector 2: Routes -> Endpoints */}
            <div className="h-full">{renderSvgConnectors('right')}</div>

            {/* Right Column: Symbolic External Endpoints */}
            <div className="flex flex-col" style={{ gap: `${ROW_GAP}px` }}>
              {routes.map((r) => {
                const sm = getStatusMeta(r.status)
                const EndIcon = r.kind === 'vpn' || r.kind === 'vpn-empty' ? Server : r.kind === 'direct' ? Globe : Zap
                return (
                  <div
                    key={`end-${r.id}`}
                    style={{ height: `${ROW_H}px` }}
                    className={`rounded-2xl px-3.5 py-3 border glass-panel flex flex-col justify-between transition ${sm.cardBorder}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="w-8 h-8 rounded-xl bg-slate-900/90 border border-slate-700/80 flex items-center justify-center shrink-0">
                        <EndIcon className="w-4 h-4" style={{ color: r.colorHex }} />
                      </div>
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full border flex items-center gap-1.5 ${sm.pill}`}>
                        <span className={`w-1.5 h-1.5 rounded-full ${sm.dot}`} />
                        {r.status === 'active' ? 'ОНЛАЙН' : sm.label}
                      </span>
                    </div>

                    <div>
                      <div className="text-xs font-semibold text-white truncate">{r.endpointTitle}</div>
                      <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5">{r.endpointSub}</div>
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        </div>

        {/* Legend & Quick Navigation */}
        <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-[11px] text-slate-400">
          <div className="flex flex-wrap items-center gap-4 font-mono text-[10px]">
            <span className="flex items-center gap-1.5 text-cyan-200">
              <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 animate-pulse" /> Активный поток пакетов
            </span>
            <span className="flex items-center gap-1.5 text-rose-200">
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500" /> WFP Kill-Switch / барьер
            </span>
            <span className="flex items-center gap-1.5 text-rose-300">
              <span className="w-2.5 h-2.5 rounded-full border border-rose-400 bg-rose-950" /> Недоступен
            </span>
            <span className="flex items-center gap-1.5 text-slate-400">
              <span className="w-2.5 h-2.5 rounded-full bg-slate-600" /> В ожидании / выкл
            </span>
          </div>

          {onNavigate && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate('pools')}
                className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-[11px] flex items-center gap-1"
              >
                <Layers className="w-3 h-3 text-cyan-300" /> Пулы
              </button>
              <button
                type="button"
                onClick={() => onNavigate('zapret')}
                className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-[11px] flex items-center gap-1"
              >
                <Zap className="w-3 h-3 text-amber-300" /> DPI-Direct
              </button>
              <button
                type="button"
                onClick={() => onNavigate('settings')}
                className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-[11px] flex items-center gap-1"
              >
                <Settings className="w-3 h-3 text-slate-300" /> Настройки
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
