import React, { useEffect, useState } from 'react'
import {
  Zap, Download, RefreshCw, Play, Square, CheckCircle2, AlertTriangle,
  Sparkles, Sliders, Globe, AppWindow, Plus, Trash2, FolderOpen, Shield,
  Activity, Search, Award, RotateCcw, ChevronDown, ChevronUp, Headphones
} from 'lucide-react'
import { api } from '../bridge'

function basename(p) {
  const parts = String(p || '').split(/[\\/]/)
  return parts[parts.length - 1] || p
}

export default function ZapretPanel({ state, runAction, notify, refreshState, busyAction, uiMode = 'expert' }) {
  const isAuto = uiMode === 'auto'
  const z = state?.zapret || {}
  const strategies = z.strategies || []
  const upd = z.update || {}
  const rt = z.runtime || null
  const probe = z.probe || null

  const [selectedStrategy, setSelectedStrategy] = useState(z.strategy_id || '')
  const [useCustomArgs, setUseCustomArgs] = useState(Boolean(z.custom_args))
  const [customArgs, setCustomArgs] = useState(z.custom_args || '')
  const [checkFreeze16KB, setCheckFreeze16KB] = useState(z.check_freeze_16kb ?? true)
  const [stopOnFirstPerfect, setStopOnFirstPerfect] = useState(false)
  const [probeUrlsText, setProbeUrlsText] = useState((z.probe_test_urls || []).join(', '))
  const [domainInput, setDomainInput] = useState('')
  const [strategyFilter, setStrategyFilter] = useState('')
  const [checkingUpdate, setCheckingUpdate] = useState(false)
  const [expandedPreset, setExpandedPreset] = useState('')

  useEffect(() => {
    if (z.strategy_id && !selectedStrategy) {
      setSelectedStrategy(z.strategy_id)
    }
  }, [z.strategy_id])

  useEffect(() => {
    if (typeof z.custom_args === 'string' && z.custom_args !== customArgs && !useCustomArgs && z.custom_args) {
      setCustomArgs(z.custom_args)
      setUseCustomArgs(true)
    }
  }, [z.custom_args])

  useEffect(() => {
    if (!upd.checked && !z.downloading) {
      api.checkZapretUpdate().then(() => refreshState()).catch(() => {})
    }
  }, [])

  const quickCount = strategies.filter((s) => s.quick_tier).length || Math.min(6, strategies.length)
  const visibleStrategies = strategies.filter((s) => {
    const q = strategyFilter.trim().toLowerCase()
    if (!q) return true
    return (s.name || '').toLowerCase().includes(q) ||
      (s.id || '').toLowerCase().includes(q) ||
      (s.summary || '').toLowerCase().includes(q)
  })

  const parseTestURLs = () =>
    probeUrlsText
      .split(/[\n,;]+/)
      .map((x) => x.trim())
      .filter(Boolean)

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true)
    try {
      const res = await api.checkZapretUpdate()
      await refreshState()
      if (res?.update_available) {
        notify(`Доступно обновление Flowseal Zapret: ${res.current_version || '—'} → ${res.latest_version}`)
      } else if (res?.latest_version) {
        notify(`Flowseal Zapret актуален (${res.latest_version})`)
      }
    } catch (e) {
      notify(e?.message || String(e), 'error')
    } finally {
      setCheckingUpdate(false)
    }
  }

  const handleInstallOrUpdate = () =>
    runAction('Скачивание Zapret (Flowseal)...', () => api.installOrUpdateZapret()).then((res) => {
      if (res?.zapret?.installed) {
        notify(`Flowseal Zapret ${res.zapret.installed_version || ''} установлен (${(res.zapret.strategies || []).length} стратегий)`)
        if (res.zapret.strategy_id) setSelectedStrategy(res.zapret.strategy_id)
      }
    })

  const handleApplyManual = () => {
    const useCustom = !isAuto && useCustomArgs
    const strat = useCustom ? '' : (selectedStrategy || (strategies[0]?.id || ''))
    const raw = useCustom ? customArgs : ''
    return runAction('Применение стратегии...', () => api.setZapretStrategy(strat, raw)).then((res) => {
      if (res) {
        if (!useCustom) setUseCustomArgs(false)
        notify('Стратегия DPI-Direct применена')
      }
    })
  }

  const handleStartProbe = (mode) => {
    const urls = isAuto ? (z.probe_test_urls || []) : parseTestURLs()
    const freezeCheck = isAuto ? (z.check_freeze_16kb ?? true) : checkFreeze16KB
    const stopPerfect = isAuto ? false : stopOnFirstPerfect
    const useCustom = !isAuto && useCustomArgs
    const strat = useCustom ? '' : (selectedStrategy || z.strategy_id || '')
    const raw = useCustom ? customArgs : ''
    if (!isAuto) {
      api.setZapretOptions(freezeCheck, false, urls).catch(() => {})
    }
    return runAction('Запуск подбора стратегий...', () =>
      api.startZapretProbe(mode, freezeCheck, stopPerfect, urls, strat, raw)
    ).then((res) => {
      if (res) {
        const label = mode === 'deep' ? 'Глубокий подбор' : mode === 'current' ? 'Проверка текущей стратегии' : 'Быстрый подбор'
        notify(`${label} запущен через физический канал`)
      }
    })
  }

  const handleAddDomain = async (e) => {
    e?.preventDefault()
    if (!domainInput.trim()) return
    try {
      const res = await api.upsertSiteRule(domainInput.trim(), 'dpi-direct')
      notify(res.message)
      setDomainInput('')
      await refreshState()
    } catch (err) {
      notify(err?.message || String(err), 'error')
    }
  }

  const handleBrowseApp = async () => {
    try {
      const exePath = await api.browseExeFile()
      if (exePath) {
        await runAction('Добавление приложения...', () => api.assignAppToPool(exePath, 'dpi-direct'))
        notify(`Добавлено в DPI-Direct: ${basename(exePath)}`)
      }
    } catch (e) {
      notify(e?.message || String(e), 'error')
    }
  }

  const probePct = probe && probe.total > 0 ? Math.min(100, Math.round((probe.completed / probe.total) * 100)) : 0

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-white flex items-center gap-2">
            <Zap className="w-5 h-5 text-amber-400" />
            {isAuto ? 'DPI-Direct (Обход блокировок без VPN / с VPN)' : 'DPI-Direct (Параллельный директ с Zapret)'}
          </h2>
          <p className="text-xs text-slate-400">
            {isAuto
              ? 'Ускорение и прямой доступ для YouTube и Discord без снижения скорости. Работает как вместе с VPN, так и полностью автономно без VPN.'
              : <>Изолированный прямой контур на базе <span className="font-mono text-amber-300">Flowseal/zapret-discord-youtube</span> с жёсткой привязкой к физическому адаптеру (<span className="font-mono">--wf-iface</span>) — работает совместно с VPN или без VPN.</>}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={checkingUpdate || z.downloading}
            onClick={handleCheckUpdate}
            className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 flex items-center gap-1.5 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${checkingUpdate ? 'animate-spin text-cyan-300' : ''}`} />
            Проверить обновления
          </button>

          {z.installed && (
            <button
              type="button"
              disabled={!!busyAction || z.downloading}
              onClick={() => runAction('Переключение DPI-Direct...', () => api.setZapretEnabled(!z.enabled)).then((res) => {
                if (res) notify(z.enabled ? 'Пул DPI-Direct выключен' : 'Пул DPI-Direct включён')
              })}
              className={`px-4 py-2 rounded-xl border text-xs font-semibold flex items-center gap-1.5 transition ${
                z.enabled
                  ? 'bg-amber-500/20 border-amber-400/50 text-amber-100 hover:bg-amber-500/30'
                  : 'bg-slate-800 border-slate-700 text-slate-300 hover:text-white'
              }`}
            >
              <Shield className="w-3.5 h-3.5" />
              {z.enabled ? 'DPI-Direct: ВКЛ' : 'DPI-Direct: ВЫКЛ'}
            </button>
          )}
        </div>
      </div>

      {/* Update Available Banner */}
      {upd.update_available && (
        <div className="rounded-2xl p-4 bg-gradient-to-r from-amber-950/70 to-cyan-950/50 border border-amber-400/50 flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="text-sm font-semibold text-amber-200 flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-amber-300" />
              Доступно обновление Flowseal Zapret: {upd.current_version || 'установлена'} → {upd.latest_version}
            </div>
            <div className="text-xs text-slate-300">
              Новые стратегии и шаблоны обхода DPI загрузятся автоматически, текущие домены и приложения сохранятся.
            </div>
          </div>
          <button
            type="button"
            disabled={!!busyAction || z.downloading}
            onClick={handleInstallOrUpdate}
            className="px-4 py-2 rounded-xl bg-amber-400 hover:bg-amber-300 text-slate-950 font-bold text-xs flex items-center gap-1.5 shadow-lg shadow-amber-500/20 disabled:opacity-50"
          >
            <Download className="w-4 h-4" /> Обновить до {upd.latest_version}
          </button>
        </div>
      )}

      {/* Update Error Banner when installed */}
      {z.installed && upd.error && !upd.update_available && (
        <div className="rounded-xl px-4 py-2.5 bg-rose-950/40 border border-rose-500/40 text-xs font-mono text-rose-200">
          Ошибка проверки обновлений Flowseal: {upd.error}
        </div>
      )}

      {/* Component Installation / Status Card */}
      {!z.installed ? (
        <div className="glass-card rounded-2xl p-6 border border-amber-400/35 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1.5 max-w-2xl">
              <div className="text-base font-semibold text-white">
                Компонент Zapret (Flowseal) ещё не скачан
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                Компонент докачивается отдельно с официального GitHub-релиза <span className="font-mono text-amber-300">Flowseal/zapret-discord-youtube</span> в папку <span className="font-mono text-slate-200">{z.install_dir}</span>. Основной установщик Z Open остаётся чистым от драйвера WinDivert. После загрузки станут доступны ручной выбор всех стратегий Flowseal и автоподбор (быстрый / глубокий).
              </p>
              {upd.latest_version && (
                <div className="text-[11px] font-mono text-cyan-300">
                  Последний релиз на GitHub: {upd.latest_version} ({upd.asset_name || 'zip'})
                </div>
              )}
              {upd.error && (
                <div className="text-[11px] font-mono text-rose-300">
                  Ошибка проверки GitHub: {upd.error}
                </div>
              )}
              {z.downloading && (
                <div className="text-xs font-mono text-amber-300 flex items-center gap-2 pt-1">
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  {z.download_stage || 'Загрузка...'}
                </div>
              )}
            </div>
            <button
              type="button"
              disabled={!!busyAction || z.downloading}
              onClick={handleInstallOrUpdate}
              className="px-5 py-2.5 rounded-xl bg-gradient-to-r from-amber-400 to-orange-500 hover:from-amber-300 hover:to-orange-400 text-slate-950 font-bold text-xs flex items-center gap-2 shadow-lg shadow-amber-500/20 disabled:opacity-50"
            >
              <Download className="w-4 h-4" />
              {z.downloading ? 'Скачивание...' : 'Скачать Zapret (Flowseal)'}
            </button>
          </div>
        </div>
      ) : (
        <>
          {/* Compact Component Runtime Bar */}
          <div className="glass-card rounded-2xl p-4 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className={`px-2.5 py-1 rounded-lg font-mono font-semibold border ${
                rt?.running
                  ? 'bg-emerald-500/20 text-emerald-200 border-emerald-400/40'
                  : z.enabled
                    ? 'bg-amber-500/20 text-amber-200 border-amber-400/40'
                    : 'bg-slate-800 text-slate-400 border-slate-700'
              }`}>
                {isAuto
                  ? (rt?.running ? 'DPI-DIRECT АКТИВЕН' : z.enabled ? 'ОЖИДАЕТ АКТИВАЦИИ В МЕНЮ' : 'ОСТАНОВЛЕН')
                  : (rt?.running ? `WINWS ACTIVE (PID ${rt.winws_pid})` : z.enabled ? 'ОЖИДАНИЕ ЗАПУСКА СЛУЖБЫ' : 'ОСТАНОВЛЕН')}
              </span>
              <span className="font-mono text-slate-300">
                Flowseal <span className="text-amber-300 font-semibold">{z.installed_version || 'установлен'}</span>
              </span>
              <span className="font-mono text-slate-400">
                Стратегий: <span className="text-slate-200">{strategies.length}</span>
              </span>
              {!isAuto && rt && (
                <>
                  <span className="font-mono text-slate-400">
                    WinDivert: <span className={rt.windivert_state === 'RUNNING' ? 'text-emerald-300' : 'text-slate-300'}>{rt.windivert_state}</span>
                  </span>
                  {rt.phys_if_index > 0 && (
                    <span className="font-mono text-slate-400">
                      ifIndex: <span className="text-cyan-300">{rt.phys_if_index}</span>
                    </span>
                  )}
                </>
              )}
              {upd.checked && !upd.update_available && !upd.error && upd.latest_version && (
                <span className="text-[11px] text-emerald-400 flex items-center gap-1">
                  <CheckCircle2 className="w-3.5 h-3.5" /> Актуальная версия
                </span>
              )}
            </div>

            <div className="flex items-center gap-2">
              {rt?.last_error && (
                <span className="text-xs text-rose-300 flex items-center gap-1">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" /> {rt.last_error}
                </span>
              )}
              {!isAuto && (
                <button
                  type="button"
                  disabled={!!busyAction || z.downloading}
                  onClick={() => runAction('Удаление Zapret...', () => api.removeZapretComponent()).then((res) => {
                    if (res) notify('Компонент Zapret удалён')
                  })}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-rose-950/60 border border-slate-800 hover:border-rose-500/40 text-[11px] text-slate-400 hover:text-rose-200 flex items-center gap-1"
                >
                  <Trash2 className="w-3 h-3" /> Удалить компонент
                </button>
              )}
            </div>
          </div>

          {/* Strategy Selection + Auto-Prober Grid */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            {/* Left: Manual Strategy Selector */}
            <div className="glass-card rounded-2xl p-4 border border-slate-800 flex flex-col gap-3.5">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <Sliders className="w-4 h-4 text-cyan-400" />
                    Выбор стратегии
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Переключается за ~1 сек, не прерывая текущие подключения.
                  </p>
                </div>
                {!isAuto ? (
                  <label className="flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={useCustomArgs}
                      onChange={(e) => setUseCustomArgs(e.target.checked)}
                      className="rounded border-slate-700 bg-slate-900 accent-amber-400"
                    />
                    Свои флаги
                  </label>
                ) : z.custom_args ? (
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-violet-500/15 border border-violet-400/35 text-violet-200">
                    Активны тонкие флаги (Эксперт)
                  </span>
                ) : null}
              </div>

              {(isAuto || !useCustomArgs) ? (
                <>
                  <div className="relative">
                    <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
                    <input
                      value={strategyFilter}
                      onChange={(e) => setStrategyFilter(e.target.value)}
                      placeholder="Фильтр стратегий (например ALT11, FAKE TLS, multisplit)..."
                      className="w-full rounded-xl bg-slate-950/80 border border-slate-800 pl-8 pr-3 py-1.5 text-xs outline-none focus:border-amber-400"
                    />
                  </div>
                  <div className="max-h-64 overflow-y-auto divide-y divide-slate-800/70 rounded-xl border border-slate-800 bg-slate-950/50">
                    {visibleStrategies.map((s) => {
                      const active = (selectedStrategy || z.strategy_id) === s.id
                      const isCurrentApplied = z.strategy_id === s.id && !z.custom_args
                      return (
                        <button
                          key={s.id}
                          type="button"
                          onClick={() => setSelectedStrategy(s.id)}
                          className={`w-full text-left px-3 py-2 flex items-center justify-between gap-2 transition ${
                            active ? 'bg-amber-500/15 border-l-2 border-l-amber-400' : 'hover:bg-slate-900/50'
                          }`}
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className="text-xs font-semibold text-white truncate">{s.name}</span>
                              {s.quick_tier && (
                                <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-400/30">
                                  ТОП
                                </span>
                              )}
                              {isCurrentApplied && (
                                <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-400/30">
                                  АКТИВНА
                                </span>
                              )}
                            </div>
                            <div className="text-[10px] font-mono text-slate-400 truncate">{s.summary}</div>
                          </div>
                          {s.needs_timestamps && (
                            <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-400 shrink-0">
                              TCP-TS
                            </span>
                          )}
                        </button>
                      )
                    })}
                  </div>
                </>
              ) : (
                <div className="space-y-2">
                  <textarea
                    rows={5}
                    value={customArgs}
                    onChange={(e) => setCustomArgs(e.target.value)}
                    placeholder="--wf-tcp=80,443 --wf-udp=443 --filter-tcp=443 --dpi-desync=fake,multisplit ..."
                    className="w-full rounded-xl bg-slate-950/80 border border-slate-800 p-3 text-xs font-mono outline-none focus:border-amber-400"
                  />
                  <p className="text-[10px] text-slate-400">
                    Флаги <span className="font-mono text-cyan-300">--wf-iface=&lt;PhysIfIndex&gt; --wf-l3=ipv4</span> добавляются автоматически, чтобы не задеть VPN-туннель.
                  </p>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  disabled={!!busyAction || probe?.running}
                  onClick={handleApplyManual}
                  className="px-4 py-2 rounded-xl bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs flex items-center gap-1.5 disabled:opacity-50"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" /> Применить стратегию
                </button>
                <button
                  type="button"
                  disabled={!!busyAction || probe?.running}
                  onClick={() => handleStartProbe('current')}
                  className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 flex items-center gap-1.5 disabled:opacity-50"
                >
                  <Activity className="w-3.5 h-3.5 text-cyan-300" /> Проверить выбранную
                </button>
              </div>
            </div>

            {/* Right: Auto-Selection & Recommendation */}
            <div className="glass-card rounded-2xl p-4 border border-slate-800 flex flex-col gap-3.5">
              <div>
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-amber-400" />
                  Автоподбор и рекомендация стратегии
                </h3>
                <p className="text-[11px] text-slate-400">
                  {isAuto
                    ? 'Автоматически проверяет стратегии на вашем провайдере (включая TLS 1.3 и зависания на 16–20 КБ) и рекомендует лучшую.'
                    : <>Тестирует стратегии напрямую через физический адаптер (<span className="font-mono">IP_UNICAST_IF</span>) — работает поверх включённого VPN, проверяет TLS 1.2, TLS 1.3 и обрыв на 16–20 КБ.</>}
                </p>
              </div>

              {!isAuto && (
                <div className="space-y-2">
                  <label className="text-[11px] text-slate-300 block">
                    Цели проверки (если оставить пустым — используются домены, добавленные в пул DPI-Direct):
                  </label>
                  <input
                    value={probeUrlsText}
                    onChange={(e) => setProbeUrlsText(e.target.value)}
                    placeholder="Например: youtube.com, youtu.be (или оставьте пустым для доменов пула)"
                    className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-1.5 text-xs font-mono outline-none focus:border-amber-400"
                  />
                  <div className="flex flex-wrap gap-4 pt-1 text-xs text-slate-300">
                    <label className="flex items-center gap-1.5 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={checkFreeze16KB}
                        onChange={(e) => setCheckFreeze16KB(e.target.checked)}
                        className="rounded border-slate-700 bg-slate-900 accent-amber-400"
                      />
                      Проверять зависание 16–20 КБ
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={stopOnFirstPerfect}
                        onChange={(e) => setStopOnFirstPerfect(e.target.checked)}
                        className="rounded border-slate-700 bg-slate-900 accent-amber-400"
                      />
                      Остановиться на первой идеальной
                    </label>
                  </div>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2">
                {!probe?.running ? (
                  <>
                    <button
                      type="button"
                      disabled={!!busyAction}
                      onClick={() => handleStartProbe('quick')}
                      className="px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-semibold text-xs flex items-center gap-1.5 disabled:opacity-50"
                    >
                      <Play className="w-3.5 h-3.5" /> Быстрый подбор (топ-{quickCount})
                    </button>
                    <button
                      type="button"
                      disabled={!!busyAction}
                      onClick={() => handleStartProbe('deep')}
                      className="px-4 py-2 rounded-xl bg-violet-500/20 hover:bg-violet-500/30 border border-violet-400/40 text-violet-100 font-semibold text-xs flex items-center gap-1.5 disabled:opacity-50"
                    >
                      <Sparkles className="w-3.5 h-3.5" /> Глубокий подбор (все {strategies.length})
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    onClick={() => runAction('Остановка подбора...', () => api.cancelZapretProbe())}
                    className="px-4 py-2 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-400/50 text-rose-100 font-semibold text-xs flex items-center gap-1.5"
                  >
                    <Square className="w-3.5 h-3.5" /> Остановить подбор
                  </button>
                )}
              </div>

              {/* Live Progress Bar */}
              {probe?.running && (
                <div className="rounded-xl bg-slate-950/70 border border-cyan-500/30 p-3 space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-cyan-200 font-medium flex items-center gap-1.5">
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      Проверка: <span className="font-mono text-white">{probe.current_strategy || '...'}</span>
                    </span>
                    <span className="font-mono text-slate-300">{probe.completed} / {probe.total} ({probePct}%)</span>
                  </div>
                  <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
                    <div className="h-full bg-gradient-to-r from-cyan-400 to-amber-400 transition-all duration-300" style={{ width: `${probePct}%` }} />
                  </div>
                </div>
              )}

              {/* Recommended Winner Banner */}
              {probe?.recommended_id && (
                <div className="rounded-xl bg-emerald-950/50 border border-emerald-400/45 p-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs">
                    <Award className="w-4 h-4 text-emerald-300 shrink-0" />
                    <div>
                      <div className="font-semibold text-emerald-200">
                        Рекомендуется: <span className="font-mono text-white">{probe.recommended_name || probe.recommended_id}</span>
                      </div>
                      <div className="text-[10px] text-slate-300">Лучшее сочетание пройденных целей, отсутствия зависания 16–20 КБ и минимальной задержки</div>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={!!busyAction || probe.running}
                    onClick={() => {
                      setUseCustomArgs(false)
                      setSelectedStrategy(probe.recommended_id)
                      runAction('Применение рекомендуемой...', () => api.setZapretStrategy(probe.recommended_id, '')).then((res) => {
                        if (res) notify(`Применена рекомендуемая стратегия: ${probe.recommended_name || probe.recommended_id}`)
                      })
                    }}
                    className="px-3.5 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-bold text-xs disabled:opacity-50"
                  >
                    Применить рекомендуемую
                  </button>
                </div>
              )}

              {probe?.error && (
                <div className="text-xs text-amber-300 flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5" /> {probe.error}
                </div>
              )}

              {/* Results Table */}
              {probe && (probe.results || []).length > 0 && (
                <div className="max-h-56 overflow-y-auto rounded-xl border border-slate-800 bg-slate-950/60 divide-y divide-slate-800/70">
                  {probe.results.map((r) => (
                    <div key={r.strategy_id} className="px-3 py-2 flex items-center justify-between gap-2 text-xs hover:bg-slate-900/50">
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="font-semibold text-white truncate">{r.strategy_name}</span>
                          {r.verdict === 'recommended' && (
                            <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-200 border border-emerald-400/40">
                              РЕКОМЕНДУЕТСЯ
                            </span>
                          )}
                          {r.freeze_detected && (
                            <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-200 border border-rose-400/40">
                              16-20 КБ СТОП
                            </span>
                          )}
                        </div>
                        <div className="text-[10px] font-mono text-slate-400">
                          Цели: {r.passed_targets}/{r.total_targets} · Баллы: {r.score}/{r.max_score}{r.avg_latency_ms > 0 ? ` · ${r.avg_latency_ms} мс` : ''}
                          {r.error ? ` · ${r.error}` : ''}
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={!!busyAction || probe.running}
                        onClick={() => {
                          setUseCustomArgs(false)
                          setSelectedStrategy(r.strategy_id)
                          runAction('Применение...', () => api.setZapretStrategy(r.strategy_id, '')).then((res) => {
                            if (res) notify(`Применена стратегия: ${r.strategy_name}`)
                          })
                        }}
                        className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-amber-400 hover:text-slate-950 text-[11px] font-medium text-slate-200 shrink-0 transition disabled:opacity-40"
                      >
                        Применить
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Built-in Ready Presets & Domains/Apps (Expert mode only; remain active under the hood in Auto) */}
          {!isAuto && (
          <>
          <div className="glass-card rounded-2xl p-4 border border-amber-400/25 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-amber-400" />
                  Готовые пресеты сервисов (YouTube и Discord)
                </h3>
                <p className="text-[11px] text-slate-400">
                  Полный набор служебных доменов, CDN и автоподхват десктопных клиентов (работает даже после обновлений Discord). При выключенном DPI-Direct эти сервисы безопасно идут через VPN.
                </p>
              </div>
              <span className="text-[11px] font-mono text-amber-300">
                Всего доменов в DPI-Direct: {(z.domains || []).length}
              </span>
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
              {(z.presets || []).map((preset) => {
                const isExp = expandedPreset === preset.id
                return (
                  <div
                    key={preset.id}
                    className={`rounded-xl border p-3.5 space-y-2.5 transition ${
                      preset.enabled
                        ? 'bg-amber-950/20 border-amber-400/40'
                        : 'bg-slate-950/50 border-slate-800/80 opacity-80'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-sm text-white">{preset.name}</span>
                          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-amber-300">
                            {preset.domain_count} доменов
                          </span>
                          {preset.voice_udp && (
                            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/15 border border-cyan-400/35 text-cyan-200 flex items-center gap-1">
                              <Headphones className="w-3 h-3" /> UDP-голос
                            </span>
                          )}
                        </div>
                        <p className="text-[11px] text-slate-400 mt-0.5">{preset.description}</p>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          disabled={!!busyAction}
                          onClick={() => runAction('Переключение пресета...', () => api.setZapretPresetEnabled(preset.id, !preset.enabled)).then((res) => {
                            if (res) notify(`${preset.name}: ${preset.enabled ? 'выключен (идёт через VPN)' : 'включён в DPI-Direct'}`)
                          })}
                          className={`px-2.5 py-1 rounded-lg text-[11px] font-mono font-semibold border transition ${
                            preset.enabled
                              ? 'bg-emerald-500/20 text-emerald-200 border-emerald-400/45 hover:bg-emerald-500/30'
                              : 'bg-slate-800 text-slate-400 border-slate-700 hover:text-white'
                          }`}
                        >
                          {preset.enabled ? 'ВКЛ' : 'ВЫКЛ'}
                        </button>
                        <button
                          type="button"
                          disabled={!!busyAction}
                          title="Восстановить полный список доменов пресета"
                          onClick={() => runAction('Сброс пресета...', () => api.resetZapretPreset(preset.id)).then((res) => {
                            if (res) notify(`Пресет «${preset.name}» восстановлен`)
                          })}
                          className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-amber-200"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    {/* Auto-detected desktop apps for this preset */}
                    {(preset.apps || []).length > 0 && (
                      <div className="space-y-1">
                        {preset.apps.map((appItem) => (
                          <div key={appItem.id} className="flex items-center justify-between gap-2 text-[11px] px-2.5 py-1 rounded-lg bg-slate-950/70 border border-slate-800/80">
                            <span className="text-slate-200 font-medium truncate">{appItem.name}</span>
                            {appItem.installed ? (
                              <span className="text-[10px] font-mono text-emerald-300 truncate max-w-[220px]" title={appItem.exe_path}>
                                Найдено: {basename(appItem.exe_path)}
                              </span>
                            ) : (
                              <span className="text-[10px] font-mono text-slate-500 shrink-0">
                                Автоподхват при запуске
                              </span>
                            )}
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Expandable domain list preview */}
                    <div className="pt-0.5">
                      <button
                        type="button"
                        onClick={() => setExpandedPreset(isExp ? '' : preset.id)}
                        className="text-[11px] font-mono text-cyan-300 hover:text-cyan-200 flex items-center gap-1"
                      >
                        {isExp ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                        {isExp ? 'Скрыть список доменов' : `Показать все домены (${preset.domain_count})`}
                      </button>
                      {isExp && (
                        <div className="flex flex-wrap gap-1 mt-2 max-h-32 overflow-y-auto">
                          {(preset.domains || []).map((d) => (
                            <span key={d} className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono text-slate-300">
                              {d}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          </div>

          {/* Domains & Apps Assigned to DPI-Direct */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            {/* Domains in DPI-Direct */}
            <div className="glass-card rounded-2xl p-4 border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <Globe className="w-4 h-4 text-amber-400" />
                    Домены пула DPI-Direct
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Идут напрямую через физический адаптер с обходом DPI (DNS защищён через 1.1.1.1). Также можно назначать во вкладке «Домены и сайты».
                  </p>
                </div>
                <span className="text-xs font-mono text-slate-400">{(z.domains || []).length}</span>
              </div>

              <form onSubmit={handleAddDomain} className="flex gap-2">
                <input
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  placeholder="Добавить домен в DPI-Direct (например youtube.com, ytimg.com, googlevideo.com)..."
                  className="flex-1 rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-1.5 text-xs font-mono outline-none focus:border-amber-400"
                />
                <button
                  type="submit"
                  className="px-3.5 py-1.5 rounded-xl bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/40 text-amber-100 text-xs font-semibold flex items-center gap-1 shrink-0"
                >
                  <Plus className="w-3.5 h-3.5" /> Добавить
                </button>
              </form>

              <div className="flex flex-wrap gap-1.5 max-h-40 overflow-y-auto">
                {(z.domains || []).map((d) => (
                  <span key={d} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-amber-500/10 border border-amber-400/30 text-xs font-mono text-amber-100">
                    {d}
                    <button
                      type="button"
                      onClick={() => runAction('Удаление домена...', () => api.deleteSiteRule(d))}
                      className="text-slate-400 hover:text-rose-300"
                      title="Убрать из DPI-Direct"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </span>
                ))}
                {(z.domains || []).length === 0 && (
                  <span className="text-xs text-slate-500">Домены пока не добавлены — введите нужные вручную или назначьте группу во вкладке «Домены и сайты».</span>
                )}
              </div>
            </div>

            {/* Apps in DPI-Direct */}
            <div className="glass-card rounded-2xl p-4 border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <AppWindow className="w-4 h-4 text-amber-400" />
                    Приложения пула DPI-Direct
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Выбранные .exe выходят напрямую мимо VPN под обработкой Zapret. Также доступны во вкладке «Приложения в пулах».
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleBrowseApp}
                  className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 flex items-center gap-1.5 shrink-0"
                >
                  <FolderOpen className="w-3.5 h-3.5" /> Добавить .exe
                </button>
              </div>

              <div className="divide-y divide-slate-800/70 rounded-xl border border-slate-800 bg-slate-950/40 max-h-40 overflow-y-auto">
                {(z.apps || []).map((appPath) => (
                  <div key={appPath} className="px-3 py-2 flex items-center justify-between gap-2 text-xs">
                    <div className="min-w-0">
                      <div className="font-medium text-white truncate">{basename(appPath)}</div>
                      <div className="text-[10px] font-mono text-slate-400 truncate">{appPath}</div>
                    </div>
                    <button
                      type="button"
                      onClick={() => runAction('Снятие приложения...', () => api.assignAppToPool(appPath, 'none'))}
                      className="p-1 text-slate-400 hover:text-rose-300 shrink-0"
                      title="Убрать из DPI-Direct"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
                {(z.apps || []).length === 0 && (
                  <div className="p-4 text-center text-xs text-slate-500">
                    Приложения не назначены (для браузеров обычно достаточно добавить домены слева)
                  </div>
                )}
              </div>
            </div>
          </div>
          </>
          )}
        </>
      )}
    </div>
  )
}
