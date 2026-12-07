import React, { useEffect, useState } from 'react'
import {
  Info, RefreshCw, Download, ExternalLink, CheckCircle2, AlertTriangle,
  Sparkles, Cpu, User, Zap, Lock, ShieldCheck
} from 'lucide-react'
import { api } from '../bridge'

export default function AboutPanel({ state, notify, refreshState, setTab }) {
  const [about, setAbout] = useState(null)
  const [checking, setChecking] = useState(false)
  const [updating, setUpdating] = useState(false)

  const loadAbout = async () => {
    try {
      const data = await api.getAboutInfo()
      setAbout(data)
    } catch {}
  }

  useEffect(() => {
    loadAbout()
  }, [state?.app_update?.checked_at, state?.app_update?.downloading, state?.zapret?.installed_version])

  const upd = about?.update || state?.app_update || {}
  const modules = about?.modules || []

  const handleCheckUpdate = async () => {
    setChecking(true)
    try {
      const res = await api.checkAppUpdate()
      await loadAbout()
      await refreshState()
      if (res?.update_available) {
        notify(`Доступно обновление Z Open: v${res.current_version} → ${res.latest_version}`)
      } else if (res?.private_or_missing) {
        notify(res.error || 'Репозиторий приватный или релиз ещё не опубликован')
      } else if (res?.latest_version) {
        notify(`Z Open актуален (v${res.current_version})`)
      }
    } catch (e) {
      notify(e?.message || String(e), 'error')
    } finally {
      setChecking(false)
    }
  }

  const handleInstallUpdate = async () => {
    setUpdating(true)
    try {
      const res = await api.downloadAndInstallAppUpdate()
      await loadAbout()
      if (res?.latest_version) {
        notify(`Запущен установщик Z Open ${res.latest_version}`)
      }
    } catch (e) {
      notify(e?.message || String(e), 'error')
    } finally {
      setUpdating(false)
    }
  }

  const openLink = (url) => {
    if (!url) return
    api.openExternalURL(url).catch((e) => notify(e?.message || String(e), 'error'))
  }

  const statusBadge = (status) => {
    switch (status) {
      case 'bundled':
        return 'bg-cyan-500/15 text-cyan-200 border-cyan-400/35'
      case 'installed':
        return 'bg-emerald-500/15 text-emerald-200 border-emerald-400/35'
      default:
        return 'bg-amber-500/15 text-amber-200 border-amber-400/35'
    }
  }

  const statusLabel = (status) => {
    switch (status) {
      case 'bundled':
        return 'В составе сборки'
      case 'installed':
        return 'Установлен'
      default:
        return 'Докачивается'
    }
  }

  return (
    <div className="space-y-5 max-w-5xl">
      {/* Hero Identity Card */}
      <div className="glass-card rounded-2xl p-6 border border-cyan-400/35 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <div className="w-16 h-16 rounded-2xl border border-cyan-400/50 shadow-lg shadow-cyan-500/20 overflow-hidden shrink-0">
            <img src="/favicon.png" alt="Z Open" className="w-full h-full object-cover" />
          </div>
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-2xl font-bold tracking-wider bg-gradient-to-r from-cyan-300 via-sky-200 to-violet-300 bg-clip-text text-transparent">
                {about?.app_name || 'Z Open'}
              </h2>
              <span className="text-xs font-mono px-2.5 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-400/40 text-cyan-200">
                v{about?.version || state?.app_version || '1.0.1'}
              </span>
              <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-slate-900 border border-slate-700 text-slate-300">
                {about?.platform || 'windows/amd64'}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300">
              <span className="flex items-center gap-1.5">
                <User className="w-3.5 h-3.5 text-cyan-400" />
                Автор программы: <span className="font-semibold text-white">{about?.author || 'Vivaldi'}</span>
              </span>
              <span className="flex items-center gap-1.5 text-slate-400">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                Изолированные VPN-пулы (WFP + Wintun) и параллельный DPI-Direct (Zapret)
              </span>
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => openLink(about?.repo_url || 'https://github.com/neft76-design/z-open')}
          className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-200 flex items-center gap-2"
        >
          <ExternalLink className="w-3.5 h-3.5" />
          github.com/neft76-design/z-open
        </button>
      </div>

      {/* App Updater Card */}
      <div className="glass-card rounded-2xl p-5 border border-slate-800 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-white flex items-center gap-2">
              <Download className="w-4 h-4 text-cyan-400" />
              Обновление версий Z Open
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Проверка релизов на GitHub с верификацией SHA-256 и запуском установщика <span className="font-mono text-slate-300">Z-Open-Setup.exe</span>.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={checking || updating || upd.downloading}
              onClick={handleCheckUpdate}
              className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 flex items-center gap-1.5 disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${checking ? 'animate-spin text-cyan-300' : ''}`} />
              Проверить обновления
            </button>

            {upd.update_available && (
              <button
                type="button"
                disabled={updating || upd.downloading}
                onClick={handleInstallUpdate}
                className="px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-400 to-blue-500 hover:from-cyan-300 hover:to-blue-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 shadow-lg shadow-cyan-500/20 disabled:opacity-50"
              >
                <Download className="w-4 h-4" />
                {updating || upd.downloading ? (upd.download_stage || 'Загрузка...') : `Скачать и установить ${upd.latest_version}`}
              </button>
            )}
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-slate-400">Установленная версия:</span>
              <span className="font-mono font-semibold text-white">v{upd.current_version || about?.version || '1.0.1'}</span>
              {upd.latest_version && (
                <>
                  <span className="text-slate-600">·</span>
                  <span className="text-slate-400">На GitHub:</span>
                  <span className="font-mono font-semibold text-cyan-300">{upd.latest_version}</span>
                </>
              )}
            </div>

            {upd.update_available ? (
              <div className="text-amber-300 flex items-center gap-1.5">
                <Sparkles className="w-3.5 h-3.5 shrink-0" />
                Доступна новая версия {upd.latest_version} ({upd.asset_name || 'Z-Open-Setup.exe'}).
              </div>
            ) : upd.private_or_missing ? (
              <div className="text-slate-300 flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5 text-amber-300 shrink-0" />
                {upd.error}
              </div>
            ) : upd.error ? (
              <div className="text-rose-300 flex items-center gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                {upd.error}
              </div>
            ) : upd.checked ? (
              <div className="text-emerald-300 flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                У вас установлена актуальная версия Z Open.
              </div>
            ) : (
              <div className="text-slate-400 flex items-center gap-1.5">
                <Info className="w-3.5 h-3.5 shrink-0" />
                Нажмите «Проверить обновления», чтобы сверить версию с GitHub Releases.
              </div>
            )}
          </div>

          {upd.release_url && (
            <button
              type="button"
              onClick={() => openLink(upd.release_url)}
              className="text-xs font-mono text-cyan-300 hover:text-cyan-200 flex items-center gap-1 shrink-0"
            >
              Страница релиза <ExternalLink className="w-3 h-3" />
            </button>
          )}
        </div>

        {upd.release_notes && upd.update_available && (
          <pre className="rounded-xl bg-slate-950/70 border border-slate-800 p-3 text-[11px] font-mono text-slate-300 max-h-40 overflow-y-auto whitespace-pre-wrap">
            {upd.release_notes}
          </pre>
        )}
      </div>

      {/* Bundled & Downloadable Modules */}
      <div className="glass-card rounded-2xl p-5 border border-slate-800 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-white flex items-center gap-2">
              <Cpu className="w-4 h-4 text-violet-400" />
              Модули и компоненты в сборке
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Транспортные движки, ядерная изоляция и модуль обхода DPI с указанием версий и авторов.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-400">{modules.length} модулей</span>
        </div>

        <div className="divide-y divide-slate-800/80 rounded-xl border border-slate-800 bg-slate-950/50 overflow-hidden">
          {modules.map((m) => {
            const isDpi = m.name.includes('DPI-Direct')
            return (
              <div key={m.name} className={`p-3.5 flex flex-wrap items-start justify-between gap-3 ${isDpi ? 'bg-amber-950/15' : 'hover:bg-slate-900/40'}`}>
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-sm text-white flex items-center gap-1.5">
                      {isDpi && <Zap className="w-3.5 h-3.5 text-amber-400 shrink-0" />}
                      {m.name}
                    </span>
                    <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-200">
                      {m.version}
                    </span>
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${statusBadge(m.status)}`}>
                      {statusLabel(m.status)}
                    </span>
                    <span className="text-[10px] font-mono text-slate-500">
                      {m.component} · {m.license}
                    </span>
                  </div>
                  <div className="text-xs text-slate-300">
                    Автор / проект: <span className="text-white font-medium">{m.author}</span>
                  </div>
                  <div className="text-[11px] text-slate-400">{m.description}</div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {isDpi && setTab && (
                    <button
                      type="button"
                      onClick={() => setTab('zapret')}
                      className="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/40 text-amber-100 text-[11px] font-medium"
                    >
                      Открыть DPI-Direct
                    </button>
                  )}
                  {m.url && (
                    <button
                      type="button"
                      onClick={() => openLink(m.url)}
                      title={m.url}
                      className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-cyan-200"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
