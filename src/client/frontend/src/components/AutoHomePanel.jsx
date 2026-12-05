import React, { useEffect, useState } from 'react'
import {
  KeyRound, ClipboardPaste, FileUp, Zap, ShieldCheck, RefreshCw,
  CheckCircle2, Trash2, Activity, Globe, ArrowRight, Power
} from 'lucide-react'
import { api } from '../bridge'

export default function AutoHomePanel({
  state,
  runAction,
  notify,
  busyAction,
  setTab,
}) {
  const [keyInput, setKeyInput] = useState('')
  const [preview, setPreview] = useState(null)

  const vpnEnabled = state?.vpn_enabled ?? true
  const pool1 = (state?.pools || [])[0] || null
  const activeServerId = pool1?.server_id || ''
  const servers = state?.servers || []
  const subscriptions = state?.subscriptions || []
  const zapret = state?.zapret || {}
  const isRunning = !!state?.service_running

  useEffect(() => {
    const q = keyInput.trim()
    if (!q) {
      setPreview(null)
      return
    }
    const t = setTimeout(() => {
      api.previewKeyInput(q).then(setPreview).catch(() => {})
    }, 180)
    return () => clearTimeout(t)
  }, [keyInput])

  const handleImportText = (e) => {
    e?.preventDefault()
    if (!keyInput.trim()) return
    runAction('Подключение ключа...', () => api.autoConnectKey(keyInput)).then((res) => {
      if (res) {
        setKeyInput('')
        setPreview(null)
        notify('Ключ сохранён и выбран. Активируйте защиту в меню слева (или примените изменения).')
      }
    })
  }

  const handlePasteClipboard = () => {
    runAction('Чтение буфера...', () => api.autoConnectClipboard()).then((res) => {
      if (res) {
        notify('Ключ из буфера сохранён и выбран для подключения')
      }
    })
  }

  const handleImportFile = () => {
    runAction('Импорт файла...', () => api.autoConnectFile()).then((res) => {
      if (res) {
        notify('Файл конфигурации импортирован и выбран для подключения')
      }
    })
  }

  const handleToggleVPN = () => {
    const next = !vpnEnabled
    runAction('Переключение VPN...', () => api.setVPNEnabled(next)).then((res) => {
      if (res) {
        notify(
          next
            ? 'VPN-туннель включён (примените изменения или активируйте щит)'
            : 'VPN-туннель выключен — можно запускать DPI-Direct без VPN',
        )
      }
    })
  }

  const handleToggleDPI = () => {
    if (!zapret.installed) {
      setTab('zapret')
      return
    }
    const next = !zapret.enabled
    runAction('Переключение DPI-Direct...', () => api.setZapretEnabled(next)).then((res) => {
      if (res) {
        notify(next ? 'DPI-Direct включён' : 'DPI-Direct выключен')
      }
    })
  }

  return (
    <div className="space-y-5 max-w-4xl">
      <div>
        <h2 className="text-xl font-semibold text-white flex items-center gap-2">
          <KeyRound className="w-5 h-5 text-cyan-400" />
          Быстрое подключение (Авто-режим)
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Вставьте VPN-ключ или ссылку подписки — маршрутизация, Белый список РФ и защита от утечек настроены автоматически.
        </p>
      </div>

      {/* Mode Switch Cards: VPN & DPI-Direct */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
        <div className={`glass-card rounded-2xl p-4 border flex items-center justify-between gap-3 transition ${
          vpnEnabled ? 'border-cyan-400/40' : 'border-slate-800 opacity-85'
        }`}>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <ShieldCheck className={`w-4 h-4 shrink-0 ${vpnEnabled ? 'text-cyan-300' : 'text-slate-500'}`} />
              <span className="font-semibold text-sm text-white">VPN-туннель</span>
            </div>
            <div className="text-[11px] text-slate-400 mt-0.5 truncate">
              {vpnEnabled
                ? pool1?.server_name
                  ? `Узел: ${pool1.server_name}`
                  : 'Вставьте ключ или подписку ниже'
                : 'Отключён (доступен автономный DPI-Direct)'}
            </div>
          </div>
          <button
            type="button"
            disabled={!!busyAction}
            onClick={handleToggleVPN}
            className={`px-3 py-1.5 rounded-xl text-xs font-mono font-semibold border shrink-0 transition ${
              vpnEnabled
                ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-100 hover:bg-cyan-500/30'
                : 'bg-slate-800 border-slate-700 text-slate-300 hover:text-white'
            }`}
          >
            {vpnEnabled ? 'ВКЛ' : 'ВЫКЛ'}
          </button>
        </div>

        <div className={`glass-card rounded-2xl p-4 border flex items-center justify-between gap-3 transition ${
          zapret.installed && zapret.enabled ? 'border-amber-400/40' : 'border-slate-800 opacity-90'
        }`}>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Zap className={`w-4 h-4 shrink-0 ${zapret.enabled ? 'text-amber-300' : 'text-slate-500'}`} />
              <span className="font-semibold text-sm text-white">DPI-Direct (Zapret)</span>
            </div>
            <div className="text-[11px] text-slate-400 mt-0.5 truncate">
              {!zapret.installed
                ? 'Компонент не скачан — открыть вкладку DPI-Direct'
                : zapret.enabled
                  ? vpnEnabled
                    ? 'Работает параллельно с VPN'
                    : 'Готов к запуску отдельно без VPN'
                  : 'Выключен (можно запускать отдельно или с VPN)'}
            </div>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              disabled={!!busyAction}
              onClick={handleToggleDPI}
              className={`px-3 py-1.5 rounded-xl text-xs font-mono font-semibold border transition flex items-center gap-1 ${
                !zapret.installed
                  ? 'bg-amber-500/20 border-amber-400/45 text-amber-200 hover:bg-amber-500/30'
                  : zapret.enabled
                    ? 'bg-amber-500/20 border-amber-400/50 text-amber-100 hover:bg-amber-500/30'
                    : 'bg-slate-800 border-slate-700 text-slate-300 hover:text-white'
              }`}
            >
              {!zapret.installed ? (
                <>
                  Настроить <ArrowRight className="w-3.5 h-3.5" />
                </>
              ) : zapret.enabled ? (
                'ВКЛ'
              ) : (
                'ВЫКЛ'
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Key / Subscription Import Box */}
      <div className="glass-card rounded-2xl p-5 border border-cyan-500/30 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-white">Ключ доступа или ссылка подписки</h3>
            <p className="text-xs text-slate-400">
              Поддерживаются VLESS, Reality, XHTTP, Hysteria2, TUIC, AmneziaWG, WireGuard, Trojan, Shadowsocks, VMess и HTTPS-подписки
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={!!busyAction}
              onClick={handlePasteClipboard}
              className="px-3 py-1.5 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/40 text-cyan-100 text-xs font-semibold flex items-center gap-1.5 disabled:opacity-50"
            >
              <ClipboardPaste className="w-3.5 h-3.5" /> Из буфера
            </button>
            <button
              type="button"
              disabled={!!busyAction}
              onClick={handleImportFile}
              className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium flex items-center gap-1.5 disabled:opacity-50"
            >
              <FileUp className="w-3.5 h-3.5" /> Из файла
            </button>
          </div>
        </div>

        <form onSubmit={handleImportText} className="space-y-2.5">
          <textarea
            rows={3}
            value={keyInput}
            onChange={(e) => setKeyInput(e.target.value)}
            placeholder="Вставьте vless://..., hy2://..., awg://..., wg://... или HTTPS-ссылку подписки"
            className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3.5 py-2.5 text-xs font-mono text-slate-100 outline-none focus:border-cyan-400 resize-none"
          />

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs">
              {preview?.valid ? (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-400/35 text-emerald-200">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Распознано: <span className="font-mono font-semibold">{preview.protocol?.toUpperCase()}</span> — {preview.name || preview.summary}
                </span>
              ) : preview?.error ? (
                <span className="text-rose-300 font-mono text-[11px]">{preview.error}</span>
              ) : (
                <span className="text-slate-500 text-[11px]">Ключи шифруются локально через Windows DPAPI и не сохраняются в открытом виде</span>
              )}
            </div>

            <button
              type="submit"
              disabled={!!busyAction || !keyInput.trim()}
              className="px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-400 to-blue-500 hover:from-cyan-300 hover:to-blue-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 shadow-lg shadow-cyan-500/20 disabled:opacity-45"
            >
              <Power className="w-3.5 h-3.5" /> Сохранить и выбрать
            </button>
          </div>
        </form>
      </div>

      {/* Subscriptions & Saved Servers */}
      {(subscriptions.length > 0 || servers.length > 0) && (
        <div className="glass-card rounded-2xl p-5 border border-slate-800 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Globe className="w-4 h-4 text-cyan-400" />
              Доступные узлы ({servers.length})
            </h3>
            {subscriptions.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {subscriptions.map((sub) => (
                  <button
                    key={sub.id}
                    type="button"
                    disabled={!!busyAction}
                    onClick={() => runAction('Обновление подписки...', () => api.refreshSubscription(sub.id)).then((r) => r && notify(r.message))}
                    className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-cyan-200 flex items-center gap-1.5"
                  >
                    <RefreshCw className="w-3 h-3" /> {sub.name} ({sub.count})
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 max-h-64 overflow-y-auto pr-1">
            {servers.map((s) => {
              const selected = activeServerId === s.id
              return (
                <div
                  key={s.id}
                  onClick={() => !busyAction && runAction('Выбор сервера...', () => api.autoSelectServer(s.id)).then(() => {
                    notify(`Выбран сервер: ${s.name}${isRunning ? ' (нажмите «Применить изменения»)' : ''}`)
                  })}
                  className={`cursor-pointer rounded-xl p-3 border flex items-center justify-between gap-2 transition ${
                    selected
                      ? 'bg-cyan-500/15 border-cyan-400/55 shadow-md shadow-cyan-500/10'
                      : 'bg-slate-950/60 border-slate-800/85 hover:border-slate-700'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className={`w-2 h-2 rounded-full shrink-0 ${selected ? 'bg-cyan-400' : 'bg-slate-600'}`} />
                      <span className="text-xs font-semibold text-white truncate">{s.name}</span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-400 mt-0.5 truncate">
                      {s.protocol.toUpperCase()} · {s.engine} · :{s.port}
                      {s.latency_ms >= 0 ? ` · ${s.latency_ms} мс` : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0" onClick={(e) => e.stopPropagation()}>
                    <button
                      type="button"
                      title="Проверить задержку (TCP Ping)"
                      onClick={() => runAction('Проверка пинга...', () => api.pingServer(s.id)).then((ms) => notify(ms >= 0 ? `${s.name}: ${ms} мс` : 'Сервер не отвечает'))}
                      className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 hover:text-cyan-300"
                    >
                      <Activity className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      title="Удалить ключ"
                      onClick={() => runAction('Удаление ключа...', () => api.deleteServer(s.id))}
                      className="p-1.5 rounded-lg bg-slate-900 hover:bg-rose-950/60 text-slate-400 hover:text-rose-300"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}
