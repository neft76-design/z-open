import React, { useEffect, useState } from 'react'
import {
  X, Layers, Check, ClipboardPaste, FileUp, KeyRound, Sliders,
  Sparkles, ShieldCheck, Globe, ChevronRight, ChevronLeft, FolderOpen, Zap
} from 'lucide-react'
import { api } from '../bridge'

const COLORS = [
  { id: 'cyan', label: 'Кибер-циан', cls: 'bg-cyan-400' },
  { id: 'violet', label: 'Неон-виолет', cls: 'bg-violet-400' },
  { id: 'emerald', label: 'Изумруд', cls: 'bg-emerald-400' },
  { id: 'amber', label: 'Янтарь', cls: 'bg-amber-400' },
]

const PROTO_CHOICES = [
  { id: 'vless', label: 'VLESS', port: 443 },
  { id: 'amneziawg', label: 'AmneziaWG', port: 51820 },
  { id: 'wireguard', label: 'WireGuard', port: 51820 },
  { id: 'hysteria2', label: 'Hysteria2', port: 443 },
  { id: 'tuic', label: 'TUIC', port: 443 },
  { id: 'trojan', label: 'Trojan', port: 443 },
  { id: 'vmess', label: 'VMess', port: 443 },
  { id: 'shadowsocks', label: 'Shadowsocks', port: 8388 },
  { id: 'socks', label: 'SOCKS5', port: 1080 },
]

export default function CreatePoolModal({
  isFirstPool,
  existingPoolCount,
  systemWideDefault = true,
  elevated,
  servers,
  runningApps,
  installedApps,
  onClose,
  onStateUpdated,
  onToast,
}) {
  const [step, setStep] = useState(1)
  const [name, setName] = useState(isFirstPool ? 'Основной VPN-пул' : `Изолированный пул ${existingPoolCount + 1}`)
  const [color, setColor] = useState(isFirstPool ? 'cyan' : 'violet')
  const isGlobalPrimary = isFirstPool && systemWideDefault

  // Step 1: Key & protocol auto-detection
  const [keyMode, setKeyMode] = useState(servers.length > 0 ? 'existing' : 'paste')
  const [serverId, setServerId] = useState(servers[0]?.id || '')
  const [rawKey, setRawKey] = useState('')
  const [preview, setPreview] = useState(null)
  const [pickedSummary, setPickedSummary] = useState(() => {
    const s = servers[0]
    return s ? { name: s.name, protocol: s.protocol, engine: s.engine, summary: s.redacted_summary } : null
  })
  const [manual, setManual] = useState({
    name: '', protocol: 'vless', address: '', port: 443,
    credential: '', transport: 'xhttp', security: 'tls', sni: '', public_key: '', short_id: '',
    wg_address: '10.8.0.2/24', jc: 4, jmin: 10, jmax: 50, s1: 15, s2: 20, h1: '100-200',
  })

  // Step 2: Applications (in global primary mode: optional DIRECT exclusions; otherwise: apps bound to this pool)
  const [selectedApps, setSelectedApps] = useState([])
  const [appSearch, setAppSearch] = useState('')

  // Step 3: Russian Whitelist routing target ('direct' by default, or 'this_pool' to send White List into this VPN pool on startup)
  const [whitelistMode, setWhitelistMode] = useState(isFirstPool ? 'direct' : 'keep')
  const [enableWhitelistApps, setEnableWhitelistApps] = useState(true)

  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (keyMode !== 'paste') return
    const q = rawKey.trim()
    if (!q) {
      setPreview(null)
      return
    }
    const t = setTimeout(() => {
      api.previewKeyInput(q).then(setPreview).catch(() => {})
    }, 180)
    return () => clearTimeout(t)
  }, [rawKey, keyMode])

  const allAppCandidates = (() => {
    const seen = new Set()
    const merged = []
    for (const a of [...(runningApps || []), ...(installedApps || [])]) {
      const k = a.exe_path.toLowerCase()
      if (seen.has(k)) continue
      seen.add(k)
      merged.push(a)
    }
    merged.sort((a, b) => {
      const aBrowser = a.category === 'browser' ? 0 : 1
      const bBrowser = b.category === 'browser' ? 0 : 1
      if (aBrowser !== bBrowser) return aBrowser - bBrowser
      return a.name.localeCompare(b.name)
    })
    const q = appSearch.trim().toLowerCase()
    if (!q) return merged.slice(0, 30)
    return merged.filter((a) => a.name.toLowerCase().includes(q) || a.exe_path.toLowerCase().includes(q)).slice(0, 30)
  })()

  const applyImportedResult = (res) => {
    setServerId(res.server_id)
    setPickedSummary(res.preview)
    setErr('')
    onToast(res.message || 'Ключ добавлен и определён')
    api.getDashboardState().then(onStateUpdated).catch(() => {})
  }

  const handleStep1Next = async () => {
    setErr('')
    if (keyMode === 'existing') {
      if (!serverId) {
        setErr('Выберите сохранённый профиль или добавьте новый ключ')
        return
      }
      const s = servers.find((x) => x.id === serverId)
      if (s) setPickedSummary({ name: s.name, protocol: s.protocol, engine: s.engine, summary: s.redacted_summary })
      setStep(2)
      return
    }
    if (keyMode === 'paste') {
      if (!rawKey.trim()) {
        setErr('Вставьте VPN-ключ, .conf или ссылку подписки')
        return
      }
      setBusy(true)
      try {
        const res = await api.importKeyForWizard(rawKey)
        applyImportedResult(res)
        setStep(2)
      } catch (ex) {
        setErr(ex?.message || String(ex))
      } finally {
        setBusy(false)
      }
      return
    }
    if (keyMode === 'manual') {
      if (!manual.address.trim() || !manual.credential.trim()) {
        setErr('Заполните адрес сервера и ключ/пароль/UUID')
        return
      }
      setBusy(true)
      try {
        const res = await api.addManualServerForWizard({ ...manual, port: Number(manual.port) || 443 })
        applyImportedResult(res)
        setStep(2)
      } catch (ex) {
        setErr(ex?.message || String(ex))
      } finally {
        setBusy(false)
      }
      return
    }
    if (!serverId) {
      setErr('Сначала импортируйте ключ кнопкой выше или переключите способ ввода')
      return
    }
    setStep(2)
  }

  const toggleApp = (exePath) => {
    setSelectedApps((prev) =>
      prev.includes(exePath) ? prev.filter((p) => p !== exePath) : [...prev, exePath],
    )
  }

  const finishWizard = async (activateNow) => {
    setErr('')
    setBusy(true)
    try {
      const nextState = await api.createPoolConfigured({
        name,
        color,
        server_id: serverId,
        apps: isGlobalPrimary ? [] : selectedApps,
        direct_apps: isGlobalPrimary ? selectedApps : [],
        enable_whitelist: whitelistMode !== 'this_pool',
        whitelist_target: whitelistMode,
        whitelist_apps_enabled: enableWhitelistApps,
        activate_now: activateNow,
      })
      onStateUpdated(nextState)
      onToast(
        activateNow
          ? 'Пул создан, системный VPN-туннель и WFP-барьеры активированы'
          : 'Пул создан (не активирован — можно запустить позже кнопкой в шапке)',
      )
      onClose()
    } catch (ex) {
      setErr(ex?.message || String(ex))
      api.getDashboardState().then(onStateUpdated).catch(() => {})
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4">
      <div className="glass-panel w-full max-w-2xl rounded-2xl border border-cyan-400/35 shadow-2xl overflow-hidden">
        {/* Header + Stepper */}
        <div className="px-6 py-4 border-b border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-xl bg-cyan-500/15 border border-cyan-400/35 text-cyan-300">
                <Layers className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-white">
                  {isFirstPool ? 'Мастер настройки первого VPN-пула' : 'Создание нового изолированного пула'}
                </h3>
                <p className="text-xs text-slate-400">Автоопределение протокола · Выбор приложений · Белый список РФ · Активация</p>
              </div>
            </div>
            <button onClick={onClose} className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800">
              <X className="w-5 h-5" />
            </button>
          </div>

          <div className="grid grid-cols-4 gap-2">
            {[
              { n: 1, label: '1. Ключ и протокол' },
              { n: 2, label: '2. Приложения' },
              { n: 3, label: '3. Белый список РФ' },
              { n: 4, label: '4. Активация' },
            ].map((s) => (
              <div
                key={s.n}
                className={`px-2.5 py-1.5 rounded-xl text-[11px] font-mono border text-center transition ${
                  step === s.n
                    ? 'bg-cyan-500/20 border-cyan-400 text-cyan-100 font-semibold'
                    : step > s.n
                      ? 'bg-emerald-500/15 border-emerald-400/40 text-emerald-200'
                      : 'bg-slate-900/70 border-slate-800 text-slate-500'
                }`}
              >
                {s.label}
              </div>
            ))}
          </div>
        </div>

        {/* Body */}
        <div className="p-6 space-y-4 max-h-[72vh] overflow-y-auto">
          {step === 1 && (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Название пула</label>
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Напр. Основной VPN / Работа"
                    className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm focus:border-cyan-400 outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Цветовой маркер</label>
                  <div className="flex gap-1.5 pt-1">
                    {COLORS.map((c) => (
                      <button
                        type="button"
                        key={c.id}
                        onClick={() => setColor(c.id)}
                        className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl border text-xs transition ${
                          color === c.id ? 'border-white/50 bg-slate-800 text-white' : 'border-slate-800 bg-slate-950/60 text-slate-400'
                        }`}
                      >
                        <span className={`w-2.5 h-2.5 rounded-full ${c.cls}`} />
                        {c.label.split('-')[0]}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1.5">Способ добавления VPN-ключа</label>
                <div className="flex flex-wrap gap-1.5">
                  {[
                    { id: 'paste', label: 'Вставить ключ / .conf', icon: KeyRound },
                    { id: 'clipboard', label: 'Из буфера', icon: ClipboardPaste },
                    { id: 'file', label: 'Из файла', icon: FileUp },
                    { id: 'manual', label: 'Вручную', icon: Sliders },
                    ...(servers.length > 0 ? [{ id: 'existing', label: `Сохранённый (${servers.length})`, icon: Layers }] : []),
                  ].map((m) => {
                    const Icon = m.icon
                    return (
                      <button
                        type="button"
                        key={m.id}
                        onClick={async () => {
                          setErr('')
                          setKeyMode(m.id)
                          if (m.id === 'clipboard') {
                            setBusy(true)
                            try {
                              applyImportedResult(await api.importClipboardForWizard())
                            } catch (ex) {
                              setErr(ex?.message || String(ex))
                            } finally {
                              setBusy(false)
                            }
                          } else if (m.id === 'file') {
                            setBusy(true)
                            try {
                              const r = await api.importFileForWizard()
                              if (r?.server_id) applyImportedResult(r)
                            } catch (ex) {
                              setErr(ex?.message || String(ex))
                            } finally {
                              setBusy(false)
                            }
                          }
                        }}
                        className={`px-3 py-1.5 rounded-xl text-xs border flex items-center gap-1.5 transition ${
                          keyMode === m.id
                            ? 'bg-cyan-500/20 border-cyan-400 text-cyan-100 font-semibold'
                            : 'bg-slate-950/70 border-slate-800 text-slate-300 hover:border-slate-700'
                        }`}
                      >
                        <Icon className="w-3.5 h-3.5" /> {m.label}
                      </button>
                    )
                  })}
                </div>
              </div>

              {keyMode === 'paste' && (
                <div className="space-y-2">
                  <textarea
                    rows={4}
                    value={rawKey}
                    onChange={(e) => setRawKey(e.target.value)}
                    placeholder="Вставьте vless://, vmess://, trojan://, ss://, hy2://, tuic://, wg://, awg://, текст WireGuard/AmneziaWG .conf или ссылку подписки https://..."
                    className="w-full rounded-xl bg-slate-950/85 border border-slate-800 p-3 text-xs font-mono focus:border-cyan-400 outline-none"
                  />
                  {preview && (
                    <div className={`rounded-xl border px-3.5 py-2.5 text-xs flex items-center justify-between ${
                      preview.valid
                        ? 'bg-emerald-950/35 border-emerald-400/40 text-emerald-100'
                        : 'bg-amber-950/35 border-amber-400/35 text-amber-200'
                    }`}>
                      {preview.valid ? (
                        <div className="space-y-0.5">
                          <div className="font-semibold flex items-center gap-2">
                            <Sparkles className="w-3.5 h-3.5 text-emerald-300" />
                            Протокол определён: <span className="font-mono uppercase">{preview.protocol}</span>
                            {preview.transport ? <span className="font-mono text-slate-300">({preview.transport}{preview.security ? `+${preview.security}` : ''})</span> : null}
                            <span className="px-1.5 py-0.5 rounded bg-slate-900 text-[10px] font-mono text-cyan-300">
                              ядро: {preview.engine}
                            </span>
                          </div>
                          <div className="font-mono text-[11px] text-slate-300">{preview.summary}</div>
                        </div>
                      ) : (
                        <span>Не удалось распознать ключ: {preview.error}</span>
                      )}
                    </div>
                  )}
                </div>
              )}

              {keyMode === 'manual' && (
                <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-2.5">
                  <div className="grid grid-cols-3 gap-2">
                    <select
                      value={manual.protocol}
                      onChange={(e) => {
                        const p = PROTO_CHOICES.find((x) => x.id === e.target.value)
                        setManual({ ...manual, protocol: e.target.value, port: p ? p.port : 443 })
                      }}
                      className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1.5 text-xs font-mono"
                    >
                      {PROTO_CHOICES.map((p) => (
                        <option key={p.id} value={p.id}>{p.label}</option>
                      ))}
                    </select>
                    <input
                      value={manual.address}
                      onChange={(e) => setManual({ ...manual, address: e.target.value })}
                      placeholder="Хост / IP сервера"
                      className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      type="number"
                      value={manual.port}
                      onChange={(e) => setManual({ ...manual, port: e.target.value })}
                      placeholder="Порт"
                      className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1.5 text-xs font-mono"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      value={manual.credential}
                      onChange={(e) => setManual({ ...manual, credential: e.target.value })}
                      placeholder="UUID / Пароль / Private Key"
                      className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      value={manual.sni || manual.public_key}
                      onChange={(e) => setManual({ ...manual, sni: e.target.value, public_key: e.target.value })}
                      placeholder="SNI или Peer Public Key"
                      className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1.5 text-xs font-mono"
                    />
                  </div>
                </div>
              )}

              {keyMode === 'existing' && (
                <select
                  value={serverId}
                  onChange={(e) => setServerId(e.target.value)}
                  className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2.5 text-xs font-mono"
                >
                  {servers.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name} ({s.protocol.toUpperCase()} · {s.engine}) — {s.redacted_summary}
                    </option>
                  ))}
                </select>
              )}

              {(keyMode === 'clipboard' || keyMode === 'file') && pickedSummary && (
                <div className="rounded-xl border border-emerald-400/40 bg-emerald-950/30 p-3 text-xs text-emerald-100">
                  Импортирован профиль <b>{pickedSummary.name}</b> ({pickedSummary.protocol?.toUpperCase()} · {pickedSummary.engine})
                </div>
              )}
            </>
          )}

          {step === 2 && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-sm font-semibold text-white">
                    {isGlobalPrimary
                      ? 'Исключения DIRECT (необязательно)'
                      : 'Какие приложения направить в этот пул?'}
                  </div>
                  <div className="text-xs text-slate-400">
                    {isGlobalPrimary
                      ? 'Весь трафик Windows при загрузке пойдёт через этот пул (pool1) автоматически. Ниже можно выбрать программы, которые всегда должны идти напрямую (DIRECT), или пропустить шаг.'
                      : isFirstPool
                        ? 'В точечном режиме выберите хотя бы один браузер или программу (можно также донастроить позже во вкладке «Приложения»).'
                        : 'Выберите программы для отдельного VPN-пула или оставьте пустым, если пул используется для доменов / Белого списка.'}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => api.browseExeFile().then((p) => { if (p && !selectedApps.includes(p)) setSelectedApps([...selectedApps, p]) }).catch(() => {})}
                  className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs flex items-center gap-1.5"
                >
                  <FolderOpen className="w-3.5 h-3.5" /> Обзор .exe...
                </button>
              </div>
              <input
                value={appSearch}
                onChange={(e) => setAppSearch(e.target.value)}
                placeholder="Фильтр приложений по имени или пути..."
                className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-1.5 text-xs outline-none focus:border-cyan-400"
              />
              <div className="max-h-56 overflow-y-auto grid grid-cols-1 sm:grid-cols-2 gap-1.5 pr-1">
                {allAppCandidates.map((app) => {
                  const picked = selectedApps.includes(app.exe_path)
                  return (
                    <button
                      type="button"
                      key={app.exe_path}
                      onClick={() => toggleApp(app.exe_path)}
                      className={`flex items-center justify-between px-3 py-2 rounded-xl border text-left text-xs transition ${
                        picked
                          ? (isGlobalPrimary ? 'bg-emerald-500/20 border-emerald-400 text-white' : 'bg-cyan-500/20 border-cyan-400 text-white')
                          : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium">{app.name}</div>
                        <div className="truncate text-[10px] font-mono text-slate-500">{app.exe_path}</div>
                      </div>
                      {picked && <Check className={`w-4 h-4 shrink-0 ml-2 ${isGlobalPrimary ? 'text-emerald-300' : 'text-cyan-300'}`} />}
                    </button>
                  )
                })}
              </div>
              <div className={`text-xs font-mono ${isGlobalPrimary ? 'text-emerald-300' : 'text-cyan-300'}`}>
                {isGlobalPrimary
                  ? `Исключений в DIRECT: ${selectedApps.length} (вся остальная система → pool1)`
                  : `Выбрано приложений: ${selectedApps.length}`}
              </div>
            </>
          )}

          {step === 3 && (
            <div className="space-y-3">
              <div className="text-xs text-slate-300">
                По умолчанию <b>Белый список РФ</b> (Госуслуги, банки, маркетплейсы, VK, Яндекс и зоны <span className="font-mono text-emerald-300">.ru / .рф</span>) сразу работает через <b>DIRECT</b>. При желании вы можете пустить его прямо в этот VPN-пул:
              </div>

              {!isFirstPool && (
                <div
                  onClick={() => setWhitelistMode('keep')}
                  className={`rounded-2xl border p-3.5 cursor-pointer transition ${
                    whitelistMode === 'keep' ? 'border-slate-400/60 bg-slate-800/60' : 'border-slate-800 bg-slate-950/50 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-sm text-white">Оставить текущую настройку Белого списка без изменений</div>
                      <div className="text-xs text-slate-400 mt-0.5">По умолчанию Белый список остаётся в DIRECT (или в ранее выбранном пуле).</div>
                    </div>
                    <input type="radio" checked={whitelistMode === 'keep'} onChange={() => setWhitelistMode('keep')} className="w-4 h-4 accent-cyan-400 shrink-0" />
                  </div>
                </div>
              )}

              <div
                onClick={() => setWhitelistMode('direct')}
                className={`rounded-2xl border p-4 cursor-pointer transition ${
                  whitelistMode === 'direct' ? 'border-emerald-400/55 bg-emerald-950/35' : 'border-slate-800 bg-slate-950/50 hover:border-slate-700'
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <Globe className={`w-5 h-5 mt-0.5 ${whitelistMode === 'direct' ? 'text-emerald-300' : 'text-slate-500'}`} />
                    <div>
                      <div className="font-semibold text-sm text-white">
                        Белый список РФ → DIRECT (по умолчанию)
                      </div>
                      <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                        Сразу при старте Windows все российские сервисы Белого списка и домены <span className="font-mono text-emerald-300">.ru / .рф</span> идут напрямую через провайдера с DNS <span className="font-mono">77.88.8.8</span>, а весь остальной трафик системы идёт в VPN.
                      </p>
                    </div>
                  </div>
                  <input type="radio" checked={whitelistMode === 'direct'} onChange={() => setWhitelistMode('direct')} className="w-4 h-4 accent-emerald-400 shrink-0 mt-1" />
                </div>
              </div>

              <div
                onClick={() => setWhitelistMode('this_pool')}
                className={`rounded-2xl border p-4 cursor-pointer transition ${
                  whitelistMode === 'this_pool' ? 'border-cyan-400/55 bg-cyan-950/35' : 'border-slate-800 bg-slate-950/50 hover:border-slate-700'
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <ShieldCheck className={`w-5 h-5 mt-0.5 ${whitelistMode === 'this_pool' ? 'text-cyan-300' : 'text-slate-500'}`} />
                    <div>
                      <div className="font-semibold text-sm text-white">
                        Пустить Белый список РФ в этот пул (при старте пойдёт в VPN)
                      </div>
                      <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                        При загрузке Windows Белый список РФ и зоны <span className="font-mono text-cyan-300">.ru / .рф</span> сразу пойдут через этот VPN-пул вместо DIRECT (<span className="font-mono">localhost</span> всегда остаётся локальным).
                      </p>
                    </div>
                  </div>
                  <input type="radio" checked={whitelistMode === 'this_pool'} onChange={() => setWhitelistMode('this_pool')} className="w-4 h-4 accent-cyan-400 shrink-0 mt-1" />
                </div>
              </div>

              <div
                onClick={() => setEnableWhitelistApps(!enableWhitelistApps)}
                className={`rounded-2xl border p-3.5 cursor-pointer transition flex items-start justify-between gap-3 ${
                  enableWhitelistApps ? 'border-violet-400/50 bg-violet-950/25' : 'border-slate-800 bg-slate-950/50'
                }`}
              >
                <div>
                  <div className="font-semibold text-xs text-white">
                    Включить единый пресет «Приложения Белого списка РФ» (MAX, VK Мессенджер, Яндекс, 2ГИС, КриптоПро, Контур, СБИС, 1С, VK Play, Lesta и др.)
                  </div>
                  <p className="text-[11px] text-slate-300 mt-1 leading-relaxed">
                    Найденные на ПК российские приложения целиком (включая звонки и UDP) автоматически пойдут вместе с Белым списком. Любую программу можно точечно исключить или переназначить во вкладке «Приложения в пулах».
                  </p>
                </div>
                <input
                  type="checkbox"
                  checked={enableWhitelistApps}
                  onChange={(e) => setEnableWhitelistApps(e.target.checked)}
                  onClick={(e) => e.stopPropagation()}
                  className="w-4 h-4 accent-violet-400 shrink-0 mt-0.5"
                />
              </div>

              <div className="rounded-xl border border-cyan-500/30 bg-cyan-950/20 p-3.5 text-xs text-slate-300 leading-relaxed">
                <b className="text-cyan-200">Подсказка:</b> переключить Белый список между <b>DIRECT</b> и любым пулом можно в любой момент прямо на карточке пула в разделе <b>«Пулы и щит»</b>, а отдельные сайты настраиваются во вкладке <b>«Домены и сайты»</b>.
              </div>
            </div>
          )}

          {step === 4 && (
            <div className="space-y-4">
              <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-4 space-y-2 text-xs">
                <div className="font-semibold text-sm text-white flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-cyan-300" />
                  Параметры нового пула готовы
                </div>
                <div className="grid grid-cols-2 gap-2 pt-1 text-slate-300">
                  <div>Название: <b className="text-white">{name}</b></div>
                  <div>Ключ: <b className="text-white">{pickedSummary?.name || 'выбран'}</b> ({pickedSummary?.protocol?.toUpperCase() || '—'})</div>
                  <div>
                    Охват:{' '}
                    <b className="text-white">
                      {isGlobalPrimary
                        ? `Вся система Windows (DIRECT-исключений: ${selectedApps.length})`
                        : `Приложений в пуле: ${selectedApps.length}`}
                    </b>
                  </div>
                  <div>
                    Белый список РФ:{' '}
                    <b className={whitelistMode === 'this_pool' ? 'text-cyan-300' : 'text-emerald-300'}>
                      {whitelistMode === 'this_pool'
                        ? 'В этот пул (VPN при старте)'
                        : whitelistMode === 'keep'
                          ? 'Без изменений'
                          : 'DIRECT (по умолчанию)'}
                    </b>
                  </div>
                </div>
              </div>

              <div className="rounded-2xl border border-cyan-400/35 bg-cyan-950/25 p-4 space-y-2">
                <div className="font-semibold text-sm text-cyan-100">
                  Активировать созданный пул сейчас?
                </div>
                <p className="text-xs text-slate-300">
                  {isGlobalPrimary
                    ? 'При активации устанавливается служба SNCNetworkController с автозапуском при загрузке Windows: весь трафик ПК сразу пойдёт через VPN-туннель, а Белый список и DIRECT — напрямую (если не выбрано иное).'
                    : 'При активации обновляется служба SNCNetworkController, включаются WFP-фильтры и поднимается Wintun-туннель для нового пула.'}
                </p>
                {!elevated && (
                  <p className="text-xs text-amber-300">
                    Примечание: программа запущена без прав администратора — создайте пул без активации, затем нажмите «Права администратора» в шапке.
                  </p>
                )}
                {isFirstPool && !systemWideDefault && selectedApps.length === 0 && (
                  <p className="text-xs text-amber-300">
                    В точечном режиме для первого пула при немедленной активации нужно выбрать хотя бы одно приложение (шаг 2).
                  </p>
                )}
              </div>
            </div>
          )}

          {err && (
            <div className="rounded-xl bg-rose-950/60 border border-rose-500/40 px-3.5 py-2.5 text-xs text-rose-200">
              {err}
            </div>
          )}
        </div>

        {/* Footer navigation */}
        <div className="px-6 py-4 border-t border-slate-800 flex items-center justify-between bg-slate-950/40">
          <div>
            {step > 1 ? (
              <button
                type="button"
                disabled={busy}
                onClick={() => { setErr(''); setStep(step - 1) }}
                className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs flex items-center gap-1.5"
              >
                <ChevronLeft className="w-4 h-4" /> Назад
              </button>
            ) : (
              <button type="button" onClick={onClose} className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs">
                Отмена
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            {step === 1 && (
              <button
                type="button"
                disabled={busy}
                onClick={handleStep1Next}
                className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs flex items-center gap-1.5"
              >
                {busy ? 'Проверка...' : 'Далее: приложения'} <ChevronRight className="w-4 h-4" />
              </button>
            )}
            {step === 2 && (
              <button
                type="button"
                onClick={() => { setErr(''); setStep(3) }}
                className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs flex items-center gap-1.5"
              >
                Далее: Белый список РФ <ChevronRight className="w-4 h-4" />
              </button>
            )}
            {step === 3 && (
              <button
                type="button"
                onClick={() => { setErr(''); setStep(4) }}
                className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs flex items-center gap-1.5"
              >
                Далее: активация <ChevronRight className="w-4 h-4" />
              </button>
            )}
            {step === 4 && (
              <>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => finishWizard(false)}
                  className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200"
                >
                  Создать без активации
                </button>
                <button
                  type="button"
                  disabled={busy || !elevated || (isFirstPool && !systemWideDefault && selectedApps.length === 0)}
                  onClick={() => finishWizard(true)}
                  className="px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-400 to-blue-500 hover:from-cyan-300 hover:to-blue-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 disabled:opacity-45"
                >
                  <Zap className="w-4 h-4" /> {busy ? 'Активация...' : 'Создать и активировать пул'}
                </button>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
