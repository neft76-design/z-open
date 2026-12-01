import React, { useState } from 'react'
import { X, Shield, Cpu, Terminal } from 'lucide-react'

const PROTOCOLS = [
  { id: 'vless', label: 'VLESS', engine: 'xray', defPort: 443 },
  { id: 'vmess', label: 'VMess', engine: 'xray', defPort: 443 },
  { id: 'trojan', label: 'Trojan', engine: 'xray', defPort: 443 },
  { id: 'shadowsocks', label: 'Shadowsocks', engine: 'xray', defPort: 8388 },
  { id: 'hysteria2', label: 'Hysteria2', engine: 'singbox', defPort: 443 },
  { id: 'tuic', label: 'TUIC v5', engine: 'singbox', defPort: 443 },
  { id: 'wireguard', label: 'WireGuard', engine: 'singbox', defPort: 51820 },
  { id: 'amneziawg', label: 'AmneziaWG 2.0', engine: 'singbox', defPort: 51820 },
  { id: 'socks5', label: 'SOCKS5', engine: 'xray', defPort: 1080 },
  { id: 'http', label: 'HTTP / HTTPS', engine: 'xray', defPort: 8080 },
]

export default function ManualServerModal({ onClose, onSave }) {
  const [form, setForm] = useState({
    name: '',
    protocol: 'vless',
    address: '',
    port: 443,
    credential: '',
    username: '',
    method: 'aes-256-gcm',
    transport: 'xhttp',
    security: 'tls',
    sni: '',
    host: '',
    path: '/',
    mode: 'auto',
    fingerprint: 'chrome',
    alpn: '',
    flow: '',
    public_key: '',
    short_id: '',
    preshared_key: '',
    wg_address: '10.0.0.2/32',
    wg_allowed_ips: '0.0.0.0/0',
    wg_mtu: 1420,
    obfs_type: '',
    obfs_password: '',
    up_mbps: 0,
    down_mbps: 0,
    allow_insecure: false,
    raw_conf: '',
    jc: 5,
    jmin: 10,
    jmax: 50,
    s1: 0,
    s2: 0,
    h1: '',
    h2: '',
    h3: '',
    h4: '',
    i1: '',
  })
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState('')

  const setField = (k, v) => setForm((prev) => ({ ...prev, [k]: v }))

  const pickProtocol = (p) => {
    setForm((prev) => ({
      ...prev,
      protocol: p.id,
      port: p.defPort,
      transport: p.id === 'vless' ? 'xhttp' : 'tcp',
      security: ['socks5', 'http', 'shadowsocks'].includes(p.id) ? 'none' : 'tls',
    }))
  }

  const submit = async (e) => {
    e.preventDefault()
    setErr('')
    setSaving(true)
    try {
      await onSave({
        ...form,
        port: Number(form.port) || 443,
        wg_mtu: Number(form.wg_mtu) || 0,
        up_mbps: Number(form.up_mbps) || 0,
        down_mbps: Number(form.down_mbps) || 0,
        jc: Number(form.jc) || 0,
        jmin: Number(form.jmin) || 0,
        jmax: Number(form.jmax) || 0,
        s1: Number(form.s1) || 0,
        s2: Number(form.s2) || 0,
      })
      onClose()
    } catch (ex) {
      setErr(ex?.message || String(ex))
    } finally {
      setSaving(false)
    }
  }

  const isWG = form.protocol === 'wireguard' || form.protocol === 'amneziawg'

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-md p-4">
      <div className="glass-panel w-full max-w-3xl max-h-[90vh] flex flex-col rounded-2xl border border-cyan-400/25 shadow-2xl shadow-cyan-950/40">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800/80">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-cyan-500/15 border border-cyan-400/30 text-cyan-300">
              <Cpu className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-white">Добавить профиль сервера вручную</h3>
              <p className="text-xs text-slate-400">Все ключи запечатываются в Windows LocalMachine DPAPI</p>
            </div>
          </div>
          <button onClick={onClose} className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800">
            <X className="w-5 h-5" />
          </button>
        </div>

        <form onSubmit={submit} className="p-6 overflow-y-auto space-y-5">
          <div>
            <label className="block text-xs uppercase tracking-wider text-slate-400 mb-2">Протокол и движок</label>
            <div className="grid grid-cols-5 gap-2">
              {PROTOCOLS.map((p) => {
                const active = form.protocol === p.id
                return (
                  <button
                    type="button"
                    key={p.id}
                    onClick={() => pickProtocol(p)}
                    className={`px-2.5 py-2 rounded-xl border text-left transition ${
                      active
                        ? 'bg-cyan-500/20 border-cyan-400 text-cyan-100 shadow-lg shadow-cyan-500/10'
                        : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:border-slate-600'
                    }`}
                  >
                    <div className="text-xs font-semibold">{p.label}</div>
                    <div className="text-[10px] font-mono text-slate-400 uppercase">{p.engine}</div>
                  </button>
                )
              })}
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Название в списке</label>
              <input
                value={form.name}
                onChange={(e) => setField('name', e.target.value)}
                placeholder="Напр. NL-Gateway"
                className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm focus:border-cyan-400 outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Адрес / IP сервера</label>
              <input
                value={form.address}
                onChange={(e) => setField('address', e.target.value)}
                placeholder="vpn.example.com"
                required={!isWG || !form.raw_conf}
                className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono focus:border-cyan-400 outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Порт</label>
              <input
                type="number"
                min="1"
                max="65535"
                value={form.port}
                onChange={(e) => setField('port', e.target.value)}
                className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono focus:border-cyan-400 outline-none"
              />
            </div>
          </div>

          {['vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic', 'socks5', 'http'].includes(form.protocol) && (
            <div className="grid grid-cols-2 gap-3">
              {['tuic', 'socks5', 'http'].includes(form.protocol) && (
                <div>
                  <label className="block text-xs text-slate-400 mb-1">
                    {form.protocol === 'tuic' ? 'TUIC UUID' : 'Логин (опционально)'}
                  </label>
                  <input
                    value={form.username}
                    onChange={(e) => setField('username', e.target.value)}
                    className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono focus:border-cyan-400 outline-none"
                  />
                </div>
              )}
              <div>
                <label className="block text-xs text-slate-400 mb-1">
                  {form.protocol === 'vless' || form.protocol === 'vmess' ? 'UUID' : 'Пароль / Secret'}
                </label>
                <input
                  type="password"
                  value={form.credential}
                  onChange={(e) => setField('credential', e.target.value)}
                  className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono focus:border-cyan-400 outline-none"
                />
              </div>
              {form.protocol === 'shadowsocks' && (
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Метод шифрования</label>
                  <input
                    value={form.method}
                    onChange={(e) => setField('method', e.target.value)}
                    placeholder="aes-256-gcm / chacha20-ietf-poly1305"
                    className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono focus:border-cyan-400 outline-none"
                  />
                </div>
              )}
            </div>
          )}

          {['vless', 'vmess', 'trojan'].includes(form.protocol) && (
            <div className="grid grid-cols-4 gap-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Транспорт</label>
                <select
                  value={form.transport}
                  onChange={(e) => setField('transport', e.target.value)}
                  className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm focus:border-cyan-400 outline-none"
                >
                  <option value="xhttp">xhttp</option>
                  <option value="tcp">tcp (raw)</option>
                  <option value="ws">ws</option>
                  <option value="grpc">grpc</option>
                  <option value="httpupgrade">httpupgrade</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Защита (Security)</label>
                <select
                  value={form.security}
                  onChange={(e) => setField('security', e.target.value)}
                  className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm focus:border-cyan-400 outline-none"
                >
                  <option value="tls">TLS</option>
                  <option value="reality">Reality</option>
                  <option value="none">None</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">SNI</label>
                <input
                  value={form.sni}
                  onChange={(e) => setField('sni', e.target.value)}
                  placeholder="example.com"
                  className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono focus:border-cyan-400 outline-none"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Path / Mode</label>
                <input
                  value={form.path}
                  onChange={(e) => setField('path', e.target.value)}
                  placeholder="/"
                  className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono focus:border-cyan-400 outline-none"
                />
              </div>
            </div>
          )}

          {form.security === 'reality' && ['vless', 'trojan'].includes(form.protocol) && (
            <div className="grid grid-cols-3 gap-3 p-3 rounded-xl bg-violet-950/20 border border-violet-500/30">
              <div>
                <label className="block text-xs text-violet-300 mb-1">Reality Public Key (pbk)</label>
                <input
                  value={form.public_key}
                  onChange={(e) => setField('public_key', e.target.value)}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs font-mono"
                />
              </div>
              <div>
                <label className="block text-xs text-violet-300 mb-1">Short ID (sid)</label>
                <input
                  value={form.short_id}
                  onChange={(e) => setField('short_id', e.target.value)}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs font-mono"
                />
              </div>
              <div>
                <label className="block text-xs text-violet-300 mb-1">Flow / uTLS fp</label>
                <input
                  value={form.flow}
                  onChange={(e) => setField('flow', e.target.value)}
                  placeholder="xtls-rprx-vision"
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs font-mono"
                />
              </div>
            </div>
          )}

          {form.protocol === 'hysteria2' && (
            <div className="grid grid-cols-4 gap-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">SNI</label>
                <input value={form.sni} onChange={(e) => setField('sni', e.target.value)} className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono" />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Obfs (salamander)</label>
                <input value={form.obfs_type} onChange={(e) => setField('obfs_type', e.target.value)} className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono" />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Up Mbps</label>
                <input type="number" value={form.up_mbps} onChange={(e) => setField('up_mbps', e.target.value)} className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono" />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Down Mbps</label>
                <input type="number" value={form.down_mbps} onChange={(e) => setField('down_mbps', e.target.value)} className="w-full rounded-xl bg-slate-950/80 border border-slate-800 px-3 py-2 text-sm font-mono" />
              </div>
            </div>
          )}

          {isWG && (
            <div className="space-y-3 p-3.5 rounded-xl bg-slate-950/60 border border-slate-800">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">PrivateKey</label>
                  <input type="password" value={form.credential} onChange={(e) => setField('credential', e.target.value)} className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-1.5 text-xs font-mono" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Peer PublicKey</label>
                  <input value={form.public_key} onChange={(e) => setField('public_key', e.target.value)} className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-1.5 text-xs font-mono" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Local Address CIDR</label>
                  <input value={form.wg_address} onChange={(e) => setField('wg_address', e.target.value)} className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-1.5 text-xs font-mono" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">AllowedIPs / MTU</label>
                  <input value={form.wg_allowed_ips} onChange={(e) => setField('wg_allowed_ips', e.target.value)} className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-1.5 text-xs font-mono" />
                </div>
              </div>
              {form.protocol === 'amneziawg' && (
                <div className="grid grid-cols-6 gap-2 pt-2 border-t border-slate-800">
                  <div>
                    <label className="block text-[10px] text-emerald-300">Jc</label>
                    <input type="number" value={form.jc} onChange={(e) => setField('jc', e.target.value)} className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-xs font-mono" />
                  </div>
                  <div>
                    <label className="block text-[10px] text-emerald-300">Jmin</label>
                    <input type="number" value={form.jmin} onChange={(e) => setField('jmin', e.target.value)} className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-xs font-mono" />
                  </div>
                  <div>
                    <label className="block text-[10px] text-emerald-300">Jmax</label>
                    <input type="number" value={form.jmax} onChange={(e) => setField('jmax', e.target.value)} className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-xs font-mono" />
                  </div>
                  <div>
                    <label className="block text-[10px] text-emerald-300">S1</label>
                    <input type="number" value={form.s1} onChange={(e) => setField('s1', e.target.value)} className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-xs font-mono" />
                  </div>
                  <div>
                    <label className="block text-[10px] text-emerald-300">S2</label>
                    <input type="number" value={form.s2} onChange={(e) => setField('s2', e.target.value)} className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-xs font-mono" />
                  </div>
                  <div>
                    <label className="block text-[10px] text-emerald-300">H1</label>
                    <input value={form.h1} onChange={(e) => setField('h1', e.target.value)} placeholder="100-200" className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 text-xs font-mono" />
                  </div>
                </div>
              )}
              <div>
                <label className="block text-xs text-slate-400 mb-1 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5" /> Или вставьте полный текст .conf (AWG 1.0 / 2.0 / WG)
                </label>
                <textarea
                  rows={3}
                  value={form.raw_conf}
                  onChange={(e) => setField('raw_conf', e.target.value)}
                  placeholder="[Interface]&#10;PrivateKey = ...&#10;[Peer]..."
                  className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs font-mono"
                />
              </div>
            </div>
          )}

          {err && (
            <div className="rounded-xl bg-rose-950/60 border border-rose-500/40 px-4 py-2.5 text-xs text-rose-200">
              {err}
            </div>
          )}

          <div className="flex items-center justify-between pt-2">
            <label className="flex items-center gap-2 text-xs text-slate-400 cursor-pointer">
              <input
                type="checkbox"
                checked={form.allow_insecure}
                onChange={(e) => setField('allow_insecure', e.target.checked)}
                className="rounded border-slate-700 bg-slate-900"
              />
              AllowInsecure TLS (только для самоподписанных сертификатов)
            </label>
            <div className="flex gap-2">
              <button type="button" onClick={onClose} className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-sm">
                Отмена
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-5 py-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-semibold text-sm flex items-center gap-2 shadow-lg shadow-cyan-500/20"
              >
                <Shield className="w-4 h-4" />
                {saving ? 'Сохранение...' : 'Запечатать в DPAPI'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  )
}
