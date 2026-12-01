# Z Open

**Версия:** `1.0.0`  
**Автор:** Vivaldi  
**Репозиторий:** `https://github.com/neft76-design/z-open`  
**Платформа:** Windows 11 x64

**Z Open** (ядро *Secure Network Controller*) — настольный VPN- и DPI-клиент с жёсткой ядерной изоляцией пулов на базе Windows Filtering Platform (WFP), адаптеров `Wintun`, двухдвижкового транспорта (`Xray-core` + `sing-box`) и параллельного контура `DPI-Direct` на базе `Flowseal/zapret-discord-youtube`.

---

## Ключевые возможности

- **До 4 одновременных изолированных VPN-пулов (`SNC-Pool1..4-TUN`)** + явный `DIRECT` + параллельный **`DPI-Direct`**.
- **Системный режим по умолчанию:** при старте Windows весь трафик идёт через `pool1`, тогда как **Белый список РФ** (домены, CDN и 18 десктопных приложений включая MAX, Яндекс, VK, банки, Госуслуги, ЭЦП) выходит напрямую с защищённым Split-DNS (`77.88.8.8` для `DIRECT`, `1.1.1.1` через VPN для остального трафика).
- **Мультипротокольность и DPAPI:** `VLESS` (`xhttp`/`tcp`/`ws`/`grpc`/`httpupgrade`/`TLS`/`Reality`), `VMess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `TUIC`, `WireGuard`, `AmneziaWG 1.0/2.0`, `SOCKS5`, `HTTP/HTTPS`. Ключи и URI шифруются через Windows DPAPI (`LocalMachine`).
- **Параллельный контур `DPI-Direct` (Zapret / Flowseal):**
  - докачивается и обновляется отдельно с официального релиза `Flowseal/zapret-discord-youtube` (включая проверку обновлений);
  - жёстко привязан к физическому адаптеру (`--wf-iface` + `--ipset-exclude`) и не затрагивает VPN-туннели и Белый список РФ;
  - готовые встроенные пресеты **YouTube** (26 доменов + клиенты) и **Discord** (24 домена + клиенты + UDP-голос `19294–19344, 50000–50100`); при выключенном `DPI-Direct` безопасно откатывается в VPN `pool1`;
  - ручной выбор всех стратегий Flowseal и нативный **Быстрый** / **Глубокий** автоподбор поверх работающего VPN (через `IP_UNICAST_IF`) с проверкой `TLS 1.2`, `TLS 1.3` и теста зависания на 16–20 КБ.
- **Раздел «О программе» и обновление версий Z Open:** проверка новых релизов на GitHub (`neft76-design/z-open`), верификация SHA-256 и установка новой версии с перечнем всех модулей сборки.

---

## Модули в сборке

| Модуль | Компонент | Версия | Автор / Проект |
| :--- | :--- | :--- | :--- |
| Z Open Desktop UI | `SNC-Client.exe` (Wails v2 + React 18) | `v1.0.0` | Vivaldi |
| Z Open Core Service & WFP Shield | `snc-service.exe`, `snc-env-guard*.dll` | `v1.0.0` | Vivaldi |
| Xray-core | `xray.exe` | `v26.11.9` | XTLS Project |
| sing-box (extended) | `snc-singbox.exe` | `v1.13.11-extended-2.0.2` | SagerNet / shtorm-7 |
| Wintun L3 Driver | `wintun.dll` | `v0.14.1` | WireGuard LLC (Jason A. Donenfeld) |
| MinHook | встроен в `snc-env-guard.dll` | `v1.3.3` | Tsuda Kageyu |
| DPI-Direct (докачиваемый) | `winws.exe` + `WinDivert64.sys` | динамическая (из релиза Flowseal) | Flowseal (`zapret-discord-youtube`), bol-van (`zapret`), basil00 (`WinDivert`) |

---

## Сборка из исходников (Windows 11 x64)

1. Фронтенд:
   ```powershell
   cd src\client\frontend
   npm install
   npm run build
   ```
2. Модульные тесты и статический анализ:
   ```powershell
   foreach ($d in 'src\core','src\ipc','src\drivers\wfp','src\transports\xray','src\service','src\client','src\installer') {
       Push-Location $d; go vet ./...; go test ./...; Pop-Location
   }
   ```
3. Архитектура, модель угроз, решения и отчёты VM-верификации находятся в [`docs/`](docs/) и [`AGENTS.md`](AGENTS.md). Локальные артефакты сборки и отчёты исключены через [`.gitignore`](.gitignore).
