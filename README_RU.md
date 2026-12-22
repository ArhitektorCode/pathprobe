# pathprobe

[![CI](https://github.com/ArhitektorCode/pathprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/ArhitektorCode/pathprobe/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/ArhitektorCode/pathprobe)](https://github.com/ArhitektorCode/pathprobe/releases)

[English](README.md) | **Русский**

**Однобинарная CLI-утилита на Go для комплексной диагностики сетевого пути: Path MTU, шейпинг и отложенный дроп UDP, отсечка TLS/TCP на 16–32 КБ и 64 КБ, целостность DNS, QUIC/HTTP3 и подбор SNI для Reality.**

`pathprobe` без Docker, конфигов и внешних зависимостей за 10–15 секунд показывает, где именно ломается или деградирует канал. Утилита работает в двух режимах: **клиентском** (без сервера — сразу с вашего ПК) и **парном** (`serve` на вашем VPS ↔ `check` с ПК или входного узла).

![Демонстрация работы pathprobe](docs/demo.gif)

---

## Зачем нужен `pathprobe`?

Когда VPN, туннель или прямое соединение внезапно «залипает», рвётся через несколько секунд или еле ползёт, причина почти всегда в одной из пяти проблем:

1. **Path MTU / PMTU blackhole** — PPPoE, мобильный оператор или вложенные туннели молча отбрасывают крупные пакеты без возврата ICMP.
2. **Обрыв TLS-потока по объёму (16–32 КБ / 64 КБ)** — рукопожатие проходит успешно, но передача данных зависает или сбрасывается (`RST`/`FIN`) после первых 16–32 КБ.
3. **Отложенный дроп или шейпинг UDP** — первые 2–5 секунд UDP-пакеты проходят, а затем поток режется или деградирует (типично для WireGuard / QUIC на проблемных трассах).
4. **Подмена DNS (spoofing / sinkhole)** — системный резолвер отдаёт поддельные, bogon-адреса или адреса-заглушки по сравнению с DoH.
5. **Неподходящий или слабый SNI для TLS 1.3 / Reality** (нет TLS 1.3, просроченный сертификат, ошибки `5xx`, обрыв на 16 КБ на выбранном домене, либо более низкий скор без ALPN `h2` / со сторонним редиректом).

`pathprobe` проверяет всё это из одного бинарника и выдаёт понятный инженерный вердикт (точный WireGuard MTU, TCP MSS, рекомендацию по транспорту), а также готовые отчёты в `--json` и Markdown (`--md`).

---

## Установка

### 1. Готовые бинарники (рекомендуется)

Скачайте архив под вашу ОС и архитектуру со страницы [GitHub Releases](https://github.com/ArhitektorCode/pathprobe/releases), распакуйте и добавьте `pathprobe` в `PATH`.

Пример быстрой установки на Linux VPS (`amd64`):

```bash
VERSION="0.2.0"
curl -fsSL "https://github.com/ArhitektorCode/pathprobe/releases/download/v${VERSION}/pathprobe_${VERSION}_linux_amd64.tar.gz" \
  | tar -xz pathprobe
chmod +x pathprobe
./pathprobe version
```

### 2. Через `go install` (Go 1.26+)

```bash
go install github.com/ArhitektorCode/pathprobe/cmd/pathprobe@latest
```

### 3. Сборка из исходников

```bash
git clone https://github.com/ArhitektorCode/pathprobe.git
cd pathprobe
CGO_ENABLED=0 go build -trimpath -o pathprobe ./cmd/pathprobe
```

Кросс-компиляция бинарника для Linux VPS прямо с Windows (PowerShell):

```powershell
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="amd64"
go build -trimpath -o pathprobe-linux ./cmd/pathprobe
```

---

## Пошаговая инструкция по работе

### Сценарий 1. Быстрая проверка текущего провайдера (`diag`)

Не требует сервера — просто запустите с локального ПК:

```bash
pathprobe diag
pathprobe diag --verbose
pathprobe diag --only tls16k,quic --json
```

Что проверяет `diag`:
- **`tls16k`** — потоково скачивает 64 КБ чанками по 4 КБ с отдельным сторожевым таймером на каждый чанк. Ловит зависания (`stalled`) и сбросы (`reset`) в зоне 16–32 КБ, а также резкую просадку скорости после первых 16 КБ.
- **`dns`** — сравнивает системный IPv4-резолвер с эталонным RFC 8484 DoH (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`). Ловит подмену на bogon-адреса, `NXDOMAIN`-манипуляции и общие sinkhole-IP.
- **`quic`** — проверяет прохождение QUIC / HTTP/3 по `UDP:443`, разделяя блокировку на рукопожатии (`handshake_failed`), зависание потока (`stream_failed`) и HTTP-ошибки (`http_failed`).

Пример вывода (`pathprobe diag --verbose`):

```text
pathprobe diag  v0.2.0 | 2026-12-22 06:30:06 UTC
------------------------------------------------------------------------------
PROBE   STATUS  TIME    SUMMARY
tls16k  [OK]    6419ms  all 4/4 HTTPS targets transferred 64KB cleanly
dns     [OK]    1879ms  system DNS matches DoH on 5/5 domains
quic    [OK]    1556ms  QUIC/HTTP3 passed on 3/3 targets

Details: tls16k
  TARGET            OUTCOME  TLS/ALPN          BYTES        TTFB    16K/AFTER KB/s  NOTE
  cloudflare-speed  ok       TLS 1.3/http/1.1  65536/65536  1595ms  41007/1380
  jsdelivr-cdn      ok       TLS 1.3/h2        65536/65536  485ms   689/164
  google-cdn        ok       TLS 1.3/h2        65536/65536  620ms   490/279
  hetzner-vps       ok       TLS 1.3/http/1.1  65536/65536  2206ms  98/59

Verdict: Network path looks clean across all executed checks.
  - HTTPS/TLS streams transfer cleanly past the 16-32KB boundary.
  - System DNS responses align with encrypted DoH reference queries.
  - QUIC / HTTP/3 over UDP:443 is reachable without blocking.
```

---

### Сценарий 2. Подбор и проверка SNI для Reality (`sni`)

Можно передавать домены, IP-адреса, `host:port`, CIDR-подсети (например, `/24` соседа вашего VPS) или файл со списком:

```bash
# Проверить конкретные домены
pathprobe sni www.microsoft.com www.apple.com

# Просканировать /24 подсеть вашего VPS и вывести топ-10 лучших SNI
pathprobe sni 203.0.113.0/24 --top 10

# Просканировать список из файла (по одной цели на строку, поддерживаются комментарии '#')
pathprobe sni -f candidates.txt --all --verbose

# Сохранить таблицу в Markdown или JSON
pathprobe sni 203.0.113.0/28 --md
pathprobe sni -f candidates.txt --json
```

Как `sni` проверяет и отбирает цели:
1. Если указан IP или CIDR, сначала извлекает SAN из сертификата, а затем повторно проходит строгую проверку цепочки сертификата уже с найденным именем SNI.
2. Отсеивает цели без **TLS 1.3**, с невалидным или истекающим (`<24ч`) сертификатом, с ошибками HTTP `5xx` (или без HTTP-ответа), а также при обрыве/зависании передачи данных.
3. Скачивает не менее `--min-bytes` (по умолчанию `32 КБ`) прямо из вашей текущей сети — **сразу отбраковывая SNI с отсечкой 16–32 КБ**.
4. Ранжирует прошедших кандидатов по шкале `0..100` с учётом бонуса за **ALPN `h2`**, RTT, объёма скачанного payload, срока действия сертификата и отсутствия редиректов на сторонние домены.

---

### Сценарий 3. Парная проверка трассы «Ваш ПК ↔ Ваш VPS» (`serve` ↔ `check`)

Главный режим `pathprobe`: проверяет **конкретно ваш канал до вашего VPS** (PMTU, поведение UDP в динамике 12 секунд и потоковый TLS/TCP 256 КБ). Агент запускается одной командой и сам завершается после периода неактивности.

#### Шаг 1. Откройте один порт (TCP + UDP) на VPS

По умолчанию агент использует порт **`47900` (и TCP, и UDP)**. Откройте его на время теста в фаерволе VPS / панели хостера:

```bash
# Пример для UFW (Debian/Ubuntu)
sudo ufw allow 47900/tcp
sudo ufw allow 47900/udp
```

*(После завершения диагностики правила можно удалить. Можно также задать любой другой открытый порт через `--listen :ПОРТ`.)*

#### Шаг 2. Запустите агент на VPS

```bash
./pathprobe serve
```

Агент сгенерирует одноразовый токен, эфемерный ECDSA P-256 сертификат и выведет готовую команду для клиента:

```text
pathprobe serve v0.2.0
  Listen (TCP/TLS + UDP): [::]:47900
  Token:                  a8f19c4e72b041d5e91f0c3a6d482b10
  TLS SHA-256 Pin:        219b2ae8351cd30636f695bc2f5bd0dc25eb91b35789cfbefc6ece88ee0e8e33
  Idle auto-shutdown:     10m0s

Run on your client:
  pathprobe check <SERVER_IP>:47900 --token a8f19c4e72b041d5e91f0c3a6d482b10 --pin 219b2ae8351cd30636f695bc2f5bd0dc25eb91b35789cfbefc6ece88ee0e8e33

Press Ctrl+C to stop.
```

#### Шаг 3. Запустите `check` на локальном ПК (или на промежуточном Entry-сервере)

Подставьте реальный IP или домен вашего VPS вместо `<SERVER_IP>` и выполните команду:

```bash
pathprobe check 203.0.113.10:47900 \
  --token a8f19c4e72b041d5e91f0c3a6d482b10 \
  --pin 219b2ae8351cd30636f695bc2f5bd0dc25eb91b35789cfbefc6ece88ee0e8e33 \
  --verbose
```

*(Токен можно также передать через переменную окружения `PATHPROBE_TOKEN`, чтобы он не сохранялся в истории терминала.)*

Пример результата:

```text
pathprobe check  target 203.0.113.10:47900 | v0.2.0 | 2026-12-22 06:30:09 UTC
------------------------------------------------------------------------------
PROBE       STATUS  TIME     SUMMARY
pmtu        [OK]    24ms     working Path MTU = 1500 bytes (WireGuard MTU <= 1440, TCP MSS <= 1460)
udp         [OK]    13004ms  UDP clean over 12s: 120/120 packets (0.0% loss, avg 34.2ms, p95 39.1ms, jitter 1.4ms)
tcppayload  [OK]    185ms    transferred 256KB over TLS 1.3 cleanly (TTFB 36ms, avg 1680 KB/s)

Details: pmtu
  MTU   UDP PAYLOAD  OUTCOME  RTT
  1200  1172B        ok       34ms
  1500  1472B        ok       35ms

Details: udp (per-window timeline)
  WINDOW  RECV/SENT  LOSS  AVG RTT  P95 RTT  JITTER
  0.0s    10/10      0.0%  34.0ms   38.5ms   1.3ms
  1.0s    10/10      0.0%  34.5ms   39.1ms   1.5ms
  ...

Details: tcppayload
  TARGET              OUTCOME  TLS      PIN       BYTES          TTFB  16K/AFTER KB/s  NOTE
  203.0.113.10:47900  ok       TLS 1.3  verified  262144/262144  36ms  820/1840

Verdict: End-to-end path to VPS looks clean across all executed checks.
  - UDP Path MTU is 1500 bytes (WireGuard MTU 1440, TCP MSS 1460).
  - UDP stream remained stable over the full measurement window.
  - TCP/TLS payload stream completed cleanly without cutoff.

Recommendations:
  * UDP path supports WireGuard/AmneziaWG/Hysteria2; configure WireGuard MTU=1440 and TCP MSS=1460.
```

#### Шаг 4. Как интерпретировать вердикт и что делать дальше

| Результат проверки | Что это означает | Практическое действие |
| --- | --- | --- |
| `pmtu`: Path MTU `< 1480` (например `1380`) | На пути есть PPPoE, LTE или туннельные заголовки | Пропишите в конфиге WireGuard `MTU = <рекомендованный>` (например `1320`) и включите TCP MSS clamping (`--clamp-mss-to-pmtu`). |
| `udp`: обрыв на 2–5-й секунде, `tcppayload`: `[OK]` | Stateful UDP DPI режет длительные UDP-сессии, но TCP чист | Не используйте чистый WireGuard/QUIC на этом плече; переходите на TCP-транспорт (`VLESS+Reality`, `XHTTP`). |
| `udp`: 100% потерь | UDP закрыт фаерволом VPS или полностью заблокирован на маршруте | Проверьте, что UDP-порт открыт на VPS; если открыт, но пакеты не идут — используйте TCP-транспорты. |
| `tcppayload`: обрыв в зоне `16-32KB` или `64KB` | Прямой TLS/TCP до IP этого VPS обрывается по объёму | Подберите чистый SNI через `pathprobe sni` для Reality, используйте `XHTTP` или смените ASN/хостера VPS. |
| Все три пробы `[OK]` | Чистый маршрут по обоим транспортам | Можно использовать WireGuard, AmneziaWG, Hysteria2 и TCP-протоколы с выданным значением MTU. |

---

### Сценарий 4. Экспорт отчётов (`--json` и `--md`)

Все диагностические команды (`diag`, `sni`, `check`) поддерживают экспорт:

```bash
# Готовый Markdown-отчёт для GitHub Issues, заметок или Telegram
pathprobe check 203.0.113.10:47900 --token "$PATHPROBE_TOKEN" --pin "$PIN" --md > report.md

# Структурированный JSON для скриптов и мониторинга
pathprobe diag --json | jq '.overall_status, .verdict'
```

*(Флаги `--json` и `--md` взаимоисключающие.)*

---

## Справочник флагов

### Глобальные флаги

| Флаг | По умолчанию | Описание |
| --- | --- | --- |
| `--json` | `false` | Вывод в структурированном JSON |
| `--md` | `false` | Вывод таблицами в GitHub-Flavored Markdown |
| `--no-color` | `false` | Отключить ANSI-цвета (также учитывается переменная `NO_COLOR`) |
| `-v, --verbose` | `false` | Показывать подробные таблицы даже для прошедших `[OK]` проб |

### `pathprobe diag`

| Флаг | По умолчанию | Описание |
| --- | --- | --- |
| `--only` | `tls16k,dns,quic` | Список проб через запятую |
| `--timeout` | `5s` | Таймаут подключения и запроса на одну цель |
| `--chunk-timeout` | `4s` | Таймаут ожидания очередного чанка в `tls16k` |
| `--target-bytes` | `65536` | Объём скачиваемых данных в `tls16k` (байты) |
| `--tls-targets` | встроенный список | Свои HTTPS URL для пробы `tls16k` |
| `--dns-domains` | 5 стабильных доменов | Свои домены для сравнения системного DNS с DoH |
| `--doh-url` | `https://1.1.1.1/dns-query`, `https://8.8.8.8/dns-query`, `https://9.9.9.9/dns-query` | Свои RFC 8484 DoH URL-эндпоинты |
| `--quic-targets` | встроенный список | Свои HTTPS URL для проверки QUIC/HTTP3 |
| `--sequential` | `false` | Запускать пробы последовательно вместо параллельного запуска |

### `pathprobe sni [target...]`

| Флаг | По умолчанию | Описание |
| --- | --- | --- |
| `-f, --file` | — | Файл со списком доменов, IP или CIDR (по одному на строку) |
| `--port` | `443` | Порт по умолчанию, если в цели не указан `:port` |
| `--concurrency` | `32` | Максимальное число параллельных воркеров |
| `--timeout` | `6s` | Таймаут TCP + TLS рукопожатия на цель |
| `--chunk-timeout` | `3s` | Таймаут чанка при проверке передачи >32 КБ |
| `--min-bytes` | `32768` | Минимум байт для подтверждения отсутствия 16KB-обрыва |
| `--max-hosts` | `1024` | Ограничение на число развёрнутых адресов из CIDR/списков |
| `--top` | `10` | Сколько лучших подходящих кандидатов выводить (игнорируется с `--all`) |
| `--all` | `false` | Показывать также отбракованные цели с причинами отказа |

### `pathprobe serve`

| Флаг | По умолчанию | Описание |
| --- | --- | --- |
| `--listen` | `:47900` | Адрес прослушивания TCP/TLS + UDP (`host:port`) |
| `--token` | случайный 32-hex | Токен аутентификации (генерируется автоматически, если не задан) |
| `--idle-timeout` | `10m` | Автовыход при простое (`0` отключает автовыход) |
| `--max-payload` | `4194304` (4 МиБ) | Максимальный размер ответа `/v1/payload` |
| `--max-udp-pps` | `400` | Лимит UDP-ответов в секунду (token bucket) |

### `pathprobe check <host[:port]>`

| Флаг | По умолчанию | Описание |
| --- | --- | --- |
| `--token` | `$PATHPROBE_TOKEN` | Токен от `pathprobe serve` (обязателен) |
| `--pin` | — | SHA-256 отпечаток сертификата агента (из вывода `serve`) |
| `--port` | `47900` | Порт по умолчанию, если не указан в цели |
| `--only` | `pmtu,udp,tcppayload` | Какие парные пробы запускать |
| `--timeout` | `5s` | Таймаут TCP/TLS подключения |
| `--chunk-timeout` | `4s` | Таймаут чанка в `tcppayload` |
| `--min-mtu` | `1200` | Нижняя граница поиска MTU (`576..1600`) |
| `--max-mtu` | `1500` | Верхняя граница поиска MTU (`576..1600`) |
| `--udp-duration` | `12s` | Длительность потоковой проверки UDP по окнам |
| `--udp-interval` | `100ms` | Интервал между UDP-пакетами |
| `--payload-bytes` | `262144` (256 КБ) | Объём скачиваемого payload в `tcppayload` |
| `--concurrent` | `false` | Запускать парные пробы параллельно (по умолчанию выключено, чтобы пробы не искажали замеры друг друга) |
| `--skip-preflight` | `false` | Пропустить быструю предварительную проверку `/v1/health` (токен и `--pin`) |

---

## Сравнение с аналогами

| Возможность | `pathprobe` | `RealiTLScanner` | `iperf3` | `mtr` | Скрипты на `curl` |
| --- | :---: | :---: | :---: | :---: | :---: |
| Один статический бинарник (Linux/macOS/Windows) | Да | Да | Отдельные пакеты | Отдельные пакеты | Нужен shell/curl |
| Поиск SNI для Reality (TLS 1.3 + H2 + **проверка >32 КБ**) | Да | Частично (без 16KB) | Нет | Нет | Вручную |
| Детектор обрыва TLS на 16–32 КБ и 64 КБ | Да | Нет | Нет | Нет | Частично |
| Сверка системного DNS с DoH (spoofing/bogon/sinkhole) | Да | Нет | Нет | Нет | Нет |
| Проверка QUIC / HTTP/3 | Да | Нет | Нет | Нет | Частично |
| Парный бинарный поиск Path MTU + WireGuard MTU/MSS | Да | Нет | Нет | Нет | Нет |
| Потоковый UDP по окнам (отложенный дроп и шейпинг) | Да | Нет | Только сводка | По хопам | Нет |
| Готовый вердикт + JSON + Markdown | Да | CSV | JSON | Текст/JSON | Нет |

---

## Архитектура и безопасность

```text
cmd/pathprobe/          CLI-команды (Cobra: diag, sni, serve, check, version)
internal/
  probe/                Единый интерфейс Probe, Result и конкурентный/последовательный раннер
  agent/                Эфемерный парный агент (TCP/TLS + UDP с HMAC-аутентификацией)
  probes/
    tls16k/             Потоковый детектор обрыва HTTPS/TLS чанками по 4 КБ
    dns/                Сравнение системного IPv4 DNS с RFC 8484 DoH
    quic/               Проверка рукопожатия и потока QUIC / HTTP/3 (quic-go)
    sni/                Многопоточный сканер CIDR/доменов (TLS 1.3 + H2 + >32 КБ)
    pmtu/               Платформенные DF сокет-опции (Linux/Windows/macOS) + бинарный поиск
    udp/                Посекундный профиль потерь, P95 RTT, джиттера и отложенного дропа
    tcppayload/         Парная потоковая проверка TLS/TCP с пиннингом сертификата
  report/               Движок вердиктов, ANSI-таблицы, JSON и Markdown рендереры
```

Модель безопасности `pathprobe serve`:
- **Нет риска UDP amplification:** неаутентифицированные UDP-пакеты молча отбрасываются; PMTU ACK всегда 28 байт, а UDP Echo никогда не превышает размер запроса; сверху стоит rate-limit (`--max-udp-pps`).
- **Аутентификация на каждом запросе:** HTTP проверяет заголовок `X-PathProbe-Token` постоянным по времени сравнением SHA-256 хешей; UDP-пакеты подписаны HMAC-SHA256.
- **Защита от MITM через `--pin`:** при старте `serve` генерирует новый ECDSA P-256 сертификат и печатает его SHA-256 отпечаток, который клиент проверяет в `VerifyPeerCertificate`.
- **Защита ресурсов и автозавершение:** заданы `ReadTimeout`/`WriteTimeout`, ограничение параллельных запросов, лимит размера ответа `--max-payload` и автовыход при простое `--idle-timeout` (по умолчанию `10m`).

---

## Разработка и тестирование

Все unit- и e2e-тесты полностью автономны (поднимают локальные mock TCP/TLS/HTTP3/UDP серверы и не требуют доступа в интернет):

```bash
# Тесты с race detector (Linux/macOS)
go test -race -count=1 ./...

# Тесты на Windows без CGO/gcc
CGO_ENABLED=0 go test -v -count=1 ./...

# Статический анализ
go vet ./...
golangci-lint run
```

Запись демо-гифки терминала (требуется [VHS](https://github.com/charmbracelet/vhs)):

```bash
vhs docs/demo.tape
```

## Лицензия

[MIT](LICENSE) — Copyright (c) 2026 ArhitektorCode.
