# Модули защиты и CLI

NginxionS собирается из независимых **пакетов защиты** (`ProtectionPack`): каждый уровень L2–L7, аналитику, обучение и уведомления можно включить, выключить или перевести в режим `off / learn / monitor / prevent` отдельно. Выбор хранится в `/data/nginxions/modules.json`; его читают CLI `nginxions`, backend API и будущий GUI.

## CLI

В образе `nginxions` доступна команда `nginxions` (на хосте можно запускать `node nginxions/backend/nginxions/cli.js --config <file>`):

```bash
nginxions modules                         # все модули, уровни, статус и режим
nginxions module show l4-flow             # параметры и режимы модуля
nginxions module enable l4-flow           # включить (режим по умолчанию)
nginxions module mode l4-flow learn       # off | learn | monitor | prevent
nginxions module set l4-flow synFloodPps=30000 maxNewConnectionsPerSec=500
nginxions analytics off                   # быстрый переключатель аналитики
nginxions layers                          # сводка по L2–L7
nginxions profile list
nginxions profile apply edge --dry-run    # показать план без записи
nginxions profile apply edge
nginxions learning show
nginxions learning set shadowDays=14 maxFpr=0.0001
nginxions learn start l4-flow             # перевести модуль в обучение
nginxions learn promote l4-flow           # перевести в блокировку
nginxions config show|validate|path
nginxions render                       # предпросмотр nftables для включённых L3/L4-пакетов
nginxions doctor
nginxions edge status                  # состояние nginxions-edge: ревизия, pending, баны
nginxions edge plan                    # план nftables, который применит edge
nginxions edge apply                   # применить конфигурацию (pending до confirm)
nginxions edge confirm                 # подтвердить применение
nginxions edge rollback                # откатить к предыдущей ревизии
nginxions edge rollback-pending        # отменить неподтверждённое применение
nginxions edge bans
nginxions edge ban 203.0.113.9 --ttl 600 --reason scan
nginxions edge unban 203.0.113.9
```

Флаги: `--config <file>` (или `NGINXIONS_MODULES_FILE`), `--socket <file>` (или `NGINXIONS_EDGE_SOCKET`, по умолчанию `/run/nginxions-edge/edge.sock`), `--json` для машинного вывода, `--dry-run` для проверки без записи. Ошибки возвращают ненулевой код; конфигурация пишется атомарно с правами `0600`. Команды `edge` работают через Unix-сокет edge-демона и не требуют GUI или сети.

## Режимы

| Режим | Смысл |
|---|---|
| `off` | модуль выключен, трафик не меняет |
| `learn` | собирает baseline/shadow-решения, не блокирует |
| `monitor` | детектит и пишет события, не блокирует |
| `prevent` | блокирует по правилам/модели |

Исполнитель для L3/L4-пакетов и зон — хост-сервис `nginxions-edge` (`edge/`, ADR-0013): он читает `modules.json`, а зоны/транзит — из `network.json` (`--network-config`, пример `edge/examples/network.json`); без него политика транзита выключена. Подробности — `edge/README.md`.

L7-баны CrowdSec (включая баны из логов open-appsec, ручные и cluster-решения) проецируются в edge фоновым мостом `nginxions/backend/nginxions/crowdsec/edge-sync.js` при включённом пакете `crowdsec`: раз в 10 с он читает LAPI и через Unix-сокет edge (`NGINXIONS_EDGE_SOCKET`, смонтируйте `/run/nginxions-edge` в контейнер `nginxions`) добавляет/снимает баны с причиной `crowdsec:…`; чужие баны (L4/IDS/вручную) не трогаются. Поддерживаются одиночные IP и CIDR (`Range`), массовые источники `lists`/`CAPI` по умолчанию пропускаются (`NGINXIONS_EDGE_SYNC_SKIP_ORIGINS`).

Для наблюдательных модулей (`analytics`, `notifications`, `telemetry`) доступны только `off`/`monitor`. Пакеты `l3-guard`, `l4-flow`, `egress-guard` и `ids-ips` (Suricata: пассивный IDS и inline NFQUEUE IPS) исполняются хост-сервисом `nginxions-edge` (см. ниже); запланированные L2–L6-пакеты (`l2-guard`, `l5-tls`, `l6-guard`, `dns-guard` и др.) уже можно настроить, но CLI предупреждает, что сетевое исполнение для них ещё не реализовано.

## Профили

| Профиль | Что включает |
|---|---|
| `l7-only` | текущий стек: аналитика, `l7-waf`, `crowdsec`, `file-security`, обучение, уведомления |
| `sensor` | телеметрия, IDS и детекторы в `monitor/learn` без блокировки |
| `net-guard` | L2–L4 + egress + аналитика/телеметрия без L7 |
| `edge` | L2–L7, WAAP, guard, TLS, sandbox, DNS, egress |
| `edge-full` | `edge` + inline `ids-ips`, `behavior`, `file-security` |
| `host` | локальный узел: egress и L4-контроль |

`profile apply` меняет только режимы, сохраняя уже заданные параметры пакетов. Зависимости проверяются: например, `file-security` требует включённый `l7-waf`, `behavior` — `analytics`.

## API

- `GET /api/nginxions/modules` — каталог, профили, слои и текущая конфигурация (право `settings:view`);
- `PUT /api/nginxions/modules` — заменить конфигурацию с проверкой (право `settings:manage`, запись в аудит);
- `POST /api/nginxions/modules/validate` — проверить конфигурацию без сохранения.

При выключенном пакете его API отвечает `404`: `analytics` — `/api/nginxions/analytics/*`, `l7-waf` — `/api/nginxions/waf/*`, `crowdsec` — `/api/nginxions/crowdsec/*`, `file-security` — `/api/nginxions/waf/files*`, `learning` — `/api/nginxions/learning/*`, `notifications` — `/api/nginxions/notifications/*`. Фоновые сервисы (`learning`, `notifications`, метрики агента, чтение находок ClamAV, WAF-испытания) запускаются только для включённых пакетов; сетевые пакеты L2–L7 подключаются к исполнению по мере реализации фаз 14/M5–M6 из `docs/roadmap2.md`.
