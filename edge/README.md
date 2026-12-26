# nginxions-edge

Go-сервис сетевого периметра NGFW (ADR-0013). Он читает `/data/nginxions/modules.json` (конфигурацию, которую
пишут `nginxions` CLI и API) и применяет план защиты L3/L4 транзакционно: `plan → validate → apply → confirm`
с откатом по таймауту.

## Что реализовано в каркасе

- `internal/config` — разбор `modules.json`, режимы `off/learn/monitor/prevent`, параметры `l3-guard`/`l4-flow`;
- `internal/network` — зоны/интерфейсы и транзитная политика `network.json` (`forward`, stateful ACL, default action);
- `internal/plan` — неизменяемый план с SHA-256-ревизией и рендер nftables; `learn`/`monitor` не содержат `drop`,
  `prevent` содержит `counter drop`;
- `internal/enforcer` — интерфейс и nftables-реализация (`nft -c -f` перед `nft -f`);
- `internal/state` — `state.json` (0600, атомарная запись), `Pending/Current/Previous`, confirm, rollback,
  истечение срока подтверждения, журнал действий; при старте `Reconcile` откатывает неподтверждённый `Pending`
  и идемпотентно переприменяет `Current` (включая активные баны) после рестарта/перезагрузки;
- `internal/server` — HTTP over Unix-сокет: `GET /healthz`, `GET /status`, `GET /metrics` (Prometheus-текст),
  `GET /plan`, `POST /apply`,
  `POST /confirm`, `POST /rollback`, `POST /rollback-pending`, `GET /bans`, `POST /bans` (IP, `ttlSeconds`, `reason`),
  `DELETE /bans/{ip}`. Баны хранятся в `state.json` с TTL и сразу уходят в nftables set (далее — и в XDP ban map).
- `internal/capture` — захват реального трафика с интерфейсов через `AF_PACKET` с классическим BPF-фильтром
  (только TCP SYN без ACK и UDP, IPv4/IPv6, опционально 802.1Q/802.1ad VLAN); события идут в тот же детектор L4,
  что и `POST /l4/observe`, и в `prevent` создают баны.
- `internal/ids` — адаптер Suricata для пакета `ids-ips`: генерация `suricata.yaml` (пассивный `af-packet` или
  inline `nfq` fail-open), офлайн-наборы `.rules`, разбор и tailing EVE JSON (без payload), супервизор процесса
  с перезапуском, преобразование алертов в решения/баны, inline-таблица `inet nginxions_ids` (`queue num 4 bypass`).

## Сборка и тесты

```bash
cd edge
go test ./...
go build ./cmd/nginxions-edge
```

Через Docker (без установленного Go):

```bash
docker run --rm -v "$PWD/edge:/src" -w /src golang:1.25-alpine go test ./...
```

## XDP/eBPF и любые интерфейсы

`edge` не привязан к nginx: XDP-программа `bpf/xdp_l4.c` прикрепляется к любому интерфейсу (`--xdp-interface eth0`,
можно на WAN/DMZ/LAN) и режет пакеты по картам `banned_v4`/`banned_v6` до стека ОС, nginx и любых других сервисов.
`nginxions-edge` загружает объект через `bpftool prog loadall ... type xdp pinmaps` (native XDP, при
неподдержке драйвером — `xdpgeneric`), пинит программу и карты в `--xdp-pin` и пишет баны и в nftables set, и в
XDP-карту через `bpftool map update pinned`; TTL общий (`banDurationMinutes` или запрос `POST /bans`). Повторяющиеся
пакеты от забаненного IP отбрасываются на L3/L4, даже если сервис за интерфейсом не является nginx. Для сборки
образа XDP-объект компилируется в `edge/Dockerfile` (`clang -target bpf`). Карты и программа сохраняются в bpffs
после перезапуска демона; при старте `Load` идемпотентно пересоздаёт их, а `Reconcile` возвращает активные баны.

## IDS/IPS (Suricata)

Пакет `ids-ips` включает Suricata под управлением edge (бинарник задаётся `--suricata-bin`, по умолчанию
`suricata` из образа edge). Правила только офлайн: `--ids-rules-dir` содержит `*.rules` (можно положить набор
в подкаталог с именем `ruleSet`, например `et-open/`); edge не скачивает правила из сети. Если каталог правил пуст
или Suricata не запускается, анализатор пропускается с записью в журнал, а базовая зоновая политика продолжает
работать.

- **Пассивный IDS** (`mode` `monitor`/`learn`/`prevent` при `inline=false`): Suricata получает `--af-packet` по всем
  интерфейсам зон из `network.json` (либо `--capture-interfaces`, если зон нет). Генерируется минимальный
  `suricata.yaml` в `--ids-work-dir` (EVE JSON только `alert`/`drop`, без payload; лог `suricata.log`), edge
  читает `eve.json`. В `learn`/`monitor` алерты только журналируются; в `prevent` алерты высокой/средней
  важности (Suricata severity 1/2) банят `src_ip` (TTL — `banDurationMinutes` из `l4-flow`) через общий enforcer
  (nftables set + XDP), низкая важность (3) остаётся алертом.
- **Inline IPS** (`prevent` + `inline=true`): план добавляет `table inet nginxions_ids` с `queue num 4 bypass`
  для транзита между интерфейсами зон и входа с них; Suricata запускается с `-q 4` (`nfq` fail-open). Правила
  `drop` в Suricata режут пакеты в очереди; при недоступности Suricata или переполнении очереди пакет проходит
  дальше и к нему применяется обычная зоновая политика. Низкая важность inline-drop не создаёт бан источника.
- **Ограничение:** конфигурация и правила Suricata читаются при старте `nginxions-edge`; после изменения
  `ids-ips`/правил и `nginxions edge apply` перезапустите сервис edge, чтобы применить новую конфигурацию
  анализатора (транзакционный план nftables при этом применяется/откатывается как обычно).

Флаги: `--suricata-bin`, `--ids-work-dir` (`/var/lib/nginxions/edge/ids`), `--ids-rules-dir`
(`/etc/nginxions/edge/rules`), `--ids-home-net` (CIDR для `HOME_NET` через запятую, по умолчанию RFC1918).

## Запуск (только на стенде/хосте с правами)

```bash
nginxions-edge \
  --config /data/nginxions/modules.json \
  --network-config /etc/nginxions/edge/network.json \
  --state-dir /var/lib/nginxions/edge \
  --socket /run/nginxions-edge/edge.sock \
  --confirm-window 30s \
  --xdp-interface eth0 \
  --capture-interfaces eth0,eth1 \
  --ids-rules-dir /etc/nginxions/edge/rules
```

`--capture-interfaces` включает встроенный детектор L4 на реальном трафике (нужен `CAP_NET_RAW`, интерфейсы
можно перечислить через запятую для WAN/DMZ/LAN). Без него события L4 приходят только через `POST /l4/observe`.
Проверка привилегированного захвата: `NGINXIONS_PRIVILEGED=1 go test ./internal/capture -run Loopback -v`
(нужен `CAP_NET_RAW`/root).

`network.json` задаёт зоны (`wan`, `dmz`, `lan`) по интерфейсам и правила `forward` между зонами. Без файла
сетевой forward-политики нет; пример — `edge/examples/network.json`. В режиме `prevent` политика режет
запрещённый транзит и default-drop, в `learn`/`monitor` только считает и комментирует без drop.

Опциональный блок `nat` включает `masquerade` (SNAT из зоны в зону, можно сузить `source` CIDR) и
`portForwards` (DNAT по протоколу/портам на `destIp[:destPort]`; для IPv6 `destPort` поддерживается в синтаксисе
`[addr]:port`). NAT применяется только в `prevent`; в `learn`/`monitor` он не меняет пакеты и только фиксируется
комментарием. Для DNAT правило `forward` должно разрешать уже транслированный порт назначения (`destPort`).

Предпросмотр без прав:

```bash
nginxions-edge --config /data/nginxions/modules.json --print-plan
```

`--dry-run` проверяет правила через `nft -c`, но не применяет их. Для боевого применения нужны `CAP_NET_ADMIN`
и установленный `nft`; XDP/eBPF-карты и HA/зоны подключаются следующими шагами (см. ADR-0013). Управлять edge
можно и из CLI без GUI: `nginxions --socket /run/nginxions-edge/edge.sock edge status|plan|apply|confirm|rollback|bans|ban|unban`.

## Привилегированные интеграционные тесты

```bash
scripts/test-edge-privileged.sh
```

Запускает во временном privileged-контейнере Alpine тесты на реальном ядре: захват `AF_PACKET` на loopback,
загрузку XDP-объекта через `bpftool loadall`/`pinmaps` с проверкой, что бан из `XDP.Ban` роняет ICMP от veth-peer
в отдельном netns (а `Unban` возвращает связь), и end-to-end транзит между netns `cli` и `srv` через edge-хост
(зоны `lan`/`dmz`, `forward`, default drop, apply/confirm/rollback, бан в forward-цепочке и его сохранение при
пересоздании таблиц, DNAT port-forward и masquerade, а также захват `--capture-interfaces` → детектор порт-скана →
бан → блокировка forward-трафика и корректное завершение по SIGTERM; чужие nftables-таблицы не затрагиваются).
Отдельно проверяется Suricata: пассивный режим ловит сигнатуру во входящем трафике → EVE → бан источника,
inline-режим через NFQUEUE роняет трафик по `drop`-правилу при работающем benign-трафике и без ложного бана;
egress-guard режет запрещённые направления в `prevent` и пропускает их в `monitor`. Проверяется, что повторное
применение не дублирует правила, а rollback без истории удаляет все таблицы
`nginxions_*`. Контейнеру нужен смонтированный bpffs (`mount -t bpf bpf /sys/fs/bpf`, скрипт делает это сам) и
`clang`/`bpftool` для сборки и загрузки XDP; Suricata ставится из Alpine-пакета.

Каждый план начинается с атомарного пересоздания управляемых таблиц (`nginxions_l3`, `nginxions_l4`,
`nginxions_fwd`, `nginxions_nat`, `nginxions_ids`): `add table` + `delete table` в одной транзакции `nft -f`,
поэтому применённый набор правил идемпотентен, чужие таблицы не удаляются, а активные баны из `state.json`
после применения заново добавляются в set `nginxions_l4`.

## Egress guard

Блок `egress` в `network.json` задаёт allowlist/denylist исходящего трафика по зонам:

```json
"egress": {
  "defaultAction": "drop",
  "rules": [
    { "name": "web", "from": "lan", "to": "wan", "protocol": "tcp", "ports": ["80", "443"],
      "destinations": ["203.0.113.0/24", "2001:db8::/32"], "action": "accept" },
    { "name": "dns", "from": "lan", "to": "wan", "protocol": "udp", "ports": ["53"],
      "destinations": ["198.51.100.53"], "action": "accept" }
  ]
}
```

Правила проверяются по порядку (`protocol`, `ports`, `destinations` — CIDR/адреса IPv4/IPv6, `action`
`accept|drop`). `defaultAction` (по умолчанию `drop`) применяется к парам зон `from -> to`, для которых задано
хотя бы одно egress-правило: всё, что не разрешено явно, режется. Блок исполняется под управлением пакета
`egress-guard`: в `prevent` правила и default-deny дропают, в `learn`/`monitor` только считаются, в `off`
блок игнорируется. Настройка `defaultDeny=false` у `egress-guard` отключает только неявный default-deny, явные
`drop`-правила продолжают работать. Egress-цепочка вызывается из `nginxions_fwd forward` до обычных правил
(`jump egress`), а разрешённые egress-правила делают `return`, поэтому зоновая forward-политика продолжает
применяться; default-deny egress не действует на established/related соединения.
