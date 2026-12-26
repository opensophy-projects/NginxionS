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

## Запуск (только на стенде/хосте с правами)

```bash
nginxions-edge \
  --config /data/nginxions/modules.json \
  --network-config /etc/nginxions/edge/network.json \
  --state-dir /var/lib/nginxions/edge \
  --socket /run/nginxions-edge/edge.sock \
  --confirm-window 30s \
  --xdp-interface eth0 \
  --capture-interfaces eth0,eth1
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
бан → блокировка forward-трафика и корректное завершение по SIGTERM; чужие nftables-таблицы не затрагиваются). Проверяется, что повторное применение не
дублирует правила, а rollback без истории удаляет все таблицы `nginxions_*`. Контейнеру нужен смонтированный bpffs
(`mount -t bpf bpf /sys/fs/bpf`, скрипт делает это сам) и `clang`/`bpftool` для сборки и загрузки XDP.

Каждый план начинается с атомарного пересоздания управляемых таблиц (`nginxions_l3`, `nginxions_l4`,
`nginxions_fwd`): `add table` + `delete table` в одной транзакции `nft -f`, поэтому применённый набор правил
идемпотентен, а активные баны из `state.json` после применения заново добавляются в set `nginxions_l4`.
