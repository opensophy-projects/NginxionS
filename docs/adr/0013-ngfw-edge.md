# ADR-0013. NGFW Edge: производственный сетевой периметр

**Статус:** принято (декабрь 2026). **Дата:** 2026-12-25.

## Контекст

NginxionS развивается как основа NGFW (курс — `docs/roadmap2.md`, `docs/ROADMAP.md`, фаза 14). Существующий
L7-стек (nginx, open-appsec, CrowdSec, ClamAV, PKI) работает в Docker Compose и защищает HTTP/API, но не транзитный
трафик и не уровни L2–L4. Для продакшна нужны полномочия на сеть, транзакционные изменения, HA и аварийное
восстановление без панели. Модульная конфигурация (`modules.json`, CLI `nginxions`) уже описывает пакеты и режимы
`off/learn/monitor/prevent`; ей нужен исполнитель.

## Решение

1. **Отдельный хост-сервис `nginxions-edge`**. Это Go-демон (systemd или отдельная host-упаковка), который управляет
   интерфейсами, зонами, nftables/conntrack, XDP/TC eBPF и (позже) Suricata/DNS. Обычный Docker Compose-контейнер
   без прав хоста не может быть полноценным NGFW; контейнер с `network_mode: host` допускается только как
   альтернативная упаковка для стенда и явно помечен как менее изолированный.
2. **L7-only остаётся по умолчанию.** Без `nginxions-edge` работает текущий стек. Профиль `edge`/`net-guard`
   включает edge-сервис, но не требует GUI, PostgreSQL, интернета и облака.
3. **Единая конфигурация.** `nginxions-edge` читает `/data/nginxions/modules.json` (его пишут CLI и API NginxionS).
   Будущие сетевые пакеты (`l2-guard`, `l3-guard`, `l4-flow`, `l5-tls`, `l6-guard`, `ids-ips`, `dns-guard`,
   `behavior`, `egress-guard`) получают режимы и параметры из того же каталога. Неизвестные/запланированные пакеты
   не исполняются и не отключают L7.
4. **Транзакционный энфорсер.** Каждое применение: построить неизменяемый план (SHA-256 ревизии), проверить
   (`nft -c -f`), применить (`nft -f`), записать `Pending` в `state.json` (0600, атомарно) с дедлайном подтверждения.
   `Confirm` переводит план в `Current`, сохраняя `Previous`; истечение дедлайна, `rollback` или рестарт без
   подтверждения возвращают `Current`/пустое правило. Восстановление локальное и не зависит от Manager/GUI.
   Каждый план атомарно пересоздаёт управляемые таблицы (`add table` + `delete table` в одной транзакции перед
   определением таблиц), поэтому повторное применение идемпотентно, не дублирует правила, а rollback в пустоту
   удаляет все `nginxions_*`; активные баны из журнала после применения заново добавляются в set.
5. **Data plane (целевой порядок):**
   - XDP/TC eBPF — ранний drop по картам банов, счётчики SYN/новых соединений/портов, баны с TTL;
     события потока для детектора L4 снимаются через AF_PACKET + классический BPF (SYN/UDP) на любом интерфейсе;
   - nftables + conntrack — зоны, stateful ACL, NAT, synproxy, лимиты, conntrack max;
   - Suricata — отдельный опциональный процесс (`internal/ids`): генерируемый `suricata.yaml`, офлайн-правила,
     пассивный `af-packet` с чтением EVE JSON → детекции/баны либо inline NFQUEUE (`queue num 4 bypass`,
     fail-open) для `prevent + inline=true`; при недоступности анализатора базовая зоновая политика сохраняется.
     Эффективная конфигурация входит в ruleset (`ids`), поэтому apply/confirm/rollback/pending-expiry
     транзакционно переключают/возвращают анализатор без перезапуска edge;
   - nginx/guard — ClientHello/JA3-JA4, HTTP/1-2-3, sandbox;
   - open-appsec WAAP + CrowdSec/ClamAV — L7.
   Бан из L7 проецируется в XDP-карту/nftables set, чтобы последующие пакеты резались до nginx: backend-мост
   `crowdsec/edge-sync.js` читает активные решения LAPI и синхронизирует их с edge (`POST/DELETE /bans`, причина
   `crowdsec:…`, IP и CIDR; чужие баны не затрагиваются).
6. **Режимы и обучение.** `off` не меняет трафик; `learn` собирает baseline/shadow-решения и никогда не дропает;
   `monitor` детектит и пишет события; `prevent` блокирует. Baseline хранится по сущности/зоне, только метаданные
   (без тел по умолчанию), promotion — по `shadowDays`, `minSamples`, `maxFpr`, ручному подтверждению и откату.
   Детектор не блокирует сам: `Detection → policy/risk → Decision → enforcer`.
7. **HA и эксплуатация.** Целевая схема — active/passive или active/active с VRRP/keepalived и `conntrackd`,
   синхронизацией подписанных политик, health-проверками, канареечным применением и откатом. В журнал пишутся
   ревизии, решения, кто/что применил; метрики — Prometheus, события — SIEM. Обновления и пакеты правил/моделей
   подписаны, поставляются офлайн с SBOM.
8. **Безопасность и границы.** Контейнеры L7 не получают `NET_ADMIN`; только edge-сервис имеет минимальные
   capabilities (`NET_ADMIN`, `NET_RAW`, `BPF`), seccomp/Landlock для непривилегированных процессов, отдельный ADR
   на XDP/L3. L1 физически и L2 за пределами своего сегмента/коммутатора остаются зоной сети/провайдера.
9. **Платформы и тестирование.** Матрица ОС/ядер (Ubuntu 24.04/26.04, Debian 12/13, RHEL 9/10) и amd64/arm64
   фиксируется до GA. CI: обычные unit/интеграционные тесты без привилегий, отдельный privileged job в
   netns/VM с `scapy`, `hping3`, `nmap`, `slowhttptest`, `tcpreplay`; проверяются отказ, откат, HA и нагрузка.
10. **Первый production-срез.** Узкая область — `l3-guard` + `l4-flow` на edge-хосте: план/apply/confirm/rollback,
    eBPF ban map и nftables-энфорсер, learning monitor/prevent, журнал и тесты атак. Затем `l2-guard`,
    `l5-tls`/`l6-guard`, `ids-ips`, `dns-guard`/`behavior`, M5–M6 (маршрутизация/зоны, пилот NGFW).
11. **Зоны и транзит.** `network.json` (рядом с `modules.json`, по умолчанию
    `/etc/nginxions/edge/network.json`) описывает зоны (`wan`, `dmz`, `lan`) как наборы интерфейсов и правила
    `from`/`to` (протокол, порты, `accept`/`drop`). Edge рендерит отдельную таблицу `inet nginxions_fwd` с хуком
    `forward`: stateful `ct state established,related`, затем правила зон и `defaultAction`. В `prevent` правила
    исполняются и default-drop режет запрещённый транзит; в `learn`/`monitor` только считаются пакеты без вердикта.
    Без `network.json` транзитная политика выключена (`off`) и поведение L7-only не меняется. Пример —
    `edge/examples/network.json`. Опциональный `nat` (`masquerade` и `portForwards`) рендерит таблицу
    `inet nginxions_nat` (`postrouting`/`prerouting`) только в `prevent`; в `learn`/`monitor` NAT не применяется.
    Опциональный блок `egress` (`defaultAction` и правила `from`/`to`/`protocol`/`ports`/`destinations`) рендерит
    подцепочку `egress` в `nginxions_fwd`; ей управляет пакет `egress-guard` (`prevent` — drop, `learn`/`monitor` —
    только счётчики, `off` — выключено), а зоновая forward-политика продолжает применяться после `return`.

## Последствия

- **Ядро и внешние интеграции разделены.** Ядро NginxionS — ingress/proxy (nginx + attachment), open-appsec
  (наш форк WAAP/ML) и `nginxions-edge` — собирается, тестируется и защищает трафик без CrowdSec, Suricata,
  ClamAV и интернета. Suricata (`ids-ips`) — opt-in интеграция: только сборка с `-tags suricata` и отдельный
  `edge/Dockerfile.suricata`, базовый `edge/Dockerfile` без Suricata; адаптер лежит в `edge/integrations/suricata`
  и не входит в базовые профили. CrowdSec→edge синхронизация вынесена в
  `nginxions/backend/nginxions/integrations/crowdsec/` и запускается только при `NGINXIONS_INTEGRATION_CROWDSEC_EDGE=1`;
  CrowdSec и File Security (ClamAV) остаются в существующих профилях L7-стека и могут быть выключены пакетами.
- **L7-баны ядра идут от open-appsec напрямую в edge.** Агент пишет события source ban в общий том `appsec-logs`
  (`SourceBanList` → `nginxions-source-bans.jsonl`), backend-ядро (`waf/source-bans.js`) пересылает их в
  `POST /bans` по Unix-сокету (`openappsec:…`), edge режет трафик в nftables/XDP и снимает бан по TTL. CrowdSec
  для этого не нужен.

- Новый Go-модуль `edge/` не ломает существующий образ и compose; его сборка и тесты независимы.
- `nginxions render` остаётся предпросмотром; применение выполняет `nginxions-edge` после проверки.
- L7-конфигурация, GUI и CLI остаются единым пультом; будущий GUI вызывает тот же API/конфиг.
