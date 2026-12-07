# NginxionS: разбор принятых рисков и оценка безопасности

**Источник:** `.github/security/accepted-risks.json` ветки `fix/response-page-preview-audit`, коммит `0f54e2ec` (2026-12-06).
**Всего записей:** 145.
**Из них:** 41 — реальные принятые риски (`accepted-risk`), 104 — ложные срабатывания (`false-positive`).
**Последний прогон (47624670097):** все проверки прошли; в `security-report` 224 находки — 128 принятых экземпляров и 96 ложных, **0 открытых и 0 блокирующих**. 41 запись accepted-risk покрывает 128 экземпляров; 104 записи false-positive — 96 экземпляров (часть записей уже ничего не находит и помечена как stale).

> **Статус исправлений:** записи **59–62** (healthcheck тестового upstream) и **93–98** (coreutils) закрыты: в `deploy/test/upstream/` появился образ whoami на Alpine с настоящим healthcheck, а `coreutils` удалён из обоих Dockerfile; `ln -rs` заменён на `ln -s`. В приложении A остаётся снимок на коммит `0f54e2ec`; после этих исправлений в `accepted-risks.json` 135 записей вместо 145.

> Это не отчёт сканера, а ручная интерпретация. «Принятый риск» в этом репозитории — не обязательно уязвимость: это находка, которую нельзя исправить кодом или которую решили оставить с причиной и сроком. «Ложное срабатывание» — сканер ошибся или нашёл безопасный поток. Для каждого пункта ниже указано, **при каких условиях он становится эксплуатируемым** — это важнее ярлыка.

---

## 1. Как читать оценку

Шкала эксплуатируемости:

| Обозначение | Что значит |
|---|---|
| **Нет** | пути от недоверенного ввода нет; чтобы использовать, нужно уже иметь код execution/админку |
| **Только админ** | требуется сессия с `settings:manage` / `waf_policy:manage` / доступ к Docker-хосту |
| **Только тест/CI** | не входит в production-образ или выполняется только в тестовом контуре |
| **Теоретически** | нужен сценарий, которого сейчас нет в коде (новая фича, новая зависимость, ошибка в конфиге) |
| **Реальный остаточный** | есть достижимый сценарий при определённых условиях; последствия ограничены контейнером/сетью |
| **Цепочка** | сам по себе не опасен, но вместе с другим риском даёт эскалацию |

---

## 2. Короткий вывод

**Общая оценка: для self-hosted reverse-proxy/панели — выше среднего, но с одним крупным «но».**

Что сделано хорошо:

- интернет-периметр — только 80/443; панель по умолчанию слушает `127.0.0.1:81`;
- у контейнеров `cap_drop: ALL`, `no-new-privileges`, seccomp-профиль; у postgres/clamav — non-root;
- CrowdSec, clamav, postgres — во внутренних сетях; control — вообще без сети;
- секреты генерируются в томе и монтируются каждому сервису только своим subpath;
- JWT + 2FA + RBAC, cookie `HttpOnly/Secure/SameSite=Strict/__Host-`;
- для кластера — не «отключили проверку TLS», а SHA-256 pin, заданный администратором по доверенному каналу, плюс mTLS и подписанные пакеты;
- загрузки администратора (CSR, ClamAV DB, GeoIP, OpenAPI, hub-снапшоты) проверяются по имени/содержимому и пишутся атомарно;
- lockfiles, digest-пины базовых образов, SAST/SCA/IaC/DAST, отчёт с датами пересмотра.

Главный остаточный риск:

> **Закрыто (sec/update-01):** `nginxions`, `nginxions-control`, `crowdsec` и агент `openappsec` работают от `NGINXIONS_UID` (1000) с read-only корневой ФС и без capabilities. Для агента это потребовало переделки установщиков upstream (они больше не требуют uid 0), сборки его пакетов без `--needroot` и tmpfs на путях, куда он ставит службы при старте. RCE в агенте/WAF-парсере больше не даёт root внутри контейнера; последствия ограничены его томами и shared memory attachment.

Второй по важности:

> **`control` имеет доступ к host-брокеру Docker.** Сам `control` non-root (группа сокета, 0660) и без сети, но брокер — отдельный root-процесс на хосте с доступом к `/var/run/docker.sock` и жёстким allowlist (list/inspect/logs/archive/restart/kill только свои контейнеры). Пробой `control` → ограниченные действия с контейнерами; ошибка в брокере → доступ к Docker хоста, то есть root на хосте.

Если панель выставить в интернет (`NGINXIONS_ADMIN_BIND_IP=0.0.0.0`), оценка падает: остаются только пароль, 2FA и rate limit. По умолчанию этого нет.

---

## 3. Реальные принятые риски (13 записей)

> После `sec/update-01` осталось 13 записей принятых рисков (было 33): закрыты root и writable rootfs всех
> контейнеров (включая агент open-appsec), `cap_add: SETGID`, 10+10 SQLite-алертов (sqlite-libs 3.54.1), 8
> находок незапиненных apk, Fuzzing (нативный Go-фазер настроек обучения) и SecurityPolicy (сроки раскрытия в
> `SECURITY.md`), четыре OSV-находки Go-библиотек агента (версии подняты во вложенных `go.mod`) и утечка
> `yajl_tree_parse` (CVE-2023-33460, исправлена в вендоренной копии). Остались пакеты без исправления в Alpine
> (Python/Certbot, BusyBox), настройки процесса и регистрации Scorecard, общие тома по назначению, OCSP и
> публичные порты прокси. Разделы ниже — из первичного разбора; актуальный список —
> `.github/security/accepted-risks.json` и отчёт прогона.

### 3.1. Root в контейнерах — закрыто (все контейнеры работают от NGINXIONS_UID)

Записи: **6, 7** (Dockle CIS-DI-0001), **10, 11, 12** (Trivy config DS-0002), **51, 52, 53** (KICS Missing User), **119, 120, 121, 122** (runtime root-user).

| № | Инструмент | Где | Суть |
|---:|---|---|---|
| 6 | dockle-nginxions | образ `nginxions` | последний USER — root |
| 7 | dockle-nginxions-openappsec | образ `nginxions-openappsec` | последний USER — root |
| 10 | trivy-config | `nginxions/Dockerfile` | нет `USER` |
| 11 | trivy-config | `deploy/openappsec/Dockerfile` | нет `USER` |
| 12 | trivy-config | `deploy/dev/Dockerfile` | нет `USER` (dev-образ) |
| 51 | kics | `deploy/openappsec/Dockerfile` | Missing User Instruction |
| 52 | kics | `nginxions/Dockerfile` | Missing User Instruction |
| 53 | kics | `deploy/dev/Dockerfile` | Missing User Instruction |
| 121 | runtime | контейнер `openappsec` | процессы root |

**Как это эксплуатировать.** Нужен первый шаг — выполнение кода в соответствующем сервисе:

- `nginxions`: RCE в nginx (баг парсера/модуля), в backend (auth bypass, upload, десериализация, path traversal) или в административной загрузке. Процесс работает от uid 1000 (не root), без capabilities, с read-only корневой ФС; последствия ограничены томами `/data`, политикой и ключами TLS этого контейнера.
- `openappsec`: RCE в агенте/WAF-парсере или в локальном сервисе (shared storage/tuning/smartsync). Сеть — тот же network namespace, что у nginxions; локальные сервисы слушают только `127.0.0.1`.
- `control`: RCE в `server.js` через Unix-socket RPC. Процесс non-root (группа сокета брокера), сети нет, rootfs read-only, capabilities нет. Дальше — только API брокера.
- `crowdsec`: RCE в официальном образе. Процесс non-root (тот же uid, что nginxions), rootfs read-only, внутренняя сеть, capabilities нет. Влияние — баны/логи, не хост.
- `dev`: только локальная разработка; образ не публикуется.

**Последствия.**

- `nginxions`: полный контроль над прокси-хостами, приватными ключами TLS, конфигурацией nginx, ответами посетителям; доступ к PostgreSQL и CrowdSec по внутренним сетям; чтение своего subpath секретов (пароль БД, токен control). Это самый ценный контейнер.
- `openappsec`: изменение политики WAF/решений, чтение логов и политики, доступ к shared memory с attachment. Может ослабить защиту сайтов, но не получает напрямую конфиги nginx.
- `control`: через брокер — список/инспекция/логи/архив policy/restart/kill своих контейнеров. Не может создавать контейнеры или монтировать хостовые пути.
- `crowdsec`: подмена/снятие банов, чтение логов nginx и open-appsec (они смонтированы ro).
- Побег из контейнера требует уязвимости ядра, Docker/runc или обхода seccomp. В списке принятых рисков такого нет.

**Что снижает риск.** `cap_drop ALL`, `no-new-privileges`, seccomp, read-only у control/crowdsec/postgres/clamav, отсутствие docker.sock внутри этих контейнеров, loopback панели.

---

### 3.2. Writable rootfs — закрыто (все контейнеры с read_only: true)

| № | Где | Суть |
|---:|---|---|
| 123 | контейнер `nginxions` | корень образа доступен на запись |
| 124 | контейнер `openappsec` | корень образа доступен на запись |

**Как эксплуатировать.** Только после RCE. Злоумышленник может:

- подменить бинарник/скрипт/шаблон в образе (`/usr/local/nginx/sbin/nginx`, backend, policy-файлы) и пережить перезапуск процесса;
- положить persistence в место, которое не сбрасывается при рестарте контейнера;
- изменить локальные конфиги так, чтобы они выглядели легитимно.

**Последствия.** Persistence до пересоздания контейнера (`docker compose down/up`, обновление). Хост не затрагивается. Для `nginxions` это позволяет незаметно менять отдаваемый трафик; для `openappsec` — политику/WAF.

---

### 3.3. `cap_add: SETGID` — закрыто (у `nginxions` больше нет capabilities)

| № | Где | Суть |
|---:|---|---|
| 125 | контейнер `nginxions` | добавлена только SETGID |

**Как эксплуатировать.** Нужен RCE. С `CAP_SETGID` процесс может менять gid и дополнительные группы. Это не даёт root на хосте и не обходит `no-new-privileges`. Практически может дать чтение файлов, доступных другим группам внутри контейнера (например, группе nginx), если такие есть.

**Последствия.** Низкие; основная опасность — не SETGID, а root + доступ к конфигам/секретам.

---

### 3.4. Порты на всех адресах — 1 запись (118)

| № | Где | Суть |
|---:|---|---|
| 118 | контейнер `openappsec` | 80/443 опубликованы на `0.0.0.0` |

**Как эксплуатировать.** Это штатный режим reverse-proxy: 80/443 должны быть доступны. Атака — обычная для веб-периметра: подбор пароля к панели, если её тоже выставили наружу; эксплуатация CVE в nginx/приложении; DDoS. Панель `:81` по умолчанию на `127.0.0.1`.

**Последствия.** Если администратор поставил `NGINXIONS_ADMIN_BIND_IP=0.0.0.0`, панель становится интернет-доступной. Тогда защита — пароль + 2FA + rate limit; это надо делать осознанно (VPN/allowlist предпочтительнее).

---

### 3.5. OCSP stapling выключен — 1 запись (15)

| № | Где | Суть |
|---:|---|---|
| 15 | testssl-ui | `OCSP_stapling` не включён по умолчанию |

**Как эксплуатировать.** Прямой эксплуатации нет. Влияние — revocation: клиент, который не проверяет CRL/OCSP сам, может принять отозванный сертификат. Сценарий: ключ украден, сертификат отозван, клиент с soft-fail продолжает доверять. Включение stapling требует внешнего запроса к OCSP-респондеру, что противоречит local-first по умолчанию; администратор включает опцией.

**Последствия.** Низкие/средние в зависимости от политики клиентов; не RCE.

---

### 3.6. Healthcheck у тестового whoami — 4 записи (59–62)

| № | Где |
|---:|---|
| 59 | `deploy/compose.dev.yaml:53` |
| 60 | `deploy/test/compose.airgap.yaml:23` |
| 61 | `deploy/test/compose.dast.yaml:6` |
| 62 | `deploy/test/compose.training.yaml:6` |

**Как эксплуатировать.** Никак: сервис тестовый, не публикуется. `traefik/whoami` собран from scratch, в нём нет shell/wget, поэтому healthcheck нечем выполнить. Скрипты тестов сами ждут upstream HTTP-запросом.

**Последствия.** Только тестовая инфраструктура: возможен старт теста до готовности upstream, но скрипты это обходят.

---

### 3.7. Незапиненные apk-пакеты — закрыто (`name~=major.minor` в `apk add`)

| № | Где | Суть |
|---:|---|---|
| 64 | KICS | `apk add` без версий в нескольких Dockerfile |

**Как эксплуатировать.** Supply-chain: если репозиторий Alpine скомпрометирован или подменён, сборка возьмёт вредоносный пакет. Базовые образы запинены по digest, apk-пакеты — нет; Alpine хранит только текущую версию, пин ломает security-обновления. Практическая эксплуатация требует компрометации Alpine/зеркала или MITM (TLS/подписи apk). После сборки образы сканируются Trivy/Grype.

**Последствия.** Потенциально RCE в образе при компрометации upstream; вероятность низкая, но это осознанный компромисс.

---

### 3.8. Общие тома между контейнерами — 1 запись (66, покрывает 40+ KICS-находок)

| № | Где | Суть |
|---:|---|---|
| 66 | KICS | shared volumes в `deploy/compose.yaml` |

**Как эксплуатировать.** Нужен RCE в одном из сервисов. Например, компрометация `nginxions` даёт доступ к логам nginx (их читает CrowdSec), сокету агента, своим секретам. Компрометация `crowdsec` даёт чтение логов nginx/open-appsec. Секреты не общие: у каждого потребителя свой том (старый `secrets` мигрируется один раз).

**Последствия.** Lateral data access внутри стека. Хост не затрагивается. Дизайн осознанный: логи и IPC должны быть общими.

---

### 3.9. Picomatch ReDoS — 1 запись (5)

| № | Где | Суть |
|---:|---|---|
| 5 | OSV | `picomatch` через 4.0.7, ReDoS, фиксированного релиза нет |

**Как эксплуатировать.** Только build/test: picomatch используется инструментами фронтенда на доверенных glob-шаблонах проекта. В production фронтенд — статические файлы, picomatch не выполняется. Внешний атакующий не может подсунуть шаблон в CI. Сценарий — зависание CI/локальной сборки при вредоносном шаблоне в зависимости.

**Последствия.** DoS сборки/тестов, не production. Локальный OSV-прогон сейчас даже не показывает эту находку — запись может быть устаревшей.

---

### 3.10. Настройки репозитория и процесса — 6 записей Scorecard (70, 107–110, 112)

Fuzzing закрыт кодом: в `openappsec/smartsync/internal/app/learning` есть нативный Go-фазер
`FuzzSettingsOfNginxions` (недоверенный JSON настроек обучения), а Go входит в число основных языков
репозитория — Scorecard находит `func Fuzz…(*testing.F)` в `*_test.go`. SecurityPolicy закрыт: в `SECURITY.md`
указаны сроки подтверждения и исправления, поэтому проверка даёт 10/10.

Vulnerabilities (112) закрыт частично: четыре находки Go-библиотек (GO-2026-5024 `x/sys`, GO-2026-5970 и
GO-2026-6629 `x/text`, GO-2026-6865 `klauspost/compress`) были в версиях, которые числились во вложенных
`go.mod` агента (`openappsec/*/dependencies/openappsec.io/*/go.mod`) — подняты до исправленных. Утечка
`yajl_tree_parse` (CVE-2023-33460) исправлена в вендоренной копии yajl: при ошибке разбора освобождены
разобранные значения (upstream не чинил, последний коммит 2015). Остаётся `CVE-2026-112366` (Picomatch, npm) —
исправления в npm нет, это запись 5.

| № | Проверка | Суть |
|---:|---|---|
| 70 | CIIBestPracticesID | проект не регистрируется на bestpractices.dev |
| 107 | BranchProtectionID | защита `work`/тегов — настройка владельца GitHub |
| 108 | CodeReviewID | один мейнтейнер, второй ревьюер не обязателен |
| 109 | SASTID | часть merge (Renovate) проходит без SAST |
| 110 | CITestsID | PR мог быть смёржен до завершения проверок |
| 112 | VulnerabilitiesID | Scorecard считает все OSV-находки репозитория, включая upstream |

**Как эксплуатировать.** Это не runtime-уязвимости, а supply-chain/process:

- нет branch protection → украденный токен мейнтейнера может force-push/удалить ветку;
- нет обязательного второго ревью → вредоносный коммит может пройти CI (тесты не доказывают отсутствие бэкдора);
- merge без CI/SAST → уязвимая зависимость или код попадут в `work`;

**Последствия.** Компрометация цепочки поставок. Для self-hosted проекта с одним мейнтейнером это нормальный, но реальный риск.

---

### 3.11. Пакеты Alpine без исправления — 3 записи Grype (Python/Certbot, BusyBox): исправлений в Alpine нет

Это не «ложные срабатывания»: пакеты действительно содержат уязвимый код, но путь эксплуатации в NginxionS отсутствует или ограничен.

#### SQLite — закрыто

`sqlite-libs 3.54.1` ставится в оба образа из Alpine 3.25 с проверкой sha256 (в 3.24 исправленных версий нет; пакет зависит только от musl, soname не меняется). CVE-2026-119371…119379 и 119591 закрыты.

#### Python 3.14.10-r2 (Certbot) — 1 запись (88)

CVE-2025-15367 (инъекция команд в poplib), 2026-103995 (парсер HTTP), 2026-115559 (IMAP STARTTLS), 2026-115791 (tarfile/zipfile CLI), 2026-116566 (NUL в getaddrinfo), 2026-119170 (FIPS hashlib), 2026-124249 (cookiejar), 2026-16052 (http.cookies), 2026-19552 (ssl.get_server_certificate), 2026-107784 (Windows-only tarfile).

**Эксплуатация:** Python используется Certbot'ом. Certbot общается с ACME-сервером, который задаёт администратор, и парсит сертификаты/ответы. Большинство CVE требуют, чтобы приложение вызывало конкретный модуль с недоверенными данными (poplib/imaplib/tarfile/cookiejar) — Certbot так не делает. Реалистичный сценарий — вредоносный/взломанный ACME-сервер или MITM (TLS защищает), либо DoS продления сертификата. CVE-2026-107784 вообще Windows-only.

#### BusyBox wget/ssl_client 1.37.0-r32 — 2 записи (89, 90)

CVE-2025-60876: wget принимал CR/LF в request-target, что позволяло инжектировать HTTP-заголовки.

**Эксплуатация:** нужен вызов `wget` с URL, который контролирует атакующий. В NginxionS URL'ы фиксированы в скриптах/настройках; пользовательские URL туда не попадают. Если появится функция «скачать по ссылке» через busybox wget — риск станет реальным (header injection, SSRF).

#### GNU coreutils 9.11-r0 — 4 записи (93–98)

- CVE-2016-2781: `chroot --userspec` + TIOCSTI. Ни один сервис не вызывает chroot; в контейнере нет пользовательского терминала; Linux 6.2+ отключает TIOCSTI.
- CVE-2026-56391: OOB read в `uniq -w` на multibyte-вводе.
- CVE-2026-56392: heap overflow в `unexpand -t` при больших tab stop.

**Эксплуатация:** нужен запуск этих CLI на недоверенных данных. Сервисы их так не запускают. Даже при RCE это лишь локальный crash/read, не эскалация. Split-пакеты `coreutils-env/fmt/sha512sum` вообще не содержат chroot (записи 93, 94 — ложные).

---

## 4. Ложные срабатывания (104 записи)

Ниже — все 104 записи, сгруппированные по причине. Для каждой группы: почему сканер ошибся и **при каком изменении кода это станет реальной уязвимостью**.

### 4.1. Semgrep — 9 записей

| № | Правило | Где | Почему не эксплуатируется |
|---:|---|---|---|
| 1, 2 | `request-host-used` | `nginxions/backend/templates/`, `nginxions/rootfs/...` | `$host` — Host-заголовок, прошедший проверку nginx; используется в proxy-заголовках, redirect и логах. |
| 3, 4 | md5/sha1 | `snort3_to_ips/utils/utils.py` | Python-конвертер upstream не устанавливается в образ; хеш — имя версии файла сигнатур. |
| 81 | SHA-1 | `sharedstorage.go` | SHA-1 только имя каталога asset id, не integrity/секрет. |
| 82 | math/rand | `smartsync/internal/pkg/db/s3/s3.go` | Случайный jitter между retry, не токен. |
| 138 | TLS bypass (тест) | `deploy/test/gui-e2e.mjs` | Тест в закрытой сети, проверяется ответ, а не сертификат. |
| 140, 141 | TLS bypass / пин | `nodes/member.js` | `rejectUnauthorized:false` компенсирован SHA-256 pin, который администратор вводит по доверенному каналу; проверка до отправки запроса. |

**Когда станет реальным.**

- Если `$host` начнут использовать в путях файлов, SQL, shell или в security-решении без нормализации.
- Если Python-конвертер начнут ставить в образ и использовать для проверки целостности.
- Если pin в `member.js` уберут/ослабят или позволят менять без прав администратора — это станет классическим MITM.
- **Нюанс:** default-сервер NginxionS на HTTP делает `301 https://$host...`. Для неизвестного `Host: evil.example` это формально open redirect (низкий риск, фишинг). Сканер считает это ложным срабатыванием, потому что клиент сам выбрал Host; но при желании это можно ужесточить (редирект только на известные `server_name`).

### 4.2. CodeQL JS/TS — 23 записи

| № | Правило | Где | Почему не эксплуатируется |
|---:|---|---|---|
| 28 | `js/insufficient-password-hash` | `crowdsec/lapi.js` | Это id машины CrowdSec, производный от случайного 256-битного пароля; сам пароль не хранится хешем. |
| 32 | `js/insecure-temporary-file` | `control/server.js` | Файл агента открывается только на чтение (`r`), ничего не создаётся. |
| 33 | `js/path-injection` | `internal/nginx.js` | Путь строится из константного типа хоста и целочисленного id строки БД. |
| 34 | `js/clear-text-storage` | `routes/oidc.js` | В cookie лежит сам session token (как при любом логине), cookie signed/HttpOnly/Secure/SameSite=Strict/__Host-. |
| 35 | `js/user-controlled-bypass` | `models/token.js` | Отбрасывается только пустой токен, дальше `jwt.verify` с публичным ключом. |
| 36 | `js/user-controlled-bypass` | `internal/2fa.js` | Длина кода выбирает проверку: 6 цифр — TOTP, 8 символов — bcrypt backup codes; иначе отказ. |
| 37 | `js/sensitive-get-query` | `nginxions/routes.js` | `cert_id` — целочисленный id строки, не сертификат/ключ. |
| 38 | `js/sensitive-get-query` | `routes/nginx/certificates.js` | `certificate_id`/`expand` — id и имена связанных объектов. |
| 39 | `js/http-to-file-access` | `internal/user.js` | Gravatar-загрузка: `DISABLE_GRAVATAR=true` по умолчанию; имя — sha256, расширение png/jpeg/gif. |
| 40 | `js/http-to-file-access` | `nginxions/block-page.js` | Блок-страница администратора, рендер с экранированием в фиксированный файл. |
| 41 | `js/http-to-file-access` | `nginxions/response-pages.js:82` | PUT требует `settings:manage`, ≤24000 символов, путь из серверного каталога, запись через `wx` + rename. |
| 42 | `js/http-to-file-access` | `nginxions/acme-csr*` | CSR администратора: каталог 0700 по id сертификата или приватный tmp. |
| 43 | `js/http-to-file-access` | `nginxions/acme.js` | Лог неудачного ACME-запроса с вырезанными секретами в фиксированный файл. |
| 44 | `js/http-to-file-access` | `nginxions/crowdsec/` | Hub-снапшот/файлы администратора: `safeRel`, архивы только с обычными файлами. |
| 45 | `js/http-to-file-access` | `nginxions/geoip/index.js` | GeoIP администратора проверяется reader'ом, пишется `.tmp` + rename. |
| 46 | `js/http-to-file-access` | `nginxions/waf/files.js` | ClamAV DB: имя по regex, содержимое с заголовком ClamAV-VDB, фиксированный каталог. |
| 47 | `js/http-to-file-access` | `nginxions/waf/schemas.js` | OpenAPI администратора: имя файла без `..`/`/`, парсится как OpenAPI, 0600 в каталог 0700. |
| 48 | `js/http-to-file-access` | `nginxions/pki/openssl.js` | Входы openssl — 0600 в приватном tmp, удаляются. |
| 49 | `js/file-access-to-http` | `crowdsec/lapi.js` | Секреты из volume отправляются в локальный CrowdSec LAPI по внутренней сети. |
| 50 | `js/file-access-to-http` | `control/client.js` | Токен идёт только через приватный Unix-socket; legacy URL по умолчанию loopback. |
| 137 | `js/disabling-certificate-validation` | `deploy/test/gui-e2e.mjs` | Тест в закрытой сети, проверяется ответ, не сертификат. |
| 139 | `js/disabling-certificate-validation` | `nodes/member.js` | Pin, см. 140/141. |
| 142 | `js/http-to-file-access` | `nodes/member.js:193` | Ответ manager'а даёт поля состояния; токен/ключ шифруются, путь фиксирован администратором. |

**Когда станет реальным.** Все записи `http-to-file-access` — это **post-auth** запись файлов. Они опасны только если:

1. появится auth bypass или RCE до этих обработчиков;
2. путь начнёт зависеть от пользовательского ввода;
3. проверки имени/содержимого (safeRel, regex, парсер) ослабнут;
4. администратор станет недоверенной стороной (но тогда он и так управляет прокси).

`js/path-injection` в `nginx.js` станет реальным, если новый вызов передаст в путь пользовательский `host.type`/`id`. `js/sensitive-get-query` — если в query начнут передавать сами ключи/пароли. `js/clear-text-storage` — при XSS (но HttpOnly защищает cookie; CSRF — SameSite). `js/user-controlled-bypass` в 2FA — если логику длины перепишут; сейчас 6/8-разрядные ветки обе проверяют криптографически.

### 4.3. CodeQL Go/C++ — 6 записей

| № | Правило | Где | Почему не эксплуатируется |
|---:|---|---|---|
| 75 | `cpp/path-injection` | `cpnano_debug.cc` | CLI оператора внутри контейнера; кто его запускает, уже имеет доступ к файлам. |
| 76 | `go/clear-text-logging` | `openappsec.io/log/log.go` | Логируются только X-Correlation-Id/X-Request-Id/X-Trace-Id. |
| 77 | `go/log-injection` | `openappsec.io/log/` | Логи в JSON; перевод строки экранируется `json.Marshal`. |
| 78 | `go/path-injection` | `smartsync/.../flock.go` | `key` с `/` → `-`; остаётся имя файла в каталоге блокировок. |
| 79 | `go/path-injection` | `fileSystemDB.go` | `inRoot`: `filepath.Clean` + проверка префикса с разделителем. |
| 80 | `go/sql-injection` | `datatube.go` | Значения — SQL-литералы: кавычки удвоены, NUL удалён, `standard_conforming_strings`. |

**Когда станет реальным.** `flock.go` — если разрешат `\` как разделитель (не Linux) или изменят конкатенацию; `inRoot` — если уберут проверку разделителя (иначе `/root-evil` пройдёт); SQL — если выставят `standard_conforming_strings=off` или начнут подставлять идентификаторы (имена колонок) вместо значений; логи — если добавят в них токены/пароли; cpnano — если начнут вызывать из сетевого сервиса.

### 4.4. KICS — 14 записей

| № | Правило | Где | Почему ложное |
|---:|---|---|---|
| 54 | cap_add | `deploy/compose.yaml` | KICS перечисляет `cap_add`; у всех `cap_drop ALL`, у nginxions только SETGID. |
| 55–58 | healthcheck | `compose.dev.yaml:11`, `compose.airgap.yaml:5/10/16` | В overlay healthcheck наследуется из `compose.yaml`; KICS сканирует файл отдельно. |
| 63 | версии | — | Версии запинены lockfile; dev-образ ставит версии из package.json. |
| 65 | информация | `nginxions/Dockerfile` | Информационная находка без security-эффекта. |
| 67 | платформы | `nginxions/Dockerfile` | Build-стадии на build-платформе для всех target-платформ. |
| 114, 116, 135 | security_opt | overlay-файлы | Наследуется из `compose.yaml`; compose запрещает дублировать. |
| 115, 117, 136 | cap_drop | overlay-файлы | То же. |

**Когда станет реальным.** Если overlay начнут запускать **без** базового `compose.yaml`, тогда healthcheck/cap_drop/security_opt действительно не будет. Сейчас все скрипты запускают с базовым файлом. `cap_add` станет опасным, если к SETGID добавят другие capabilities.

### 4.5. Nuclei — 10 записей (13, 126–134)

`untrusted-root-certificate`, `tls-version`, `ssl-issuer`, `ssl-dns-names`, `nameserver-fingerprint`, `soa-detect`, `waf-detect`, `waf-fuzz`, `swagger-api`, `security-txt`.

**Почему ложные.** Это **detection-шаблоны**, а не уязвимости: они перечисляют TLS-версии, issuer, DNS-имена, DNS-серверы тестовой сети, наличие WAF, OpenAPI-схему, security.txt. Все — ожидаемые свойства. `swagger-api` доступен только после логина; панель на loopback.

**Когда станет реальным.** Если `/api/schema` или `/api/docs` окажутся без аутентификации; если WAF-детект используют для обхода (это не уязвимость, а fingerprint); если `security.txt` заменит полноценный канал раскрытия.

### 4.6. OWASP ZAP — 17 записей

- API: 17, 21, 23, 24, 99, 100, 113.
- UI: 18, 22, 101, 102, 103, 104.
- Host: 19, 20, 105, 106.

**Почему ложные.** Приватные адреса в примерах схемы; Unix-времена; ответы 4xx на выдуманные ZAP запросы; отсутствие SQL-доказательств (40018); информационные 10027/10109/10015/10049; тестовый whoami отдаёт свои заголовки. `100000 Client Error` — API корректно отвергает мусор. `10112` — ZAP видит токен в ответе логина, это цель маршрута.

**Когда станет реальным.** `40018` — если `advanced_config` начнут вставлять в SQL конкатенацией; `2` — если приватные адреса станут данными пользователей; `10015/10049` — если в кэшируемые файлы попадёт персональная информация.

### 4.7. gixy, hadolint, licenses, zizmor — 9 записей

| № | Инструмент | Почему ложное |
|---:|---|---|
| 25 | gixy | `try_files` — performance-совет, не security. |
| 30 | gixy | AWS-LC знает X25519MLKEM768; gixy не резолвит селекторы. |
| 31 | gixy | gixy не видит реальные шифры; testssl проверяет и не находит слабых. |
| 8, 9, 83 | hadolint | DL3022/DL3062: named build context и версии из переменных `go get`. |
| 26, 27 | licenses | У busboy/streamsearch нет license-поля, но LICENSE — MIT. |
| 68 | zizmor | Reusable workflow вызывается по пути, привязан к тому же коммиту. |

**Когда станет реальным.** gixy — если testssl перестанут запускать; hadolint — если named context заменить на Docker Hub-образ без пина; лицензии — если MIT-файл исчезнет; zizmor — если workflow начнут вызывать по `@main`.

### 4.8. Trivy/published: Python SBOM и секреты — 8 записей

| № | Правило | Почему ложное |
|---:|---|---|
| 29, 71, 72, 143–145 | CVE-2025-47273, CVE-2026-59890, GHSA-xmj3-9gf7-h52w | Это SBOM-записи vendored setuptools внутри pip; уязвимых файлов (`package_index.py`, `wheel.py`) в vendored-копии нет. Установленный setuptools — 84.2.1. |
| 73 | sendgrid-api-token | Совпадение с списком country-кодов флагов (`…SE.SG.SH.SI.SJ…`), не токен. |
| 74 | private-key | Пример OpenAPI с `...` между BEGIN/END PRIVATE KEY. |

**Когда станет реальным.** Если pip начнёт вендорить полный setuptools; если в бандл попадёт настоящий SendGrid-токен; если пример ключа заменить реальным.

### 4.9. Grype: ложные по пакетам — 6 записей

| № | Пакет | Почему ложное |
|---:|---|---|
| 85, 87 | sqlite-libs | CVE-2026-119586 — CLI `.recover`; в образе только lib, без `sqlite3`. |
| 91, 92 | ada-libs | CVE-2024-9410 — Sentry/Ada.cx, а не Ada URL parser. |
| 93, 94 | coreutils split | Пакеты env/fmt/sha512sum не содержат chroot. |

**Когда станет реальным.** Если в образ добавят `sqlite3` CLI; если `ada-libs` начнут использовать как Sentry-клиент; если split-пакеты начнут содержать chroot.

### 4.10. testssl.sh — 2 записи (14, 16)

| № | Правило | Почему ложное |
|---:|---|---|
| 14 | DNS_CAArecord | CAA — запись DNS домена администратора, а не NginxionS; в тестовой закрытой сети DNS-зоны нет. |
| 16 | BREACH | Нужен секрет в теле сжатого ответа рядом с текстом атакующего; API берёт токен из cookie/заголовка и не отражает его в сжатых телах. |

**Когда станет реальным.** Если NginxionS начнёт сам управлять DNS-зоной (тогда CAA должен стать обязательным) или если токен/секрет начнут отражать в сжимаемом HTML/JSON.

---

## 5. Что я бы перепроверил первым

1. **`control` + host-брокер.** Это единственная цепочка «контейнер → Docker хоста». Брокер маленький и с allowlist, но запущен root'ом на хосте. Стоит добавить: отдельный непривилегированный пользователь, seccomp, audit каждого запроса, тест на попытки выйти за allowlist.
2. **Root + writable rootfs у `nginxions`/`openappsec`.** Это не «ложное», это реальный высокий impact. План: non-root PUID/PGID, read-only rootfs + tmpfs для записываемых путей, убрать SETGID (nginx может слушать высокий порт, а 80/443 проксировать).
3. **TLS pin в `member.js`.** Проверить, что pin нельзя изменить без `settings:manage`, что сравнение идёт до отправки токена/join-кода, и что тест с подменённым сертификатом действительно есть в CI.
4. **Все `http-to-file-access`.** Даже post-auth запись файла — это будущий RCE, если появится auth bypass. Держать проверки имён/содержимого и атомарную запись.
5. **`js/path-injection` в `nginx.js`.** Сейчас константы; добавить тест, который падает, если в путь попадёт `/`, `..` или пользовательская строка.
6. **SQL-литералы в smartsync-tuning.** Проверить `standard_conforming_strings` и что идентификаторы (имена таблиц/колонок) не приходят от пользователя.
7. **`$host` в default-сервере.** Формально open redirect на HTTP; низкий риск, но легко закрыть.
8. **Supply chain.** Включить branch protection, обязательный review, Dependabot/Renovate, `SECURITY.md` с GitHub-формой. Для одного мейнтейнера это важнее многих scanner-находок.

---

## 6. Итоговая оценка по категориям

| Категория | Оценка | Комментарий |
|---|---|---|
| Сетевое разграничение | **8/10** | 80/443 наружу, панель loopback, внутренние сети, WAF/CrowdSec. Минус — при `0.0.0.0` панель открыта. |
| Изоляция контейнеров | **6/10** | cap_drop/no-new-privs/seccomp/read-only у части; минус — root + writable rootfs у двух главных сервисов. |
| Аутентификация/авторизация | **8/10** | JWT, 2FA, RBAC, cookie-флаги; нет известных bypass. 2FA-брутфорс зависит от rate limit. |
| Секреты | **8/10** | Генерация в томе, subpath на сервис, не в env; минус — root может читать свой subpath. |
| Кластер | **8/10** | Out-of-band pin, mTLS, подписанные пакеты; минус — сложность и TOFU-подобный ввод pin администратором. |
| Supply chain | **5/10** | Lockfiles/digests/сканеры есть; минус — один мейнтейнер, нет branch protection, apk без пинов. |
| Post-exploitation | **4/10** | RCE в nginxions/openappsec =root, все сайты/ключи; сдерживание только контейнером. |
| Сканерная гигиена | **7/10** | 0 blocking, 41 accepted, 104 FP; много FP корректны, но часть записей привязана к строкам и устареет. |

**Итог:** проект выглядит существенно безопаснее среднего self-hosted reverse-proxy: продуманы секреты, RBAC, TLS-пиннинг, загрузки, атомарные записи, сканеры и даты пересмотра. Но это не «безопасно по умолчанию» против RCE: главные сервисы — root, и один RCE даёт контроль над всем прокси-периметром. Для интернет-экспозиции панели нужен VPN/allowlist и обязательный 2FA.

---

## Приложение A. Полный перечень всех 145 записей

`FP` — ложное срабатывание, `risk` — принятый риск.

| № | Инструмент | Тип | Правило / CVE | Где / пакет | До |
|---:|---|---|---|---|---|
| 1 | semgrep | FP | `generic.nginx.security.request-host-used.request-host-used` | `nginxions/backend/templates/` | 2027-05-01 |
| 2 | semgrep | FP | `generic.nginx.security.request-host-used.request-host-used` | `nginxions/rootfs/usr/local/nginx/conf/` | 2027-05-01 |
| 3 | semgrep | FP | `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` | `snort3_to_ips/utils/utils.py` | 2027-05-01 |
| 4 | semgrep | FP | `python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1` | `snort3_to_ips/utils/utils.py` | 2027-05-01 |
| 5 | osv | risk | `CVE-2026-112366` | `nginxions/frontend/pnpm-lock.yaml` | 2027-01-15 |
| 6 | dockle-nginxions | risk | `CIS-DI-0001` | `—` | 2027-05-01 |
| 7 | dockle-nginxions-openappsec | risk | `CIS-DI-0001` | `—` | 2027-05-01 |
| 8 | hadolint | FP | `DL3062` | `—` | 2027-05-01 |
| 9 | hadolint | FP | `DL3022` | `deploy/openappsec/Dockerfile` | 2027-05-01 |
| 10 | trivy-config | risk | `DS-0002` | `nginxions/Dockerfile` | 2027-05-01 |
| 11 | trivy-config | risk | `DS-0002` | `deploy/openappsec/Dockerfile` | 2027-05-01 |
| 12 | trivy-config | risk | `DS-0002` | `deploy/dev/Dockerfile` | 2027-05-01 |
| 13 | nuclei | FP | `untrusted-root-certificate` | `—` | 2027-05-01 |
| 14 | testssl-ui | FP | `DNS_CAArecord` | `—` | 2027-05-01 |
| 15 | testssl-ui | risk | `OCSP_stapling` | `—` | 2027-05-01 |
| 16 | testssl-ui | FP | `BREACH` | `—` | 2027-05-01 |
| 17 | zap-api | FP | `2` | `—` | 2027-05-01 |
| 18 | zap-ui | FP | `2` | `—` | 2027-05-01 |
| 19 | zap-host | FP | `2` | `—` | 2027-05-01 |
| 20 | zap-host | FP | `90004` | `—` | 2027-05-01 |
| 21 | zap-api | FP | `10096` | `—` | 2027-05-01 |
| 22 | zap-ui | FP | `10096` | `—` | 2027-05-01 |
| 23 | zap-api | FP | `100001` | `—` | 2027-05-01 |
| 24 | zap-api | FP | `40018` | `—` | 2027-02-01 |
| 25 | gixy | FP | `try_files_is_evil_too` | `conf.d/default.conf` | 2027-05-01 |
| 26 | licenses | FP | `UNKNOWN` | `busboy@1.6.0` | 2027-05-01 |
| 27 | licenses | FP | `UNKNOWN` | `streamsearch@1.1.0` | 2027-05-01 |
| 28 | codeql-js | FP | `js/insufficient-password-hash` | `nginxions/backend/nginxions/crowdsec/lapi.js` | 2027-05-01 |
| 29 | trivy-nginxions | FP | `CVE-2025-47273` | `nginxions · Python  ` | 2027-05-01 |
| 30 | gixy | FP | `ssl_ecdh_curve` | `—` | 2027-05-01 |
| 31 | gixy | FP | `weak_ssl_tls` | `—` | 2027-05-01 |
| 32 | codeql-js | FP | `js/insecure-temporary-file` | `nginxions/backend/nginxions/control/server.js` | 2027-05-01 |
| 33 | codeql-js | FP | `js/path-injection` | `nginxions/backend/internal/nginx.js` | 2027-05-01 |
| 34 | codeql-js | FP | `js/clear-text-storage-of-sensitive-data` | `nginxions/backend/routes/oidc.js` | 2027-05-01 |
| 35 | codeql-js | FP | `js/user-controlled-bypass` | `nginxions/backend/models/token.js` | 2027-05-01 |
| 36 | codeql-js | FP | `js/user-controlled-bypass` | `nginxions/backend/internal/2fa.js` | 2027-05-01 |
| 37 | codeql-js | FP | `js/sensitive-get-query` | `nginxions/backend/nginxions/routes.js` | 2027-05-01 |
| 38 | codeql-js | FP | `js/sensitive-get-query` | `nginxions/backend/routes/nginx/certificates.js` | 2027-05-01 |
| 39 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/internal/user.js` | 2027-05-01 |
| 40 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/nginxions/block-page.js` | 2027-05-01 |
| 41 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/nginxions/response-pages.js:82` | 2027-03-01 |
| 42 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/nginxions/acme-csr` | 2027-05-01 |
| 43 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/nginxions/acme.js` | 2027-05-01 |
| 44 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/nginxions/crowdsec/` | 2027-05-01 |
| 45 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/nginxions/geoip/index.js` | 2027-05-01 |
| 46 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/nginxions/waf/files.js` | 2027-05-01 |
| 47 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/nginxions/waf/schemas.js` | 2027-05-01 |
| 48 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/nginxions/pki/openssl.js` | 2027-05-01 |
| 49 | codeql-js | FP | `js/file-access-to-http` | `nginxions/backend/nginxions/crowdsec/lapi.js` | 2027-05-01 |
| 50 | codeql-js | FP | `js/file-access-to-http` | `nginxions/backend/nginxions/control/client.js` | 2027-05-01 |
| 51 | kics | risk | `fd54f200-402c-4333-a5a4-36ef6709af2f` | `deploy/openappsec/Dockerfile` | 2027-05-01 |
| 52 | kics | risk | `fd54f200-402c-4333-a5a4-36ef6709af2f` | `nginxions/Dockerfile` | 2027-05-01 |
| 53 | kics | risk | `fd54f200-402c-4333-a5a4-36ef6709af2f` | `deploy/dev/Dockerfile` | 2027-05-01 |
| 54 | kics | FP | `ce76b7d0-9e77-464d-b86f-c5c48e03e22d` | `deploy/compose.yaml` | 2027-05-01 |
| 55 | kics | FP | `698ed579-b239-4f8f-a388-baa4bcb13ef8` | `deploy/compose.dev.yaml:11` | 2027-05-01 |
| 56 | kics | FP | `698ed579-b239-4f8f-a388-baa4bcb13ef8` | `deploy/test/compose.airgap.yaml:10` | 2027-05-01 |
| 57 | kics | FP | `698ed579-b239-4f8f-a388-baa4bcb13ef8` | `deploy/test/compose.airgap.yaml:16` | 2027-05-01 |
| 58 | kics | FP | `698ed579-b239-4f8f-a388-baa4bcb13ef8` | `deploy/test/compose.airgap.yaml:5` | 2027-05-01 |
| 59 | kics | risk | `698ed579-b239-4f8f-a388-baa4bcb13ef8` | `deploy/compose.dev.yaml:53` | 2027-05-01 |
| 60 | kics | risk | `698ed579-b239-4f8f-a388-baa4bcb13ef8` | `deploy/test/compose.airgap.yaml:23` | 2027-05-01 |
| 61 | kics | risk | `698ed579-b239-4f8f-a388-baa4bcb13ef8` | `deploy/test/compose.dast.yaml:6` | 2027-05-01 |
| 62 | kics | risk | `698ed579-b239-4f8f-a388-baa4bcb13ef8` | `deploy/test/compose.training.yaml:6` | 2027-05-01 |
| 63 | kics | FP | `e36d8880-3f78-4546-b9a1-12f0745ca0d5` | `—` | 2027-05-01 |
| 64 | kics | risk | `d3499f6d-1651-41bb-a9a7-de925fea487b` | `—` | 2027-05-01 |
| 65 | kics | FP | `9b6b0f38-92a2-41f9-b881-3a1083d99f1b` | `nginxions/Dockerfile` | 2027-05-01 |
| 66 | kics | risk | `8c978947-0ff6-485c-b0c2-0bfca6026466` | `—` | 2027-05-01 |
| 67 | kics | FP | `b16e8501-ef3c-44e1-a543-a093238099c9` | `nginxions/Dockerfile` | 2027-05-01 |
| 68 | zizmor | FP | `zizmor/self-repository` | `.github/workflows/ci.yml` | 2027-05-01 |
| 69 | scorecard | risk | `FuzzingID` | `—` | 2027-05-01 |
| 70 | scorecard | risk | `CIIBestPracticesID` | `—` | 2027-05-01 |
| 71 | trivy-nginxions | FP | `CVE-2026-59890` | `nginxions · Python  ` | 2027-05-01 |
| 72 | trivy-nginxions | FP | `GHSA-xmj3-9gf7-h52w` | `nginxions · Python  ` | 2027-05-01 |
| 73 | trivy-nginxions | FP | `sendgrid-api-token` | `/app/frontend/assets/index-` | 2027-05-01 |
| 74 | trivy-nginxions | FP | `private-key` | `upload/post.json` | 2027-05-01 |
| 75 | codeql-cpp | FP | `cpp/path-injection` | `cpnano_debug.cc` | 2027-05-01 |
| 76 | codeql-go | FP | `go/clear-text-logging` | `openappsec.io/log/log.go` | 2027-05-01 |
| 77 | codeql-go | FP | `go/log-injection` | `openappsec.io/log/` | 2027-05-01 |
| 78 | codeql-go | FP | `go/path-injection` | `smartsync/internal/pkg/lock/flock/flock.go` | 2027-05-01 |
| 79 | codeql-go | FP | `go/path-injection` | `smartsync-shared-files/internal/pkg/filesdb/filesystem/fileSystemDB.go` | 2027-05-01 |
| 80 | codeql-go | FP | `go/sql-injection` | `smartsync-tuning/internal/pkg/query/datatube.go` | 2027-05-01 |
| 81 | semgrep | FP | `go.lang.security.audit.crypto.use_of_weak_crypto.use-of-sha1` | `sharedstorage.go` | 2027-05-01 |
| 82 | semgrep | FP | `go.lang.security.audit.crypto.math_random.math-random-used` | `smartsync/internal/pkg/db/s3/s3.go` | 2027-05-01 |
| 83 | hadolint | FP | `DL3022` | `nginxions/Dockerfile` | 2027-05-01 |
| 84 | grype-nginxions | risk | `CVE-2026-119371, CVE-2026-119372, CVE-2026-119373, CVE-2026-119374, CVE-2026-119375, CVE-2026-119376, CVE-2026-119377, CVE-2026-119378, CVE-2026-119379, CVE-2026-119591` | `sqlite-libs 3.53.4-r0` | 2027-02-01 |
| 85 | grype-nginxions | FP | `CVE-2026-119586` | `sqlite-libs 3.53.4-r0` | 2027-02-01 |
| 86 | grype-nginxions-openappsec | risk | `CVE-2026-119371, CVE-2026-119372, CVE-2026-119373, CVE-2026-119374, CVE-2026-119375, CVE-2026-119376, CVE-2026-119377, CVE-2026-119378, CVE-2026-119379, CVE-2026-119591` | `sqlite-libs 3.53.4-r0` | 2027-02-01 |
| 87 | grype-nginxions-openappsec | FP | `CVE-2026-119586` | `sqlite-libs 3.53.4-r0` | 2027-02-01 |
| 88 | grype-nginxions | risk | `CVE-2025-15367, CVE-2026-103995, CVE-2026-115559, CVE-2026-115791, CVE-2026-116566, CVE-2026-119170, CVE-2026-124249, CVE-2026-16052, CVE-2026-19552, CVE-2026-107784` | `python3 3.14.10-r2` | 2027-02-01 |
| 89 | grype-nginxions | risk | `CVE-2025-60876` | `busybox, busybox-binsh, ssl_client 1.37.0-r32` | 2027-02-01 |
| 90 | grype-nginxions-openappsec | risk | `CVE-2025-60876` | `busybox, busybox-binsh, ssl_client 1.37.0-r32` | 2027-02-01 |
| 91 | grype-nginxions | FP | `CVE-2024-9410` | `ada-libs 4.0.0-r0` | 2027-02-01 |
| 92 | grype-nginxions-openappsec | FP | `CVE-2024-9410` | `ada-libs 4.0.0-r0` | 2027-02-01 |
| 93 | grype-nginxions | FP | `CVE-2016-2781` | `coreutils-env, coreutils-fmt, coreutils-sha512sum 9.11-r0` | 2027-05-01 |
| 94 | grype-nginxions-openappsec | FP | `CVE-2016-2781` | `coreutils-env, coreutils-fmt, coreutils-sha512sum 9.11-r0` | 2027-05-01 |
| 95 | grype-nginxions | risk | `CVE-2016-2781` | `coreutils 9.11-r0` | 2027-02-01 |
| 96 | grype-nginxions-openappsec | risk | `CVE-2016-2781` | `coreutils 9.11-r0` | 2027-02-01 |
| 97 | grype-nginxions | risk | `CVE-2026-56391, CVE-2026-56392` | `coreutils, coreutils-env, coreutils-fmt, coreutils-sha512sum 9.11-r0` | 2027-02-01 |
| 98 | grype-nginxions-openappsec | risk | `CVE-2026-56391, CVE-2026-56392` | `coreutils, coreutils-env, coreutils-fmt, coreutils-sha512sum 9.11-r0` | 2027-02-01 |
| 99 | zap-api | FP | `100000` | `Client Error` | 2027-05-01 |
| 100 | zap-api | FP | `10112` | `—` | 2027-05-01 |
| 101 | zap-ui | FP | `10027` | `—` | 2027-05-01 |
| 102 | zap-ui | FP | `10109` | `—` | 2027-05-01 |
| 103 | zap-ui | FP | `10015` | `—` | 2027-05-01 |
| 104 | zap-ui | FP | `10049` | `—` | 2027-05-01 |
| 105 | zap-host | FP | `10015` | `—` | 2027-05-01 |
| 106 | zap-host | FP | `10049` | `—` | 2027-05-01 |
| 107 | scorecard | risk | `BranchProtectionID` | `—` | 2027-05-01 |
| 108 | scorecard | risk | `CodeReviewID` | `—` | 2027-05-01 |
| 109 | scorecard | risk | `SASTID` | `—` | 2027-05-01 |
| 110 | scorecard | risk | `CITestsID` | `—` | 2027-05-01 |
| 111 | scorecard | risk | `SecurityPolicyID` | `—` | 2027-05-01 |
| 112 | scorecard | risk | `VulnerabilitiesID` | `—` | 2027-05-01 |
| 113 | zap-api | FP | `10049` | `Non-Storable` | 2027-05-01 |
| 114 | kics | FP | `610e266e-6c12-4bca-9925-1ed0cd29742b` | `deploy/compose.dev.yaml` | 2027-05-01 |
| 115 | kics | FP | `ce76b7d0-9e77-464d-b86f-c5c48e03e22d` | `deploy/compose.dev.yaml` | 2027-05-01 |
| 116 | kics | FP | `610e266e-6c12-4bca-9925-1ed0cd29742b` | `deploy/test/compose.training.yaml` | 2027-05-01 |
| 117 | kics | FP | `ce76b7d0-9e77-464d-b86f-c5c48e03e22d` | `deploy/test/compose.training.yaml` | 2027-05-01 |
| 118 | runtime | risk | `port-all-addresses` | `контейнер openappsec` | 2027-05-01 |
| 119 | runtime | risk | `root-user` | `контейнер control` | 2027-05-01 |
| 120 | runtime | risk | `root-user` | `контейнер nginxions` | 2027-05-01 |
| 121 | runtime | risk | `root-user` | `контейнер openappsec` | 2027-05-01 |
| 122 | runtime | risk | `root-user` | `контейнер crowdsec` | 2027-05-01 |
| 123 | runtime | risk | `writable-rootfs` | `контейнер nginxions` | 2027-05-01 |
| 124 | runtime | risk | `writable-rootfs` | `контейнер openappsec` | 2027-05-01 |
| 125 | runtime | risk | `cap-add` | `контейнер nginxions` | 2027-05-01 |
| 126 | nuclei | FP | `tls-version` | `—` | 2027-05-01 |
| 127 | nuclei | FP | `ssl-issuer` | `—` | 2027-05-01 |
| 128 | nuclei | FP | `ssl-dns-names` | `—` | 2027-05-01 |
| 129 | nuclei | FP | `nameserver-fingerprint` | `—` | 2027-05-01 |
| 130 | nuclei | FP | `soa-detect` | `—` | 2027-05-01 |
| 131 | nuclei | FP | `waf-detect` | `—` | 2027-05-01 |
| 132 | nuclei | FP | `waf-fuzz` | `—` | 2027-05-01 |
| 133 | nuclei | FP | `swagger-api` | `—` | 2027-05-01 |
| 134 | nuclei | FP | `security-txt` | `—` | 2027-05-01 |
| 135 | kics | FP | `610e266e-6c12-4bca-9925-1ed0cd29742b` | `deploy/test/compose.airgap.yaml` | 2027-05-01 |
| 136 | kics | FP | `ce76b7d0-9e77-464d-b86f-c5c48e03e22d` | `deploy/test/compose.airgap.yaml` | 2027-05-01 |
| 137 | codeql-js | FP | `js/disabling-certificate-validation` | `deploy/test/gui-e2e.mjs` | 2027-05-01 |
| 138 | semgrep | FP | `problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification` | `deploy/test/gui-e2e.mjs` | 2027-05-01 |
| 139 | codeql-js | FP | `js/disabling-certificate-validation` | `nginxions/backend/nginxions/nodes/member.js` | 2027-05-01 |
| 140 | semgrep | FP | `problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification` | `nginxions/backend/nginxions/nodes/member.js` | 2027-05-01 |
| 141 | semgrep | FP | `github.security.nginxions-tls-verification-off` | `nginxions/backend/nginxions/nodes/member.js:77` | 2027-05-01 |
| 142 | codeql-js | FP | `js/http-to-file-access` | `nginxions/backend/nginxions/nodes/member.js:193` | 2027-05-01 |
| 143 | published | FP | `CVE-2025-47273` | ` · Python  ` | 2027-02-01 |
| 144 | published | FP | `CVE-2026-59890` | ` · Python  ` | 2027-02-01 |
| 145 | published | FP | `GHSA-xmj3-9gf7-h52w` | ` · Python  ` | 2027-02-01 |
