# Правила участия в NginxionS

Этот документ — для всех, кто пишет в issues, предлагает изменения или помогает с проектом. В нём четыре части:
как общаться, как оформлять баги, фичи и вопросы, как устроен NginxionS и что где лежит в репозитории.

## 1. Как общаться

- Уважительно и по делу. Критикуем код и решения, а не людей.
- Без оскорблений, травли, дискриминации по любому признаку, публикации чужих личных данных.
- Помогаем новичкам: вопрос «как это работает» — нормальный вопрос.
- Спорные решения обсуждаем аргументами: что ломается, на какой версии, как воспроизвести.
- Сопровождающие проекта могут скрыть или удалить сообщение, которое нарушает эти правила, а при повторных
  нарушениях — ограничить участие. Жалобы — через issue с меткой `conduct` или напрямую сопровождающим.

## 2. Как оформлять issue

Перед созданием: поищите похожее в открытых и закрытых issues, проверьте [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)
и [docs/CHECKLIST.md](docs/CHECKLIST.md). Одна проблема — одно issue. Шаблоны есть в «New issue».

### Баг

Заголовок — что сломано и где: «Сертификаты: выпуск через ACME (lego) падает с 401 на ТЦИ stage».

```text
Версия:        тег образа (develop / X.Y.Z) или коммит; docker compose -f deploy/compose.yaml images
Окружение:     ОС хоста, Docker/Compose, IPv4/IPv6, есть ли интернет у сервера
Что делал:     шаги по порядку, с разделом интерфейса (например «Сертификаты → Добавить → ACME»)
Ожидал:        что должно было произойти
Получил:       что произошло; текст ошибки целиком
Логи:          «Обзор → Сервисы → <сервис> → Логи» или «Сертификаты → Полный лог последнего запроса»,
               либо «Обзор → Сервисы → Диагностический архив» (пароли и ключи в нём скрыты)
Скриншоты:     если проблема в интерфейсе
```

Не прикладывайте пароли, токены, закрытые ключи, ключи EAB. Диагностический архив маскирует их, но проверьте его
перед отправкой.

### Уязвимость

Не публикуйте её в issue. Сообщите закрыто: Security → Report a vulnerability на GitHub (или лично сопровождающим,
контакт в профиле организации) и опишите, как воспроизвести; публичное issue создадим после исправления. Подробно —
`SECURITY.md`.

### Фича (предложение)

Заголовок — что должно появиться: «ACME: импорт аккаунта, зарегистрированного в другом клиенте».

```text
Задача:        какую проблему решает (не «добавьте кнопку», а «мне нужно …, сейчас приходится …»)
Как вижу:      где в интерфейсе и как работает; пример
Альтернативы:  что уже пробовали
Принципы:      работает ли без интернета; настраивается ли из GUI (см. раздел 3: оба правила обязательны)
```

Предложение, которое требует ручной правки compose, `cscli`, `open-appsec-ctl` или облачной консоли, примем
только вместе с тем, как это вынести в интерфейс.

### Вопрос

Метка `question`. Опишите, что хотите сделать и что уже прочитали. Ответ, который стоит знать всем, попадёт в
документацию.

### Метки

`bug`, `feature`, `question`, `security`, `docs`, `conduct`; область: `acme`, `waf`, `crowdsec`, `pki`, `hosts`,
`ui`, `deploy`. Сопровождающие ставят их при разборе.

## 3. Архитектура NginxionS

Два правила проекта: **всё управляется через GUI** и **ничего не зависит от облака** (интернет — только опция,
которую включает администратор: ACME, обновления hub CrowdSec и т. п.). NginxionS развивается сразу как NGFW:
NGINX — один из вариантов точки входа, CLI и GUI появятся позже, GUI можно будет отключить, а ядро, политики и
защита работают локально без панели. Правила разработки — в [CONTRIBUTING.md](CONTRIBUTING.md) и [CLAUDE.md](CLAUDE.md),
курс — в [docs/roadmap2.md](docs/roadmap2.md).

### Контейнеры

Стек описан в `deploy/compose.yaml`. Контейнер `openappsec` владеет сетью и IPC: порты опубликованы на нём, а
`nginxions` подключается к его сети (`network_mode: service:openappsec`), поэтому сервисы обоих общаются через
`127.0.0.1`.

```mermaid
flowchart TB
    internet(["Интернет<br/>:80 · :443 tcp/udp<br/>(:81 панели — 127.0.0.1 сервера)"])

    subgraph oa["контейнер openappsec"]
        agent["Агент open-appsec (ML-WAF)<br/>127.0.0.1:7777<br/>политика /ext/appsec/local_policy.yaml"]
        storage["Shared storage<br/>127.0.0.1:7811<br/>обучение, decisions.data"]
        tuning["Tuning<br/>127.0.0.1:7813<br/>статистика, подсказки"]
        smartsync["smartsync<br/>127.0.0.1:7815<br/>общее обучение (управляющий с узлами)"]

        subgraph np["контейнер nginxions"]
            nginx["nginx (NPMplus)<br/>+ attachment open-appsec"]
            bouncer["Баунсер CrowdSec (Lua)"]
            backend["Backend Node.js<br/>панель :81, API /api, /api/nginxions/*"]
            certs["certbot и lego (ACME), PKI и OCSP"]
        end
    end

    control["контейнер control: nginxions-control<br/>без сети, Unix-сокет<br/>Docker API по белому списку"]
    crowdsec["crowdsec — официальный образ<br/>LAPI :8080, AppSec :7422"]
    clamav["clamav — официальный образ<br/>File Security :3310"]
    postgres[("postgres — официальный образ<br/>базы nginxions и appsec")]
    init["nginxions-init — разовый при старте<br/>секреты, тома, снимок hub CrowdSec"]
    docker[["/var/run/docker.sock"]]

    internet --> nginx
    nginx -- "IPC /dev/shm/check-point" --> agent
    bouncer --> crowdsec
    nginx -- "проверка загружаемых файлов" --> clamav
    backend --> postgres
    backend -- "Unix-сокет в томе control-rpc" --> control
    backend --> storage
    backend --> tuning
    tuning --> postgres
    smartsync --> storage
    control --> docker
    crowdsec -. "читает логи nginx и агента (тома)" .-> nginx
    init -. "до остальных сервисов" .-> postgres
```

- **Сети.** `edge` — порты наружу, выход в интернет для включённых администратором функций (например, ACME).
  В сети `internal` без выхода наружу работают `crowdsec`, `clamav` и `postgres`.
- **Секреты.** Их создаёт `nginxions-init` в томе `secrets`; каждый сервис монтирует только свой подкаталог.
- **Доступ к Docker** есть только у `nginxions-control` — отдельного контейнера `control` (образ агента со своей
  командой): список, логи и перезапуск контейнеров стека, с токеном и аудитом; корень только для чтения, без
  capabilities и без сети. Backend обращается к нему через Unix-сокет в томе, который монтирует только для чтения.
  `openappsec` не монтирует этот том. `/var/run/docker.sock` есть только у `control`.

### Путь запроса

```mermaid
flowchart LR
    client(["Клиент"]) --> mtls{"mTLS хоста?<br/>PKI NginxionS, CRL/OCSP"}
    mtls -- "нет сертификата" --> mtlsPage["Страница «нужен<br/>клиентский сертификат»"]
    mtls -- "ок или не нужен" --> geo{"Страны хоста<br/>GeoIP"}
    geo -- "страна не пускается" --> refused["403 или 444"]
    geo -- "ок" --> cs{"Баунсер CrowdSec<br/>бан по IP"}
    cs -- "бан или капча" --> block["Страница блокировки NginxionS"]
    cs -- "ок" --> waf{"Агент open-appsec<br/>через attachment"}
    waf -- "атака, режим блокировки" --> block
    waf -- "ок" --> upstream["Сервис за хостом<br/>(upstream)"]
    upstream -. "ошибка nginx" .-> errorPage["Страница ошибок NginxionS"]
```

Логи nginx и агента читают два потребителя: CrowdSec (сценарии и баны) и backend (Аналитика и События).

```mermaid
flowchart LR
    logs[("Логи nginx<br/>и агента")] --> crowdsec["CrowdSec<br/>сценарии → баны"]
    logs --> backend["Backend<br/>Аналитика, События"]
    crowdsec -- "решения" --> bouncer["Баунсер в nginx"]
    crowdsec -- "алерты" --> backend
```

## 4. Дерево файлов

- `deploy/broker/broker.py` — посредник Docker на хосте с проверкой проекта, команд и частоты перезапусков.
- `deploy/broker/manage.sh` — установка, проверка и удаление сокета и службы systemd для проекта.
- `test_broker.py` — проверки изоляции и совместимости API посредника.


Продакшен собирается из [`nginxions/`](#nginxions--образ-nginxions-npmplus--nginxions) и
[`openappsec/`](#openappsec--исходники-агента-nginxions-open-appsec), а разворачивается по `deploy/compose.yaml`.
В дереве перечислены файлы NginxionS и основные каталоги включённых upstream-компонентов. Правки в их коде помечены
`NginxionS:`. Тесты, стили компонентов, миграции, патчи и фикстуры можно искать рядом с кодом по указанным каталогам.
При изменении структуры обновляйте этот раздел. `scripts/check-tree.mjs` сверяет имена файлов в `deploy/`, `scripts/`,
`.github/`, `docs/`, `model/`, `readme/` и в модулях NginxionS в backend и frontend.

Снимки исходных репозиториев для справки находятся в [ветке `rfrns`](https://github.com/opensophy-projects/NginxionS/tree/rfrns).
Сборка использует код из текущего checkout. Версии исходников open-appsec записаны в [`deploy/openappsec/sources.env`](deploy/openappsec/sources.env).

### Корень

- `README.md` — что такое NginxionS, установка, ссылки на документацию
- `README.en.md` — тот же README на английском (переключатель языка вверху обоих файлов)
- `LICENSE` — NginxionS Source-Available License
- `CODE_OF_CONDUCT.md` — этот файл: правила общения, issue, архитектура, дерево файлов
- `CONTRIBUTING.md` — как вносить изменения: ветки, коммиты, проверки
- `CLAUDE.md` — правила разработки (для людей и ИИ-агентов): структура, проверки, правки upstream
- `SECURITY.md` — политика безопасности: как сообщить об уязвимости, какие версии поддерживаются
- `renovate.json` — автообновление версий образов и зависимостей (Renovate)
- `.gitignore` — локальные артефакты модели, отчёты, кэши и окружения разработчика
- `.semgrepignore` — что Semgrep не проверяет (зависимости, сборка, переводы, тесты)
- **`.github/`**
  - `workflows/ci.yml` — CI: быстрые проверки на каждый push; полный прогон (сборка образов, закрытый контур, скан
    образов, DAST, отчёт безопасности, публикация на Docker Hub) на `work`, тегах, PR, `security/**`, `[full]`
  - `workflows/ingress.yml` — отдельная сборка адаптеров, матрица I0 на настоящих прокси и контроллерах и задание `delivery` (проверка возвращённой из upstream поставки: Helm-чарты, CRD, admission webhook, Compose, Dockerfile, entrypoint, smoke webhook).
  - `workflows/nightly.yml` — каждую ночь: долгий фаззинг парсеров (`fuzz.test.mjs`, Lua File Security), опубликованный `develop` под длительной нагрузкой (`test-soak.sh`), отказы частей стека (`test-chaos.sh`), все группы smoke на одном стеке и интерфейс глазами пользователя (`gui-e2e.mjs`), отчёт о флейках последних прогонов CI (`flaky-report.mjs`)
  - `workflows/security-weekly.yml` — каждую неделю: ветка `security/<дата>` от `work`, полный CI на ней, issue с
    отчётом, удаление веток старше 8 недель
  - `workflows/upstream-issues.yml` — каждый час: issue openappsec (5 репозиториев агента) копируются сюда как issue, закрытые вручную копии остаются закрытыми (`scripts/upstream-issues.mjs`)
  - `workflows/training.yml` — обучение модели WAF: ветки `training/**`, `[train]` в коммите или кнопка; модель,
    её карточка и сравнение со штатной — в артефакте `waf-model` (`docs/MODEL.md`)
  - `workflows/security.yml` — DevSecOps: SAST, секреты, SCA и SBOM исходников, IaC, workflow, качество кода;
    в еженедельном прогоне — ещё и опубликованные образы (`docs/DEVSECOPS.md`)
  - `workflows/offline-bundle.yml` — сборка офлайн-бандла, установка и проверка на отдельном раннере
  - GitHub Release создаётся в `ci.yml` из стабильного Git-тега после проверки образов и офлайн-установки.
  - `actionlint.yaml` — настройки actionlint (метки раннеров)
  - `coverage-baseline.json` — покрытие кода тестами, ниже которого CI не опускается (`scripts/coverage-report.mjs`)
  - **`security/`** — настройки сканеров
    - `tools.env` — образы и версии всех сканеров, закреплённые по digest
    - `semgrep.yml` — правила Semgrep для NginxionS: таймауты запросов, shell, сырой HTML, SQL из шаблонов; из наших ошибок — регулярные выражения из переменных, секреты в логах, shell из Lua nginx, сокет Docker и privileged в compose, небезопасные строки C в агенте
    - `waf-baseline.json` — базовая оценка WAF (GoTestWAF) и допуск: ниже — тест `waf-score` падает
    - `gitleaks-history.ignore` — точные отпечатки проверенных примеров для сканирования истории Git
    - `gitleaks.toml` — Gitleaks: стандартные правила и места с примерами вместо секретов
    - `codeql.yml` — CodeQL: что не код продукта
    - `hadolint.yaml` — hadolint: отключённые правила с причинами
    - `licenses.txt` — лицензии зависимостей, не требующие проверки
    - `accepted-risks.json` — принятые риски: находки, которые не блокируют, с причиной и сроком
  - `ISSUE_TEMPLATE/` — шаблоны issue: `bug.yml`, `feature.yml`, `question.yml`, `config.yml`

### `readme/` — изображения документации

- `logo.svg`, `overview.webp`, `overview-dark.webp` — логотип и обзор панели для светлой и тёмной темы
- `hosts.webp`, `waf-policy.webp`, `waf-agent.webp`, `crowdsec.webp`, `events.webp`, `analytics.webp` — скриншоты хостов, защиты и аналитики
- `certificates.webp`, `pki.webp`, `mtls.webp`, `roles.webp`, `login.webp` — скриншоты сертификатов, управления доступом и входа

### `deploy/` — запуск стека

- **`ingress/`** — отдельный стенд совместимости I0 для NGFW.
  - `Dockerfile` — сборка HTTP-адаптера и экспорт нативных модулей. `profiles.py` — версии, способы подключения и список заданий CI.
  - `upstream.py` — снимки исходных деревьев и отчёт сравнения. `test_profiles.py` — проверки реестра и генерации ресурсов.
  - `delivery.py` — проверки файлов поставки из форка: Helm-чарты, CRD, admission webhook, Compose, Dockerfile, entrypoint, маркеры облака. `test_delivery.py` — их тесты. `webhook_check.py` — smoke-проверка внедрения локального sidecar в образе webhook.
  - `app.py` — контрольное приложение. `smoke.py` — запуск и проверка событий. `cluster.py` — контроллеры в Kind. `pods.py` — агент и прокси в одном Pod. `gateway.py` — манифесты Gateway API и проверка контроллеров.
  - `nginxions-agent.env`, `local_policy.yaml` — настройки и контрольная политика агента.
  - `nginx.conf`, `nginx-native.conf` — auth_request и динамический модуль. `forward-auth.yml` — Traefik.
  - `envoy.yaml`, `envoy-native.yaml` — внешняя авторизация и Go-фильтр.
  - `apisix-config.yaml`, `apisix.yaml` — автономная конфигурация и маршрут APISIX.
  - `kong.yaml`, `kong-http.yaml` — Kong с нативным и HTTP-плагином. `schema.lua`, `handler.lua` — схема и обработчик HTTP-плагина.

- `compose.yaml` — прод-стек: `nginxions`, `openappsec`, `control`, `crowdsec`, `clamav`, `postgres` и разовый `nginxions-init`
- `compose.dev.yaml` — надстройка для разработки: dev-образ, синхронизация backend, генератор атак
- `seccomp/` — `nginxions.json`: профиль seccomp всех сервисов стека — штатный профиль Docker без сокетов SCTP (NGINX2Root: ошибка ядра SCTP даёт root на хосте из контейнера); `README.md` — зачем, что сделать на хосте, как обновить
- `.env` — закреплённые версии образов и реестр
- **`init/`**
  - `nginxions-init.sh` — разовый старт: секреты, каталоги томов, офлайн-снимок hub CrowdSec
  - `postgres-init.sh` — базы и пользователи postgres при первом запуске
- **`clamav/`**
  - `nginxions-clamav.sh` — запуск контейнера `clamav` (от пользователя clamav, корень только для чтения): clamd только пока File Security включён в практике (флаг NginxionS), загруженные сигнатуры, freshclam по разрешению; конфигурация clamd из `CLAMD_CONF_*` в /tmp
- **`openappsec/`** — образ `nginxions-openappsec`
  - `Dockerfile` — агент open-appsec (C++), shared storage, tuning и SmartSync (Go), `nginxions-control` (Node.js)
  - `nginxions-openappsec.sh` — запуск агента, shared storage, tuning и SmartSync на управляющем сервере
  - `sources.env` — коммиты upstream open-appsec, от которых взяты исходники в `openappsec/` (для их обновления)
  - `agent/nginxions-entry.sh` — настройки агента из GUI (WAF → Агент) при каждом его старте
- **`update/`** — `nginxions-manual.timer` и `nginxions-manual.service` принимают разовые запросы панели на обновление. `nginxions-update.service` запускает хостовый обновлятор, `nginxions-update.timer` планирует ежедневную проверку
- **`test/`** — закрытый контур, DAST, стенд обучения модели
  - `compose.airgap.yaml` — стек без выхода в интернет
  - `compose.edge-bans.yaml` — монтирует каталог фейкового Unix-сокета edge в backend и tester для smoke-группы `sourceban`
  - `airgap-network.sh` — проверка TCP-изоляции внутренних сервисов из внешней сети стека
  - `compose.cluster.yaml` — несколько стеков на одной машине (`scripts/test-cluster.sh`): имена контейнеров с именем стека, без опубликованных портов, общая внутренняя сеть `cluster` с постоянными адресами
  - `compose.upgrade-legacy-control.yaml` — запуск старых образов с TCP-интерфейсом `control` на первом шаге теста обновления
  - `compose.upgrade-legacy-root.yaml` — запуск старых образов, которые работали от root, на первом шаге теста обновления
  - `smoke.sh` — сценарии проверки всех функций на этом стеке: общая часть (администратор, хост `test.local`), помощники `ensure_*` и запуск групп; каждая группа — в своём подпроцессе (упавшая не останавливает следующие), время и итог каждого шага — в `/state/smoke-steps.tsv`
  - `smoke/` — группы smoke (`SMOKE_GROUPS`): `services.sh` (System → Services), `waf.sh` (WAF и обучение), `sourceban.sh` (source ban open-appsec → backend → `POST /bans` edge через фейковый сокет), `hosts.sh` (хосты, перенаправления, ACME, потоки, списки доступа), `rbac.sh`, `events.sh` (события, аналитика, уведомления, настройки), `pki.sh` (PKI и mTLS: отзыв, OCSP, короткоживущие, потоки), `certs.sh` (все операции раздела «Сертификаты»: ACME-серверы, свои сертификаты, ЦС, шаблоны, сертификаты PKI, ссылки, mTLS хоста, отказы mTLS одним событием), `crowdsec.sh` (CrowdSec и движки политики в AppSec, syslog), `migration.sh` (перенос из NPM)
  - `smoke/waf-exceptions.sh` — проверка расширенных условий исключений `x-nginxions` на живом агенте внутри группы `waf`
  - `ui-e2e.mjs` — интерфейс в настоящем браузере (Playwright) после smoke: каждая страница отрисовывается, без ошибок JavaScript и 5xx API, скриншоты в `reports/ui`
  - `gui-e2e.mjs` — интерфейс глазами пользователя (Playwright, тест стека `gui`): каждое действие в GUI (хосты, списки доступа, WAF, баны CrowdSec, редиректы, стримы, сайт по умолчанию, страница блокировки, PKI и mTLS с выпуском и отзывом сертификата доступа, пользователи и роли) проверяется по его результату на сайтах и в API, отчёт в `reports/gui`
  - `upgrade-check.sh` — данные теста обновления (`seed`) и их проверка после обновления (`verify`)
  - `waf-score-setup.sh` — подготовка стека для оценки WAF: админ, хост `test.local` под WAF в режиме блокировки
  - `log-allowlist.tsv` — известные ошибки и предупреждения тестового стека, каждая с причиной, почему это не баг (`scripts/audit-logs.mjs`)
  - `compose.dast.yaml` — стек для DAST: сайт за прокси-хостом и контейнер настройки
  - `dast-setup.sh` — настройка стека для DAST как в GUI: админ, сертификат PKI, прокси-хост с TLS
  - `compose.training.yaml` — стенд обучения модели WAF: сайт за прокси-хостом, выгрузка признаков агента
  - `upstream/Dockerfile`, `upstream/main.go` — тестовый upstream: whoami или сайт тренинга (200 страницам легитимных сеансов, 404 остальному пути)
  - `fixtures/npm-backup.tgz` — резервная копия NPM для проверки переноса
- **`dev/`**
  - `Dockerfile` — быстрый dev-образ: upstream-образ NPMplus + наш backend и rootfs
  - `attack.sh` — генератор обычных и вредоносных запросов для проверки WAF

### `openappsec/` — исходники агента NginxionS (open-appsec)

Код open-appsec, взятый через `git subtree` (коммиты upstream — `deploy/openappsec/sources.env`) и развиваемый как
свой: изменения NginxionS помечены `NginxionS:` в коде. Из него собираются образы; его проверяют все сканеры
исходников, как остальной код (`docs/DEVSECOPS.md`). Агент не обращается к облаку open-appsec ни при какой настройке.

Лицензии исходных компонентов доступны в снимках upstream, версии указаны в `deploy/openappsec/sources.env`.
В `attachment/` есть `LICENSE` и `NOTICE`. Лицензия продвинутой модели находится в `waap.data`, уведомления
установщика агента — в `agent/nodes/orchestration/package/Licenses-for-Third-Party-Components.txt`.

- **`agent/`** — агент (C++): без облака вовсе (не регистрируется, не подключается к Fog, отказывается слать
  сообщения и скачивать файлы с хостов open-appsec, ходит к локальным tuning и shared storage без
  токена); политика из GUI (`apply-policy`) применяется за секунды, а не на следующей проверке обновлений; лимиты для хостов без схемы и с портом, правила лимитов локальной политики (без `action` и `match`);
  локальная политика v1beta2 применяется полностью (`docs/WAF-POLICY.md`: перенаправление, действие, условия и
  ответ правил лимитов, лимит на ассет, доверенные источники без идентификатора, все файлы Snort, протокол
  syslog/CEF), unit-тесты секций — `components/security_apps/local_policy_mgmt_gen/local_policy_mgmt_gen_ut/`;
  выгрузка признаков модели для обучения (только на стенде обучения, `docs/MODEL.md`); числовые признаки
  значения (`components/security_apps/waap/waap_clib/NumericFeatures.cc`: длина, число слов, число
  специальных символов — по ним модель видит значение нагрузки, где сигнатуры не нашли ни слова;
  тест — `numeric_features_ut/`); признак, которого модель не знает, для признаков, добавленных агент
  (`ModelFeatures.cc`), нейтрален (0), а не взвешен коэффициентом неизвестного слова — иначе модель образа,
  обученная до них, блокировала бы легитимный трафик (тест `model_features_ut/`); модель
  `components/security_apps/waap/resources/waap.data` — продвинутая модель (текущая V3.0,
  лицензия внутри файла) с заголовками браузеров (`Sec-Fetch-*`, `Priority`…) среди чистых заголовков сигнатур;
  конвертер сигнатур Snort на JavaScript (`nodes/http_transaction_handler/package/snort_to_ips_local.mjs`: в образе
  нет Python; питоновский оригинал upstream лежит рядом как эталон для теста `snort_to_ips_local.test.mjs` с
  правилами `testdata/snort-rules.txt`); IPS загружает открытые (не зашифрованные) сигнатуры, свои  сигнатуры NginxionS — `nginxions/ips-protections.json` (правила виртуальных патчей хаба CrowdSec, MIT, перевод
  `scripts/update-ips-signatures.mjs`; ctest `ips_ut` проверяет, что каждая загружается); генератор локальной
  политики кладёт их в секцию IPS, когда практика включает `intrusionPrevention`
  - `CMakeLists.txt`, `cmake/`, `build_system/` — сборка и упаковка. `core/` — SDK, конфигурация, IPC, журналы и метрики.
  - `attachments/`, `components/`, `nodes/`, `events/` — взаимодействие с attachment, механизмы защиты, процессы агента и события.
  - `config/`, `examples/` — конфигурации агента и пример локальной политики. `external/` — библиотеки и упаковщик агента.
- **`attachment/`** — адаптеры open-appsec. Сборка NginxionS по умолчанию использует nginx и zlib-ng.
  - `attachments/nano_attachment/` — библиотека IPC, `attachments/edge/` — общий HTTP-адаптер, `attachments/envoy/` и `attachments/kong/` — нативные фильтры.
  - `attachments/nginx/` — модуль nginx. `core/` — общие библиотеки IPC и компрессии. `nodes/`, `config/`, `build_system/`, `cmake/`, `external/` — вспомогательный код, конфигурации, сборка и зависимости.
- **`smartsync-shared-files/`** — shared storage (Go): файлы обучения и `decisions.data`; пути REST API не выходят
  за корень хранилища (`fileSystemDB_nginxions_test.go`)
- **`smartsync-tuning/`** — tuning (Go): события WAF, статистика и предложения обучения; пароль базы не пишется в
  лог; значения запроса логов экранированы (`queries_nginxions_test.go`); библиотеки подняты в `go.mod` (chi v5,
  client-go 0.20 и др.)
- **`smartsync/`** — общее обучение нескольких агентов (Go): в образе агента, работает на управляющем сервере с
  узлами (standalone: REST `/api/sync`, блокировка файлом, без Kafka и Redis); tenant `local` — корень хранилища, как
  у агента без облака (`internal/pkg/db/s3/s3_test.go`); ADR-0012, п. 5c

У Go-сервисов `cmd/server/` запускает процесс, `configs/` задаёт конфигурацию, `internal/` содержит реализацию,
а `dependencies/openappsec.io/` — локальные Go-модули, подключённые через `replace` в `go.mod`. Файлы `go.sum`
содержат контрольные суммы зависимостей. У tuning есть `api/tuningAPISchema.json` для схемы API.

Список убранных материалов upstream и порядок обновления компонентов есть в [CLAUDE.md](CLAUDE.md#удалено-из-upstream).
[Отчёт аудита open-appsec от Lexfo](https://github.com/openappsec/openappsec/blob/634f840534e07952b1a449079a0d1b2e885c6aec/LEXFO-CHP20221014-Report-Code_audit-OPEN-APPSEC-v1.2.pdf) доступен в исходном репозитории.

### `scripts/` — инструменты разработчика

- `build-images.sh` — локальная сборка всех образов (тег `local/<имя>:dev`)
- `install.sh` — установка NginxionS и Docker Engine при необходимости
- `update.sh` — хостовый обновлятор стабильной установки по манифесту GitHub-релиза
- `uninstall.sh` — удаление ресурсов установленного стека с отдельным подтверждением удаления Docker
- `install-lib.sh` — общие функции установки, удаления и работы с пакетами Docker
- `offline-bundle.sh` — архив для офлайн-установки с образами, Compose и инструкцией
- `test-airgap.sh` — тест закрытого контура: поднимает стек без интернета и прогоняет `smoke.sh` (все группы или `SMOKE_GROUPS`), затем проверки после него; для группы `sourceban` поднимает фейковый edge (`fake-edge.mjs`)
- `fake-edge.mjs` — минимальный фейковый HTTP API nginxions-edge на Unix-сокете для smoke-группы `sourceban` (`GET/POST /bans`, `DELETE /bans/{ip}` с журналом запросов)
- `test-installed-broker.sh` — проверка установленного стека в CI через хостовый брокер, включая изоляцию проектов и восстановление управления после остановки сокета
- `ci-stack.sh` — один тест стека CI по имени (`smoke-waf`, `smoke-crowdsec`, `smoke-core`, `gui`, `waf-score`, `upgrade`, `chaos`, `cluster`, `dast`): матрица `stack` в `ci.yml` гонит их параллельно на своих машинах
- `ci-level.mjs` (+ `ci-level.test.mjs`) — глубина прогона CI по событию, сообщению коммита и изменённым файлам: `fast`/`full`/`extended`, какие тесты стека (`[smoke:waf]`, `[dast]`…), нужен ли CodeQL C++ и Go (инкрементальный скан)
- `smoke-report.mjs` — отчёт smoke: группы, упавшие и самые долгие шаги (`reports/smoke`, Summary прогона), `steps.json` для истории флейков
- `flaky-report.mjs` (+ тест) — флейки smoke: по `steps.json` последних прогонов CI (ночной workflow) — какие шаги падали, какие падали и проходили на одном коммите, самые долгие
- `fuzz.test.mjs` — фаззинг парсеров недоверенного ввода: конвертер правил Snort агента, экспертный фрагмент политики (YAML), объекты и импорт политики; `FUZZ_ITERATIONS` (300 в CI, 40 000 ночью), `FUZZ_SEED` повторяет случай
- `check.sh` — быстрая часть CI на своей машине одной командой (`--changed` — только затронутое, `--install-hook` — git pre-push)
- `test-upgrade.sh` — тест обновления: стек опубликованного `develop` наполняется данными, затем образы этой сборки встают на те же тома, и всё должно остаться и работать
- `test-policy-contract.sh` — контрактный тест политики: политики, которые пишет бэкенд, по одной подаются агенту из образа; каждая должна примениться как написана
- `policy-contract.mjs` — политики контрактного теста (`write`) и сверка того, что из них сделал агент (`check`)
- `test-chaos.sh` — отказы частей стека: убитый агент, backend, остановленные CrowdSec и PostgreSQL; сайт должен работать, а после восстановления — снова блокировать атаки и не терять события
- `test-cluster.sh` — несколько серверов (шаг 15.7): manager и два узла, каждый — свой стек на одной машине в закрытом контуре; подключение узлов, выкатка хоста с WAF, события узла на manager, откат пакета, который nginx не принял, вывод из работы, обрыв связи с manager, команда узлу, отключение узла
- `test-soak.sh` — длительный прогон под смешанной нагрузкой (ночной): рост памяти, базы и логов, 5xx, задержка, блокировка атак
- `test-waf-score.sh`, `waf-score.mjs` — оценка WAF: GoTestWAF (атаки и легитимные запросы) против хоста в режиме блокировки в закрытом контуре, сводка в Summary прогона
- `test-lua.sh`, `lua/` — тесты Lua-модулей nginx (File Security) на LuaJIT с подставным nginx: вердикты clamd, критичность, архивы, документы Office, файлы без имени, эмуляция угроз
- `audit-logs.mjs` — разбор логов тестового стека: ошибки и предупреждения контейнеров, debug-логов агента и nginx сводятся к сигнатурам и сверяются с `deploy/test/log-allowlist.tsv`; новые — в отчёт CI
- `test-go.sh` — `go vet` и `go test` Go-сервисов агента (`openappsec/`) в Go-образе их Dockerfile, покрытие для отчёта
- `test-edge.sh` — `go vet` и `go test` модуля `edge/` (NGFW edge-контроллер) в том же Go-образе без сети
- `test-edge-privileged.sh` — привилегированные интеграционные тесты edge в отдельном контейнере: `AF_PACKET`-захват на loopback, зоны/forward/NAT/default-drop между netns, apply/confirm/rollback и баны
- `check-i18n.mjs` — проверка CI: у каждой строки `en` есть `ru`, в разметке нет текста мимо переводов
- `crowdsec-hub-snapshot.sh` — снимок hub CrowdSec для серверов без интернета
- `gen-world-map.mjs` — генерация `worldMap.json` (контуры стран для карты Аналитики)
- `check-tree.mjs` — проверка CI, что файлы в перечисленных выше каталогах указаны в разделе 4
- `check-codeql-cpp.mjs` — проверяет по SARIF, что CodeQL извлёк файлы C/C++ и разрешил цели вызовов перед публикацией анализа
- `scan-images.sh` — скан образов: уязвимости и секреты (Trivy), SBOM (Syft), второе мнение (Grype), CIS (Dockle)
- `test-dast.sh` — DAST: поднимает стек и атакует его (OWASP ZAP, Nuclei, testssl.sh), проверяет nginx (gixy);
  в расширенном прогоне ещё фаззинг API (Schemathesis) и проверка контейнеров
- `check-runtime.sh` — проверка работающих контейнеров стека (расширенный прогон): привилегии, capabilities,
  пространства имён хоста, сокет Docker, root, запись в корень
- `security-report.mjs` (+ `security-report.test.mjs`) — сводный отчёт безопасности, политика блокировки, читаемые страницы SBOM
- `coverage-report.mjs` (+ `coverage-report.test.mjs`) — покрытие кода тестами: unit-тесты и то, что backend выполнил в тестах стека (V8 coverage), вместе; «храповик» по `.github/coverage-baseline.json`
- `seccomp-profile.mjs` — `deploy/seccomp/nginxions.json` из штатного профиля seccomp Docker: `socket()` IPv4/IPv6 без SCTP и seqpacket
- `upstream-issues.mjs` — копии issue репозиториев агента (openappsec/openappsec, attachment, smartsync-shared-files, smartsync-tuning, smartsync) в issue этого репозитория с меткой `upstream`; бот повторно открывает только те копии, которые сам закрыл и для которых нет локального решения
- `sarif-accepted.mjs` — убирает из SARIF принятые риски и подавленные в коде находки перед загрузкой в Code scanning
- `sarif-security-only.mjs` — убирает из SARIF CodeQL результаты запросов без тега `security` (качество и метрики кода расширенного прогона) перед загрузкой в Code scanning: в отчёте они остаются
- `update-ips-signatures.mjs` — сигнатуры IPS агента из правил виртуальных патчей хаба CrowdSec (`openappsec/agent/nginxions/ips-protections.json`; коммит хаба — `CROWDSEC_HUB_REF` в `deploy/openappsec/sources.env`)
- `upgrade-from-npmos.sh` — перенос томов стека времён названия NPMOS (`npmos_*`) в NginxionS: копия томов, имена секретов, роль и база Postgres
- `train-model.sh` — цикл обучения модели WAF на настоящем агенте: штатная модель, обучение, установка новой как
  в GUI, сравнение и решение о выпуске (`docs/MODEL.md`)
- `prepare-training-data.sh` — подготовка данных обучения: наборы WAF Comparison Project и mgm-web-attack-payloads,
  свои случаи, размеченный набор и его сводка (тренинг можно гнать локально, без CI)
- `restore-branch.py` — восстановление удалённой ветки репозитория через API GitHub: дерево коммита и содержимое
  файлов (ветки может не быть, а её коммиты и файлы ещё в API)

### `model/` — обучение модели WAF (`docs/MODEL.md`)

- `datasets.py` — размеченный набор запросов (WAF Comparison Project, ложные срабатывания mgm, свои случаи) и
  деление на обучение и проверку по сайтам и полезным нагрузкам
- `replay.py` — отправляет набор через стек: у каждого запроса свой id и свой источник; записывает решения агента
- `upstream_paths.py` — страницы тестового сайта тренинга: пути, которые запрашивают легитимные сеансы (upstream отвечает на них 200, на остальное — 404)
- `waapmodel.py` — формат модели агента (`waap.data`) и её оценка, вычисленная так же, как в агенте
- `train.py` — обучение: разреженная логистическая регрессия по признакам агента, порог, `waap.data` и `.tgz`
- `evaluate.py` — сравнение со штатной моделью по решениям агента, проверка совпадения оценок, решение о выпуске
- `perf.py` — нагрузка стека с новой моделью: пропускная способность, пик за секунду, p50/p95/p99 задержки и
  пик CPU/памяти контейнеров во время прогона отложенной части (`train-model.sh` сэмплирует `docker stats`)
- `payload_registry.py` — реестр полезных нагрузок: наборы из четырёх публичных репозиториев, без шума списков
  сканеров и без известных ложных срабатываний; каждая нагрузка уходит как атака в GET и в POST, а списки путей
  (dirbuster, toplist, discovery) — запросами к самому пути
- `sweep.py` — рабочие точки модели по заранее посчитанным оценкам: порог, TNR/TPR, бюджет ложных блокировок
- `diagnose.py` — проверки качества данных реестра и набора (артефакты нормализации, шум, веса классов)
- `registry-coverage.py` — что модель видит в реестре: доля нагрузок с признаками и доля, которую она блокирует
- `what-agent-sees.py` — какие ключевые слова агент находит в значениях запросов (его сигнатуры, его пары)
- `what-agent-scores.py` — какую оценку модель агента даст этим значениям (порог политики и «под порогом»)
- `feature-separation.py` — насколько числовые признаки значения отличают нагрузку списка от обычного трафика
  (отчёт: доля признака в атаках и в обычных значениях)
- `behavior-window.py` — что видит окно поведения клиента (окно агента, BehaviorWindow.cc) в трафике списков
  нагрузок и в трафике настоящих сайтов: доля индикаторов в каждом из них
- `requirements.txt` — numpy и scipy для обучения, с хешами (`pip --require-hashes`)
- `requirements.in` — их версии, из которых `uv pip compile --generate-hashes` делает `requirements.txt`
- `test_model.py` — тесты: формат, данные, полный цикл на синтетике
- `cases/` — свои случаи: запросы с меткой; `fuzzing.json` — набор полезных нагрузок nuclei `waf-fuzz`
  (SQLi, XSS, LFI, UNION, ORDER BY), каждый в GET и POST; `code-call.json` — атаки вида `alert.call(null,1)`:
  вызов функции в значении (признак `code_call`)

### `training/` — данные обучения модели и готовые модели (`training/README.md`)

- `training/README.md` — что в папке: модели по поколениям и как собирается реестр нагрузок
- `generations/gen-2/` — модель 2-го поколения (V3.0): предыдущая модель образа агента (`waap.data` и `model-card.json`)
- `generations/gen-3/` — модель 3-го поколения (V3.0): текущая модель образа агента, обучена в CI и поставляется в образе NginxionS по умолчанию

### `docs/` — документация

- `INGRESS.md` — сверка с upstream, протоколы, версии и воспроизведение проверок I0.

- `MIGRATION.md` — перенос с Nginx Proxy Manager, NPMplus и open-appsec-npm
- `OFFLINE.md` — скачивание, проверка и установка офлайн-бандла
- `RELEASES.md` — выпуск стабильных версий, проверка обновлений и хостовый обновлятор
- `releases/V1.0.2.md` — заметки для GitHub Release V1.0.2 и инструкция по переходу с предыдущих версий
- `RELEASE-NOTES-V1.1.0.md` — заметки релиза V1.1.0: вся работа, попавшая в `work` после V1.0.0 (rootless-стенд, уязвимости и зависимости, судьба каждой находки сканеров, тесты и порядок обновления)
- `TROUBLESHOOTING.md` — решение проблем
- `UNINSTALL.md` — полное удаление NginxionS
- `ENV-INVENTORY.md` — какие env-настройки остались и когда уходят в GUI
- `TESTING-DEVELOP.md` — как развернуть develop-версию и что проверить руками
- `CHECKLIST.md` — полная проверка всех функций
- `DEVSECOPS.md` — проверки безопасности в CI: сканеры, политика блокировки, отчёт, SBOM, принятые риски
- `SECURITY-RISK-REVIEW.md` — разбор всех записей `accepted-risks.json`: как эксплуатировать каждый риск, что закрыть в первую очередь и насколько проект устойчив
- `WAF-POLICY.md` — политика WAF: аудит полей v1beta2 по коду агента и целевая полностью рабочая политика (фаза 11)
- `WAF-POLICY-GUIDE.md` — руководство пользователя по политике WAF: блоки, исключения, ограничение частоты, предпросмотр, версии, импорт, обучение и снимки
- `MODEL.md` — модель WAF NginxionS: как устроена модель open-appsec, данные, обучение, проверка, выпуск
- `MODEL_TUNING_GUIDE.md` — как настраивать обучение: бюджет ложных блокировок, цена ложной блокировки,
  рабочие точки, разбор результата прогона
- `ROADMAP.md` — план разработки по фазам
- `roadmap2.md` — план развития балансировки, управления несколькими серверами и сетевой защиты NGFW
- `MODULES.md` — модульные пакеты защиты, профили, режимы `off/learn/monitor/prevent` и CLI `nginxions`
- `ROADMAP-NGINXIONS.md` — порядок работ над моделью и переносом в open-appsec: тренинг «фаззинг»-набора, доработка
  модели, перенос функционала NginxionS в оригинальный open-appsec (с интеграциями оригинала), потом NGFW
- `OPENAPSEC-PORT.md` — классификация 56 коммитов NginxionS в `openappsec/agent`: что в upstream, что в продукт,
  что остаётся в NginxionS, и в каком порядке переносить
- `LEARNING-RESEARCH.md` — исследование обучения агента open-appsec (перед фазой 8)
- `tutor.md` — черновик статьи об open-appsec
- `adr/` — архитектурные решения: `0001-network.md`, `0007-rbac.md`, `0008-waf-policy.md`, `0009-pki-mtls.md`,
  `0010-crowdsec.md`, `0011-learning.md`, `0012-nodes.md`, `0013-ngfw-edge.md`

### `nginxions/` — образ nginxions (NPMplus + NginxionS)

- `Dockerfile` — образ nginxions: nginx, attachment open-appsec и модули из исходников, lego, офлайн-сид CrowdSec
- `README.md` — что лежит в каталоге
- `.dockerignore`, `.gitattributes`, `.gitignore`, `.version` — контекст сборки, правила Git и версия исходного проекта
- `certbot-requirements.txt` — certbot образа и его зависимости с версиями и хешами (`pip --require-hashes`)
- `crowdsec-seed/` — сборка офлайн-снимка hub CrowdSec, который кладётся в образ
- `patches/` — патчи nginx и его модулей
- **`rootfs/`** — файлы, которые копируются в образ как есть
  - `etc/certbot.ini`, `etc/logrotate/`, `etc/crowdsec.conf.example`, `etc/crowdsec.conf.original` — настройки certbot, ротации журналов и баунсера CrowdSec
  - `usr/local/bin/` — `start.sh` (настройка и запуск при старте контейнера), `launch.sh`, `entrypoint.sh`, `healthcheck.sh` и другие скрипты NPMplus
  - `usr/local/nginx/conf/nginx.conf` — главный конфиг nginx, в том числе формат лога запросов `nginxions_requests`
  - `usr/local/nginx/conf/conf.d/nginxions-block-page.conf` — страница блокировки NginxionS для отказов 403
  - `usr/local/nginx/conf/conf.d/nginxions-crowdsec-hub.conf` — локальная раздача снимка hub CrowdSec
  - `usr/local/nginx/conf/conf.d/nginxions-cluster.conf` — сертификат узла на его канале к manager (сервер `nginxions-cluster` в `npmplus.conf`) для backend, пустой на любом другом имени
  - `usr/local/nginx/conf/conf.d/nginxions-geo.conf` — страны по GeoIP (переписывается backend при загрузке базы)
  - `usr/local/nginx/conf/conf.d/nginxions-methods.conf` — отладочные методы TRACK, DEBUG и TRACE получают 405 на всех хостах и в интерфейсе. OPTIONS с нулевым Max-Forwards завершается локально
  - `usr/local/nginx/conf/conf.d/nginxions-mtls-log.conf` — лог отказов mTLS
  - `usr/local/nginx/conf/conf.d/nginxions-ocsp.conf` — проверка клиентских сертификатов через OCSP NginxionS
  - `usr/local/nginx/html/nginxions-error.html` — страница ошибок nginx в дизайне NginxionS
  - `usr/local/nginx/html/nginxions-mtls-denied.html` — страница «нужен клиентский сертификат»
  - `usr/local/lua/nginxions/nginxions_block_page.lua` — подстановка настроек в страницу блокировки
  - `usr/local/lua/nginxions/nginxions_error_page.lua` — подстановка кода и текста в страницу ошибок
  - `usr/local/lua/nginxions/nginxions_files.lua` — File Security: тело загрузки потоком в clamd (INSTREAM), отказ или запись находки
  - `etc/nginxions/crowdsec-ban.html`, `crowdsec-captcha.html` — страницы бана и капчи баунсера CrowdSec
- **`backend/`** — API на Node.js
  - `index.js` — запуск: миграции, затем `bootstrap` модулей NginxionS (ACME, WAF, PKI, CrowdSec, GeoIP…), фоновые задачи
  - `app.js`, `db.js`, `knexfile.js`, `setup.js` — HTTP-приложение, база и начальная настройка
  - `certbot/`, `migrations/`, `schema/` — провайдеры DNS, миграции NPMplus и схемы API
  - `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `biome.json` — зависимости и настройки инструментов
  - `internal/`, `routes/`, `lib/`, `models/`, `templates/` — код NPMplus: логика хостов, маршруты API, шаблоны конфигов nginx; наши крючки помечены `NginxionS:`
  - **`nginxions/`** — модули NginxionS
    - `routes.js` — все маршруты `/api/nginxions/*`
    - `cli.js` — CLI `nginxions`: модули, профили, режимы, обучение, валидация конфигурации, управление `edge`
    - `edge-client.js`, `edge-client.test.js` — клиент Unix-сокета `nginxions-edge` для команд `nginxions edge ...` и его тесты
    - `settings.js` — настройки NginxionS в таблице `nginxions_setting`
    - `modules/` — каталог пакетов защиты (`catalog.js`), конфигурация и проверка (`store.js`), предпросмотр nftables (`nftables.js`), тесты (`store.test.js`)
    - `rename.js` — перевод базы времён названия NPMOS (таблицы `npmos_*`, имена миграций и встроенных объектов) на имена NginxionS при запуске
    - **`test/`** — `postgres.js`: тесты SQL на PostgreSQL (`events/postgres.test.js`, `waf/postgres.test.js`): у каждого файла тестов своя база рядом с базой `DB_POSTGRES_NAME`, мигрированная как при запуске; идут при `NGINXIONS_TEST_POSTGRES=1` (в CI — сервис postgres), без базы пропускаются. `access-list-schema.test.js` проверяет схемы запросов создания и изменения списков доступа.
    - `rate-limit.js` — ограничение частоты запросов на маршрутах, которые отдают секреты или входят от имени другого пользователя (скачивание сертификата, вход за пользователя)
    - `secrets.js` — шифрование секретов в базе (пароли SMTP, ключи webhook, токены ботов)
    - `redact.js` — маскировка секретов в тексте, который уходит наружу (диагностический архив)
    - `services.js` — Обзор → Сервисы: контейнеры стека через `nginxions-control`
    - `hosts.js`, `hosts.test.js` — таблица Хостов: история изменений, видимость и состояние upstream
    - `access-sources.js`, `access-sources.test.js` — получение и проверка IP-адресов для списков доступа из DNS и внешних HTTPS-списков
    - `certificates.js` — Сертификаты → реестр всех сертификатов системы с серверными страницами
    - `cert-terms.js` — сроки TLS-сертификатов хостов и когда пора обновлять
    - `cert-pair.js` — загруженный сертификат и ключ должны подходить друг к другу
    - `pem.js` — сертификаты из PEM-текста за один проход (без регулярных выражений, медленных на подложенном файле)
    - `files.js` — чтение файла вместе с его stat через один дескриптор (файл не подменить между проверкой и чтением)
    - `login-guard.js` — блокировка входа: после 5 неверных паролей (или кодов 2FA) за 15 минут учётная запись закрыта на 15 минут, с любых адресов
    - `acme.js` — certbot для ACME-сервера из настроек (регистрация аккаунта, EAB)
    - `acme-csr.js`, `acme-csr-check.js` — выпуск по своему CSR и проверки этого CSR
    - `PagePreview.tsx` — визуальный предпросмотр страницы NginxionS (shadow root: стили страницы не выходят за её пределы).
    - `nginxions-error-texts.json` — общие тексты ошибок для nginx и предпросмотра.
    - `Templates.tsx` (frontend/src/nginxions/pages/BlockPage) — выбор и редактирование HTML страниц ответов.
    - `ResponsePageEditor.tsx` (frontend/src/nginxions/pages/BlockPage) — редактор HTML страницы ответа (страница как её видит посетитель рисуется панелью вокруг).
    - `Builder.tsx` (frontend/src/nginxions/pages/BlockPage) — конструктор страницы 403: настройки отказа в интерфейсе или YAML.
    - `response-pages.js` — каталог HTML-шаблонов ответов nginx и CrowdSec, чтение, сохранение и возврат встроенного шаблона.
    - `block-page.js` — Агенты → Страница блокировки: настройки и файл страницы
    - `content-type.js` — проверка заголовка Content-Type до разбора тела запроса
    - `stream-ports.js` — один входящий порт (диапазон) на протокол у потоков
    - **`acme/`** — `servers.js` (ACME-серверы: пресеты и свои, EAB), `lego.js` (второй ACME-клиент), `certs.js` (сертификаты NPMplus с сервером из настроек)
    - **`audit/`** — `index.js`: журнал аудита со страницами и фильтрами
    - **`control/`** — `server.js` (сервис `nginxions-control`: доступ к Docker по белому списку), `server.test.js` (HTTP-проверки с подставным сокетом Docker), `client.js` (клиент backend), `watchdog.js` (чинит контейнеры, делящие сеть с другим), `learning.js` (чтение файлов обучения, снимок и подготовка отката), `tar.js` (чтение политики агента из архива Docker API)
    - **`crowdsec/`**
      - `index.js` — CrowdSec в GUI: обзор, решения, алерты, машины, баунсеры, метрики
      - `cluster-bans.js` — общие баны кластера (шаг 15.3): свои баны сервера, баны остальных через manager, решения CrowdSec с origin `nginxions-cluster`; `cluster-bans.test.js` — их тесты
      - `lapi.js` — клиент локального API CrowdSec (LAPI)
      - `config.js` — генерация файлов CrowdSec из настроек
      - `apply.js` — применение настроек: файлы, нужные элементы hub, перезапуск, откат при ошибке
      - `hub.js` — hub без `cscli`: индекс, установка и удаление элементов
      - `bouncer.js` — Lua-баунсер в nginx, настраиваемый из GUI
      - `alerts.js` — алерты CrowdSec → общая лента событий
      - `blocklists.js` — локальные блок-листы из файлов и по URL
      - `community.js` — подключение и синхронизация CrowdSec Community Blocklist через CAPI v3
      - `community.test.js` — проверки исключений, обновления и отключения облачного списка с сохранением локальных блокировок
      - `lists.js` — разбор и проверка списков IP и CIDR
    - **`integrations/`** — опциональные интеграции с внешними движками (не входят в ядро и не запускаются по умолчанию)
      - `crowdsec/edge-sync.js`, `crowdsec/edge-sync.test.js` — opt-in мост решений CrowdSec LAPI в nginxions-edge (`POST/DELETE /bans` по Unix-сокету, включается `NGINXIONS_INTEGRATION_CROWDSEC_EDGE=1`): TTL, дедупликация, CIDR, сохранение чужих банов и тесты
    - **`events/`** — события и аналитика
      - `ingest.js` — фоновый приём: лог агента open-appsec, лог запросов nginx, обслуживание таблиц
      - `tail.js` — чтение того, что агент дописал в лог с прошлого раза
      - `jsonlog.js` — чтение журнала nginx из JSON-строк (отказы mTLS, находки File Security) в события
      - `normalize.js` — запись лога агента → строка события
      - `store.js` — хранение: дневные разделы, агрегаты, срок хранения
      - `index.js` — Аналитика → События: фильтры, страницы, общая лента «Все»
      - `feed-filters.js` — фильтры запросов в ленте «Все» (статус, исход, клиент)
      - `requests.js` — JSON-лог запросов nginx → таблица запросов и почасовые итоги
      - `client.js` — кто сделал запрос: человек, бот или сканер
      - `useragent.js` — браузер, ОС и тип устройства по User-Agent
      - `traffic.js` — вкладки Аналитики: запросы, посетители, производительность, безопасность, кэш, серверы
      - `analytics.js` — графики атак (open-appsec и CrowdSec)
    - **`geo/`** — `index.js`: страны хоста (пускать только эти или не пускать эти) для шаблонов nginx
    - **`geoip/`** — `index.js` (база GeoIP: встроенная или загруженная в GUI), `mmdb.js` (чтение файлов .mmdb)
    - **`learning/`** — обучение агента open-appsec
      - `index.js` — очередь неуверенных решений, разметка, готовность хостов
      - `model.js` — чистые функции обучения (без базы)
      - `appsec.js` — клиенты shared storage и tuning
      - `policy.js` — исключения из разметки в политике (мгновенный эффект)
      - `snapshots.js` — снимки обученного состояния агента: ежедневно и по кнопке, сдвиг нормы, откат, скачивание и загрузка
      - `profiles.js` — профили обучения (шаг 15.5): выученное по выбранным сайтам с подписью сервера; применение, файл для другого NginxionS, профиль для новых узлов
      - `profile-model.js` — чистая часть профилей: подпись, какие файлы берёт профиль, слияние с выученным на сервере (тест `profile-model.test.js`)
      - `profile-store.js` — где лежат профили: список и файл профиля для пакета узла (без остальной части обучения)
      - `profile-policy.js` — политика WAF в профиле (шаг 15.5): режимы сайтов и объекты политики по виду и имени, применение на другом сервере (тест `profile-policy.test.js`)
    - **`migration/`** — перенос из NPM, NPMplus и open-appsec-npm
      - `index.js` — порядок переноса и отчёт
      - `source.js` — что лежит в резервной копии и где
      - `tar.js` — чтение tar-архива
      - `schema.js` — приведение старой базы к схеме NginxionS
      - `copy.js` — копирование строк в базу NginxionS
      - `files.js` — копирование файлов в `/data`
    - **`nodes/`** — несколько серверов NginxionS (фаза 15, ADR-0012)
      - `index.js` — узлы этого сервера: добавление с одноразовым кодом, регистрация по CSR (сертификат из PKI), heartbeat, отключение
      - `member.js` — этот сервер как узел управляющего: подключение, закреплённый сертификат управляющего, heartbeat
      - `model.js` — чистые функции узлов: идентификаторы, коды, хэши, состояние (без базы и сети)
      - `package.js` — пакет конфигурации узла на управляющем: его хосты, их сертификаты, списки доступа и режимы WAF; ключ подписи Ed25519
      - `package-model.js` — чистые функции пакета: каноническая форма, версия, подпись и проверка, перевод идентификаторов
      - `settings-apply.js` — страница блокировки и настройки CrowdSec manager на узле: применяются, только когда отличаются; секрет капчи остаётся на каждом сервере свой
      - `apply.js` — узел применяет пакет: управляемые строки, удаление лишнего, домены своих хостов не трогает, nginx с проверкой
      - `learning.js` — общее обучение на управляющем: запросы агента узла к его shared storage и smartsync
      - `learning-model.js` — что узлу можно в хранилище управляющего: чтение, запись только данных окна под id узла
      - `relay.js` — ретранслятор обучения на узле (127.0.0.1:7817 хранилище, :7818 smartsync) к управляющему
      - `cluster-settings.js` — пороги общего обучения узлов (источники, окна, доля) из GUI → файл, который читает smartsync
      - `cluster-learning.js` — общее состояние обучения узлов (файлы smartsync `remote/`) в снимке обучения и его откат
      - `role.js` — роль сервера в общем обучении: smartsync (есть узлы), обучение через управляющего (сам узел)
    - **`notifications/`** — `index.js` (каналы, правила, движок проверки), `rules.js` (что проверяется и текст сообщений), `channels.js` (отправка: email, webhook с HMAC, Telegram)
    - **`pki/`** — свой PKI и mTLS
      - `index.js` — CA, выпуск, отзыв, CRL, OCSP, ссылки на скачивание
      - `mtls.js` — mTLS хостов и потоков: доверенные CA, правила, файлы для nginx
      - `trust.js` — чистые функции mTLS: набор доверенных CA, правила по полям сертификата
      - `ops.js`, `openssl.js` — операции X.509 через системный openssl
      - `x509.js` — проверка субъектов и имён, конфиги openssl, серийные номера
      - `denials.js` — отказы mTLS → лента событий
    - **`rbac/`** — `model.js` (ресурсы, действия, встроенные роли), `index.js` (роли в базе, проверка прав, группы OIDC), `scope.js` (какие хосты видит пользователь), `write.js` (транзакции ролей и защита последнего администратора), `service-tokens.js` (выпуск и отзыв сервисных API-токенов, роли, проверка Bearer)
    - **`system/`** — `env.js` (env-настройки NPMplus, перенесённые в GUI), `index.js` (их чтение и сохранение), `releases.js` (версия сборки, проверка GitHub-релиза и согласие на автообновление)
    - **`waf/`** — open-appsec
      - `index.js` — включение attachment в nginx
      - `agent.js` — состояние агента, `agent.test.js` — ответы службы оркестрации и ошибки HTTP
      - `metrics.js` — метрики агента (его служба prometheus на 127.0.0.1:7465)
      - `agent-settings.js` — настройки агента и ML-модели
      - `model-file.js` — файл продвинутой модели агента: прежняя модель, SHA-256 для пакета узлов (шаг 15.5)
      - `policy.js` — сборка `local_policy.yaml` (всегда v1beta2) и его запись
      - `applied.js` — что агент применяет на самом деле: его конфигурация (через nginxions-control) против сгенерированной политики
      - `hosts.js` — режимы WAF хостов и их location
      - `hosts-code.js` — политика хоста как код (YAML)
      - `trial.js` — пробный режим хоста: блокировка на N часов только в журнале, отчёт и решение; `trial-model.js` — его состояния без базы (для тестов)
      - `custom.js`, `expert.js` — свои YAML-фрагменты поверх политики (режим эксперта)
      - `engines.js` — движки практики, которые выполняет AppSec CrowdSec (`antiBot`: проверка браузера; `schemaValidation`: запросы по OpenAPI): appsec-config `nginxions/policy` из правил политики, для агента они выключены
      - `schemas.js` — файлы OpenAPI для `schemaValidation`: загрузка, проверка, копирование в данные CrowdSec
      - `files.js` — File Security практики (ClamAV): правила по хостам для nginx, запуск clamd, сигнатуры, находки → события
      - `source-bans.js`, `source-bans.test.js` — ядро L7 → edge: события source ban нашего open-appsec из общего тома appsec-logs → `POST /bans` edge (причина `openappsec:`, TTL, без CrowdSec)
      - `syslog.js` — ретранслятор syslog/CEF: серверы триггера журнала, которые агент не обслуживает сам (несколько, по имени, IPv6), получают сообщения через NginxionS на 127.0.0.1
      - **`ips/`** — `vpatch.js` (правило виртуального патча CrowdSec → сигнатуры IPS агента: зоны запроса → контексты IPS, значения → data/pcre)
      - **`objects/`** — `model.js` (объекты политики в терминах v1beta2 и проверка «нет молчаливых полей»), `store.js` (хранение и сборка политики), `api.js` (объекты, политика по умолчанию, предпросмотр, импорт), `format.js` (v1beta2 для агента, v1beta1 для импорта и экспорта), `compare.js` (сравнение применённой агентом конфигурации с политикой), `simulate.js` (пробный прогон изменения на недавних событиях WAF), `contract.js` (политики контрактного теста с агентом: встроенные объекты, примеры, политика со всеми видами объектов), `schema-v1beta2.json` (схема политики), `examples/` (примеры политик open-appsec для тестов)
    - **`migrations/`** — миграции таблиц `nginxions_*` (по одной на изменение схемы, имя начинается с даты; `20261125000000_nginxions_role_grants.js` разделяет ручные назначения и назначения OIDC; `20261125000100_nginxions_service_token.js` добавляет сервисные токены и их роли)
- **`frontend/`** — интерфейс на React + Vite
  - `index.html`, `vite.config.ts`, `tsconfig.json`, `tsconfig.node.json`, `vitest-setup.js`, `check-locales.cjs` — сборка, типы, тесты и переводы
  - `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `biome.json` — зависимости и настройки инструментов
  - `public/` — статические ресурсы сайта. `src/main.tsx` — точка входа. `src/api/`, `src/context/`, `src/modules/`, `src/notifications/` — клиент старого API, контексты, авторизация и уведомления
  - `src/App.tsx`, `src/Router.tsx`, `src/pages/`, `src/modals/`, `src/components/`, `src/hooks/` — код NPMplus; наши правки помечены `NginxionS:`
  - `src/locale/src/en.json`, `ru.json` — все строки интерфейса: только два языка, английский и русский. Языки
    NPMplus (bg, cs, de, es, et, fr, ga, hu, id, it, ja, ko, nl, no, pl, pt, sk, tr, vi, zh) убраны: в них было
    по 220–260 строк из 3166, а остальное показывалось по-английски. Чтобы вернуть язык, нужен файл в `src/locale/src/`,
    строка в `lang-list.json`, запись в `check-locales.cjs` и импорт в `src/locale/IntlProvider.tsx`
  - **`src/nginxions/`** — интерфейс NginxionS
    - `api.ts` — клиент `/api/nginxions/*`
    - `apiErrors.ts` — понятная ошибка, если вместо API ответил не backend NginxionS
    - **`test/`** — каркас тестов интерфейса: `harness.tsx` (провайдеры App.tsx и API, отвечающий из фикстур), `fixtures.ts` (по одному правдоподобному объекту каждого ответа API); `render.test.tsx` рядом рендерит каждый компонент на двух языках, открывает каждое окно и нажимает вкладки и кнопки каждой страницы
    - `hooks.ts` — общие хуки данных (react-query)
    - **`ui/`** — оболочка и общие компоненты
      - `Shell.tsx`, `Sidebar.tsx`, `menu.ts` (+ `menu.test.ts`) — каркас: боковое меню с поиском и группами разделов
      - `icons.ts` — иконки Solar Bold Duotone, общий набор для всего интерфейса
      - `Controls.tsx` — тема, язык и меню пользователя
      - `ReleaseInfo.tsx` — версия в боковом меню, проверка GitHub-релиза и настройка автообновления
      - `AuthLayout.tsx` — вход и первая настройка
      - `Lists.tsx` — части длинных списков (События, Запросы, Аудит): меню экспорта, пагинация, свой период
      - `FileButton.tsx` — кнопка выбора файла для загрузок (GeoIP, миграция)
      - `tokens.css` — токены дизайна и тёмная/светлая тема
      - `Admonition.tsx` — блок предупреждения или подсказки
      - `InfoTip.tsx` — кнопка «?» с пояснением колонки, графика или числа
      - `Popover.tsx` — панель под кнопкой (фильтры, вид таблиц)
      - `Dropdown.tsx`, `SearchField.tsx`, `DateTimePicker.tsx` — меню, поиск, выбор даты. `Interactions.test.tsx` проверяет навигацию, язык и тему, клавиатуру и фокус в меню и панелях
      - `CodeDiff.tsx` — разница двух текстов, как в ревью кода
      - `Charts.tsx` — простые SVG-графики (столбцы, списки с полосами)
      - `charts/` — графики Аналитики: `AreaChart.tsx`, `Kpi.tsx`, `WorldMap.tsx`, `curves.ts`, `format.ts`; `CountryFlag.tsx` — флаг страны по её коду
      - `worldMap.json` — контуры стран для карты
      - `time.ts` — «5 минут назад» на языке интерфейса
      - `closeLabels.ts` — переведённые подписи кнопок закрытия react-bootstrap
      - `HiddenUsername.tsx` — скрытое поле имени для форм с паролем (предупреждение Chrome)
    - **`pages/`** — страницы
      - `Overview/` — Обзор: что требует внимания (`notices.ts`), хосты, трафик, сервисы
      - `Hosts/` — Хосты: одна таблица всех типов (`index.tsx`), ячейки (`Cells.tsx`), панель поиска и фильтров (`Toolbar.tsx`), строки (`rows.ts`), рекомендации (`Recommendations.tsx`), API (`api.ts`), сценарии работы с таблицей (`Hosts.test.tsx`)
      - `Access/Intro.tsx` — пояснение над Списками доступа
      - `WafAnalytics/` — Аналитика: единая панель (`Dashboard.tsx`), каталог метрик (`tabs.tsx`), графики EvilCharts (`EvilCharts.tsx`, `evilBrush.ts`), общие части (`common.tsx`), «Сейчас» (`Live.tsx`)
      - `WafEvents/` — События: лента, фильтры (`filters.ts`), значки (`badges.tsx`), срок хранения (`Retention.tsx`), автообновление с обратным отсчётом и кнопкой «Обновить сейчас» (`RefreshControl.tsx`)
      - `RequestLog/` — События → Запросы: журнал запросов и его фильтры (`Filters.tsx`)
      - `AuditLog/` — журнал аудита
      - `Crowdsec/` — Блокировки и CrowdSec: решения (`Decisions.tsx`), срабатывания (`Triggers.tsx`), графики метрик (`Metrics.tsx`), hub (`Hub.tsx`), блок-листы (`Blocklists.tsx`), настройки (`Settings.tsx`)
      - `AgentOpenappsec/` — Агенты → open-appsec: политика, хосты, обучение
      - `WafAgent/` — состояние, метрики (`AgentMetrics.tsx`), настройки агента (`AgentSettings.tsx`), File Security / ClamAV (`FileSecurity.tsx`)
      - `WafPolicy/`, `WafExpert/` — политика из объектов и режим эксперта
      - `BlockPage/` — Агенты → Страница блокировки с предпросмотром
      - `Certificates/` — раздел «Сертификаты» одной страницей: сводка, хосты с mTLS, таблица всех сертификатов (ACME, свои, PKI, пропуска mTLS, файлы) с массовым отзывом, блоки «Центры сертификации» и «ACME-серверы», окно настроек; старые `/pki`, `/mtls`, `/certificates/acme` ведут сюда
      - `Notifications/` — уведомления
      - `Roles/` (`ServiceTokens.tsx` — выпуск, роли и отзыв сервисных API-токенов) — роли и права
      - `Nodes/` — Агенты → Узлы: серверы под управлением этого (код подключения, состояние, отключение) и подключение этого сервера к управляющему
      - `Services/` — сервисы стека
    - **`modals/`** — окна: запрос (`RequestModal.tsx`), событие WAF (`WafEventModal.tsx`), CrowdSec в окнах событий (`BanActions.tsx`), история хоста (`HostHistoryModal.tsx`), логи сервиса (`ServiceLogsModal.tsx`), подтверждение (`ConfirmModal.tsx`), политика только для чтения (`WafPolicyModal.tsx`)
    - **`components/`** — части форм хостов: WAF (`WafFields.tsx`), страны (`GeoFields.tsx`); редактор кода с подсветкой только нужных языков (`CodeEditor.tsx`, на него указывает `vite.config.ts` вместо пакета `@uiw/react-textarea-code-editor`)
    - **`hosts/panel.tsx`** — защита от отключения хоста, через который открыта панель
    - **`acme/`** — ACME-серверы (`AcmeServers.tsx`), поля сервера и DNS (`AcmeFields.tsx`), API
    - **`certs/`** — выпуск ACME (`AcmeCertificateModal.tsx`), свой CSR (`CsrModal.tsx`), полный лог ошибки (`AcmeLog.tsx`)
    - **`crowdsec/`** — окна бана (`BanModal.tsx`), заблокированного адреса (`DecisionModal.tsx`), блок-листа (`BlocklistModal.tsx`), профиля (`ProfileModal.tsx`); подписи (`labels.ts`), API
    - **`learning/`** — обучение: страница (`Learning.tsx`), разметка (`LabelModal.tsx`), пробный режим хоста (`TrialModal.tsx`), что выучил агент (`LearnedModal.tsx`), снимки обучения (`SnapshotsModal.tsx`), профили обучения (`ProfilesModal.tsx`), API
    - **`nodes/`** — узлы в страницах агентов (`NodeView.tsx`): выбор «Этот сервер» или узел в «open-appsec» и «CrowdSec», состояние сервисов узла из его heartbeat, логи узла по запросу; план выкатки (`RolloutPlan.tsx`): хосты по меткам, канарейки и поэтапная выкатка, пакеты узла и откат на прежний
    - **`notifications/`** — канал (`ChannelModal.tsx`), правило (`RuleModal.tsx`), быстрая настройка (`SetupModal.tsx`), API
    - **`pki/`** — блоки страницы «Сертификаты»: центры сертификации, шаблоны и настройки PKI (`Sections.tsx`), хосты с mTLS и «Защитить хост» (`MtlsHosts.tsx`), окно настроек раздела (`SettingsModal.tsx`); CA (`CaModal.tsx`), выпуск (`IssueModal.tsx`), сертификат (`CertModal.tsx`), доступ к хосту (`AccessModal.tsx`, `HostCertsModal.tsx`), mTLS хоста (`MtlsModal.tsx`), отзыв (`RevokeModal.tsx`), ключи (`SecretModal.tsx`), шаблоны (`TemplateModal.tsx`), выдача файлов (`Delivery.tsx`), API
    - **`policy/`** — редактор политики: объект (`ObjectModal.tsx`, поля в `fields.ts`), файлы OpenAPI практики (`SchemaFiles.tsx`), ссылки на объекты (`RefsEditor.tsx`), просмотр изменения (`Review.tsx`, `ReviewModal.tsx`), код (`CodePane.tsx`), импорт (`ImportModal.tsx`), имена встроенных объектов (`names.ts`), API
    - **`rbac/`** — роль (`RoleModal.tsx`), хосты роли (`HostPicker.tsx`), роли пользователя (`UserRolesModal.tsx`, `UserRoleBadges.tsx`), подписи (`labels.ts`), хуки и API
    - **`system/`** — Настройки: env-настройки (`EnvSection.tsx`, `sections.tsx`), GeoIP (`Geoip.tsx`), перенос (`Migration.tsx`), API
