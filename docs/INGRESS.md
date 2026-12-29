# I0. Подключение open-appsec к разным точкам входа

[План NGFW](roadmap2.md#i0-восстановление-ingress-интеграций) · [Реестр версий и аргументов запуска](../deploy/ingress/profiles.py) · [Задания CI](../.github/workflows/ingress.yml)

Клиент обращается к выбранному прокси. Проверка выполняется в прокси, через внешний HTTP-вызов или на входе в Pod приложения. Политику загружает локальный агент open-appsec. NGINX — один из вариантов. Профили панелей на базе NGINX исключены, существующая панель NginxionS и основной Compose сохранены.

## Где оригиналы и как повторить сравнение

Запустить в корне checkout с Python 3.10+ и Git.

```sh
python3 deploy/ingress/upstream.py ../i0-sources --archives
```

Команда сохраняет отдельные Git-репозитории, полные архивы отслеживаемых файлов и `../i0-sources/comparison.json`. Без `--archives` остаются Git-объекты и отчёт. Задание `compare` также сохраняет семь архивов и отчёт в артефакте `ingress-upstream` на семь дней. После первой загрузки можно повторить сравнение без сети. Ссылки `refs/i0/<sha>` удерживают снимки в кэше. Команда не выполняет установщики. Для сравнения с подготовленным индексом добавить `--staged`. В отчёте по каждому файлу сравниваются путь, режим и идентификатор Git-объекта. Изменения форматирования или прав также попадут в `changed`.

Сравниваем пять компонентов [sources.env](../deploy/openappsec/sources.env). Лицензии и уведомления сохраняются в снимках.

| Источник | Отличия эталона I0 от базы форка | Что используется в NginxionS |
| --- | --- | --- |
| [openappsec](https://github.com/openappsec/openappsec/compare/634f840534e07952b1a449079a0d1b2e885c6aec...c737e255c5f0c520cee99ab6b6df51c5f4e355a2) | Изменились `ConfidenceCalculator.cc` и `Waf2EngineGetters.cc` | `openappsec/agent` с локальными изменениями, сборка `deploy/openappsec` |
| [attachment](https://github.com/openappsec/attachment/compare/2f46293b32c58d5be250aa6d3bac0e4ba9260738...4c88f6389e301fd1958b0448f0e0ce01888a20c5) | Изменились `ngx_cp_initializer.c` и два `shared_ring_queue.c`. У возвращаемых модулей между этими SHA отличий нет | Возвращены исходники `nano_attachment`, `kong`, `envoy` из базы форка. Оставлены локальные IPC, компрессия и модуль NGINX |
| smartsync, smartsync-shared-files, smartsync-tuning | База каждого компонента закреплена отдельно | По-прежнему собираются в образе агента. Проверки синхронизации и обучения остаются в основном CI |

### Что переносим из исходных способов поставки

| Каталоги upstream | Назначение и зависимости | Решение |
| --- | --- | --- |
| `agent/deployment/docker-compose/{nginx,nginx-unified,swag,nginx-proxy-manager,apisix,kong,kong-lua-plugin,envoy}`, `agent/deployment/{nginx,swag,apisix}` | NGINX, SWAG, APISIX, Kong и Envoy: IPC, образы upstream, в исходном виде часть вариантов с облачным управлением | Примеры возвращены и очищены от облака (метка `NginxionS:`): `AGENT_TOKEN`, `--token`/`--fog`, `cloud: true` убраны, `COMPOSE_PROFILES=standalone`, `APPSEC_AUTO_POLICY_LOAD=true`. Облачный `nginx-proxy-manager-centrally-managed` только в снимке. Основной Compose NginxionS не изменён. Для независимой проверки — `deploy/ingress` |
| `agent/deployment/docker-compose/{kong,kong-lua-plugin,apisix,envoy}`, `agent/build_system/apisix`, `agent/examples/juiceshop` | Примеры маршрутов, готовые образы upstream и демонстрационный backend | Отдельные конфигурации в `deploy/ingress`, локальный агент и тестовое приложение с журналом. Для APISIX и второго варианта Kong проверяется новый HTTP-путь. Паритет с оригинальными образами с модулем OpenResty ещё требует проверки |
| `agent/build_system/charts/open-appsec-k8s-nginx-ingress`, `open-appsec-kong`, `attachment/docker/openappsec-waf-webhook` | Helm, CRD, webhook и сертификаты Kubernetes | Исходники возвращены в форк и очищены от облака: чарты по умолчанию `appsec.mode: standalone`, sidecar с `--hybrid-mode`, `log-destination.cloud: false`, без `agentToken`/`customFog`. Задание `delivery` в `ingress.yml` проверяет `helm lint/template`, CRD, admission webhook (Service, порт, селектор, под) для ingress-nginx и Kong и собирает образ webhook; `webhook_check.py` внедряет sidecar в образце Deployment. В Kind-матрицу полноценная установка чартов и собственный webhook пока не входят |
| `attachment/docker/openappsec-{envoy-attachments,kong-gateway-plugin,kong-plugin}` | Упаковка плагинов для конкретного ABI | Сборка из дерева форка, экспорт `plugins.tar`. Для Go-фильтра в CI выбран ABI 1.36; исходники 1.31–1.40 доступны через параметр CMake `ENVOY_ABI`, для 1.37–1.40 сборка ещё требует подтверждения в CI. Базовые образы Kong вынесены в `KONG_BASE_IMAGE` (`kong/kong-gateway:3.10` и `kong:3.9`) |
| `agent/build_system/docker`, установщики, каталоги сборки smartsync | Упаковка сервисов | Сборка из checkout через существующий `deploy/openappsec/Dockerfile`. `agent/build_system/docker/Dockerfile` возвращён как оригинал upstream (не используется образом NginxionS). Установщики `install-cp-agent-intelligence-service.sh` и `install-cp-crowdsec-aux.sh` — без исходников и с облаком вендора — не возвращены, `entry.sh` о них не знает |

## Контракт адаптера

[Код](../openappsec/attachment/attachments/edge) использует библиотеку nano_attachment. У экземпляра один режим, один синхронный обработчик IPC и один агент в общем `/dev/shm`. Не подключать несколько экземпляров с одинаковым идентификатором к одному пространству IPC. Не включать на маршруте одновременно нативный фильтр и HTTP-проверку.

* `EDGE_PROTOCOL=forward` принимает запрос на `/check`. Прокси заново задаёт `X-Forwarded-Method`, `X-Forwarded-Host`, `X-Forwarded-Uri` и `X-Forwarded-For`. Для Traefik задано `trustForwardHeader: false`.
* `EDGE_PROTOCOL=envoy` принимает HTTP ext_authz с исходными методом, путём и Host. Для обоих протоколов нужен адрес непосредственного клиента в конце X-Forwarded-For. Внешнему клиенту нельзя доверять формирование служебных заголовков.
* По умолчанию слушает `127.0.0.1:9080`. Для отдельных контейнеров CI открывает `:9080` только внутри тестовой сети. Аутентификации входящего HTTP на адаптере нет. Ограничить доступ доверенным прокси, не публиковать этот порт. Стенд нельзя переносить в общую сеть без изоляции.
* Ответ адаптера `200` разрешает передачу, `403` означает блокировку. При потере IPC, переполнении очереди или неподдерживаемом вердикте возвращается `503`. Istio настроен на `503` при ошибке авторизации. Envoy Gateway 1.6.1 может вернуть клиенту `403` при сбое сервиса авторизации. Для этого случая тест требует записи `503` в журнале адаптера за время остановки агента и проверяет, что запрос не дошёл до приложения. При сбое IPC переподключение выполняется для следующего запроса без повтора исходного.
* HTTP-проверка ограничена фазой запроса. Для профилей с телом предел адаптера 65 536 байт. Частичное тело ext_authz и превышение размера отклоняются. Ограничение самого прокси и его буферизацию нужно задавать отдельно. Потоковые загрузки, модификации, анализ ответа и отложенные решения через этот протокол не подтверждены. Для `auth_request` тело вообще не поступает в агент.

## Матрица

Имена соответствуют параметру `smoke.py`. В [реестре](../deploy/ingress/profiles.py) 25 профилей. На [1d35c559](https://github.com/opensophy-projects/NginxionS/commit/1d35c5599180b43dcf9c2185adc3d47767a6bc3b) прошла базовая матрица из 18 вариантов ниже и семи контроллеров Gateway API. Дополнительные проверки отказа и границ HTTP введены после этого прогона.

| Профиль | Платформа и подключение | Артефакт | Тело запроса | Проверка |
| --- | --- | --- | --- | --- |
| nginx-native | NGINX 1.28.1 и libngx_module.so из одной сборки | nginx-native.conf | да | пройдено |
| nginx | NGINX 1.28.1, auth_request | nginx.conf | нет | пройдено |
| swag | LinuxServer, NGINX 1.30.9, auth_request | nginx.conf | нет | пройдено |
| kong | Kong 3.9.1, плагин appsec-edge | kong-http.yaml, handler.lua, schema.lua | да | пройдено |
| kong-lua | Kong 3.9.1, исходный LuaJIT-плагин с C-обёрткой | kong.yaml, lua_attachment_wrapper.so | да | пройдено |
| apisix | Apache APISIX 3.16.0, forward-auth | apisix-config.yaml, apisix.yaml | да | пройдено |
| envoy | Envoy 1.36.2, ext_authz | envoy.yaml | да | пройдено |
| envoy-go | Envoy Contrib 1.36.2, cp_nano_filter | envoy-native.yaml, libenvoy_attachment.so | да | пройдено |
| traefik | Traefik 3.6.13, ForwardAuth | forward-auth.yml | да | пройдено |
| ingress-nginx | Kubernetes, контроллер 1.14.1, auth-url | cluster.py, Ingress и ConfigMap | нет | пройдено |
| istio | Kubernetes, Istio 1.28.2, шлюз и CUSTOM | cluster.py, AuthorizationPolicy | да | пройдено |
| envoy-gateway | Kubernetes, Envoy Gateway 1.6.1 | cluster.py, HTTPRoute и SecurityPolicy | да | пройдено |
| nginx-musl | NGINX 1.28.1 Alpine | модуль musl 1.28.1 | да | пройдено |
| swag-native | SWAG с NGINX 1.30.9 | модуль musl 1.30.9 | да | пройдено |
| ingress-nginx-native | Ingress NGINX 1.14.1, Helm 4.14.1 | модуль musl 1.27.1 и агент в Pod | да | пройдено |
| traefik-ingress | Traefik 3.6.13, Kubernetes Ingress | ForwardAuth, локальный адаптер и агент в Pod | да | пройдено |
| kong-k8s | Kong Gateway 3.9.1 в Kubernetes | Lua-плагин и агент в Pod | да | пройдено |
| apisix-k8s | APISIX 3.16.0 в Kubernetes | forward-auth, локальный адаптер и агент в Pod | да | пройдено |

В стенде `envoy-go` фильтры идут в порядке `golang → buffer → router`. Фильтр Go проверяет поступающие части запроса, а буфер удерживает заголовки и тело до завершения проверки. Без буфера приложение могло начать обработку POST ещё до блокировки тела. Для тестового маршрута выбран лимит 64 КиБ, как в профиле `envoy`. В режиме Detect тест проверяет доставку 65 536 байт и ответ 413 на 65 537 байт. Для потоковых загрузок этот профиль не подходит.

Для APISIX требуется версия `forward-auth`, сохраняющая тело POST после авторизации. В 3.12.0 плагин читал входной поток при проверке, после чего приложение ожидало уже прочитанные байты. Стенд с 3.16.0 сравнивает ответ приложения с исходным телом.

Профиль SWAG запускает сервер с контрольным конфигом. Управление политикой через Kubernetes CRD сюда не входит.

## Kubernetes Gateway API

Ingress API остаётся в Kubernetes. Проект community ingress-nginx завершил поддержку в марте 2026 года. Для новых установок выбирайте [Gateway API](https://gateway-api.sigs.k8s.io/) и контроллер, который обслуживает нужный GatewayClass. Одних CRD недостаточно. В CI у каждой строки отдельный кластер Kind, стандартные CRD v1.4.1 и один контроллер.

| Профиль | Контроллер или Helm chart | GatewayClass | Порт HTTP listener |
| --- | --- | --- | --- |
| gateway-envoy | Envoy Gateway v1.6.1 | eg | 80 |
| gateway-kgateway | kgateway v2.2.0 | kgateway | 80 |
| gateway-nginx | NGINX Gateway Fabric 2.3.0 | nginx | 80 |
| gateway-cilium | Cilium 1.19.7 с Gateway API и заменой kube-proxy | cilium | 80 |
| gateway-istio | Istio 1.28.2 | istio | 80 |
| gateway-traefik | Traefik chart 39.0.8 с kubernetesGateway | traefik | 8000, Service 80 |
| gateway-kong | Kong chart 2.52.0 с KIC и unmanaged GatewayClass | kong | 80 |

В профиле `gateway-kgateway` шлюз получает суффикс `-gw`. Например, для `--name web` контроллер создаёт Service и Deployment `web-gw`, а приложение сохраняет имя `web` и внутренний порт 9080.

Путь запроса — HTTPRoute → Service на порту 9080 → edge в Pod приложения → проверка через IPC у локального агента → приложение на loopback. Нужен только выбранный контроллер. Профиль `envoy-gateway` с SecurityPolicy и проверкой ext_authz на самом шлюзе остаётся отдельным вариантом.

### Установка поверх существующего контроллера

1. Проверьте `kubectl get gatewayclass` и статус Accepted. Для другого имени передайте `--gateway-class`. Кластер должен поддерживать sidecar-контейнеры с restartPolicy Always. В пространстве приложения подготовьте ConfigMap с ключами `local_policy.yaml` и `nginxions-agent.env`, задайте `NGINXIONS_FAIL_OPEN=false`. После изменения ConfigMap перезапустите Deployment.
2. Укажите доступные кластеру образы приложения, edge и агента в переменных окружения. Приложение должно слушать **только 127.0.0.1** на указанном порту. Проверьте, что оно учитывает BIND и PORT или настройте его самостоятельно. Исключите прямые маршруты к приложению. Агент получает IPC и конфигурацию, токен Kubernetes в Pod не монтируется.
3. Сгенерируйте манифесты и проверьте настройки перед применением. Пример открывает HTTP для всех имён хостов на выделенном Gateway. Для общего шлюза ограничьте hostnames и маршруты, настройте TLS и ограничьте сетевой доступ к Service.

```sh
python3 deploy/ingress/gateway.py gateway-traefik --namespace demo --name web \
  --policy web-policy --app "$APP_IMAGE" --port 8000 \
  --edge "$EDGE_IMAGE" --agent "$AGENT_IMAGE" > web.json
kubectl apply --dry-run=server -f web.json
kubectl apply -f web.json
kubectl -n demo get gateway.gateway.networking.k8s.io,httproute -o yaml
```

Адаптер `EDGE_PROTOCOL=gateway` проверяет HTTP-запрос до передачи на фиксированный `EDGE_ORIGIN_PORT`. Ограничение тела составляет 64 КиБ. Входящие Forwarded и X-Forwarded-* удаляются. Агент видит адрес непосредственного узла, исходный IP клиента за прокси не восстанавливается. Проверка ответа, WebSocket, gRPC, TCP и UDP в этот режим не входят.

### Критерии проверки в CI

[Workflow](../.github/workflows/ingress.yml) создаёт одноразовый кластер. Для Cilium отключает стандартную сеть Kind и kube-proxy. Адрес LoadBalancer выдаёт Cilium IPAM или MetalLB без внешней публикации. Скрипт `smoke.py` для каждого профиля проверяет GatewayClass Accepted, Gateway Programmed и HTTPRoute Accepted с ResolvedRefs у нужного родителя. Отдельный клиент обращается из кластера к Service шлюза. Проверяются GET и POST, сохранность тела, события Detect и Prevent, отсутствие запрещённых запросов в журнале приложения и восстановление после перезапуска Deployment. Успешная генерация YAML сама по себе не подтверждает прохождение теста.

### Проверка отказа и границ HTTP

Только в одноразовом кластере Kind тест выполняет дополнительные шаги для семи профилей `gateway-*`.

1. Передать POST с двумя значениями одного параметра. Сверить метод, путь с исходной строкой запроса и тело с ответом контрольного приложения.
2. На `watch.test` передать 65 536 байт. При Detect приложение должно получить всё тело ровно один раз. При 65 537 байтах адаптер должен вернуть 413. Это предел адаптера, отдельный от порога 1 КиБ в тестовой политике.
3. Приостановить только процесс обработки HTTP в контейнере агента. Проверить доступность приложения через loopback из его контейнера. Для запроса через шлюз требуются 503 у клиента, новая запись 503 у адаптера и отсутствие запроса у приложения. В блоке `finally` возобновить процесс даже при ошибке проверки.
4. В том же Pod дождаться пропуска запроса и нового события Prevent для отдельного пути. Только после этого перезапустить Deployment, снова проверить политику и сверить оба журнала приложения.

Приостановка обработчика моделирует потерю ответа по IPC. Аварийное завершение всего агента, смена политики и откат требуют отдельных сценариев.


## Kubernetes и нативный Ingress NGINX

[Схема open-appsec](https://docs.openappsec.io/getting-started/start-with-kubernetes) связывает объект Ingress с контроллером. В профиле `ingress-nginx-native` контроллер загружает `libngx_module.so`, а агент работает во втором контейнере того же Pod. В тестовом кластере Kubernetes 1.33+ используется постоянно работающий sidecar в initContainers. Прокси стартует после появления сокета регистрации агента. Обмен идёт через общий том `emptyDir` в памяти на `/dev/shm`. Агент назначает сокетам группу контроллера 82 через NGINXIONS_IPC_GID и сохраняет права 0660. Контроллер получает свой ServiceAccount. Агент получает локальную политику v1beta2 из ConfigMap и работает без токена Kubernetes. При изменении ConfigMap нужен перезапуск Pod из-за монтирования через subPath.

В профиле `ingress-nginx-native` проверка выключена на уровне `http` и включена через `location-snippet` во всех сгенерированных маршрутах приложений. Так служебный Lua-обработчик на 127.0.0.1:10246 получает исходное тело POST при обновлении списка серверов. Исключений по URI в публичных маршрутах нет. Для отдельных политик по хосту и пути используйте правила локального файла. Профиль `ingress-nginx` с `auth-url` оставлен для сравнения. [Назначение политик через CRD и аннотации](https://docs.openappsec.io/getting-started/start-with-kubernetes/configuration-using-crds-v1beta2), автоматическая инъекция через webhook в этом стенде не реализованы. В профилях `kong-k8s` и `apisix-k8s` используются статические маршруты. Traefik читает настоящий Ingress класса `traefik`.

Для воспроизведения профиля в отдельном Kind нужны команды сборки ниже, локальный `./kind`, файл `controller.tgz` из шага Get pinned Ingress NGINX Helm chart и чистый кластер `i0`. Установка предназначена для изолированной проверки совместимости. Проект [Ingress NGINX снят с сопровождения](https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/).

```sh
docker buildx build --target musl-plugins --build-arg VERSION=1.27.1 \
  --output type=local,dest=plugins/musl/1.27.1 -f deploy/ingress/Dockerfile openappsec/attachment
chmod 0755 plugins plugins/musl plugins/musl/1.27.1
./kind create cluster --name i0 --wait 120s
python3 deploy/ingress/smoke.py ingress-nginx-native --logs logs/ingress-nginx-native
```

Для проверки своих параметров Helm подготовьте образ закреплённого контроллера из `pods.CONTROLLER` с содержимым `plugins/musl/1.27.1/` в `/opt/appsec/lib/`, образ агента из этого форка и ConfigMap с ключами `local_policy.yaml` и `nginxions-agent.env`. Команда выводит манифесты без установки.

```sh
python3 deploy/ingress/pods.py --controller-repository registry.example/ingress \
  --controller-tag test --agent-image registry.example/agent:test --policy-configmap local-policy \
  | helm template demo ./controller.tgz -n tests -f -
```

Для `swag-native` и `nginx-musl` используйте тот же шаг сборки musl с версией из таблицы в аргументе VERSION и в пути экспорта. Для `traefik-ingress`, `kong-k8s`, `apisix-k8s` нужен отдельный Kind на профиль. Тест пересоздаёт Pod или выполняет rollout контроллера, затем сверяет блокировку и нормальный ответ. В остальных HTTP-профилях проверяется остановка агента.

## Модель и парная проверка

В чистой установке все профили проверяют SHA‑256 из [карточки Gen‑3](../training/generations/gen-3/model-card.json), копии в `training/generations/gen-3`, ресурса сборки и файла `/etc/cp/conf/waap/waap.data` в контейнере до и после теста. CI также проверяет совпадение имени обучения с моделью и отметку `gate.passed` в карточке. Это проверка поставки файла. Качество классификации и обучение измеряются отдельно. Пользовательские модели в существующих установках этот тест не заменяет.

Для `nginx-native` CI поочерёдно запускает модуль форка и модуль [upstream](https://github.com/openappsec/attachment/tree/4c88f6389e301fd1958b0448f0e0ce01888a20c5) с одним бинарником NGINX 1.28.1, одной версией агента NginxionS, одной политикой и отдельным чистым состоянием. Сравниваются статусы, сопоставленные события Detect и Prevent, число обращений к приложению и восстановление после перезапуска прокси. Сырые журналы и отчёт эталона находятся в `reference/` внутри артефакта профиля. Проверка не охватывает исходный агент open-appsec и установщики upstream.

## Проверка поставки из форка

Задание `delivery` workflow [`ingress.yml`](../.github/workflows/ingress.yml) проверяет возвращённые файлы upstream без установки в кластер:

- `helm lint` и `helm template --include-crds` обоих чартов (закреплённый helm 3.16.4): 7 CRD `openappsec.io/v1beta1`, объекты политики с `log-destination.cloud: false`, sidecar агента с `--hybrid-mode` и без облачных переменных, `appsec.mode: standalone` и отсутствие `agentToken`/`customFog`;
- admission webhook ingress-nginx (`validate.nginx.ingress.kubernetes.io`, Service, порт 443 → webhook, Job сертификата) и Kong (`validations.kong.konghq.com`, caBundle, Secret ключей): селектор Service находит под контроллера, порт `webhook` объявлен;
- `docker compose config` всех 12 примеров Compose: нет `AGENT_TOKEN`/`--token`/`--fog`, `COMPOSE_PROFILES=standalone`, `APPSEC_AUTO_POLICY_LOAD=true`;
- Dockerfile из форка (`docker buildx build --check`), `bash -n` и `shellcheck` `entry.sh`, `run.sh`, `prepare_attachment.sh`;
- отсутствие маркеров облака (`my.openappsec.io`, Fog вендора, `AGENT_TOKEN`, `agentToken`, `customFog`, `--fog`/`--token`, `cloud: true`) в файлах поставки;
- образ `openappsec-waf-webhook` собирается из форка, и `deploy/ingress/webhook_check.py` подтверждает, что `/mutate` внедряет sidecar `--hybrid-mode` и игнорирует `TOKEN`/`AGENT_TOKEN`/`CUSTOM_FOG_ENABLED`/`FOG_ADDRESS`.

Локально: `python3 -m unittest discover -s deploy/ingress` и `python3 deploy/ingress/delivery.py --helm <helm> --shellcheck <shellcheck> --docker`. Сборочные цели `CMake` `attachment/CMakeLists.txt` (`add_subdirectory(docker)` — упаковка образов Kong/Envoy/webhook) и `agent/build_system/CMakeLists.txt` (`docker` + `charts`) включены; `nodes` в attachment остаётся выключенным: `nodes/packaging.cmake` вызывает `python3` на этапе конфигурации, а сборочные стадии образов идут без Python.

## Как повторить

Использовать отдельную машину linux/amd64 с Docker Buildx. Контрольные имена контейнеров и порт 18080 должны быть свободны. Команды запускаются из корня проекта.

```sh
python3 -m unittest discover -s deploy/ingress
docker buildx build --load -t i0-agent:local --build-context openappsec=openappsec \
  --build-context control=nginxions/backend/nginxions/control deploy/openappsec
docker buildx build --load -t i0-edge:local -f deploy/ingress/Dockerfile openappsec/attachment
docker buildx build --target plugins --output type=local,dest=plugins \
  -f deploy/ingress/Dockerfile openappsec/attachment
chmod 0755 plugins
python3 deploy/ingress/profiles.py --check-bundle plugins
python3 deploy/ingress/smoke.py traefik --logs logs/traefik
```

Для парной проверки после сборки образов и `plugins` выполните из корня проекта в Bash на том же стенде.

```sh
tmp=$(mktemp -d)
archive=$(python3 deploy/ingress/upstream.py "$tmp/source" --reference-attachment)
mkdir "$tmp/attachment"
tar -xzf "$archive" -C "$tmp/attachment"
docker buildx build --target reference-plugins --output type=local,dest=reference \
  -f deploy/ingress/Dockerfile "$tmp/attachment"
cp -a plugins/nginx plugins/debian reference/
chmod 0755 reference
python3 deploy/ingress/smoke.py nginx-native --reference-bundle reference --logs logs/nginx-native
```

Для каждого Kubernetes-профиля нужен отдельный Kind, kubectl и Helm. Выполните шаги подготовки из [ingress.yml](../.github/workflows/ingress.yml) из корня проекта. Для `gateway-cilium` создайте кластер без стандартного CNI и kube-proxy. Для всех `gateway-*` предварительно установите стандартные CRD Gateway API. Для обоих профилей Istio распакуйте закреплённые чарты. После проверки удалите тестовый кластер командой `./kind delete cluster --name i0`.

На чистой установке тест сверяет настройки работающего агента в `/dev/shm/cp_nano_http_attachment_conf`. В тестовом профиле fail-open выключен, таймаут fail-open равен 500 мс, таймаут регистрации равен 3000 мс. Проброс порта в Kind начинается после появления готового адреса контроллера в EndpointSlice.

1. Проверить ответы `/i0-ok`, `/i0-deny`, `/i0-next` в порядке 200, 403, 200 и сохранность короткого POST. В журнале приложения не должно быть обращения к запрещённому пути.
2. Передать одинаковый путь длиннее 128 байт на `watch.test` и `edge.test`. Ожидаются 200 и событие Detect, затем 403 и Prevent. У нативных фильтров в политике учитывается фактический порт 8080. Для профилей с телом повторить с 2 КиБ текста при лимите 1 КиБ.
3. Для отдельных контейнеров edge проверить потерю агента и возобновление работы. В профилях Gateway API дополнительно проверить отказ обработчика в Pod. Для всех семи нативных профилей (`nginx-native`, `nginx-musl`, `swag-native`, `ingress-nginx-native`, `kong-lua`, `kong-k8s`, `envoy-go`) тест форка приостанавливает все обработчики HTTP агента. Требуется HTTP 403 (`native_pause`) без обращения к приложению. После возобновления, до перезапуска прокси, нужны новое событие Prevent, успешный запрос и блокировка. Это отдельная проверка форка сверх общих сценариев сравнения с upstream. Она не моделирует завершение процесса агента. Журнал приложения должен содержать ровно один запрос к `/i0-resumed` за весь прогон (`native_resumed_hits = 1`). Повторная доставка после перезапуска также считается ошибкой.
4. Сверить журналы `ingress-profile-<профиль>` и артефакт сборки `ingress-amd64`. В `result.json` успешного профиля хранятся HTTP-статусы, имена хостов, размеры тел, сопоставленные события агента, число обращений к каждому контрольному пути и результат восстановления. Полные тела в отчёт не записываются.

Задание `coverage` сопоставляет отчёты с реестром и выводит таблицу в GitHub Actions Summary. Отсутствие результата, чужой идентификатор профиля или неполный набор обязательных проверок приводят к ошибке. Для локального повтора распакуйте каждый артефакт в отдельную папку `evidence/ingress-profile-<профиль>/` и выполните `python3 deploy/ingress/profiles.py --summary evidence`. Сводка проверяет запущенный workflow. Фильтры путей самого workflow остаются в силе.

**I0 открыт.** Для приёмки нужны подтверждённые результаты всех строк, парные прогоны на исходных сборках upstream и форке, проверка потоков и ответов, потери агента у нативных модулей, обновления и отката политики, дополнительных способов установки и совместимости существующего стека. Сборка для испытаний не публикуется как релиз.
