# I0. Подключение open-appsec к разным точкам входа

[План NGFW](roadmap2.md#i0-восстановление-ingress-интеграций) · [Реестр версий и аргументов запуска](../deploy/ingress/profiles.py) · [Задания CI](../.github/workflows/ingress.yml)

Клиент обращается к выбранному прокси. Прокси передаёт запрос на проверку и сам вызывает приложение после разрешения. Политику загружает локальный агент open-appsec. На пути Traefik, Envoy, Istio и Envoy Gateway нет отдельного NGINX. Для Kubernetes проверяется конкретный контроллер. Панель NginxionS, управление сертификатами, текущая сборка NPMplus и выбор прокси в GUI в I0 не меняются.

## Где оригиналы и как повторить сравнение

Запустить в корне checkout с Python 3.10+ и Git.

```sh
python3 deploy/ingress/upstream.py ../i0-sources --archives
```

Команда сохраняет отдельные Git-репозитории, полные архивы отслеживаемых файлов и `../i0-sources/comparison.json`. Без `--archives` остаются Git-объекты и отчёт. Задание `compare` также сохраняет восемь архивов и отчёт в артефакте `ingress-upstream` на семь дней. После первой загрузки можно повторить сравнение без сети. Ссылки `refs/i0/<sha>` удерживают снимки в кэше. Команда не выполняет установщики. Для сравнения с подготовленным индексом добавить `--staged`. В отчёте по каждому файлу сравниваются путь, режим и идентификатор Git-объекта. Изменения форматирования или прав также попадут в `changed`.

Сравниваем пять компонентов [sources.env](../deploy/openappsec/sources.env) и отдельный проект [open-appsec-npm](https://github.com/openappsec/open-appsec-npm/tree/7f11a05142dd6d1b0b89e306605278702f0824d1). У последнего другое дерево, для него сохраняется инвентаризация, включая `backend/internal/nginx-openappsec.js`, шаблоны и варианты установки. Репозитории с демонстрациями нагрузок и наборами запросов не входят в сборку. Лицензии и уведомления сохраняются в снимках.

| Источник | Отличия эталона I0 от базы форка | Что используется в NginxionS |
| --- | --- | --- |
| [openappsec](https://github.com/openappsec/openappsec/compare/634f840534e07952b1a449079a0d1b2e885c6aec...c737e255c5f0c520cee99ab6b6df51c5f4e355a2) | Изменились `ConfidenceCalculator.cc` и `Waf2EngineGetters.cc` | `openappsec/agent` с локальными изменениями, сборка `deploy/openappsec` |
| [attachment](https://github.com/openappsec/attachment/compare/2f46293b32c58d5be250aa6d3bac0e4ba9260738...4c88f6389e301fd1958b0448f0e0ce01888a20c5) | Изменились `ngx_cp_initializer.c` и два `shared_ring_queue.c`. У возвращаемых модулей между этими SHA отличий нет | Возвращены исходники `nano_attachment`, `kong`, `envoy` из базы форка. Оставлены локальные IPC, компрессия и модуль NGINX |
| smartsync, smartsync-shared-files, smartsync-tuning | База каждого компонента закреплена отдельно | По-прежнему собираются в образе агента. Проверки синхронизации и обучения остаются в основном CI |

### Что переносим из исходных способов поставки

| Каталоги upstream | Назначение и зависимости | Решение |
| --- | --- | --- |
| `agent/deployment/docker-compose/{nginx,nginx-unified,nginx-proxy-manager,nginx-proxy-manager-centrally-managed,swag}` | NGINX, IPC, образы панели, в части вариантов облачное управление | Основной Compose остаётся без изменений. Для независимой проверки есть нативная сборка и конфигурация внешней авторизации. Облачные варианты только в снимках |
| `agent/deployment/docker-compose/{kong,kong-lua-plugin,apisix,envoy}`, `agent/build_system/apisix`, `agent/examples/juiceshop` | Примеры маршрутов, готовые образы upstream и демонстрационный backend | Отдельные конфигурации в `deploy/ingress`, локальный агент и тестовое приложение с журналом. Для APISIX и второго варианта Kong проверяется новый HTTP-путь. Паритет с оригинальными образами с модулем OpenResty ещё требует проверки |
| `agent/build_system/charts/open-appsec-k8s-nginx-ingress`, `open-appsec-kong`, `attachment/docker/openappsec-waf-webhook` | Helm, CRD, webhook и сертификаты Kubernetes | Исходники доступны в снимках. В матрице устанавливаются контроллеры в Kind. Собственный webhook, Helm-поставка полного стека и Kong Ingress Controller в неё пока не входят |
| `attachment/docker/openappsec-{envoy-attachments,kong-gateway-plugin,kong-plugin}` | Упаковка плагинов для конкретного ABI | Сборка из дерева форка, экспорт `plugins.tar`. Для Go-фильтра в CI выбран ABI 1.36. Исходники 1.31–1.35 доступны через параметр CMake `ENVOY_ABI`, совместимость этих версий ещё не подтверждена |
| `agent/build_system/docker`, установщики, каталоги сборки smartsync | Упаковка сервисов | Сборка из checkout через существующий Dockerfile агента. Исходные установщики доступны в архивах |

## Контракт адаптера

[Код](../openappsec/attachment/attachments/edge) использует библиотеку nano_attachment. У экземпляра один режим, один синхронный обработчик IPC и один агент в общем `/dev/shm`. Не подключать несколько экземпляров с одинаковым идентификатором к одному пространству IPC. Не включать на маршруте одновременно нативный фильтр и HTTP-проверку.

* `EDGE_PROTOCOL=forward` принимает запрос на `/check`. Прокси заново задаёт `X-Forwarded-Method`, `X-Forwarded-Host`, `X-Forwarded-Uri` и `X-Forwarded-For`. Для Traefik задано `trustForwardHeader: false`.
* `EDGE_PROTOCOL=envoy` принимает HTTP ext_authz с исходными методом, путём и Host. Для обоих протоколов нужен адрес непосредственного клиента в конце X-Forwarded-For. Внешнему клиенту нельзя доверять формирование служебных заголовков.
* По умолчанию слушает `127.0.0.1:9080`. Для отдельных контейнеров CI открывает `:9080` только внутри тестовой сети. Аутентификации входящего HTTP на адаптере нет. Ограничить доступ доверенным прокси, не публиковать этот порт. Стенд нельзя переносить в общую сеть без изоляции.
* Ответ адаптера `200` разрешает передачу, `403` означает блокировку. При потере IPC, переполнении очереди или неподдерживаемом вердикте возвращается `503`. Istio настроен на `503` при ошибке авторизации. Envoy Gateway 1.6.1 может вернуть клиенту `403` при сбое сервиса авторизации. Для этого случая тест требует записи `503` в журнале адаптера за время остановки агента и проверяет, что запрос не дошёл до приложения. При сбое IPC переподключение выполняется для следующего запроса без повтора исходного.
* HTTP-проверка ограничена фазой запроса. Для профилей с телом предел адаптера 65 536 байт. Частичное тело ext_authz и превышение размера отклоняются. Ограничение самого прокси и его буферизацию нужно задавать отдельно. Потоковые загрузки, модификации, анализ ответа и отложенные решения через этот протокол не подтверждены. Для `auth_request` тело вообще не поступает в агент.

## Матрица

Имена соответствуют параметру `smoke.py`. Точные digest образов linux/amd64 указаны в [profiles.py](../deploy/ingress/profiles.py). Локальные проверки выполнялись через реальные процессы прокси. Для части проверок использованы извлечённые бинарники с локальными адресами и ранее собранный агент NginxionS. Для ранее добавленных профилей учтён [прогон 0ae970db](https://github.com/opensophy-projects/NginxionS/actions/runs/50963315754). Нужен также прогон полного workflow с агентом из текущего коммита.

| Профиль | Платформа и подключение | Артефакт | Тело запроса | Проверка |
| --- | --- | --- | --- | --- |
| nginx-native | NGINX 1.28.1 и libngx_module.so из одной сборки | nginx-native.conf | да | проверено |
| nginx | NGINX 1.28.1, auth_request | nginx.conf | нет | проверено |
| nginx-proxy-manager | jc21 2.12.6, OpenResty auth_request | nginx.conf | нет | проверено |
| npmplus | zoeyvid, NGINX 1.31.11, auth_request | nginx.conf | нет | проверено |
| swag | LinuxServer, NGINX 1.30.9, auth_request | nginx.conf | нет | проверено |
| kong | Kong 3.9.1, плагин appsec-edge | kong-http.yaml, handler.lua, schema.lua | да | проверено |
| kong-lua | Kong 3.9.1, исходный LuaJIT-плагин с C-обёрткой | kong.yaml, lua_attachment_wrapper.so | да | повторить с libada |
| apisix | Apache APISIX 3.16.0, forward-auth | apisix-config.yaml, apisix.yaml | да | проверено |
| envoy | Envoy 1.36.2, ext_authz | envoy.yaml | да | проверено |
| envoy-go | Envoy Contrib 1.36.2, cp_nano_filter | envoy-native.yaml, libenvoy_attachment.so | да | повторить с системной libstdc++ |
| traefik | Traefik 3.6.13, ForwardAuth | forward-auth.yml | да | проверено |
| ingress-nginx | Kubernetes, контроллер 1.14.1, auth-url | cluster.py, Ingress и ConfigMap | нет | пройдено в Kind |
| istio | Kubernetes, Istio 1.28.2, шлюз и CUSTOM | cluster.py, AuthorizationPolicy | да | пройдено в Kind |
| envoy-gateway | Kubernetes, Envoy Gateway 1.6.1 | cluster.py, HTTPRoute и SecurityPolicy | тест в CI | повторить после готовности пода |
| nginx-musl | NGINX 1.28.1 Alpine | модуль musl 1.28.1 | да | nginx -t пройден, нужен CI |
| swag-native | SWAG с NGINX 1.30.9 | модуль musl 1.30.9 | да | nginx -t пройден, нужен CI |
| ingress-nginx-native | Ingress NGINX 1.14.1, Helm 4.14.1 | модуль musl 1.27.1 и агент в Pod | да | бинарник и агент проверены локально, нужен Kind |
| traefik-ingress | Traefik 3.6.13, Kubernetes Ingress | ForwardAuth, локальный адаптер и агент в Pod | да | нужен Kind |
| kong-k8s | Kong Gateway 3.9.1 в Kubernetes | Lua-плагин и агент в Pod | да | нужен Kind |
| apisix-k8s | APISIX 3.16.0 в Kubernetes | forward-auth, локальный адаптер и агент в Pod | да | нужен Kind |

Для APISIX требуется версия `forward-auth`, сохраняющая тело POST после авторизации. В 3.12.0 плагин читал входной поток при проверке, после чего приложение ожидало уже прочитанные байты. Стенд с 3.16.0 сравнивает ответ приложения с исходным телом.

Профили NPM, NPMplus и SWAG запускают сервер из соответствующего образа с контрольным конфигом. Они не проверяют создание хоста через панель и сохранение конфига после её перезапуска. В Kind агент и приложение доступны через Service и EndpointSlice в сети тестового кластера. Внешний балансировщик не нужен. Управление политикой через Kubernetes CRD сюда не входит.

## Kubernetes и нативный Ingress NGINX

[Схема open-appsec](https://docs.openappsec.io/getting-started/start-with-kubernetes) связывает объект Ingress с контроллером. В профиле `ingress-nginx-native` контроллер загружает `libngx_module.so`, а агент работает во втором контейнере того же Pod. В тестовом кластере Kubernetes 1.33+ используется постоянно работающий sidecar в initContainers. Прокси стартует после появления сокета регистрации агента. Обмен идёт через общий том `emptyDir` в памяти на `/dev/shm`. Агент назначает сокетам группу контроллера 82 через NGINXIONS_IPC_GID и сохраняет права 0660. Контроллер получает свой ServiceAccount. Агент получает локальную политику v1beta2 из ConfigMap и работает без токена Kubernetes. При изменении ConfigMap нужен перезапуск Pod из-за монтирования через subPath.

Тестовый контроллер включает проверку во всех обслуживаемых location. Для отдельных политик по хосту и пути используйте правила локального файла. Профиль `ingress-nginx` с `auth-url` оставлен для сравнения. [Назначение политик через CRD и аннотации](https://docs.openappsec.io/getting-started/start-with-kubernetes/configuration-using-crds-v1beta2), автоматическая инъекция через webhook и Kong Ingress Controller в этом стенде не реализованы. Kong и APISIX в Pod получают статические маршруты. Traefik читает настоящий Ingress класса `traefik`.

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

Для каждого Kubernetes-профиля создать отдельный кластер `kind create cluster --name i0 --wait 120s`. Требуются kubectl и Helm. Для Istio предварительно распаковать каталог чартов из закреплённого релиза, как в workflow. После проверки удалить тестовый кластер командой `kind delete cluster --name i0`. Ни один из этих шагов не требует доступа к рабочему кластеру.

На чистой установке тест сверяет настройки работающего агента в `/dev/shm/cp_nano_http_attachment_conf`. В тестовом профиле fail-open выключен, таймаут fail-open равен 500 мс, таймаут регистрации равен 3000 мс. Проброс порта в Kind начинается после появления готового адреса контроллера в EndpointSlice.

1. Проверить ответы `/i0-ok`, `/i0-deny`, `/i0-next` в порядке 200, 403, 200 и сохранность короткого POST. В журнале приложения не должно быть обращения к запрещённому пути.
2. Передать одинаковый путь длиннее 128 байт на `watch.test` и `edge.test`. Ожидаются 200 и событие Detect, затем 403 и Prevent. У нативных фильтров в политике учитывается фактический порт 8080. Для профилей с телом повторить с 2 КиБ текста при лимите 1 КиБ.
3. Для HTTP приостановить агент и проверить отказ без обращения к приложению. После возобновления повторить блокировку и пропуск. Для нативных модулей отдельно проверяется перезапуск прокси.
4. Сверить журналы `ingress-<профиль>` и артефакт сборки `ingress-amd64`. Задания выполняются независимо. Результат одного профиля не заменяет проверку остальных.

**I0 открыт.** Для приёмки нужны подтверждённые результаты всех строк, парные прогоны на исходных сборках upstream и форке, проверка потоков и ответов, потери агента у нативных модулей, обновления и отката политики, дополнительных способов установки и совместимости существующего стека. Сборка для испытаний не публикуется как релиз.
