<div align="center">

<img src="readme/logo.svg" alt="NginxionS" width="140">

# NginxionS

**Reverse Proxy & Application Security Platform**

Обратный прокси на nginx со встроенной защитой: WAF на машинном обучении, CrowdSec, свой центр сертификации
и mTLS, аналитика трафика и роли. Всё настраивается в одном интерфейсе и работает без облака.

NginxionS развивается сразу как основа **NGFW** (межсетевого экрана следующего поколения): NGINX — один из
вариантов точки входа, а не единственный прокси, а локальный стек можно ставить и за пределами Kubernetes.
CLI и GUI появятся позже; GUI останется необязательной панелью, которую можно отключить, а ядро, правила и
защита работают локально и без неё. План — [docs/roadmap2.md](docs/roadmap2.md), состояние интеграций —
[docs/INGRESS.md](docs/INGRESS.md).

[![CI](https://github.com/opensophy-projects/NginxionS/actions/workflows/ci.yml/badge.svg?branch=work)](https://github.com/opensophy-projects/NginxionS/actions/workflows/ci.yml)
[![Security](https://github.com/opensophy-projects/NginxionS/actions/workflows/security-weekly.yml/badge.svg)](https://github.com/opensophy-projects/NginxionS/actions/workflows/security-weekly.yml)
[![Docker](https://img.shields.io/badge/docker-opensophy%2Fnginxions-2496ED?logo=docker&logoColor=white)](https://hub.docker.com/r/opensophy/nginxions)
[![WAF](https://img.shields.io/badge/WAF-open--appsec-f4405f)](https://github.com/openappsec/openappsec)
[![CrowdSec](https://img.shields.io/badge/IPS-CrowdSec-6f42c1)](https://www.crowdsec.net)
[![Local-first](https://img.shields.io/badge/local--first-без%20облака-2ea44f)](#принципы)
[![RU/EN](https://img.shields.io/badge/интерфейс-RU%20%7C%20EN-555)](#возможности)

[**Документация (DeepWiki)**](https://deepwiki.com/opensophy-projects/NginxionS/1-overview) · [**Быстрая установка**](#быстрая-установка) · [**Возможности**](#возможности) · [**Контакты**](#безопасность-и-контакты)

> **Язык README:** [Русский](README.md) · [English](README.en.md)


</div>

## Статистика

| Docker Hub | Загрузки (pulls) |
|---|---|
| [nginxions](https://hub.docker.com/r/opensophy/nginxions) | ![Docker pulls](https://img.shields.io/docker/pulls/opensophy/nginxions?logo=docker&label=pulls) |
| [nginxions-openappsec](https://hub.docker.com/r/opensophy/nginxions-openappsec) | ![Docker pulls](https://img.shields.io/docker/pulls/opensophy/nginxions-openappsec?logo=docker&label=pulls) |

Счётчики обновляются автоматически через Shields.io. Pulls — загрузки образов, включая повторные загрузки и CI, а не число уникальных установок.

## Возможности

| Возможность | Что умеет |
|---|---|
| **Хосты** | Прокси, редиректы, потоки TCP/UDP и 404-хосты в одной таблице: TLS, WAF, mTLS и доступ каждого хоста видны сразу. Локации, списки доступа, HTTP/2 и HTTP/3, HSTS, проверка доступности upstream, история изменений. |
| **WAF на машинном обучении** | open-appsec по хостам и локациям: режимы «обучение», «обнаружение» и «блокировка», визуальный редактор политики и YAML, исключения, ограничение частоты запросов, своя страница блокировки. Модель в комплекте. |
| **Обучение агента** | Разметка ложных срабатываний прямо из событий, готовность каждого хоста к режиму блокировки, отмена решений. Настройки агента и fail-open — в интерфейсе. |
| **CrowdSec** | Баны и капча на nginx, сценарии по журналам доступа и событиям WAF, решения, алерты, машины и баунсеры, hub без интернета, блок-листы, белые списки, AppSec. |
| **События** | Атаки open-appsec, баны CrowdSec и отказы mTLS в одной ленте: фильтры, карточка события, экспорт, бан источника или исключение из события в один клик. |
| **Аналитика** | Запросы, посетители, производительность, безопасность, кэш и серверы за хостами; периоды от «сейчас» до 30 дней, фильтры по любой строке, журнал запросов. |
| **Сертификаты** | Единый реестр: ACME от любого центра (Let's Encrypt, ZeroSSL, Google Trust Services, SSL.com, свой ACME-сервер), HTTP- и DNS-проверка, свой CSR, клиенты certbot и lego; свои сертификаты; напоминания об истечении. |
| **Свой PKI** | Корневые и промежуточные центры сертификации, серверные и клиентские сертификаты, отзыв, CRL и OCSP, короткоживущие сертификаты с автопродлением, выдача в PEM, PKCS#12, по ссылке и QR. |
| **mTLS** | Защита хоста клиентскими сертификатами одним переключателем: сертификаты доступа по хостам, отзыв действует за минуту, своя страница отказа. |
| **Роли и аудит** | Встроенные и свои роли, права по разделам и по конкретным хостам, OIDC-группы, двухфакторная аутентификация, журнал аудита всех действий. |
| **Уведомления и система** | Email, webhook с подписью HMAC и Telegram по правилам; состояние контейнеров стека, настройки без правки env, GeoIP. |

## Принципы

1. **Всё в интерфейсе.** После `docker compose up -d` не нужны ни терминал, ни правка файлов, ни `cscli`
   и `open-appsec-ctl`, ни облачные консоли.
2. **Без облака.** open-appsec и CrowdSec работают локально и автономно. Выход в интернет (ACME, hub CrowdSec,
   обновления) — только опция, которую включает администратор, всегда с таймаутом.
3. **Безопасность по умолчанию.** Секреты генерируются при первом запуске, внутренние сервисы сидят в сетях
   без выхода наружу, каждый образ проходит SAST, SCA, скан образов и DAST до публикации.

## Как устроено

Шесть сервисов: `nginxions` (nginx, панель и API), `openappsec` (WAF-агент и обучение), `control` (управление
стеком), `crowdsec`, `clamav` (проверка загружаемых файлов политикой WAF) и `postgres`.
При запуске `nginxions-init` подготавливает тома и создаёт недостающие секреты.
Образы — `opensophy/nginxions` и `opensophy/nginxions-openappsec` на Docker Hub, версии закреплены в
`deploy/.env`. См. [архитектуру](CODE_OF_CONDUCT.md#3-архитектура-nginxions),
[структуру репозитория](CODE_OF_CONDUCT.md#4-дерево-файлов) и [правила разработки](CONTRIBUTING.md).

## Быстрая установка

**Требования:** Linux x86_64, Git, около 10 ГБ свободного места, порты 80/TCP, 443/TCP и UDP, 81/TCP. Docker Engine 28+ и Compose 2.23+. Docker 28+ необходим для изоляции опубликованного на localhost порта панели от соседних машин локальной сети.

Выберите один из двух способов. По умолчанию используется тег `develop` из `deploy/.env`.

### Вариант 1 — установщик

На сервере выполните одну команду (с правами sudo):

```bash
git clone --depth 1 -b work https://github.com/opensophy-projects/NginxionS.git nginxions && sudo bash nginxions/scripts/install.sh
```

Установщик проверит версии Docker и Compose, предложит установить недостающие компоненты на Debian/Ubuntu с systemd, подготовит `/opt/nginxions` и дождётся готовности сервисов. На других дистрибутивах установите Docker заранее. Перед запуском с sudo можно изучить [исходный код установщика](scripts/install.sh).

На хосте нужны systemd, Python 3 и curl. Управление контейнерами из панели проходит через локальный посредник. [Установка и удаление посредника](docs/OFFLINE.md#управление-docker-с-панели)

### Вариант 2 — вручную через Docker Compose

Если Docker и Compose уже установлены, выполните одну команду:

```bash
git clone --depth 1 -b work https://github.com/opensophy-projects/NginxionS.git nginxions && cd nginxions && sudo bash deploy/broker/manage.sh install nginxions && docker compose --env-file deploy/.env -f deploy/compose.yaml up -d --pull always --wait --wait-timeout 420
```

Файл `deploy/.env` уже входит в репозиторий. Пароли сервисов генерируются автоматически. Проверка состояния:

```bash
docker compose --env-file deploy/.env -f deploy/compose.yaml ps -a
```

Рабочие сервисы должны быть healthy, а одноразовый `nginxions-init` — завершиться с кодом 0. Первый запуск зависит от скорости загрузки образов.

### Вход в панель

Панель по умолчанию доступна только на `127.0.0.1:81` сервера. На своём компьютере откройте SSH-туннель (замените SERVER на адрес сервера):

```bash
ssh -N -L 127.0.0.1:8181:127.0.0.1:81 user@SERVER
```

Откройте [https://localhost:8181](https://localhost:8181) и зарегистрируйте администратора.

Для доступа из сети управления или VPN задайте `NGINXIONS_ADMIN_BIND_IP=10.0.0.5` в `deploy/.env` (для установщика — `/opt/nginxions/deploy/.env`) и повторите запуск Compose из соответствующего каталога. Не публикуйте панель на всех интерфейсах без необходимости.

### Офлайн-установка

На подключённой к интернету машине с Docker соберите архив:

```bash
scripts/offline-bundle.sh nginxions-linux-amd64.tar
sha256sum nginxions-linux-amd64.tar > nginxions-linux-amd64.tar.sha256
```

Перенесите архив и его контрольную сумму на целевой сервер с Docker Engine 28+ и Docker Compose 2.23+.

На целевом сервере проверьте и распакуйте архив:

```bash
sha256sum -c nginxions-linux-amd64.tar.sha256
mkdir nginxions-offline
tar -xf nginxions-linux-amd64.tar -C nginxions-offline
cd nginxions-offline
sha256sum -c SHA256SUMS
docker image load -i images.tar.gz
sudo bash deploy/broker/manage.sh install nginxions
docker compose --env-file deploy/.env -f deploy/compose.yaml up -d --no-build --pull never
docker compose --env-file deploy/.env -f deploy/compose.yaml ps
```

Сервисы должны перейти в состояние `healthy`, а `nginxions-init` завершиться с кодом 0. Панель доступна на `https://127.0.0.1:81` на сервере.

Для удалённого доступа через SSH используйте туннель, как при обычной установке.

### Обновление

Для ручной установки из каталога клона:

```bash
git pull --ff-only && sudo bash deploy/broker/manage.sh install nginxions && docker compose --env-file deploy/.env -f deploy/compose.yaml up -d --pull always --wait --wait-timeout 420
```

Для установки скриптом файлы развёртывания находятся в `/opt/nginxions`, а не в клоне. Для обновления образов с текущими файлами:

```bash
sudo docker compose --env-file /opt/nginxions/deploy/.env -f /opt/nginxions/deploy/compose.yaml up -d --pull always --wait --wait-timeout 420
```

Перед обновлением сделайте резервную копию и проверьте [примечания к релизам](https://github.com/opensophy-projects/NginxionS/releases): новые версии могут требовать изменения файлов развёртывания. Именованные тома и секреты сохраняются при обычном `up`. Не удаляйте тома при обновлении.

### Удаление

Для установки скриптом:

```bash
sudo /opt/nginxions/uninstall.sh
```

Для ручной установки и полного удаления данных см. [docs/UNINSTALL.md](docs/UNINSTALL.md). Удаление томов необратимо.

Подробности: [DeepWiki](https://deepwiki.com/opensophy-projects/NginxionS/1-overview) · [Офлайн-установка](docs/OFFLINE.md) · [Решение проблем](docs/TROUBLESHOOTING.md).

## Безопасность и контакты

Актуальные контакты, способы сообщить об уязвимости и связаться с командой — на
**[opensophy.com](https://opensophy.com/)**. Пишите туда.
