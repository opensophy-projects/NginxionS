<div align="center">

<img src="readme/logo.svg" alt="NginxionS" width="140">

# NginxionS

**Reverse Proxy & Application Security Platform**

Обратный прокси на nginx со встроенной защитой: WAF на машинном обучении, CrowdSec, свой центр сертификации
и mTLS, аналитика трафика и роли. Всё настраивается в одном интерфейсе и работает без облака.

[![CI](https://github.com/opensophy-projects/NginxionS/actions/workflows/ci.yml/badge.svg?branch=work)](https://github.com/opensophy-projects/NginxionS/actions/workflows/ci.yml)
[![Security](https://github.com/opensophy-projects/NginxionS/actions/workflows/security-weekly.yml/badge.svg)](https://github.com/opensophy-projects/NginxionS/actions/workflows/security-weekly.yml)
[![Docker](https://img.shields.io/badge/docker-opensophy%2Fnginxions-2496ED?logo=docker&logoColor=white)](https://hub.docker.com/r/opensophy/nginxions)
[![WAF](https://img.shields.io/badge/WAF-open--appsec-f4405f)](https://github.com/openappsec/openappsec)
[![CrowdSec](https://img.shields.io/badge/IPS-CrowdSec-6f42c1)](https://www.crowdsec.net)
[![Local-first](https://img.shields.io/badge/local--first-без%20облака-2ea44f)](#принципы)
[![RU/EN](https://img.shields.io/badge/интерфейс-RU%20%7C%20EN-555)](#возможности)

[**Документация**](https://opensophy.com/) · [**Возможности**](#возможности) · [**Контакты**](#безопасность-и-контакты)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="readme/overview-dark.webp">
  <img src="readme/overview.webp" alt="Обзор NginxionS" width="100%">
</picture>

</div>

## Возможности

| | Что умеет | Как выглядит |
|---|---|---|
| **Хосты** | Прокси, редиректы, потоки TCP/UDP и 404-хосты в одной таблице: TLS, WAF, mTLS и доступ каждого хоста видны сразу. Локации, списки доступа, HTTP/2 и HTTP/3, HSTS, проверка доступности upstream, история изменений. | <img src="readme/hosts.webp" width="420" alt="Хосты"> |
| **WAF на машинном обучении** | open-appsec по хостам и локациям: режимы «обучение», «обнаружение» и «блокировка», визуальный редактор политики и YAML, исключения, ограничение частоты запросов, своя страница блокировки. Модель в комплекте. | <img src="readme/waf-policy.webp" width="420" alt="Политика WAF"> |
| **Обучение агента** | Разметка ложных срабатываний прямо из событий, готовность каждого хоста к режиму блокировки, отмена решений. Настройки агента и fail-open — в интерфейсе. | <img src="readme/waf-agent.webp" width="420" alt="Агент open-appsec"> |
| **CrowdSec** | Баны и капча на nginx, сценарии по журналам доступа и событиям WAF, решения, алерты, машины и баунсеры, hub без интернета, блок-листы, белые списки, AppSec. | <img src="readme/crowdsec.webp" width="420" alt="CrowdSec"> |
| **События** | Атаки open-appsec, баны CrowdSec и отказы mTLS в одной ленте: фильтры, карточка события, экспорт, бан источника или исключение из события в один клик. | <img src="readme/events.webp" width="420" alt="События"> |
| **Аналитика** | Запросы, посетители, производительность, безопасность, кэш и серверы за хостами; периоды от «сейчас» до 30 дней, фильтры по любой строке, журнал запросов. | <img src="readme/analytics.webp" width="420" alt="Аналитика"> |
| **Сертификаты** | Единый реестр: ACME от любого центра (Let's Encrypt, ZeroSSL, Google Trust Services, SSL.com, свой ACME-сервер), HTTP- и DNS-проверка, свой CSR, клиенты certbot и lego; свои сертификаты; напоминания об истечении. | <img src="readme/certificates.webp" width="420" alt="Сертификаты"> |
| **Свой PKI** | Корневые и промежуточные центры сертификации, серверные и клиентские сертификаты, отзыв, CRL и OCSP, короткоживущие сертификаты с автопродлением, выдача в PEM, PKCS#12, по ссылке и QR. | <img src="readme/pki.webp" width="420" alt="PKI"> |
| **mTLS** | Защита хоста клиентскими сертификатами одним переключателем: сертификаты доступа по хостам, отзыв действует за минуту, своя страница отказа. | <img src="readme/mtls.webp" width="420" alt="mTLS"> |
| **Роли и аудит** | Встроенные и свои роли, права по разделам и по конкретным хостам, OIDC-группы, двухфакторная аутентификация, журнал аудита всех действий. | <img src="readme/roles.webp" width="420" alt="Роли"> |
| **Уведомления и система** | Email, webhook с подписью HMAC и Telegram по правилам; состояние контейнеров стека, настройки без правки env, GeoIP. | <img src="readme/login.webp" width="420" alt="Вход"> |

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

## Установка

### Ручное развертывание через Docker Compose

На Linux x86_64 с Git, свободными портами 80, 443 и 81 и примерно 10 ГБ на диске:

```bash
git clone https://github.com/opensophy-projects/NginxionS nginxions &&
  cd nginxions
```

Создайте файл окружения, скопировав пример:

```bash
cp deploy/.env.example deploy/.env
```

Отредактируйте `deploy/.env` под ваши нужды (порты, привязка адресов, версии образов).
Для работы без интернета см. раздел «Офлайн-установка» ниже.

Запустите стек:

```bash
docker compose -f deploy/compose.yaml up -d
```

Проверьте, что все контейнеры перешли в состояние `healthy`:

```bash
docker compose -f deploy/compose.yaml ps
```

Панель (порт `81`) по умолчанию слушает только `127.0.0.1` сервера, из интернета её не видно. Откройте её через
SSH-туннель и зарегистрируйте администратора:

```bash
ssh -L 8181:127.0.0.1:81 user@<адрес-сервера>   # затем в браузере https://localhost:8181
```

Чтобы открыть панель в сети управления или VPN, задайте `NGINXIONS_ADMIN_BIND_IP=10.0.0.5` в
`/opt/nginxions/deploy/.env` и перезапустите контейнеры:

```bash
docker compose -f deploy/compose.yaml up -d
```

Пароли сервисов генерируются автоматически при первом запуске `nginxions-init`. Если нужно задать их вручную — отредактируйте `deploy/.env` перед запуском.

Для ручного обновления используйте:

```bash
docker compose -f deploy/compose.yaml up -d --pull always
```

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
docker compose --env-file deploy/.env -f deploy/compose.yaml up -d --no-build --pull never
docker compose --env-file deploy/.env -f deploy/compose.yaml ps
```

Сервисы должны перейти в состояние `healthy`, а `nginxions-init` завершиться с кодом 0. Панель доступна на `https://127.0.0.1:81` на сервере.

Для удалённого доступа через SSH используйте туннель, как при обычной установке.

### Обновление и откат

Для обновления стека из текущего репозитория:

```bash
docker compose -f deploy/compose.yaml up -d --pull always
```

Если обновление не уда itself, можно откатить к предыдущему состоянию через остановку контейнеров и запуск с флагом `--pull never`, используя сохранённые образы и томы.

### Удаление

Для удаления NginxionS остановите контейнеры и удалите тома:

```bash
docker compose -f deploy/compose.yaml down -v
```

Это остановит и удалит все контейнеры стека вместе с данными в_volume `nginxions-data`, `postgres-data` и прочее.
При необходимости тома можно удалить вручную:

```bash
docker volume rm nginxions_nginxions-data nginxions_postgres-data nginxions_appsec-data nginxions_crowdsec-data nginxions_clamav-db
```

Для полного удаления также очистите кэш и офлайн-архивы на машине.

## Возможности

| | Что умеет | Как выглядит |
|---|---|---|
| **Хосты** | Прокси, редиректы, потоки TCP/UDP и 404-хосты в одной таблице: TLS, WAF, mTLS и доступ каждого хоста видны сразу. Локации, списки доступа, HTTP/2 и HTTP/3, HSTS, проверка доступности upstream, история изменений. | <img src="readme/hosts.webp" width="420" alt="Хосты"> |
| **WAF на машинном обучении** | open-appsec по хостам и локациям: режимы «обучение», «обнаружение» и «блокировка», визуальный редактор политики и YAML, исключения, ограничение частоты запросов, своя страница блокировки. Модель в комплекте. | <img src="readme/waf-policy.webp" width="420" alt="Политика WAF"> |
| **Обучение агента** | Разметка ложных срабатываний прямо из событий, готовность каждого хоста к режиму блокировки, отмена решений. Настройки агента и fail-open — в интерфейсе. | <img src="readme/waf-agent.webp" width="420" alt="Агент open-appsec"> |
| **CrowdSec** | Баны и капча на nginx, сценарии по журналам доступа и событиям WAF, решения, алерты, машины и баунсеры, hub без интернета, блок-листы, белые списки, AppSec. | <img src="readme/crowdsec.webp" width="420" alt="CrowdSec"> |
| **События** | Атаки open-appsec, баны CrowdSec и отказы mTLS в одной ленте: фильтры, карточка события, экспорт, бан источника или исключение из события в один клик. | <img src="readme/events.webp" width="420" alt="События"> |
| **Аналитика** | Запросы, посетители, производительность, безопасность, кэш и серверы за хостами; периоды от «сейчас» до 30 дней, фильтры по любой строке, журнал запросов. | <img src="readme/analytics.webp" width="420" alt="Аналитика"> |
| **Сертификаты** | Единый реестр: ACME от любого центра (Let's Encrypt, ZeroSSL, Google Trust Services, SSL.com, свой ACME-сервер), HTTP- и DNS-проверка, свой CSR, клиенты certbot и lego; свои сертификаты; напоминания об истечении. | <img src="readme/certificates.webp" width="420" alt="Сертификаты"> |
| **Свой PKI** | Корневые и промежуточные центры сертификации, серверные и клиентские сертификаты, отзыв, CRL и OCSP, короткоживущие сертификаты с автопродлением, выдача в PEM, PKCS#12, по ссылке и QR. | <img src="readme/pki.webp" width="420" alt="PKI"> |
| **mTLS** | Защита хоста клиентскими сертификатами одним переключателем: сертификаты доступа по хостам, отзыв действует за минуту, своя страница отказа. | <img src="readme/mtls.webp" width="420" alt="mTLS"> |
| **Роли и аудит** | Встроенные и свои роли, права по разделам и по конкретным хостам, OIDC-группы, двухфакторная аутентификация, журнал аудита всех действий. | <img src="readme/roles.webp" width="420" alt="Роли"> |
| **Уведомления и система** | Email, webhook с подписью HMAC и Telegram по правилам; состояние контейнеров стека, настройки без правки env, GeoIP. | <img src="readme/login.webp" width="420" alt="Вход"> |

## Безопасность и контакты

Актуальные контакты, способы сообщить об уязвимости и связаться с командой — на
**[opensophy.com](https://opensophy.com/)**. Пишите туда.
