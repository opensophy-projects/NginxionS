<div align="center">

<img src="readme/logo.svg" alt="NginxionS" width="140">

# NginxionS

**Reverse Proxy & Application Security Platform**

A reverse proxy on nginx with built-in protection: a machine-learning WAF, CrowdSec, your own certificate
authority and mTLS, traffic analytics and roles. Everything is set up in one interface and works without the cloud.

NginxionS is developed directly as the basis of an **NGFW** (next-generation firewall): NGINX is one of the
possible entry points rather than the only proxy, and the local stack can be deployed outside Kubernetes too.
CLI and GUI will come later; the GUI remains an optional panel that can be disabled, while the core, rules and
protection work locally and without it. See [docs/roadmap2.md](docs/roadmap2.md) and
[docs/INGRESS.md](docs/INGRESS.md).

[![CI](https://github.com/opensophy-projects/NginxionS/actions/workflows/ci.yml/badge.svg?branch=work)](https://github.com/opensophy-projects/NginxionS/actions/workflows/ci.yml)
[![Security](https://github.com/opensophy-projects/NginxionS/actions/workflows/security-weekly.yml/badge.svg)](https://github.com/opensophy-projects/NginxionS/actions/workflows/security-weekly.yml)
[![Docker](https://img.shields.io/badge/docker-opensophy%2Fnginxions-2496ED?logo=docker&logoColor=white)](https://hub.docker.com/r/opensophy/nginxions)
[![WAF](https://img.shields.io/badge/WAF-open--appsec-f4405f)](https://github.com/openappsec/openappsec)
[![CrowdSec](https://img.shields.io/badge/IPS-CrowdSec-6f42c1)](https://www.crowdsec.net)
[![Local-first](https://img.shields.io/badge/local--first-no%20cloud-2ea44f)](#principles)
[![RU/EN](https://img.shields.io/badge/interface-RU%20%7C%20EN-555)](#features)

[**Documentation (DeepWiki)**](https://deepwiki.com/opensophy-projects/NginxionS/1-overview) · [**Quick install**](#quick-install) · [**Features**](#features) · [**Contact**](#security-and-contact)

> **README language:** [Русский](README.md) · **English** (this file)


</div>

> **Language:** [Русский](README.md) · **English** (this file)

## Statistics

| Docker Hub | Pulls |
|---|---|
| [nginxions](https://hub.docker.com/r/opensophy/nginxions) | ![Docker pulls](https://img.shields.io/docker/pulls/opensophy/nginxions?logo=docker&label=pulls) |
| [nginxions-openappsec](https://hub.docker.com/r/opensophy/nginxions-openappsec) | ![Docker pulls](https://img.shields.io/docker/pulls/opensophy/nginxions-openappsec?logo=docker&label=pulls) |

The counters are updated automatically through Shields.io. Pulls are image downloads, including repeated ones and
CI, not the number of unique installations.

## Features

| Feature | What it does |
|---|---|
| **Hosts** | Proxies, redirections, TCP/UDP streams and 404-hosts in one table: TLS, WAF, mTLS and the access of every host are visible at once. Locations, access lists, HTTP/2 and HTTP/3, HSTS, upstream reachability, change history. |
| **Machine-learning WAF** | open-appsec per host and location: the "learn", "detect" and "prevent" modes, a visual policy editor and YAML, exceptions, rate limits, your own block page. The model is included. |
| **Agent learning** | Marking false positives straight from the events, the readiness of every host for the prevent mode, undoing a decision. The settings of the agent and fail-open are in the interface. |
| **CrowdSec** | Bans and captcha on nginx, scenarios from the access log and the WAF events, decisions, alerts, machines and bouncers, a hub without internet, block lists, allow lists, AppSec. |
| **Events** | The attacks of open-appsec, the bans of CrowdSec and the mTLS refusals in one feed: filters, a card of the event, an export, a ban of the source or an exception from the event in one click. |
| **Analytics** | Requests, visitors, performance, security, cache and the servers behind the hosts; periods from "now" to 30 days, a filter by any string, the request log. |
| **Certificates** | One registry: ACME from any authority (Let's Encrypt, ZeroSSL, Google Trust Services, SSL.com, your own ACME server), HTTP and DNS validation, your own CSR, the certbot and lego clients; your own certificates; reminders of the expiry. |
| **Your own PKI** | Root and intermediate certificate authorities, server and client certificates, revocation, CRL and OCSP, short-lived certificates with an automatic renewal, the issue in PEM, PKCS#12, by a link and as a QR code. |
| **mTLS** | The protection of a host with client certificates by one switch: the access certificates per host, the revocation acts within a minute, your own refusal page. |
| **Roles and audit** | Built-in and your own roles, the rights per section and per host, OIDC groups, two-factor authentication, the log of every action. |
| **Notifications and system** | Email, a webhook signed with HMAC and Telegram by rules; the state of the containers of the stack, the settings without editing env, GeoIP. |

## Principles

1. **Everything in the interface.** After `docker compose up -d` you need neither a terminal, nor editing files, nor
   `cscli` and `open-appsec-ctl`, nor the cloud consoles.
2. **No cloud.** open-appsec and CrowdSec work locally and autonomously. Going out to the internet (ACME, the
   CrowdSec hub, updates) is an option the administrator turns on, always with a timeout.
3. **Secure by default.** The secrets are generated at the first start, the internal services sit in the networks
   without egress, and every image goes through SAST, SCA, an image scan and DAST before it is published.

## How it is built

Six services: `nginxions` (nginx, the panel and the API), `openappsec` (the WAF agent and the learning),
`control` (the management of the stack), `crowdsec`, `clamav` (the check of the uploaded files by the WAF policy)
and `postgres`. On the start `nginxions-init` prepares the volumes and creates the missing secrets.
The images are `opensophy/nginxions` and `opensophy/nginxions-openappsec` on Docker Hub, the versions are
pinned in `deploy/.env`. See the [architecture](CODE_OF_CONDUCT.md#3-архитектура-nginxions),
the [structure of the repository](CODE_OF_CONDUCT.md#4-дерево-файлов) and the
[rules of development](CONTRIBUTING.md).

## Quick install

**Requirements:** Linux x86_64, Git, about 10 GB of free space, ports 80/TCP, 443/TCP and UDP, 81/TCP. Docker
Engine 28+ and Compose 2.23+. Docker 28+ is needed to isolate the panel port published on localhost from the
neighbouring machines of the local network.

Choose one of the two ways. The tag `develop` of `deploy/.env` is used by default.

### Way 1 — the installer

On the server run one command (with sudo):

```bash
git clone --depth 1 -b work https://github.com/opensophy-projects/NginxionS.git nginxions && sudo bash nginxions/scripts/install.sh
```

The installer checks the versions of Docker and Compose, offers to install the missing components on
Debian/Ubuntu with systemd, prepares `/opt/nginxions` and waits for the services to be ready. On other
distributions install Docker beforehand. Before running it with sudo you can read
[the source of the installer](scripts/install.sh).

The host needs systemd, Python 3 and curl. The management of the containers from the panel goes through a local
broker. [The install and the removal of the broker](docs/OFFLINE.md#управление-docker-с-панели)

### Way 2 — by hand with Docker Compose

If Docker and Compose are already installed, run one command:

```bash
git clone --depth 1 -b work https://github.com/opensophy-projects/NginxionS.git nginxions && cd nginxions && sudo bash deploy/broker/manage.sh install nginxions && docker compose --env-file deploy/.env -f deploy/compose.yaml up -d --pull always --wait --wait-timeout 420
```

The file `deploy/.env` is already in the repository. The passwords of the services are generated automatically.
The check of the state:

```bash
docker compose --env-file deploy/.env -f deploy/compose.yaml ps -a
```

The working services must be healthy and the one-shot `nginxions-init` must have finished with the code 0. The
first start depends on the speed of the download of the images.

### The login to the panel

The panel is available only on `127.0.0.1:81` of the server by default. On your own computer open an SSH tunnel
(replace SERVER with the address of the server):

```bash
ssh -N -L 127.0.0.1:8181:127.0.0.1:81 user@SERVER
```

Open [https://localhost:8181](https://localhost:8181) and register the administrator.

For the access from a management network or a VPN set `NGINXIONS_ADMIN_BIND_IP=10.0.0.5` in `deploy/.env` (for
the installer — `/opt/nginxions/deploy/.env`) and run Compose from that directory again. Do not publish the
panel on every interface without a need.

### The offline install

On a machine with the internet and Docker build the archive:

```bash
scripts/offline-bundle.sh nginxions-linux-amd64.tar
sha256sum nginxions-linux-amd64.tar > nginxions-linux-amd64.tar.sha256
```

Carry the archive and its checksum to the target server with Docker Engine 28+ and Docker Compose 2.23+.

On the target server check and unpack the archive:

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

The services must go to the state `healthy`, and `nginxions-init` must finish with the code 0. The panel is
available on `https://127.0.0.1:81` of the server.

For a remote access over SSH use a tunnel, as with a normal install.

### The update

For a manual install from the directory of the clone:

```bash
git pull --ff-only && sudo bash deploy/broker/manage.sh install nginxions && docker compose --env-file deploy/.env -f deploy/compose.yaml up -d --pull always --wait --wait-timeout 420
```

For an install by the script the files of the deployment are in `/opt/nginxions`, not in the clone. To update the
images with the current files:

```bash
sudo docker compose --env-file /opt/nginxions/deploy/.env -f /opt/nginxions/deploy/compose.yaml up -d --pull always --wait --wait-timeout 420
```

Before an update make a backup and read the [notes of the releases](https://github.com/opensophy-projects/NginxionS/releases):
new versions may require changes of the files of the deployment. The named volumes and the secrets are kept by
an ordinary `up`. Do not delete the volumes when you update.

### The removal

For an install by the script:

```bash
sudo /opt/nginxions/uninstall.sh
```

For a manual install and the full removal of the data see [docs/UNINSTALL.md](docs/UNINSTALL.md). The removal of
the volumes is irreversible.

Details: [DeepWiki](https://deepwiki.com/opensophy-projects/NginxionS/1-overview) · [The offline install](docs/OFFLINE.md) · [The troubleshooting](docs/TROUBLESHOOTING.md).

## Security and contact

The actual contacts, the ways to report a vulnerability and to reach the team are on
**[opensophy.com](https://opensophy.com/)**. Write there.
