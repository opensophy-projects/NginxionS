<div align=center>
<img src="https://i2-s3-ui-static-content-prod-10.s3.eu-west-1.amazonaws.com/elpis/tree-no-bg-256.png" width="100" height="100"> 
<h1>openappsec/attachment</h1>
</div>

## About

> **NginxionS:** файлы поставки upstream возвращены в форк (`docker/` — Kong, Envoy, admission webhook, образы) и
> очищены от облака: webhook внедряет sidecar open-appsec с `--hybrid-mode` и не передаёт токены/Fog; облачный
> режим не используется. Проверки поставки — `deploy/ingress/delivery.py`, CI — задание `delivery` в
> `.github/workflows/ingress.yml`. Подробности — в `docs/INGRESS.md` репозитория NginxionS.

open-appsec is a machine learning security engine that preemptively and automatically prevents threats against Web Application & APIs.

<strong>open-appsec Attachments</strong> connect between processes that provide HTTP data and the <strong>open-appsec Agent</strong> security logic.

An attachment gets HTTP data (URL, Header, Body, Response) from a hosting process and delivers it to an open-appsec process known as HTTP Transaction handler.

To deal with potential issues where the HTTP Transaction handler process is not responding, the Attachment implements a retry mechanism and configurable fail-open/fail-close mechanism.

This repository will host Attachments for different platforms. The first one is the open-appsec attachment for NGINX, implemented as a standard NGINX dynamically loadable module (plugin).


## open-appsec NGINX attachment compilation instructions
*We provide an example for compilation instructions on Alpine, the attachment can be complied on other environments that match the environment hosting nginx, yet compilation instructions could need adjustment*

The attachment can be compiled to support an existing nginx server or an nginx/ingress-nginxdocker.

Your compilation environment must contain git, docker, cmake, and g++.

Before compiling, ensure the latest development versions of the following libraries:

* PCRE
* libxml2
* zlib
* OpenSSL
* Geoip
* Python3

```bash
 apk update
 apk add pcre-dev libxml2-dev zlib-dev openssl-dev geoip-dev linux-headers python3
```

### Compiling the attachment code for an existing NGINX server

On your existing nginx server:
1. Run command to extract nginx compilation flags to a file

```bash
 nginx -V &> /tmp/nginx.ver
```
On your compilation environment:
1. Clone this repository
2. Copy the file created on your nginx server (the previous section) to your compilation environment to the path /tmp/nginx.ver
3. Run Configuration script
4. Run CMake command
5. Run make command
6. Run make package command
7. install

```bash
 git clone https://github.com/openappsec/attachment.git
 cd attachment
 ./attachments/nginx/ngx_module/nginx_version_configuration.sh --conf /tmp/nginx.ver build_out
 cmake -DCMAKE_INSTALL_PREFIX=build_out .
 make install
 make package 
```

#### NGINX plugin-associated libraries
The NGINX plugin uses these libraries: shmem_ipc, compression_utils, and nginx_attachment_util.
They can be found under the `lib` directory in the `<output path>` given to the CMake.

#### Deploying the attachment on an existing NGINX server

1. Copy the associated libraries to /usr/lib on your existing nginx server
2. Copy the nginx attachment file lib/libngx_module.so to the following path on your existing nginx server: /usr/lib/nginx/modules/
3. Load the attachment on your nginx by adding the following command to the main nginx.conf file: 
   `load_module /usr/lib/nginx/modules/libngx_module.so;`
4. Restart your nginx server.
   
Later on, you can push the image to your registry and use it as needed.

### Building the attachment for a Docker image (SWAG, nginx, ...)

When the target nginx runs in a Docker image, use the image itself (in the same architecture) to read its `nginx -V`
and configure flags; building with another nginx source or configure set ends in `not binary compatible`:

```bash
 ./attachments/nginx/ngx_module/nginx_version_configuration.sh --docker lscr.io/linuxserver/swag:latest build_out
 cmake -DCMAKE_INSTALL_PREFIX=build_out .
 make install
 make package
 # build_out/Dockerfile is already generated for the image and user; build it with build_out as the context
 docker build -f build_out/Dockerfile -t swag-attachment build_out
```

`nginx_version_configuration.sh --docker <image>` extracts `nginx -V` from the image, builds the matching nginx source
with the same configure flags and writes `Dockerfile` with `<DOCKER BASE IMAGE>` and `<DOCKER USER>` filled in. The
prebuilt `swag-attachment` image of the upstream is external; for a newer SWAG tag build it the same way instead of
copying a module from another image. The agent and attachment must share `/dev/shm` (`--ipc=host` or a shared volume).

For deployment on docker you can deploy it using the same docker command you used before with a regular nginx container, just make sure to add the parameter `--ipc=host`. 


## License    

open-appsec/attachment is open source and available under the Apache 2.0 license.
