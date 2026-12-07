#!/usr/bin/env sh

# NginxionS: the shared memory of the open-appsec attachment and the files it leaves to the agent (root, group
# NGINXIONS_GID) are group-writable; the agent does the same in deploy/openappsec/nginxions-openappsec.sh
umask 0002

export ENABLE_PRERUN="${ENABLE_PRERUN:-false}"
if ! echo "$ENABLE_PRERUN" | grep -q "^true$\|^false$"; then
    echo "ENABLE_PRERUN needs to be true or false."
    sleep inf
fi

if [ -n "$(ls -A /data/prerun 2> /dev/null)" ] && [ "$ENABLE_PRERUN" = "true" ]; then
    for script in /data/prerun/*.sh; do
        echo "Exexcuting prerun script: $script"
        chmod +x "$script"
        "$script"
    done
fi

# NginxionS: data of the time the project was called NPMOS (/data/npmos) moves to /data/nginxions once; the
# configs of hosts written then name its paths and Lua modules, they get the new names in the same step.
if [ -d /data/npmos ] && [ ! -e /data/nginxions ]; then
    echo "Moving /data/npmos to /data/nginxions (the project is now called NginxionS)"
    mv /data/npmos /data/nginxions
    find /data/nginx -type f -name '*.conf' -exec sed -i 's/npmos/nginxions/g' {} + 2> /dev/null || true
fi

# NginxionS: the container runs as its unprivileged user (compose.yaml). The nginx configuration is generated into a
# volume: start every time from the pristine copy of the image, so conf.d and nginx.conf of an older image do not
# survive an update. /etc/certbot.ini is a symlink to the data volume (the backend passes that path to certbot).
if [ -d /usr/local/nginx/conf-default ]; then
    mkdir -p /usr/local/nginx/conf
    cp -Rf /usr/local/nginx/conf-default/. /usr/local/nginx/conf/
    # start.sh keeps its own copy; an older one must not override the configuration of this image
    rm -f /usr/local/nginx/conf/nginx.conf.nginxions-orig
fi
# start.sh writes the certificate of the default site into /app/templates/default.conf; the image is read-only, so the
# templates live in a tmpfs, from the pristine copy made at build time (the backend renders the config from them)
if [ -d /app/templates-default ]; then
    mkdir -p /app/templates
    cp -Rf /app/templates-default/. /app/templates/
fi
mkdir -p /tmp/nginx /data/nginxions/pip /data/nginxions/home
if [ -s /etc/nginxions/certbot.ini ]; then
    cp -f /etc/nginxions/certbot.ini /data/nginxions/certbot.ini
fi

exec envs.sh
