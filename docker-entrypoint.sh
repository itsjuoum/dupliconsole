#!/bin/sh
set -eu

if [ "$(id -u)" = "0" ]; then
    data_dir="${DATA_DIR:-/data}"
    mkdir -p "$data_dir"
    chown -R dupliconsole:dupliconsole "$data_dir"
    exec setpriv --reuid=10001 --regid=10001 --clear-groups -- /usr/local/bin/dupliconsole
fi

exec /usr/local/bin/dupliconsole
