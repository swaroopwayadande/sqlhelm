#!/usr/bin/env bash
# Build environment helper for SQLHelm.
# On systems with the -dev packages installed system-wide, this is a no-op.
# If a local development sysroot exists (or SQLHELM_SYSROOT points to one),
# it is added to pkg-config's search path without requiring root privileges.

SQLHELM_SYSROOT="${SQLHELM_SYSROOT:-$HOME/.local/sqlhelm-sysroot}"
if ! pkg-config --exists gtk+-3.0 libcurl libxml-2.0 json-glib-1.0 gio-2.0 2>/dev/null; then
    if [ -d "$SQLHELM_SYSROOT/usr/lib/x86_64-linux-gnu/pkgconfig" ]; then
        export PKG_CONFIG_LIBDIR="$SQLHELM_SYSROOT/usr/lib/x86_64-linux-gnu/pkgconfig:$SQLHELM_SYSROOT/usr/share/pkgconfig:/usr/lib/x86_64-linux-gnu/pkgconfig:/usr/share/pkgconfig"
        unset PKG_CONFIG_PATH PKG_CONFIG_SYSROOT_DIR
    else
        echo "error: GTK3/libcurl/libxml2/json-glib development packages not found." >&2
        echo "Install them (e.g. sudo apt install libgtk-3-dev libcurl4-openssl-dev libxml2-dev libjson-glib-dev cmake)" >&2
        exit 1
    fi
fi

if [ -x "$HOME/.local/bin/cmake" ]; then
    export PATH="$HOME/.local/bin:$PATH"
fi
