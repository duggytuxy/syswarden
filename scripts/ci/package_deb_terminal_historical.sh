# syswarden-deb-historical-flat-descriptor-v1
syswarden_deb_historical_leaf() (
    [ ! -L "$1" ] && [ "$1" -ef "/proc/self/fd/$2" ] || exit 1
    [ "$(stat -Lc '%a:%h:%u:%g' "/proc/self/fd/$2")" = 600:1:0:0 ] || exit 1
    hash=$(sha256sum "/proc/self/fd/$2") || exit 1
    [ "${hash%% *}" = "$3" ] && [ "$1" -ef "/proc/self/fd/$2" ]
)

syswarden_deb_historical_opt() (
    [ "${syswarden_deb_historical:-0}" = 1 ] || exit 1
    [ /opt/syswarden -ef /proc/self/fd/13 ] || exit 1
    syswarden_deb_historical_leaf /opt/syswarden/syswarden-auto.conf.bak 22 "${SYSWARDEN_DEB_FLAT_SHA256:-}" || exit 1
    syswarden_deb_historical_leaf /etc/syswarden/config/modules/10-network.toml 23 "${SYSWARDEN_DEB_NETWORK_SHA256:-}" || exit 1
    syswarden_deb_historical_leaf /etc/syswarden/config/modules/20-security.toml 24 "${SYSWARDEN_DEB_SECURITY_SHA256:-}" || exit 1
    for name in /opt/syswarden/* /opt/syswarden/.[!.]* /opt/syswarden/..?*; do
        syswarden_path_absent "${name}" && continue
        [ "${name}" = /opt/syswarden/syswarden-auto.conf.bak ] || exit 1
    done
    [ /opt/syswarden/syswarden-auto.conf.bak -ef /proc/self/fd/22 ]
)

syswarden_deb_terminal_opt_cleanup() {
    if [ "${syswarden_deb_historical:-0}" = 1 ]; then
        syswarden_deb_historical_opt
    else
        syswarden_remove_dedicated_root /opt/syswarden
    fi
}
