#!/bin/sh

# Dispatch only native upgrade phases to the retained authenticated coordinator.
# Environment flags grant no authority. The internal handler additionally binds
# the live package-manager ancestry, exact archives, phase and execution review.
# Fresh installs and ordinary removal retain their separate bounded lifecycle.
syswarden_dispatch_native_payload_upgrade() {
    [ "$#" -ge 1 ] || return 1
    syswarden_update_phase="$1"
    shift
    # A candidate failed-upgrade success would override a refused source prerm.
    # Abort callbacks require independent compensation custody, never forward
    # update authority. Keep unknown error unwinds away from ordinary effects.
    case "${1:-}" in
        abort-*|failed-*)
            printf '%s\n' 'Native error unwinding requires separately authenticated recovery; the forward lifecycle is refused.' >&2
            return 1
            ;;
    esac
    case "${syswarden_update_phase}" in
        pre-install|post-install)
            [ "${SYSWARDEN_NATIVE_INSTALL_PHASE:-unknown}" = upgrade ] || return 0
            ;;
        pre-remove|post-remove)
            case "${1:-}" in
                upgrade)
                    [ "$#" -eq 2 ] || return 1
                    case "$2" in *[!0-9A-Za-z.+:~-]*|'') return 1;; [0-9]*) ;; *) return 1;; esac
                    ;;
                ''|0*|*[!0-9]*) return 0 ;;
                *) [ "$#" -eq 1 ] || return 1 ;;
            esac
            ;;
        *) return 1 ;;
    esac
    # APK uses its own separately generated pre/post-upgrade scripts.
    [ ! -f /etc/alpine-release ] || return 1
    exec /var/backups/syswarden-native-updates-v1/active-hook "${syswarden_update_phase}"
}
