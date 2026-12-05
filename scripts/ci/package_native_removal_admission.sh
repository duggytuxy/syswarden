#!/bin/sh

# This dedicated package payload prevents a known read-only refusal from first
# entering dpkg's half-configured state. It cannot approve removal or recovery.
syswarden_preflight_native_removal_admission() {
    [ "$#" -eq 1 ] || return 1
    case "$1" in before|remove) ;; *) return 1 ;; esac
    syswarden_dpkg_admission=/etc/dpkg/dpkg.cfg.d/70-syswarden-removal-admission
    for syswarden_dpkg_parent in /etc /etc/dpkg /etc/dpkg/dpkg.cfg.d; do
        [ ! -L "${syswarden_dpkg_parent}" ] && [ -d "${syswarden_dpkg_parent}" ] || return 1
        [ "$(stat -c '%u:%g' "${syswarden_dpkg_parent}")" = 0:0 ] || return 1
        syswarden_dpkg_mode="$(stat -c '%a' "${syswarden_dpkg_parent}")" || return 1
        [ "$((0${syswarden_dpkg_mode} & 0022))" -eq 0 ] || return 1
    done
    if [ ! -e "${syswarden_dpkg_admission}" ] && [ ! -L "${syswarden_dpkg_admission}" ]; then
        [ "$1" = before ] && return 0
        printf '%s\n' 'Native removal admission is missing; preserve package state for bounded recovery.' >&2
        return 1
    fi
    [ ! -L "${syswarden_dpkg_admission}" ] && [ -f "${syswarden_dpkg_admission}" ] || return 1
    [ "$(stat -c '%u:%g:%a:%h' "${syswarden_dpkg_admission}")" = 0:0:644:1 ] || return 1
    printf '%s\n' 'pre-invoke=if test ! -e /opt/syswarden/bin/syswarden-cli && test ! -L /opt/syswarden/bin/syswarden-cli; then :; else /opt/syswarden/bin/syswarden-cli internal-native-removal-admission; fi' | cmp -s - "${syswarden_dpkg_admission}" || {
        printf '%s\n' 'Native removal admission was modified; preserve administrator dpkg policy for bounded recovery.' >&2
        return 1
    }
}
