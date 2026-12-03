# Native RPM tools can return zero after reporting a failed scriptlet.
# Preserve the original diagnostics for the lifecycle report.
run_checked_rpm_transaction() (
    umask 077
    output=$(mktemp) || exit 1
    trap 'rm -f -- "$output"' 0
    trap 'exit 1' HUP INT TERM
    status=0
    LC_ALL=C "$@" > "$output" 2>&1 || status=$?
    cat "$output" || exit 1
    diagnostic_status=0
    LC_ALL=C awk '
        /%[[:alnum:]_]+\([^)]*\)[[:space:]]+scriptlet failed([,.:[:space:]]|$)/ ||
        /Error in [[:alnum:]_]+ scriptlet in rpm package[[:space:]]/ { failed = 1 }
        END {
            if (failed) {
                print "RPM reported a failed scriptlet."
                exit 1
            }
        }
    ' "$output" || diagnostic_status=$?
    if [ "$diagnostic_status" -ne 0 ]; then
        printf 'Native package manager exit status: %s\n' "$status"
    fi
    [ "$status" -eq 0 ] || exit "$status"
    exit "$diagnostic_status"
)
