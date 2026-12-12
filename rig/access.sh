# Target and mode policy shared by the shell rig entry points.
RIG_TARGET="${RIG_TARGET:-vm}"
RIG_MODE="${RIG_MODE:-observe}"
case "$RIG_TARGET" in vm|router) ;; *) die "RIG_TARGET must be vm or router" ;; esac
case "$RIG_MODE" in observe|maintenance) ;; *) die "RIG_MODE must be observe or maintenance" ;; esac

# Root WSL can run directly; non-root must have non-interactive sudo available.
as_root() {
	if [ "$(id -u)" = 0 ]; then "$@"; else command sudo -n "$@"; fi
}

require_vm() {
	[ "$RIG_TARGET" = vm ] || die "this command manages only the isolated VM; use observe.py for a real router"
}

require_maintenance() {
	[ "$RIG_MODE" = maintenance ] || die "this operation requires RIG_MODE=maintenance; observe never installs, restarts or changes load"
	# Shell setup/teardown can never target a physical router.
	require_vm
}

# A stale/reused PID must not stop an unrelated process. Match both the
# executable and a unique argument belonging to this rig's work directory.
owned_pid() {
	local file="$1" executable="$2" marker="$3" pid
	[ -s "$file" ] || return 1
	pid="$(cat "$file")"
	case "$pid" in ''|*[!0-9]*) return 1 ;; esac
	[ "$pid" -gt 1 ] || return 1
	python3 - "$pid" "$executable" "$marker" <<-'PY'
	import os, sys
	try:
	    args = open('/proc/' + sys.argv[1] + '/cmdline', 'rb').read().split(b'\0')
	    valid = os.path.basename(os.fsdecode(args[0])) == sys.argv[2] and os.fsencode(sys.argv[3]) in args
	except (OSError, IndexError):
	    valid = False
	sys.exit(0 if valid else 1)
	PY
}

stop_owned() {
	local file="$1" executable="$2" marker="$3" pid
	[ -e "$file" ] || return 0
	owned_pid "$file" "$executable" "$marker" || die "refusing stale/unowned PID in $file; inspect it before cleanup"
	pid="$(cat "$file")"
	as_root kill "$pid"
	sleep 2
	# Recheck identity before escalation in case the old process exited.
	if owned_pid "$file" "$executable" "$marker"; then as_root kill -9 "$pid"; fi
	rm -f "$file"
}
