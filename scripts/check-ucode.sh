#!/bin/sh
# Build every .uc file in packages/ with the exact ucode OpenWrt 25.12 ships -
# the modules are loaded, the entry points compiled - and then run the probes in
# packages/ci/probes, which drive the daemon code for real and read the answers
# back.
#
# This is the only check in the repository that is a real compiler. `npm run
# packages:check` is a word search - it catches digit separators, `.length` and
# an import that names nothing - and it is useful precisely because it runs on
# the machine the code was typed on. It is not a parser, and it never will be.
#
# The commit is pinned to PKG_SOURCE_VERSION in openwrt/package/utils/ucode/
# Makefile on the openwrt-25.12 branch. Tracking master would answer a different
# question every week; the question worth answering is "does this parse on the
# router".
#
# `.github/workflows/packages.yml` runs this file rather than repeating it, so
# what CI checks and what a developer can check are the same thing.
#
# TWO ENGINES, ONE AT A TIME. The images of 25.12 ship that commit; the package
# feed of the same release has since moved to a newer one, and a router that
# upgrades its packages runs it. The two read a pattern differently on a text
# with a line break in it (`bm/lib/pattern.uc`), so the same files have to pass
# on both. UCODE_ENGINE says which one this run is about, and the default is the
# image's. Both are built from upstream's commit without the patches OpenWrt
# puts on top.
#
# Usage:
#   sh scripts/check-ucode.sh            build ucode if needed, then check
#   UCODE_ENGINE=feed sh ...             the same, on the ucode the feed serves
#   UCODE_WORK=/somewhere sh ...         build somewhere other than /tmp
#
# On Debian or Ubuntu the prerequisites are:
#   sudo apt-get install -y git cmake build-essential pkg-config libjson-c-dev
#
# pkg-config is named separately because it is not part of build-essential and
# ucode's CMakeLists finds json-c through it: without it the build stops with
# "pkg-config tool not found" and says nothing about json-c at all.

set -eu

UCODE_ENGINE=${UCODE_ENGINE:-image}
UCODE_URL=https://github.com/jow-/ucode.git
case "$UCODE_ENGINE" in
	image) UCODE_COMMIT=85922056ef7abeace3cca3ab28bc1ac2d88e31b1; WORK=/tmp/bm-ucode ;;
	feed) UCODE_COMMIT=b885dd0fe1e974551fb1233ca5f3aa74d80b74d9; WORK=/tmp/bm-ucode-feed ;;
	*)
		echo "FAIL  UCODE_ENGINE is \"$UCODE_ENGINE\"; it is image (what OpenWrt 25.12 ships, the default) or feed (what its package feed serves)" >&2
		exit 2
		;;
esac
WORK=${UCODE_WORK:-$WORK}

# A WINDOWS-SHAPED UCODE_WORK IS REFUSED, BECAUSE IT DOES NOT FAIL - IT LANDS.
#
# This runs under WSL, where "C:/path/to/bm-ucode" is not a drive letter but a
# relative path whose first segment happens to contain a colon. mkdir -p makes
# it, the build succeeds, and 6.1 MB of upstream ucode clone appears INSIDE the
# repository as a directory literally named "C:" - which Windows then shows
# through the U+F03A private-use character, and which `git add -A` will happily
# commit, nested .git and all. It has happened twice: once in wave 4 (deleted,
# written up as O38 with "always pass a POSIX path" as the remedy) and again in
# wave 6, by an agent that had not read O38. A convention that has to be
# remembered is not a fix; this is.
case "$WORK" in
  *:*|*'\'*)
    echo "FAIL  UCODE_WORK is \"$WORK\", which is a Windows path" >&2
    echo "      This script runs under WSL, where that is not a drive letter - it is a" >&2
    echo "      relative directory whose name contains a colon, and it would be created" >&2
    echo "      inside the repository. Pass a POSIX path: UCODE_WORK=\$HOME/bm-ucode" >&2
    exit 2
    ;;
esac

UCODE="$WORK/build/ucode"

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

# Is this a fixture name a probe is allowed to print? Exactly two shapes: a
# flat name (which lands in packages/ci/fixtures/), or "ci/fixtures/<name>"
# spelled out. Nothing else - and in particular nothing that reaches another
# directory under packages/.
#
# The name arrives on a probe's own stdout, so it is checked rather than
# trusted. It used to be enough for the name to avoid "..", a leading "/" and
# odd characters, and a name with a "/" in it was then taken as a path under
# packages/ - which is how the 2.5.0 reply anchor came to be machine-written
# on every run, and how "bm-fixture bm-agent/files/usr/share/ucode/bm/x" would
# have created a file inside a shipping package.
#
# Two cases rather than one glob, because a shell "*" matches "/" as happily
# as anything else: "[A-Za-z0-9._-]*" alone accepts "bm-agent/files/...", and
# did.
fixture_name_ok() {
	case "$1" in
		'') return 1 ;;
		ci/fixtures/*)
			case "${1#ci/fixtures/}" in
				''|*[!A-Za-z0-9._-]*) return 1 ;;
			esac
			return 0
			;;
		*[!A-Za-z0-9._-]*) return 1 ;;
		*) return 0 ;;
	esac
}

# --probe <file>: T08's teeth.mjs runs one probe alone, in seconds, to prove an
# assertion red then green a handful of times without paying for every entry
# point compile and every module load first. Captured off the real $1/$2
# before anything below reassigns "$@" to the -L list, which is the one thing
# every other branch of this script uses "$@" for from here on.
#
# --probe <file> --show-assertions also prints the probe's own `ok    <what>`
# lines on success. teeth.mjs (T08) needs them: it runs a probe once BEFORE
# planting anything and requires the case's `expect` to name an assertion that
# PASSED, which is what makes a forged expect - a string the planted change
# printed itself - impossible to certify. A passing probe otherwise says only
# `ok    <file>`, so there was nothing for that check to read.
probe_only=
probe_file=
probe_show=
if [ "${1:-}" = "--probe" ]; then
	probe_only=1
	probe_file=${2:-}
	if [ -z "$probe_file" ]; then
		echo "check-ucode: --probe needs a file" >&2
		exit 2
	fi
	if [ "${3:-}" = "--show-assertions" ]; then
		probe_show=1
		shift
	fi
fi

missing=
for tool in git cmake cc pkg-config; do
	command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done

# Checked separately because pkg-config finds it and reports its absence as its
# own, which sends people looking for the wrong package.
if command -v pkg-config >/dev/null 2>&1 && ! pkg-config --exists json-c; then
	missing="$missing libjson-c-dev"
fi

if [ -n "$missing" ]; then
	echo "check-ucode: missing:$missing" >&2
	echo "  On Debian or Ubuntu:" >&2
	echo "    sudo apt-get install -y git cmake build-essential pkg-config libjson-c-dev" >&2
	exit 2
fi

# A WORK FOLDER BELONGS TO THE ENGINE IT WAS BUILT FOR. The build is kept and
# reused, so without this a UCODE_WORK left over from the other engine would
# answer for the wrong one, and the run would end by naming a commit it never
# ran. The folder is refused rather than rebuilt: somebody named it, and it may
# be the one another run is using.
#
# Three places say what a folder holds. The stamp is written after a build that
# finished. A folder older than the stamp has the commit in .git/HEAD, read as a
# file because `git` declines a folder another user owns. A folder with nothing
# but the binary in it - mutation runs are given those - is asked the question
# the two engines answer differently.
STAMP="$WORK/build/.bm-ucode-commit"
if [ -x "$UCODE" ]; then
	built=$(cat "$STAMP" 2>/dev/null || cat "$WORK/.git/HEAD" 2>/dev/null || true)
	if [ -z "$built" ]; then
		built="the other engine's commit"
		reads=$("$UCODE" -e 'print(match("a\nb", /^a$/) ? "feed" : "image")' 2>/dev/null || true)
		[ "$reads" != "$UCODE_ENGINE" ] || built=$UCODE_COMMIT
	fi
	if [ "$built" != "$UCODE_COMMIT" ]; then
		echo "FAIL  $WORK holds a ucode built from $built" >&2
		echo "      and this run is for UCODE_ENGINE=$UCODE_ENGINE, $UCODE_COMMIT. Name the engine the" >&2
		echo "      folder was built for (image or feed), or give this one a UCODE_WORK of its own." >&2
		exit 2
	fi
fi

# Built once and kept. The second run of this script is the compile alone.
if [ ! -x "$UCODE" ]; then
	echo "==> building ucode $UCODE_COMMIT ($UCODE_ENGINE)"

	if [ ! -d "$WORK/.git" ]; then
		rm -rf "$WORK"
		git clone --filter=blob:none "$UCODE_URL" "$WORK"
	fi

	git -C "$WORK" fetch --quiet origin "$UCODE_COMMIT" 2>/dev/null || true
	git -C "$WORK" checkout --quiet "$UCODE_COMMIT"

	# From scratch. A configure that stopped part way - a missing pkg-config is
	# the usual one - leaves a cache that the next configure reuses and that no
	# amount of installing the missing package corrects: the symbol probes it
	# never reached stay unset, and the build fails much later with json-c
	# redefinition errors that say nothing about the real cause.
	rm -rf "$WORK/build"

	# Every extension off. The point is the language, and the modules this
	# package tree imports are stubbed below rather than linked - which is also
	# what lets this build on a machine with no libubus, libuci or libnl.
	#
	# The pinned ucode builds with -Werror. The glibc of ubuntu-26.04 runners
	# declares strchr/strrchr qualifier-preserving (C23), which turns four lines
	# of that upstream C into discarded-qualifiers errors. They are upstream
	# warnings in the interpreter, not in anything this check compiles, so that
	# one warning stays a warning; every other -Werror still applies.
	cmake -S "$WORK" -B "$WORK/build" \
		-DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_C_FLAGS=-Wno-error=discarded-qualifiers \
		-DFS_SUPPORT=OFF -DMATH_SUPPORT=OFF -DUBUS_SUPPORT=OFF \
		-DUCI_SUPPORT=OFF -DRTNL_SUPPORT=OFF -DNL80211_SUPPORT=OFF \
		-DRESOLV_SUPPORT=OFF -DSTRUCT_SUPPORT=OFF -DSOCKET_SUPPORT=OFF \
		-DZLIB_SUPPORT=OFF -DDIGEST_SUPPORT=OFF -DLOG_SUPPORT=OFF \
		-DDEBUG_SUPPORT=OFF >/dev/null
	cmake --build "$WORK/build" --parallel >/dev/null
	echo "$UCODE_COMMIT" > "$STAMP"
fi

"$UCODE" -e 'print("==> ucode ready\n")'

# The stubs first, so `fs` resolves to the empty one rather than to nothing;
# then every package's own module directory, which is what makes `bm.snapshot`
# resolve to bm-agent's snapshot.uc and `bm.wanbind.engine` to bm-wanbind's.
#
# Quoted, so the shell does not expand the `*` before ucode sees it: the `*` is
# where ucode substitutes the module name with its dots turned into slashes.
set -- -L "$root/packages/ci/stubs/*.uc"
for dir in "$root"/packages/*/files/usr/share/ucode; do
	[ -d "$dir" ] || continue
	set -- "$@" -L "$dir/*.uc"
done

# --probe stops here: the same -L list a real probe run below builds (stubs and
# every package's own modules, with fakes/ - the stateful uci/fs/rtnl/... a
# probe actually needs - put first so it wins the search), but none of the
# entry-point compiles, module loads or shell-script checks that make the full
# run slow. One probe, checked the same way the loop at the bottom of this file
# checks it: the sentinel, not the exit status, because ucode exits 0 on an
# uncaught exception.
#
# A green sentinel here is checked against the one guard the full run also
# applies - a `bm-fixture` line naming a path this cannot write - so this flag
# cannot answer `ok` on a probe the full run refuses; nothing is written to
# disk either way, which is the one difference left from a real probe run
# below. Through a file rather than a pipe into `while`, for the reason given
# at the full run's own copy of this guard: the right side of a pipe is a
# subshell, and an `exit` inside one only ends the subshell.
# WHY THE TWO STREAMS ARE NOT MERGED HERE, AND WHY THAT USED TO COST A TEETH
# CASE ITS VERDICT. ucode flushes stdout in 4 KB blocks and writes stderr
# unbuffered, so `2>&1` on a probe run does not interleave by LINE - it
# interleaves by flush. Measured on the pinned build: fill stdout to just under
# 4096 bytes, print one long assertion line that crosses the boundary, then
# `warn()` once, and the merged text reads
#
#     ok    segment-0-...-segment-bm-agent: notice this-is-the-splice
#
# with the rest of the assertion arriving later. `scripts/teeth.mjs` looks a
# case's `expect` up among the assertion names a probe printed, so a case whose
# label happened to straddle a boundary was REFUSED on a tree where nothing was
# wrong (O57, D85). Shortening two labels was the workaround; this is the
# cause. Nothing here needs the two streams interleaved - the sentinel, the
# fixture lines and the `ok` lines are all stdout, and stderr is diagnostics -
# so stdout is captured alone, and stderr is kept beside it and printed after
# it when a run fails. `bm/lib/log.uc` is deliberately NOT the place to fix
# this: `packages/ci/probes/lib-log.uc:117-131` requires a captured line to
# still reach stderr, so that a probe which fails mid-capture still shows what
# the daemon said.
if [ -n "$probe_only" ]; then
	set -- -L "$root/packages/ci/fakes/*.uc" "$@"

	probe_err="$WORK/probe-stderr.txt"
	out=$("$UCODE" -R -S "$@" "$probe_file" 2>"$probe_err" || true)

	if printf '%s' "$out" | grep -q '^bm-probe-ok$'; then
		printf '%s\n' "$out" | grep '^bm-fixture ' > "$WORK/probe-fixture.txt" || true

		# The same positive list the full run applies below: a flat name, or
		# ci/fixtures/<name>. --probe writes no fixture itself, but it must
		# refuse the names the full run refuses - a name that is only caught
		# on the slow path is a name a developer meets for the first time in
		# CI.
		while read -r _tag _name _json; do
			if ! fixture_name_ok "$_name"; then
				printf 'FAIL  %s named a fixture this cannot write: %s (a fixture is a flat name, or ci/fixtures/<name>; nothing a probe prints may reach any other directory)\n' "$probe_file" "$_name" >&2
				exit 1
			fi
		done < "$WORK/probe-fixture.txt"

		if [ -n "$probe_show" ]; then
			printf '%s\n' "$out" | grep '^  ok    ' || true
		fi

		printf 'ok    %s\n' "$probe_file"
		exit 0
	fi

	printf 'FAIL  %s\n' "$probe_file" >&2
	printf '%s\n' "$out" | sed 's/^/      /' >&2
	if [ -s "$probe_err" ]; then
		sed 's/^/      /' "$probe_err" >&2
	fi
	exit 1
fi

failed=0
checked=0

# Entry points, compiled and not run: running one connects to ubus, publishes an
# object and enters uloop, which is not a thing a check may do. They are the one
# place where "it compiles" is all this script can say.
for file in $(find "$root/packages" -path '*/usr/share/bm/*.uc' | sort); do
	checked=$((checked + 1))
	if "$UCODE" -R -S "$@" -c -o /dev/null "$file"; then
		printf 'ok    %s\n' "${file#"$root/"}"
	else
		printf 'FAIL  %s\n' "${file#"$root/"}" >&2
		failed=$((failed + 1))
	fi
done

# Modules, loaded through a generated one-line importer.
#
# Loaded, not compiled. A module that compiles is not a module that runs: a
# regex literal becomes a regcomp call only when the constant is built, which is
# at load, so `/[\x00-\x1f\x7f]/` - POSIX has no \x escape - is a clean
# compile and a package that dies on the router with "Invalid regular
# expression" before one line of it has run. Importing each module for real is
# what catches that, and everything else that only fails at module scope.
#
# They cannot be handed to ucode directly either way: `export` is only legal in
# a file ucode is loading *as a module*, so treating one as a program reports
# "Exports may only appear at top level of a module" for every export in it -
# which is a confusing way to be told the check itself was wrong. The importer
# is also the only way to reach a module nothing else imports yet.
#
# The sentinel is checked rather than the exit status, because ucode exits 0 on
# an uncaught exception: a crashed run and a clean one are indistinguishable by
# `$?` alone, and a check that trusted it would pass on every one of these.
probe="$WORK/probe.uc"
SENTINEL=bm-module-loaded

for file in $(find "$root/packages" -path '*/usr/share/ucode/*.uc' | sort); do
	# .../usr/share/ucode/bm/wanbind/engine.uc -> bm.wanbind.engine
	name=$(printf '%s' "${file##*/usr/share/ucode/}" | sed -e 's/\.uc$//' -e 's,/,.,g')
	checked=$((checked + 1))
	printf 'import * as probe from "%s";\nif (type(probe) == "object") print("%s\\n");\n' \
		"$name" "$SENTINEL" > "$probe"

	out=$("$UCODE" -R -S "$@" "$probe" 2>"$WORK/module-stderr.txt" || true)

	if printf '%s' "$out" | grep -q "^$SENTINEL$"; then
		printf 'ok    %s\n' "${file#"$root/"}"
	else
		printf 'FAIL  %s (as module %s)\n' "${file#"$root/"}" "$name" >&2
		printf '%s\n' "$out" | sed 's/^/      /' >&2
		if [ -s "$WORK/module-stderr.txt" ]; then
			sed 's/^/      /' "$WORK/module-stderr.txt" >&2
		fi
		failed=$((failed + 1))
	fi
done

rm -f "$probe"

# rpcd-hosted views: `packages/*/root/usr/share/rpcd/ucode/*.uc`. This find's
# own path, `*/usr/share/rpcd/ucode/*.uc`, never matches the module loop's
# `*/usr/share/ucode/*.uc` above - `rpcd` sits between `usr/share` and `ucode`
# on this road and nowhere on that one - so nothing here is checked twice.
#
# THE GENERATED IMPORTER ABOVE CANNOT BE REUSED, BECAUSE A RETURN-STYLE
# SCRIPT IS NOT A MODULE. Measured on the pinned build: `import * as x from
# "bm_status"` over a file whose whole body is a top-level `return {...}`
# fails to compile - "Syntax error: return must be inside function body" -
# because a module compile forbids exactly the statement this file's only job
# is to BE. So this loop's own generated program does what rpcd itself does
# instead: `loadfile()`, with rpcd's own parse flags
# (`rpcd-src/ucode.c:83-87`) except for one. STRICT, even though rpcd compiles
# every one of these non-strict (`strict_declarations:false` at that same
# citation): this tree's dialect rule is strict everywhere, the same rule the
# entry points and modules above are held to, and a strict compile is the
# STRICTER of the two - a file this loop passes strict also passes rpcd's own
# looser one, and the reverse is not promised, which is the direction this
# check exists to catch.
#
# NO `-L` ENTRY NAMES THIS DIRECTORY, AND NONE SHOULD BE ADDED. Nothing in
# this tree may import an rpcd script by its bare name - there is no daemon or
# CLI use for one, and a script that decides it is a module by being on the
# search path would let a probe pretend it could be reached from outside
# `loadfile()`, which is exactly the second reader `packages/docs/layers.md
# #table:paths`'s row for this path refuses.
#
# The sentinel again, checked the same way as every loop above, for the same
# reason: ucode exits 0 on an uncaught exception.
SENTINEL=bm-rpcd-loaded

for file in $(find "$root/packages" -path '*/usr/share/rpcd/ucode/*.uc' | sort); do
	checked=$((checked + 1))
	printf 'const sig = loadfile("%s", { raw_mode: true, strict_declarations: true })();\nif (type(sig) == "object") print("%s\\n");\n' \
		"$file" "$SENTINEL" > "$probe"

	out=$("$UCODE" -R -S "$@" "$probe" 2>"$WORK/module-stderr.txt" || true)
	base=$(basename "$file" .uc)

	if printf '%s' "$out" | grep -q "^$SENTINEL$"; then
		printf 'ok    %s (as rpcd script %s)\n' "${file#"$root/"}" "$base"
	else
		printf 'FAIL  %s (as rpcd script %s)\n' "${file#"$root/"}" "$base" >&2
		printf '%s\n' "$out" | sed 's/^/      /' >&2
		if [ -s "$WORK/module-stderr.txt" ]; then
			sed 's/^/      /' "$WORK/module-stderr.txt" >&2
		fi
		failed=$((failed + 1))
	fi
done

rm -f "$probe"

# Not ucode, so not covered above - and an init script that will not parse is a
# service that never starts, with the reason only in syslog.
for file in "$root"/packages/*/files/etc/init.d/* "$root"/packages/*/files/usr/sbin/* \
            "$root"/packages/*/files/usr/share/bm/*.sh "$root"/packages/*/files/usr/libexec/bm/*.sh \
            "$root"/packages/*/files/etc/hotplug.d/*/*; do
	[ -f "$file" ] || continue
	head -n 1 "$file" | grep -q '^#!/bin/sh' || continue
	checked=$((checked + 1))
	if sh -n "$file"; then
		printf 'ok    %s\n' "${file#"$root/"}"
	else
		printf 'FAIL  %s\n' "${file#"$root/"}" >&2
		failed=$((failed + 1))
	fi
done

# Probes: the daemons run, and the answers are read back.
#
# Everything above says a file builds. These say it is right - which for this
# tree means the arithmetic, because a pool that starts one sequence number too
# low silently rewrites another pool's credentials and nothing about that is
# visible to a compiler.
#
# They run against packages/ci/fakes, which holds a uci that actually stores
# what it is given. That directory is deliberately not packages/ci/stubs: the
# stubs are on the search path for every module load above, and a module that
# started writing configuration during a syntax check would be a worse problem
# than the one the stubs solve.
#
# Every .uc file under probes/, at any depth - not a flat list, and not capped
# at one level either: packages/ci/probes/contract/*.uc runs alongside the
# top-level probes without needing its own loop, and a probe nested deeper
# still is picked up the same way rather than skipped without a word. This
# used to be `-maxdepth 2`, which happened to be exactly how deep this
# repository nests probes on the day it was written; a probe added one level
# past that would have run nothing and said nothing about it. `-type f` keeps
# a directory that happens to be named `something.uc` from being handed to
# ucode as though it were a probe.
#
# The sentinel again, for the same reason: ucode exits 0 on an uncaught
# exception, so a probe that died half way through would otherwise be green.
probes=$(find "$root/packages/ci/probes" -type f -name '*.uc' | sort)

if [ -n "$probes" ]; then
	echo
	set -- -L "$root/packages/ci/fakes/*.uc" "$@"

	for file in $probes; do
		checked=$((checked + 1))
		out=$("$UCODE" -R -S "$@" "$file" 2>"$WORK/run-stderr.txt" || true)

		if printf '%s' "$out" | grep -q '^bm-probe-ok$'; then
			# A probe may publish a table the TypeScript side has to agree with.
			#
			# The arithmetic behind `bmctl tune --recommend` is carried by the
			# module too, for the page that offers it, and two copies of one
			# formula are two answers waiting to disagree in front of somebody
			# deciding whether to raise a limit. So the ucode side writes the
			# numbers here and the module's own test reads the same file.
			# Every fixture a probe writes lands under packages/ci/fixtures/,
			# and nowhere else. A plain name goes straight there; the one
			# other accepted shape is the explicit "ci/fixtures/<name>" a
			# probe may write for clarity.
			#
			# It used to accept any slashed name as a path under packages/,
			# which is how the 2.5.0 reply ANCHOR came to be machine-written:
			# packages/ci/probes/contract/baseline_2_5_0.uc emitted
			# "contract/baseline/2.5.0-replies" and every `npm run
			# packages:ucode` rewrote packages/contract/baseline/
			# 2.5.0-replies.json - the file check-contract.mjs's own header
			# says twice "stays something only a person changes". The floor
			# and the thing measured against it moved together, which is how a
			# renamed reply key passed the entire gate. Worse, the same rule
			# permitted a write anywhere under packages/, the router tree
			# included: `bm-fixture bm-agent/files/usr/share/ucode/bm/anything`
			# would have created a file inside a shipping package.
			#
			# Through a file rather than straight down a pipe, because a `while`
			# on the right of a `|` is a subshell: a refusal below could not stop
			# this script from there, and a name that has to be refused is not
			# worth refusing quietly.
			printf '%s\n' "$out" | grep '^bm-fixture ' > "$WORK/fixtures.txt" || true

			# Checked in a pass of its own, before anything is written and before
			# this probe is allowed to print `ok`: a probe whose sentinel came
			# back clean but whose fixture name is one this cannot write is not
			# a probe this run gets to call green and then refuse underneath -
			# that used to print both lines, `ok` first, for the same file.
			bad_fixture=
			while read -r _tag _name _json; do
				# The name arrives on a probe's own stdout, so it is checked
				# rather than trusted. A `..` in it writes outside packages/
				# altogether, and a generated file that can land anywhere is a
				# worse thing than no generated file at all.
				if ! fixture_name_ok "$_name"; then
					printf 'FAIL  %s named a fixture this cannot write: %s (a fixture is a flat name, or ci/fixtures/<name>; nothing a probe prints may reach any other directory)\n' \
						"${file#"$root/"}" "$_name" >&2
					bad_fixture=1
				fi
			done < "$WORK/fixtures.txt"

			if [ -n "$bad_fixture" ]; then
				failed=$((failed + 1))
				break
			fi

			printf 'ok    %s\n' "${file#"$root/"}"

			while read -r _tag _name _json; do
				_flat=${_name#ci/fixtures/}
				mkdir -p "$root/packages/ci/fixtures"
				case "$_flat" in
					*replies*|*cli*)
						# Indented, not the single line `%J` prints. A recorded
						# reply table is read by a person exactly once - the day
						# a diff says a reply key stopped being answered - and a
						# diff of one 8 KB line names nothing at all.
						BM_FIXTURE_JSON="$_json" "$UCODE" -R \
							-e 'printf("%.J\n", json(getenv("BM_FIXTURE_JSON")));' \
							> "$root/packages/ci/fixtures/$_flat.json"
						;;
					*)
						printf '%s\n' "$_json" > "$root/packages/ci/fixtures/$_flat.json"
						;;
				esac
			done < "$WORK/fixtures.txt"
		else
			printf 'FAIL  %s\n' "${file#"$root/"}" >&2
			printf '%s\n' "$out" | sed 's/^/      /' >&2
			if [ -s "$WORK/run-stderr.txt" ]; then
				sed 's/^/      /' "$WORK/run-stderr.txt" >&2
			fi
			failed=$((failed + 1))
		fi
	done
fi

if [ "$failed" -ne 0 ]; then
	echo >&2
	echo "$failed of $checked file(s) would not build, or did not behave." >&2
	exit 1
fi

echo
echo "ok    $checked file(s) build and probe against ucode $UCODE_COMMIT ($UCODE_ENGINE)"
