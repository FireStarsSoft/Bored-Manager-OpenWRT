# bm-agent: the common ground every other Bored Manager package builds on.
#
# There is nothing to compile. The whole package is ucode source and a handful
# of files copied onto the router, which is what makes PKGARCH:=all honest: one
# .apk installs on ath79, mediatek, x86_64 and everything else, so a release
# attaches one file per package rather than one per target.
#
# PKG_VERSION has to match packages/version.json and the RELEASE constant in
# files/usr/share/ucode/bm/version.uc. `npm run packages:check` fails the build
# when the three disagree - a router reporting one version while the release
# manifest claims another is the sort of thing that is only ever discovered at
# the worst possible moment.

include $(TOPDIR)/rules.mk

PKG_NAME:=bm-agent
PKG_VERSION:=3.0.0
PKG_RELEASE:=1

PKG_MAINTAINER:=FireStarsSoft
PKG_LICENSE:=Apache-2.0

include $(INCLUDE_DIR)/package.mk

define Package/bm-agent
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=Bored Manager router agent
  URL:=https://github.com/FireStarsSoft/Bored-Manager-OpenWRT
  # ucode-mod-uloop is what turns a ubus connection into a served object: the
  # publish call registers the object, and uloop is the loop that answers it.
  #
  # ucode-mod-digest is `api/fetch.sha256File` (T26), the first `digest` import
  # in this package. CI compiles against `packages/ci/stubs/digest.uc` and would
  # not notice its absence, which is exactly what
  # `scripts/check-packages.mjs:973-987` exists to say: delete the entry for it
  # from the DEPENDS line below and the gate names `bm/api/fetch.uc` and refuses
  # the build. That deletion is a case in `packages/ci/teeth/api-externals.json`,
  # so the entry stays load-bearing rather than merely present.
  #
  # AND THAT IS WHY NO COMMENT IN THIS FILE SPELLS A MODULE THE WAY DEPENDS
  # SPELLS IT. The gate builds its dependency set by matching the DEPENDS
  # spelling over the WHOLE Makefile text, comments included
  # (`check-packages.mjs:973-975`), so the first draft of this block quoted the
  # gate's own refusal sentence - and the quotation alone satisfied the gate for
  # this module: the DEPENDS entry could be deleted and `npm run packages:check`
  # still printed `ok 4 router package(s) at 2.5.0`. Measured both ways; the
  # teeth case above is what re-measures it. The trap is open for every prose
  # mention of a module in every Makefile here, and the gate reading only the
  # assignment is the real fix - reported with T26, not made here, because
  # `scripts/check-packages.mjs` is nobody's file this wave.
  #
  # It is `UcodeModule(digest, DIGEST_SUPPORT, , ...)` with no dependency of its
  # own (`openwrt-src/package/utils/ucode/Makefile:184-186`).
  #
  # THE LAST ENTRY IS THE NETLINK MODULE, added by T19 as the first `import *
  # as rtnl` inside this package (`bm/api/rtnl.uc` and its three neighbours).
  # It is last rather than in the alphabetical place it belongs, and the reason
  # is worth a line: `packages/ci/teeth/api-externals.json` and
  # `packages/ci/teeth/gate-packages.json` each pin this assignment's text as
  # the `find` string of a case that deletes the digest entry, and teeth
  # refuses a `find` it cannot locate. Appending leaves both strings intact;
  # inserting would have edited two case files this task does not own to add
  # one dependency. The order of DEPENDS carries no meaning to apk.
  DEPENDS:=+ucode +ucode-mod-digest +ucode-mod-fs +ucode-mod-ubus +ucode-mod-uci +ucode-mod-uloop +usign +ucode-mod-rtnl
  PKGARCH:=all
endef

define Package/bm-agent/description
  The service Bored Manager talks to instead of driving the router over SSH.

  On its own it answers a version handshake and reports which Bored Manager
  features this router has installed. It is also where the parts that cannot
  work from the far end of an SSH session live: configuration snapshots, the
  commit-confirm guard that puts a change back when nobody confirms it, and the
  update engine.

  It never reaches out to the internet by itself. Every check for a new release
  happens because somebody asked for one.
endef

# Kept across an update rather than overwritten. Everything a user can edit is
# in this one file for exactly that reason; state the agent writes for itself
# goes under /etc/bm/ instead, where a package update does not look.
define Package/bm-agent/conffiles
/etc/config/bm_agent
endef

# No source tree, so the three build steps are stubs. Without the Build/Prepare
# stub the SDK looks for a tarball that does not exist.
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/bm-agent/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/bm_agent $(1)/etc/config/bm_agent
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/bm-agent $(1)/etc/init.d/bm-agent
	# A service of its own, not a thread inside bm-agent. That separation is the
	# safety property: the thing that puts a change back must not be stoppable
	# by the change.
	$(INSTALL_BIN) ./files/etc/init.d/bm-guard $(1)/etc/init.d/bm-guard
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/usr/sbin/bmctl $(1)/usr/sbin/bmctl
	# Entry points: read by ucode, never executed directly, so 0644 is right.
	$(INSTALL_DIR) $(1)/usr/share/bm
	$(INSTALL_DATA) ./files/usr/share/bm/*.uc $(1)/usr/share/bm/
	$(INSTALL_DATA) ./files/usr/share/bm/native-compat.json $(1)/usr/share/bm/native-compat.json
	# The guard countdown moved to /usr/libexec/bm (T43): it is the one file in
	# this package that is a shell script rather than a ucode entry point, and
	# /usr/libexec is where OpenWrt keeps a program a service execs on its own
	# behalf, not one an operator runs directly. Still `$(INSTALL_DATA)`, not
	# `$(INSTALL_BIN)`: procd still runs it as `sh <file>`
	# (`files/etc/init.d/bm-guard`), never executes it, so 0644 is still right
	# - only the directory changed, not how the file is invoked or what it
	# contains.
	$(INSTALL_DIR) $(1)/usr/libexec/bm
	$(INSTALL_DATA) ./files/usr/libexec/bm/guard-timer.sh $(1)/usr/libexec/bm/guard-timer.sh
	# Library modules, on ucode's default search path as `bm.<name>`. Named one
	# file at a time (T43) rather than a `*.uc` glob: this directory used to
	# hold the agent's whole private tree flat, and a glob here would have kept
	# silently installing anything dropped into it - including a new flat file
	# nobody meant to leave outside a layer directory. What is actually left
	# flat at T43 is `version.uc` - lib, and read at exactly this path by
	# `scripts/check-packages.mjs`'s own version tie [P10] - and nothing else.
	# The five shims T43 kept are gone: `log.uc`, `facts.uc`, `meta.uc` and
	# `tune.uc` left at T66 with their last importers (`bm.lib.log`,
	# `bm.agent.ctl.hardware`, `bm.ctl.meta`, nothing), and `state.uc` at T67
	# (O110), once `bm.api.state`'s name filter took the `wanbind-bmi_...` names
	# its last two importers (`bm/wanbind/ctl/engine.uc`,
	# `bm/wanbind/ctl/instance_set.uc`) wrote. Its own install line went with
	# it rather than a glob taking its place, for the reason above.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/version.uc $(1)/usr/share/ucode/bm/version.uc
	# The pure helpers every layer above shares, as `bm.lib.<name>`. A pair of
	# its own because a `*.uc` glob matches one directory: the line above copies
	# nothing out of `bm/lib/`, so a file added there without this pair builds,
	# packages, and is simply not on the router - which is what the reverse
	# install check in `scripts/check-packages.mjs:260-310` exists to refuse.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/lib
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/lib/*.uc $(1)/usr/share/ucode/bm/lib/
	# The only code that touches OpenWrt, as `bm.api.<name>`. Its own pair for
	# the same reason `bm/lib/` has one: a `*.uc` glob matches one directory,
	# so without this line a file added under `bm/api/` builds, packages, and
	# is simply not on the router. Proven by removing it: `npm run
	# packages:check` names the file and says apk would never copy it.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/api
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/api/*.uc $(1)/usr/share/ucode/bm/api/
	# The shared models, as `bm.model.<name>`: pure data - shapes, the paging
	# rule, the numbering rules - with no OpenWrt contact at all. Its own pair
	# for the third time and the same reason, which is that a `*.uc` glob
	# matches exactly one directory. Installed by bm-agent although
	# bm-wanbind and bm-pppoe-pool import from it too: every package already
	# depends on bm-agent (`DEPENDS:=... +bm-agent` in both of their
	# Makefiles), the three trees merge into one `/usr/share/ucode/bm/` on the
	# router, and one owner of a path is the rule two owners of a path exist
	# to break.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/model
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/model/*.uc $(1)/usr/share/ucode/bm/model/
	# The SHARED controllers, as `bm.ctl.<name>`: the support-controller layer
	# (`packages/docs/layers.md#anchor:shared-ctl`), which today is
	# `bm/ctl/guarded.uc` and the two guard wrappers every mutating verb on
	# all three daemons runs inside. Installed by bm-agent for the same reason
	# `bm/model/` is, and the reason is load-bearing here rather than tidy:
	# bm-wanbind and bm-pppoe-pool CALL these and neither ships them, so a
	# missing pair here is a `bm.ctl.guarded` that resolves on no router at
	# all. Both already depend on bm-agent and the three trees merge into one
	# `/usr/share/ucode/bm/`.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/ctl
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/ctl/*.uc $(1)/usr/share/ucode/bm/ctl/
	# The agent's own models, as `bm.agent.model.<name>`: the pure half of this
	# daemon - the capacity arithmetic and its findings, the readiness verdict,
	# the tuning formula, the snapshot pruning rule, the manifest shape, the
	# migration chain and the dashboard fold. A fourth pair, for the fourth
	# time and the same reason: a `*.uc` glob matches exactly one directory, so
	# without this line a file added under `bm/agent/model/` builds, packages,
	# and is simply not on the router. `$(INSTALL_DIR)` makes `bm/agent/`
	# itself along the way, which is why that intermediate directory has no
	# pair of its own - nothing is installed directly into it.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/agent/model
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/agent/model/*.uc $(1)/usr/share/ucode/bm/agent/model/
	# The agent's controllers, as `bm.agent.ctl.<name>`: the half that reads
	# the router, decides with those models and writes back - `info`,
	# `features`, `meta`, the guard state machine, snapshots, restore and the
	# package stash. A fifth pair, for the fifth time and the same reason. It
	# is a SEPARATE pair from `agent/model` above rather than a wider glob:
	# `bm/agent/*/*.uc` is not a shape `$(INSTALL_DATA)` can flatten into one
	# destination, and each layer needs its own directory on the router for the
	# module name `bm.agent.ctl.guard` to resolve to a path.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/agent/ctl
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/agent/ctl/*.uc $(1)/usr/share/ucode/bm/agent/ctl/
	# The agent's VIEW, as `bm.agent.view.<name>`: the generated method table
	# (`methods_gen.uc`), the ubus decoder/formatter pair over it and the CLI
	# behind `bmctl`. A sixth pair, for the sixth time and the same reason a
	# `*.uc` glob matches exactly one directory - without this line every file
	# under `bm/agent/view/` builds, packages, and is simply not on the router.
	# It is a SEPARATE pair from `agent/ctl` above for the same reason that one
	# is separate from `agent/model`: `bm/agent/*/*.uc` is not a shape
	# `$(INSTALL_DATA)` can flatten into one destination, and `bm.agent.view.*`
	# has to resolve to its own directory on the router just as `bm.agent.ctl.*`
	# does.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/agent/view
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/agent/view/*.uc $(1)/usr/share/ucode/bm/agent/view/
	# The agent's RUNTIME, as `bm.agent.runtime.<name>`: `daemon.uc`'s bootstrap
	# order (§7 - the serve retry, subscribing before the first fill, the
	# re-fill on a lost netifd object or a lost bus) and the `jobs.uc` executor
	# every controller runs its long externals through. `usr/share/bm/agentd.uc`
	# is a shim over this layer's `main()`, not the layer itself. A seventh
	# pair, for the seventh time and the same reason every layer above has one:
	# a `*.uc` glob matches exactly one directory, so without this line a file
	# added under `bm/agent/runtime/` builds, packages, and is simply not on
	# the router. It is a SEPARATE pair from `agent/view` above for the same
	# reason that one is separate from `agent/ctl`: `bm/agent/*/*.uc` is not a
	# shape `$(INSTALL_DATA)` can flatten into one destination, and
	# `bm.agent.runtime.*` has to resolve to its own directory on the router
	# just as the three layers above it do.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/agent/runtime
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/agent/runtime/*.uc $(1)/usr/share/ucode/bm/agent/runtime/
	# The ubus contract, one JSON file per object, as `bm.api.bm_tree.contract`
	# reads it (§4.4). GENERATED INTO THE TREE rather than copied at build
	# time: `scripts/gen-contract.mjs` writes these from packages/contract/
	# with `contractCopy` on in gen.json, and they are checked in, because CI
	# symlinks only package folders that have a Makefile and this install rule
	# accepts only `./files/...` operands - a build-time copy out of
	# packages/contract/ could reach neither [K5, B7]. `npm run contract:check`
	# regenerates and diffs, so a hand edit here is a red gate.
	$(INSTALL_DIR) $(1)/usr/share/bm/contract
	$(INSTALL_DATA) ./files/usr/share/bm/contract/*.json $(1)/usr/share/bm/contract/
	# Where every other Bored Manager package declares itself. Created here so
	# that a router with only the agent still has somewhere to read, and reads
	# an empty list rather than failing to read at all.
	$(INSTALL_DIR) $(1)/usr/share/bm/features
	# The migration chain. Empty at schema 1 and read by directory listing, so a
	# later release adds a step by shipping one more file here.
	$(INSTALL_DIR) $(1)/usr/share/bm/migrations
	$(if $(wildcard ./files/usr/share/bm/migrations/*.uc),\
		$(INSTALL_DATA) ./files/usr/share/bm/migrations/*.uc $(1)/usr/share/bm/migrations/)
	# Public keys only. A checkout with none installs none, and a router with no
	# key refuses a manifest fetched over the network - which is the correct
	# answer rather than a missing feature. See the README in that folder.
	$(INSTALL_DIR) $(1)/usr/share/bm/keys
	$(if $(wildcard ./files/usr/share/bm/keys/*.pub),\
		$(INSTALL_DATA) ./files/usr/share/bm/keys/*.pub $(1)/usr/share/bm/keys/)
endef

# What OpenWrt has already done before this runs, and what is therefore left.
#
# In apk mode the build wraps this body (include/package-pack.mk) as:
#
#   add_group_and_user; default_postinst; <this file, shebang stripped>
#
# and `default_postinst` (package/base-files/.../lib/functions.sh) ends by
# running `enable` and then `start` for every /etc/init.d/ file the package
# ships. So both services are already enabled and already started by the time
# the first line below executes, and repeating either would be noise.
#
# Two things are left, and both matter:
#
# Migrate. The service refuses to run against data written at a schema it does
# not understand, so on a router that needs a migration it has just refused and
# said so in syslog. Running the migration here is what turns that into a
# working router; the restart below is what picks it up.
#
# Restart, deferred. `default_postinst` calls `start`, and procd's `start` on a
# service already running with identical parameters does nothing - which on an
# upgrade leaves the daemon executing the code apk has just replaced while
# `bmctl version` reports the new one. Only a restart loads the new files.
#
# It is deferred and detached because of who may be calling. An update taken
# from the router - `bmctl update`, or `ubus call bm.agent update_apply` - runs
# `apk add` from inside this very service, so restarting it before it has
# answered would look to the caller exactly like the update killing the router.
# Three seconds is long enough for apk to finish and the reply to go out, and
# short enough that nobody watching notices the gap.
#
# A failed migration deliberately does not fail the install: apk has already
# unpacked the files, so a non-zero exit leaves the package half recorded and
# nothing better on the router. The service refusing to start and saying why is
# a state somebody can act on, and `bmctl schema` is what reports it.
define Package/bm-agent/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
/usr/sbin/bmctl migrate || echo "bm-agent: migration did not finish - run 'bmctl schema' to see why" >&2
(sleep 3; /etc/init.d/bm-agent restart) >/dev/null 2>&1 &
exit 0
endef

# Every package here has to take back what it put on the router. The agent adds
# no rules and no hooks, so there is very little - but the rule is the
# package's, not the module's: `apk del bm-agent` at a router shell has to leave
# the same router behind as pressing Uninstall in the app.
#
# Stopping and disabling both services is not here because `default_prerm` has
# already done it, immediately above this body and for every /etc/init.d/ file
# the package ships. It also skips the `disable` when PKG_UPGRADE is set, which
# is the behaviour an upgrade needs and the reason repeating it by hand here
# would be wrong rather than merely redundant: an unconditional `disable` would
# take a router's agent off the boot sequence every time it was updated.
#
# Configuration and /etc/bm/ deliberately stay. Reinstalling then comes back to
# the same router rather than a blank one; wiping them is a separate, explicit
# choice offered by the module's uninstall dialog.
define Package/bm-agent/prerm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
# An armed guard is dropped, not fired. Uninstalling is a deliberate act, and
# reloading somebody's network in the middle of one - because a countdown they
# had forgotten about ran out - is a surprise, not a safety net. `forget` says
# that and only that; `confirm` would have the same effect today and read as a
# promise that the change was checked. The snapshot stays under /etc/bm/, so the
# way back is still there.
/usr/sbin/bmctl config forget >/dev/null 2>&1 || true
exit 0
endef

$(eval $(call BuildPackage,bm-agent))
