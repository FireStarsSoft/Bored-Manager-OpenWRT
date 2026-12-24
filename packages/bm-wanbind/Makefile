# bm-wanbind: one DHCP client, one WAN, decided on the router.
#
# The module can already do this over SSH and will keep doing it on a router
# without this package. What it cannot do from the far end of a connection is
# react to a lease in milliseconds rather than at the next poll, or write a
# thousand ip rules without a thousand round trips - which is the whole reason
# this exists.
#
# ucode only, so PKGARCH:=all: one .apk installs on ath79, mediatek, x86_64 and
# everything else.
#
# PKG_VERSION has to match packages/version.json and the RELEASE constant in
# bm-agent's version.uc; `npm run packages:check` fails the build when they
# disagree.

include $(TOPDIR)/rules.mk

PKG_NAME:=bm-wanbind
PKG_VERSION:=3.0.0
PKG_RELEASE:=1

PKG_MAINTAINER:=FireStarsSoft
PKG_LICENSE:=Apache-2.0

include $(INCLUDE_DIR)/package.mk

define Package/bm-wanbind
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=Bored Manager one-to-one WAN binding
  URL:=https://github.com/FireStarsSoft/Bored-Manager-OpenWRT
  # bm-agent for the snapshot and guard machinery, and because this package
  # declares itself into its feature directory. rtnl because ip rules are
  # written over netlink rather than by forking `ip` a thousand times - the
  # difference at a thousand clients is a second against a minute.
  DEPENDS:=+bm-agent +ucode +ucode-mod-fs +ucode-mod-ubus +ucode-mod-uci +ucode-mod-uloop +ucode-mod-rtnl
  # This package imports bm-agent's modules by name - bm.api.*, bm.lib.*,
  # bm.model.* and bm.ctl.* - and none of the five T43 shims any more:
  # bm.log is bm.lib.log now, bm.facts is bm.model.tables (ctl/bind.uc's
  # WAN_TABLE_SPAN, ctl/pass.uc's WAN_TABLE_BASE_DEFAULT) as of T66, and
  # bm.meta is bm.ctl.meta, a shared ctl module. bm.tune was never one of
  # them. bm.state is bm.api.state as of T67 (O110), once that door's name
  # filter took the wanbind-bmi_... state files the app's instances carry.
  # Every one of them is that package's file, so a daemon newer than the
  # agent beside it is a daemon whose import does not resolve. The
  # constraint cannot go in DEPENDS: that is a whitespace-separated list
  # and `(>=x)` becomes a phantom package. EXTRA_DEPENDS is the variable for
  # it, and apk refuses the install rather than leaving a half-updated
  # router.
  EXTRA_DEPENDS:=bm-agent (>=$(PKG_VERSION))
  PKGARCH:=all
endef

define Package/bm-wanbind/description
  Gives every DHCP client on a LAN its own WAN, one to one, and keeps it there.

  It also holds the one-to-one bindings written by hand: a `config direct`
  section names one address, or one device wherever its lease puts it, and one
  WAN, and the daemon keeps an ip rule matching it. Those live in
  /etc/config/bm_wanbind rather than anywhere else, so a binding goes on working
  through a reboot, through the desktop app being uninstalled, and through
  everything that made it being switched off - which is the whole reason the
  decision was moved onto the router.

  A lease arriving is an event, not something noticed at the next poll: dnsmasq
  calls into /etc/hotplug.d/dhcp/ and the rule is written before the client has
  finished its DHCP exchange. A WAN failing or coming back is an event too: the
  daemon reads netifd's own notifications directly rather than waiting on a
  hotplug script, and a binding whose interface is named in the configuration
  is re-pointed within two seconds rather than up to thirty seconds later.
  Clients with no free WAN wait in a queue in the order they arrived; a
  WAN that fails hands its client to a free one; and a client the pool cannot
  seat is blocked by a fail-closed catch-all rather than quietly sent out of
  whichever WAN the router would have used.

  Everything it decides survives a restart and a reboot, and it reconciles
  itself against the router every thirty seconds, so a rule somebody removed by
  hand comes back rather than becoming a client with no route.
endef

define Package/bm-wanbind/conffiles
/etc/config/bm_wanbind
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/bm-wanbind/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/bm_wanbind $(1)/etc/config/bm_wanbind
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/bm-wanbind $(1)/etc/init.d/bm-wanbind
	# The lease hook. Its presence is also the switch: dnsmasq's init script
	# turns --dhcp-script on when any file exists in this directory, so shipping
	# it is all that is needed - no `option dhcpscript`, which only one package
	# on the router can hold at a time.
	#
	# 0644, because hotplug-call sources it (`. $$script`) rather than running
	# it - the same reason the ucode entry points below are not executable.
	$(INSTALL_DIR) $(1)/etc/hotplug.d/dhcp
	$(INSTALL_DATA) ./files/etc/hotplug.d/dhcp/30-bm-wanbind $(1)/etc/hotplug.d/dhcp/30-bm-wanbind
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/usr/sbin/bmwan $(1)/usr/sbin/bmwan
	# Entry points: read by ucode, never executed directly, so 0644 is right.
	$(INSTALL_DIR) $(1)/usr/share/bm
	$(INSTALL_DATA) ./files/usr/share/bm/*.uc $(1)/usr/share/bm/
	# This feature's own models, as `bm.wanbind.model.<name>`: the three readers
	# of /etc/config/bm_wanbind - the global section, the instances, and the
	# one-to-one bindings with their two priority bands - pure data, no cursor,
	# no clock. Its own `$(INSTALL_DIR)`/`$(INSTALL_DATA)` pair because a `*.uc`
	# glob matches exactly one directory: the line above copies nothing out of
	# `bm/wanbind/model/`, so a file added there would build, package, and simply
	# not be on the router - which is what the reverse install check in
	# `scripts/check-packages.mjs` exists to refuse, and which it proves by
	# naming the file when this pair is removed. T53.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/wanbind/model
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/wanbind/model/*.uc $(1)/usr/share/ucode/bm/wanbind/model/
	# This feature's controllers, as `bm.wanbind.ctl.<name>`: the writers with a
	# read-back after each one - the rule groups, the two firewall preparers,
	# the sweep, and the single allocator every `option ip4table` write goes
	# through. Its own pair for the reason the model's line above gives, and the
	# reverse install check in `scripts/check-packages.mjs` names the first file
	# under `bm/wanbind/ctl/` when this pair is missing. T59 [K6].
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/wanbind/ctl
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/wanbind/ctl/*.uc $(1)/usr/share/ucode/bm/wanbind/ctl/
	# This feature's views, as `bm.wanbind.view.<name>`: the method table
	# `scripts/gen-contract.mjs` writes, the ubus decoders over it, and the
	# `bmwan` command line `/usr/share/bm/bmwan.uc` hands its argv to. Its own
	# pair for the reason the model's line above gives - without it the whole
	# of `bmwan` and the published table are missing from the router. T64 [K6].
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/wanbind/view
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/wanbind/view/*.uc $(1)/usr/share/ucode/bm/wanbind/view/
	# This feature's runtime, as `bm.wanbind.runtime.<name>`: `daemon.uc`'s
	# boot order and the rejoin clock that re-serves and re-subscribes after
	# ubus or netifd drops the daemon. `usr/share/bm/wanbindd.uc` is a shim
	# over this layer's `main()`, not the layer itself. Its own pair for the
	# reason the model's line above gives - without it every file under
	# `bm/wanbind/runtime/` builds, packages, and is simply not on the
	# router. T66.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/wanbind/runtime
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/wanbind/runtime/*.uc $(1)/usr/share/ucode/bm/wanbind/runtime/
	# How bm-agent - and through it the module - learns this router can bind.
	# A directory listing rather than a table the agent has to be taught.
	$(INSTALL_DIR) $(1)/usr/share/bm/features
	$(INSTALL_DATA) ./files/usr/share/bm/features/bm-wanbind.json $(1)/usr/share/bm/features/bm-wanbind.json
endef

# `default_postinst` has already enabled and started the service by the time
# this runs - see packages/README.md - so what is left is the two things it
# cannot know about.
#
# dnsmasq is reloaded because the hook file only takes effect when dnsmasq is
# next told to rebuild its command line: `has_handler` in its init script is
# read at start, so without this the first lease event would arrive whenever
# somebody else happened to reload it.
#
# The restart is deferred and detached for the same reason bm-agent's is: an
# install driven from the router runs apk from inside a service, and killing it
# before it has answered looks exactly like the install breaking the router.
define Package/bm-wanbind/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
/etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
(sleep 3; /etc/init.d/bm-wanbind restart) >/dev/null 2>&1 &
exit 0
endef

# The rules come off here, not in the module.
#
# `apk del bm-wanbind` typed at a router shell has to leave the same router
# behind as pressing Remove in the app, and the only way to promise that is for
# the removal to do nothing the shell would not. Leaving the ip rules behind
# would be worse than never having installed: every bound client keeps a rule
# pointing at a table nothing maintains, and the fail-closed catch-all keeps
# blocking everyone else, with no service left to explain either.
#
# `default_prerm` has already stopped the service, which is what this needs:
# `bmwan flush` is its own process and would otherwise race the reconcile loop
# putting the rules straight back.
#
# The PKG_UPGRADE guard is belt and braces. apk runs pre-upgrade/post-upgrade
# on an upgrade and reaches pre-deinstall only on a real removal, so it should
# never fire - but being wrong about that would take every client's route away
# for the length of an update, and being wrong the other way costs nothing.
define Package/bm-wanbind/prerm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
[ "$$PKG_UPGRADE" = "1" ] || /usr/sbin/bmwan flush >/dev/null 2>&1 || true
exit 0
endef

# After the files are gone, so dnsmasq rebuilds its command line without the
# hook this package was providing - otherwise it keeps calling a script that is
# no longer there until something else reloads it.
define Package/bm-wanbind/postrm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
[ "$$PKG_UPGRADE" = "1" ] || /etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
exit 0
endef

$(eval $(call BuildPackage,bm-wanbind))
