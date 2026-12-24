# bm-pppoe-pool: pools of PPPoE sessions, owned end to end on the router.
#
# 2.0.0 is the pool-of-members model. A pool is a mode (one shared account, or
# one account per VLAN), a carrier, and a list of VLANs; every interface,
# tagged device, routing table, MAC address and firewall membership is derived
# from that record by this daemon. The app and LuCI only ever call ubus - no
# other surface writes /etc/config/network or the firewall for PPPoE.
#
# Credentials never become a command line. /proc/<pid>/cmdline is world-
# readable; here a password arrives inline over the ubus socket or in a 0600
# file this daemon reads and unlinks, and is written through the uci library
# from inside the process. /etc/config/bm_pppoe itself carries the pool
# accounts, which is why it installs 0600.
#
# ucode only, so PKGARCH:=all.

include $(TOPDIR)/rules.mk

PKG_NAME:=bm-pppoe-pool
PKG_VERSION:=3.0.0
PKG_RELEASE:=1

PKG_MAINTAINER:=FireStarsSoft
PKG_LICENSE:=Apache-2.0

include $(INCLUDE_DIR)/package.mk

define Package/bm-pppoe-pool
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=Bored Manager PPPoE session pool
  URL:=https://github.com/FireStarsSoft/Bored-Manager-OpenWRT
  # rtnl ARRIVED AT T48 and this package still writes no route and no rule: it
  # LISTENS. `bm/pppoe/ctl/live.uc` joins RTNLGRP_LINK and RTNLGRP_IPV4_IFADDR
  # so a link or address change on one of its own `pppoe-*` devices moves that
  # member to the front of the audit queue instead of waiting its turn in a
  # sweep. The listener is the whole of the use; the reading is still netifd's.
  #
  # LISTED EXPLICITLY THOUGH IT IS ALREADY GUARANTEED, which is bm-wanbind's
  # spelling of the same fact (its Makefile:36): `bm.api.rtnl` imports the C
  # module at load, this package reaches it through bm-agent's shared ucode
  # tree, and bm-agent's own DEPENDS carries `+ucode-mod-rtnl` since T19 - so
  # the module is on every router that has this package. The line is here so
  # that the day bm-agent stops needing rtnl, this package's own need is not
  # discovered by a daemon that will not start.
  DEPENDS:=+bm-agent +ucode +ucode-mod-fs +ucode-mod-ubus +ucode-mod-uci +ucode-mod-uloop +ucode-mod-rtnl
  # The ucode modules this package imports from bm-agent - bm.log, bm.meta, the
  # whole bm.api.* layer, bm.ctl.guarded, the shared bm.model.* and bm.lib.* -
  # are that package's files, so a daemon newer than the agent beside it is a
  # daemon whose imports do not resolve. bm.facts left this list at T45:
  # `pppoe/config.uc` read the three table constants through it and now reads
  # them through `bm.model.tables`, which is the one statement of them both
  # packages share. bm.tune left it at T47, the same way: `flowOffload` was one
  # line over `bm.api.firewall_forwardings` and `pppoe/ctl/pools.uc` reads that
  # api itself. The constraint
  # cannot go in DEPENDS: that is a whitespace-separated list and `(>=x)`
  # becomes a phantom package. EXTRA_DEPENDS is the variable for it, and apk
  # refuses the install rather than leaving a half-updated router.
  EXTRA_DEPENDS:=bm-agent (>=$(PKG_VERSION))
  PKGARCH:=all
endef

define Package/bm-pppoe-pool/description
  Creates and watches pools of PPPoE sessions, one interface per VLAN.

  A pool is one record: a mode (one shared account or one per VLAN), a
  carrier, and a member list. The daemon derives everything else - the
  `config interface` sections, the tagged devices and their per-session MACs,
  the routing tables, the firewall zone and its memberships - writes it all
  through uci from inside the service, watches netifd for every session
  coming up and going down, and redials the ones that stay down.

  Removing the package leaves every session exactly where it is. The sections
  belong to the router's configuration, and netifd keeps dialling them
  whether or not anything is here to watch. Deleting a pool is a separate,
  explicit act, in the app, in LuCI, and in `bmpppoe delete`.
endef

define Package/bm-pppoe-pool/conffiles
/etc/config/bm_pppoe
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/bm-pppoe-pool/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/bm_pppoe $(1)/etc/config/bm_pppoe
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/bm-pppoe $(1)/etc/init.d/bm-pppoe
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/usr/sbin/bmpppoe $(1)/usr/sbin/bmpppoe
	# Entry points: read by ucode, never executed directly, so 0644 is right.
	$(INSTALL_DIR) $(1)/usr/share/bm
	$(INSTALL_DATA) ./files/usr/share/bm/*.uc $(1)/usr/share/bm/
	# This feature's own models, as `bm.pppoe.model.<name>`: the pool record, the
	# three halves of its validation gate and the /etc/config/network derivation
	# - pure data, no cursor, no clock. Its own `$(INSTALL_DIR)`/`$(INSTALL_DATA)`
	# pair because a `*.uc` glob matches exactly one directory: the line above
	# copies nothing out of `bm/pppoe/model/`, so a file added there would build,
	# package, and simply not be on the router - which is what the reverse
	# install check in `scripts/check-packages.mjs` exists to refuse, and which
	# it proves by naming the file when this pair is removed. T45.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/pppoe/model
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/pppoe/model/*.uc $(1)/usr/share/ucode/bm/pppoe/model/
	# This feature's controllers, as `bm.pppoe.ctl.<name>`: the five pool verbs
	# and the order they write in, the record store, the bm-wanbind gates and the
	# legacy delete. Its own pair for the same reason the model's has one - a
	# `*.uc` glob matches exactly one directory - and T47 adds it in the diff
	# that creates the directory [K6]. T48, T49 and T50 put more files in here
	# and add no pair: `live.uc`, the four read controllers, and T50's `router.uc`
	# and `daemon.uc`.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/pppoe/ctl
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/pppoe/ctl/*.uc $(1)/usr/share/ucode/bm/pppoe/ctl/
	# This feature's views, as `bm.pppoe.view.<name>`: the published ubus table
	# over the generated argument templates, and the command line `bmpppoe`
	# became a shim in front of. T50 creates the directory, so T50 adds the pair
	# [K6] - without it `check-packages.mjs`'s reverse gate reds, because a spec
	# only covers files in its OWN directory and the `ctl/*.uc` glob above
	# matches nothing under `view/`. `methods_gen.uc` is generated by
	# `scripts/gen-contract.mjs` and ships like any other file here.
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/pppoe/view
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/pppoe/view/*.uc $(1)/usr/share/ucode/bm/pppoe/view/
	# This feature's runtime, as `bm.pppoe.runtime.<name>`: `daemon.uc`, the
	# module `usr/share/bm/pppoed.uc`'s shim imports and the whole of what used
	# to be that file's own top-level code before T51. Its own
	# `$(INSTALL_DIR)`/`$(INSTALL_DATA)` pair for the same reason the model's
	# has one - a `*.uc` glob matches exactly one directory, so the deleted
	# flat-directory line above copies nothing out of `bm/pppoe/runtime/`, and
	# a file added there would build, package, and simply not be on the
	# router. T51 adds the pair in the same diff that empties the flat
	# directory [K6].
	$(INSTALL_DIR) $(1)/usr/share/ucode/bm/pppoe/runtime
	$(INSTALL_DATA) ./files/usr/share/ucode/bm/pppoe/runtime/*.uc $(1)/usr/share/ucode/bm/pppoe/runtime/
	# How bm-agent - and through it the module - learns this router can dial.
	$(INSTALL_DIR) $(1)/usr/share/bm/features
	$(INSTALL_DATA) ./files/usr/share/bm/features/bm-pppoe-pool.json $(1)/usr/share/bm/features/bm-pppoe-pool.json
endef

# `default_postinst` has already enabled and started the service - see
# packages/README.md - so what is left is the restart that makes an upgrade
# actually run the new code, deferred and detached for the same reason
# bm-agent's is, and one chmod: /etc/config/bm_pppoe now carries the pool
# credentials, and a file kept across the upgrade keeps its old mode too.
define Package/bm-pppoe-pool/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
chmod 600 /etc/config/bm_pppoe >/dev/null 2>&1
(sleep 3; /etc/init.d/bm-pppoe restart) >/dev/null 2>&1 &
exit 0
endef

# Deliberately nothing, and it is worth saying why rather than leaving a gap.
#
# Every other package here takes something off the router when it is removed.
# bm-wanbind's ip rules are meaningless without the daemon maintaining them, so
# leaving them behind would be worse than never having installed it. A PPPoE
# pool is not like that: the sections live in /etc/config/network, they are the
# user's own configuration, and netifd dials them whether or not anything here
# is watching. Removing this package must not take somebody's five thousand
# sessions down with it.
#
# `default_prerm` - which runs immediately above this body - stops and disables
# the service, and that is the whole of what this package installed. Deleting a
# pool is a separate, explicit act with its own confirmation, in the app and in
# `bmpppoe delete`.
define Package/bm-pppoe-pool/prerm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
exit 0
endef

$(eval $(call BuildPackage,bm-pppoe-pool))
