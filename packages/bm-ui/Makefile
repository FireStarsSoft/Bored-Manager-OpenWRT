# bm-ui: the router's own Bored Manager pages, at http://<router>/bm/.
#
# A single-page application uhttpd serves out of /www/bm/, talking to rpcd
# through uhttpd's own /ubus JSON-RPC door (uhttpd-mod-ubus) with the same
# typed contract the app uses - so what these pages show is what the router
# thinks, read through the very methods the app calls. It replaced the four
# LuCI views at 2.7.0 (design §6b); luci-app-bm keeps one menu entry that
# opens this page and depends on this package.
#
# Nothing here is compiled on the router or by the SDK. files/www/bm/ is the
# committed output of the Vite build (`npm run ui:build`), content-hashed, and
# `npm run ui:check` rebuilds it into a temporary directory and refuses a
# single differing byte - so the SDK build needs no Node, and the bundle a
# release ships is the one the repository shows. PKGARCH:=all.
#
# The companion luci-app-bm embeds these assets inside Services and supplies
# the current LuCI session through a same-origin window bridge. The session
# stays in memory. Production pages have no separate sign-in form.

include $(TOPDIR)/rules.mk

PKG_NAME:=bm-ui
PKG_VERSION:=3.0.0
PKG_RELEASE:=1

PKG_MAINTAINER:=FireStarsSoft
PKG_LICENSE:=Apache-2.0

include $(INCLUDE_DIR)/package.mk

define Package/bm-ui
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=Bored Manager router pages
  URL:=https://github.com/FireStarsSoft/Bored-Manager-OpenWRT
  # bm-agent: `bm_status.uc` imports `bm.agent.ctl.status` from that package's
  # ucode tree, and every page asks the agent first. rpcd and rpcd-mod-ucode:
  # `bm.status` is published by rpcd itself from that script. uhttpd and
  # uhttpd-mod-ubus: the files and the /ubus door. Each is on a stock
  # OpenWrt image that has LuCI. luci-app-bm supplies the host view and login;
  # this package supplies its assets and RPC ACL.
  DEPENDS:=+bm-agent +rpcd +rpcd-mod-ucode +uhttpd +uhttpd-mod-ubus
  # `bm.agent.ctl.status` is bm-agent's file, so a page newer than the agent
  # beside it is a script whose import does not resolve. The same constraint
  # the two feature packages carry, and for the same reason.
  EXTRA_DEPENDS:=bm-agent (>=$(PKG_VERSION))
  PKGARCH:=all
endef

define Package/bm-ui/description
  The Bored Manager pages, served by the router itself at /bm/.

  An overview of the three daemons, the PPPoE Dialer, the one-to-one WAN
  bindings and Maintenance (snapshots, updates, scaling), drawn from the same
  ubus methods the app drives. Embedded in LuCI with its current login; the
  commit-confirm countdown sits at the top of every page, because a change
  that cuts the connection is exactly when a person needs to see it.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/bm-ui/install
	# The built pages: index.html and content-hashed assets. A directory copy
	# rather than one line per file, because every release renames the assets
	# (a new hash is a new URL - uhttpd sends no Cache-Control, so that is what
	# keeps a browser from mixing two releases). `scripts/check-packages.mjs`
	# reads this operand as covering every file under it.
	$(INSTALL_DIR) $(1)/www/bm
	$(CP) ./files/www/bm/. $(1)/www/bm/
	# DrvFS sources may report 0777. These are static data, never executables.
	find $(1)/www/bm -type d -exec chmod 0755 {} +
	find $(1)/www/bm -type f -exec chmod 0644 {} +
	# The rpcd-hosted `bm.status` object, loaded once when rpcd starts.
	$(INSTALL_DIR) $(1)/usr/share/rpcd/ucode
	$(INSTALL_DATA) ./files/usr/share/rpcd/ucode/bm_status.uc $(1)/usr/share/rpcd/ucode/bm_status.uc
	# The one ACL group these pages need, generated from the contract's ui:true
	# methods (`scripts/gen-contract.mjs`).
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./files/usr/share/rpcd/acl.d/bm-ui.json $(1)/usr/share/rpcd/acl.d/bm-ui.json
	$(INSTALL_DIR) $(1)/usr/share/bm/features
	$(INSTALL_DATA) ./files/usr/share/bm/features/bm-ui.json $(1)/usr/share/bm/features/bm-ui.json
endef

# rpcd reads its ACL files and its ucode scripts once, at start; a reload
# (SIGHUP) re-executes it, which is what makes the new group and `bm.status`
# exist without a reboot. luci.mk used to do this for the LuCI package.
define Package/bm-ui/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
# APK preserves existing directory modes during upgrade. Repair directories
# created by older packages built from DrvFS, as well as setting fresh modes.
find /www/bm -type d -exec chmod 0755 {} +
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
exit 0
endef

define Package/bm-ui/prerm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
exit 0
endef

# After the files are gone: without the reload rpcd keeps granting the group
# and publishing `bm.status` from files that no longer exist on disk.
define Package/bm-ui/postrm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
exit 0
endef

$(eval $(call BuildPackage,bm-ui))
