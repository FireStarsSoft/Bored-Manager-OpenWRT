# luci-app-bm: one entry under Services that opens the router's own pages.
#
# Until 2.7.0 this package WAS those pages - four LuCI views. They moved to
# bm-ui, a single-page application the router serves at /bm/ (design §6b).
# This package stays, one menu entry thin, for two reasons: a person who lives
# in LuCI still finds the pages where they always were, and a router that had
# 2.6.0 upgrades a package it already has rather than having to be told to
# remove one - the app's own package map still says `luci` -> luci-app-bm, and
# luci-app-bm now brings bm-ui in as its dependency.
#
# Built through luci.mk, which is what installs htdocs/ and root/. There is no
# po/ any more: the translation archives went with the four views, and the one
# view left embeds the React pages and inherits the LuCI session.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-bm
PKG_VERSION:=3.0.0
PKG_RELEASE:=1

PKG_MAINTAINER:=FireStarsSoft
PKG_LICENSE:=Apache-2.0

LUCI_TITLE:=Bored Manager
# bm-ui, not bm-agent: the entry opens bm-ui's pages, and bm-ui depends on the
# agent itself.
LUCI_DEPENDS:=+luci-base +bm-ui
LUCI_PKGARCH:=all

# Defined here rather than through LUCI_DESCRIPTION because luci.mk runs that
# through $(strip), which collapses a paragraph into one line. Defining it
# before the include also means luci.mk leaves it alone.
define Package/luci-app-bm/description
  One entry under Services that opens the Bored Manager pages.

  The pages are bm-ui, embedded from /bm/ in a same-origin frame. LuCI owns
  their login, navigation and Services URL.
endef

# Nothing to do here that default_prerm has not done - there is no service and
# no rule to take off. What is left is a cache: LuCI keeps its menu index under
# /tmp and would go on offering an entry whose view is about to disappear,
# which is a click that ends in a blank error rather than a menu that lost an
# entry. postrm repeats it, because a request served between here and the
# files actually going would rebuild the cache with the entry still in it.
define Package/luci-app-bm/prerm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
rm -f /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
exit 0
endef

define Package/luci-app-bm/postrm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
rm -f /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
exit 0
endef

# Preserve luci.mk's cache/reload actions while repairing the package-owned
# view directory: APK upgrades do not replace modes of existing directories.
define Package/luci-app-bm/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
find /www/luci-static/resources/view/bm -type d -exec chmod 0755 {} +
rm -f /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
/etc/init.d/rpcd reload 2>/dev/null || true
exit 0
endef

# luci.mk preserves source modes. Normalize its prepared copy because DrvFS
# permissions do not describe installed files. This package contains only
# the view and JSON data; no executable root files.
define Build/Prepare/luci-app-bm
	find $(PKG_BUILD_DIR)/htdocs $(PKG_BUILD_DIR)/root -type d -exec chmod 0755 {} +
	find $(PKG_BUILD_DIR)/htdocs $(PKG_BUILD_DIR)/root -type f -exec chmod 0644 {} +
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
