# Optional accelerator. No dependency selects it by default; architecture
# admission follows the native acceptance measurements, not a successful build.
include $(TOPDIR)/rules.mk

PKG_NAME:=bm-native
PKG_VERSION:=3.0.0
PKG_RELEASE:=1
PKG_MAINTAINER:=FireStarsSoft
PKG_LICENSE:=Apache-2.0
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/bm-native
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=Bored Manager optional native accelerator
  DEPENDS:=+libucode
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -D_GNU_SOURCE -std=c11 \
		-Wall -Wextra -Wno-unused-parameter -fPIC -shared \
		-o $(PKG_BUILD_DIR)/bmfast.so $(PKG_BUILD_DIR)/bmfast.c \
		$(PKG_BUILD_DIR)/netlink.c $(PKG_BUILD_DIR)/files.c \
		$(TARGET_LDFLAGS) -lucode
endef

define Package/bm-native/install
	$(INSTALL_DIR) $(1)/usr/lib/ucode
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bmfast.so $(1)/usr/lib/ucode/bmfast.so
endef

$(eval $(call BuildPackage,bm-native))
