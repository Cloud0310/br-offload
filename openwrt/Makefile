KMOD_SRC:=$(realpath $(dir $(realpath $(lastword $(MAKEFILE_LIST))))/../kmod)

include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=br-offload
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_FILE_DEPENDS:=$(KMOD_SRC)/br_offload.c $(KMOD_SRC)/Kbuild

include $(INCLUDE_DIR)/package.mk

define KernelPackage/br-offload
  SUBMENU:=Network Support
  TITLE:=Linux bridge hardware flow offload
  FILES:=$(PKG_BUILD_DIR)/br_offload.ko
  AUTOLOAD:=$(call AutoProbe,br_offload)
  KCONFIG:=
endef

define KernelPackage/br-offload/description
  Offload known unicast bridge flows to TC_SETUP_FT hardware.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) $(KMOD_SRC)/br_offload.c $(KMOD_SRC)/Kbuild $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,br-offload))
