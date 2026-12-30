# Use the same kernel identity for all architectures, including source
# archives without Git metadata. A prerelease must not report stable uname.
VERSION_INPUTS := VERSION $(wildcard PRERELEASE) tools/version.mk
AEGIS_VERSION := $(shell cat VERSION)$(if $(wildcard PRERELEASE),-$(shell cat PRERELEASE))
