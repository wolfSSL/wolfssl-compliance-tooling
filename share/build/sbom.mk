# sbom.mk - shared plain-Make fragment for wolfssl-compliance-tooling SBOM generation.
#
# One driver does the work; each product describes itself with a few variables
# and includes this fragment to get an `sbom` target. It is the plain-Make
# counterpart of sbom.am (autotools) and sbom.cmake (CMake). All three call the
# same driver, so the three build systems emit byte-comparable SBOMs.
#
# The including Makefile MUST set, before `include .../build/sbom.mk`:
#   SBOM_NAME        Product name recorded in the SBOM (e.g. wolfboot).
#
# Composition - set one of SBOM_SRCS or SBOM_LIB, or SBOM_NO_ARTIFACT_HASH:
#   SBOM_SRCS        Source files compiled into the artifact (tier E), e.g.:
#                      SBOM_SRCS := $(patsubst %.o,%.c,$(OBJS))
#   SBOM_LIB         Path to the built library to hash (tier R/L/S).
#
# Config - set one:
#   SBOM_CFLAGS      Build CFLAGS whose -D tokens describe the config.
#                    The driver keeps the -D tokens and forwards -I/-isystem;
#                    all other flags are dropped. The recipe shell splits
#                    it into the tokens the compiler sees and the driver
#                    reads them from a file. An empty value still captures
#                    the config unless another config mode is set.
#                    The driver warns when it holds no -D token and
#                    SBOM_SETTINGS_H is unset.
#   SBOM_OPTIONS_H   A pre-expanded flat #define header (verbatim, scrubbed).
#   SBOM_USER_SETTINGS  Path to wolfssl/wolfcrypt/settings.h. Also set
#                       SBOM_USER_SETTINGS_INCLUDES and
#                       SBOM_USER_SETTINGS_DEFINES. A user_settings.h path
#                       alone records only the literals in that file.
#   SBOM_USER_SETTINGS_INCLUDES
#                       Directories for that preprocess, space-separated.
#                       One of them must contain user_settings.h.
#   SBOM_USER_SETTINGS_DEFINES
#                       Predefines for that preprocess, space-separated.
#                       Include WOLFSSL_USER_SETTINGS.
#   SBOM_SOURCE_ONLY = 1   Source-inventory SBOM with no build-config macros.
#   SBOM_MACRO_PREFIX   Record only the captured macros whose name starts
#                       with one of these prefixes, space-separated.
#
# Config, strongly recommended alongside SBOM_CFLAGS:
#   SBOM_SETTINGS_H     Settings header -include'd during the capture, so the
#                       macros it derives from the -D set are recorded too.
#                       Any product whose configuration lives in a
#                       user_settings.h MUST set this. Without it the capture
#                       reads an empty translation unit and records only the
#                       literal -D list, which for a gated header (wolfBoot's
#                       user_settings.h derives HAVE_ECC from
#                       WOLFBOOT_SIGN_ECC256) silently omits the entire
#                       derived configuration.
#   SBOM_INCLUDE_DIRS   Extra -I paths for the capture, space-separated, so
#                       SBOM_SETTINGS_H can resolve the headers it pulls in.
#
# Version - set one:
#   SBOM_VERSION         Literal version string, OR
#   SBOM_VERSION_FILE +  Header to read and the macro to read from it, e.g.:
#   SBOM_VERSION_MACRO     SBOM_VERSION_FILE  = include/wolfboot/version.h
#                          SBOM_VERSION_MACRO = LIBWOLFBOOT_VERSION_STRING
#
# Optional (defaults shown):
#   SBOM_PREREQS          Targets to build before the SBOM runs. Use this for
#                         generated headers the capture needs: wolfBoot's
#                         include/target.h carries the flash layout and is
#                         #include'd by its user_settings.h, so the capture
#                         cannot preprocess without it.
#   SBOM_ROOT             Product root. Default: current directory.
#   SBOM_LICENSE_FILE     License file. Default: $(SBOM_ROOT)/LICENSE.
#   SBOM_COMPONENT_TYPE   What kind of artifact this is: CycloneDX
#                         component.type, mirrored to SPDX
#                         primaryPackagePurpose. Default: library. A
#                         bootloader or a flashed image should say firmware.
#   SBOM_COPYRIGHT_START  First year of the copyright line. Default: 2006.
#   SBOM_LICENSE_OVERRIDE SPDX expression recorded instead of the one inferred
#                         from SBOM_LICENSE_FILE. Needed whenever that file is
#                         the *full* licence text rather than a licensing
#                         statement: the GPL text never states whether the
#                         project grants "or any later version", so inference
#                         cannot distinguish GPL-3.0-only from
#                         GPL-3.0-or-later and defaults to -only.
#   SBOM_LICENSE_TEXT     A plain-text licence file or a PDF agreement from
#                         wolfSSL, for a LicenseRef-* used in
#                         SBOM_LICENSE_OVERRIDE. A plain-text file is copied
#                         into the SBOM. A PDF records the SHA-256 of the
#                         file.
#                         Example: path/to/your-license-agreement.pdf
#   SBOM_GEN              Path to gen-sbom. Default: driver auto-discovery.
#   GEN_SBOM              Legacy alias for SBOM_GEN.
#   SBOM_NO_ARTIFACT_HASH = 1   As-built FIPS/kernel with no hashable
#                         artefact. Stands alone: do not set SBOM_LIB or
#                         SBOM_SRCS. The driver sends --no-artifact-hash,
#                         and gen-sbom records a placeholder checksum.
#   SBOM_DEP_WOLFSSL      yes/no - record wolfSSL as a dependency.
#   SBOM_DEP_WOLFCRYPT    yes/no - record wolfCrypt as a nested component
#                         (PURL; matching uses the wolfssl CPE).
#   SBOM_DEP_OPENSSL      yes/no - record OpenSSL as a dependency.
#   SBOM_DEP_LIBZ         yes/no - record zlib. Pass the product's real option.
#   SBOM_DEP_LIBCURL      yes/no - record libcurl as a dependency.
#   SBOM_DEP_LIBWEBSOCKETS  yes/no - record libwebsockets as a dependency.
#   SBOM_DOCUMENT_NAMESPACE  SPDX documentNamespace override.
#   SBOM_CRYPTO_ONLY      auto/yes/no - whether only the wolfCrypt subset of
#                         the wolfSSL release is compiled in. Default auto:
#                         read WOLFCRYPT_ONLY out of the captured macros,
#                         which needs SBOM_SETTINGS_H to be set.
#   SBOM_WOLFSSL_VERSION  Explicit wolfSSL version for --dep-version. When
#                         unset and SBOM_DEP_WOLFSSL=yes, read from
#                         $(WOLFSSL_DIR)/wolfssl/version.h, else its
#                         configure.ac; fails if WOLFSSL_DIR has neither,
#                         matching sbom.am.
#                         Also used as the wolfcrypt version when
#                         SBOM_DEP_WOLFCRYPT=yes and no wolfcrypt= override
#                         is in SBOM_DEP_VERSION.
#   SBOM_DEP_VERSION      Extra --dep-version KEY=VER tokens (space-separated).
#   SBOM_TRUST_PKG_CONFIG Dependency keys (space-separated, e.g. libz) whose
#                         pkg-config version is recorded. Default none: the
#                         host's copy is often not the one a cross build
#                         linked. gen-sbom runs $(PKG_CONFIG) when set.
#   HOSTCC                Host C compiler for macro capture. Default: cc.
#   CRA_PYTHON            Python interpreter. Default: python3.
#
# The driver path is derived from this fragment's own location, so a product
# that vendors share/ into tools/sbom/ needs no path configuration.
#
# Source-list staging uses $(CURDIR)/.<encoded target>-wolfssl-compliance-tooling-srcs.txt (not mktemp),
# and CFLAGS staging the matching -cflags.txt.
# GNU Make expands $${TMPDIR:-/tmp} as an empty Make variable named
# "TMPDIR:-/tmp", which produced "/wolfssl-compliance-tooling-srcs.XXXXXX" and broke every
# host. The CURDIR file is .gitignore'd; avoid parallel make -j of the *same*
# SBOM target (two recipes would share one staging file). Distinct targets
# (sbom vs sbom-hal) use distinct filenames via $(1).
#
# Shell variables inside wolfssl_compliance_tooling_sbom_rule need $$$$name (not $$name):
# $(call)/$(eval) expands the define once, then the recipe expands again.
# $$name becomes $n + ame (empty single-letter Make var) after that double
# expansion; $$$$name survives as $name for the shell.
#
# That same double expansion is why SBOM_CFLAGS is referenced as
# $$($(2)CFLAGS) rather than $($(2)CFLAGS). A single $ interpolates the CFLAGS
# *value* into the rule text at eval time, and the recipe expansion then
# re-scans it. Any `$` surviving in that value is reinterpreted as a Make
# reference: wolfBoot passes -DBOOTLOADER_PARTITION_SIZE=$$(( A - B )), whose
# `$((` was read as a variable named `( A - B )`, expanded to nothing, and
# left the SBOM recording the literal value `)`. Deferring with $$( ) hands
# the arithmetic to the shell, which is what the compile recipes already do.
#
# To instantiate a second target, set another variable prefix and call:
#   $(eval $(call wolfssl_compliance_tooling_sbom_rule,sbom-hal,SBOM_HAL_))
# using SBOM_HAL_NAME, SBOM_HAL_SRCS, SBOM_HAL_CFLAGS, and so on.

SBOM_MK_DIR   := $(dir $(lastword $(MAKEFILE_LIST)))
SBOM_DRIVER   ?= $(abspath $(SBOM_MK_DIR)/../sbom-driver)

SBOM_ROOT     ?= $(CURDIR)
SBOM_LICENSE_FILE ?= $(SBOM_ROOT)/LICENSE
HOSTCC        ?= cc

# wolfSSL's source check rejects literal tabs in .mk files. Recipe lines in
# the rule below start with $(SBOM_TAB) instead. $(call) expands it before
# $(eval) parses the rule, so make still sees a tab.
override SBOM_TAB := $(shell printf '\t')
ifeq ($(SBOM_TAB),)
$(error sbom.mk needs a POSIX shell with printf to build its recipes)
endif

# Staging file $(2) for SBOM target $(1).
# "_" becomes "__" and "/" becomes "_." so each target keeps its own file.
wolfssl_compliance_tooling_stage = $(CURDIR)/.$(subst /,_.,$(subst _,__,$(1)))-wolfssl-compliance-tooling-$(2).txt

# Non-empty when the rule with variable prefix $(1) captures CFLAGS.
wolfssl_compliance_tooling_cflags_mode = $(or $(strip $($(1)CFLAGS)),$(if $(or $($(1)OPTIONS_H),$($(1)USER_SETTINGS),$(filter 1,$($(1)SOURCE_ONLY))),,1))

# NAME='value' for a non-empty variable $(1), quoted for the shell.
wolfssl_compliance_tooling_env = $(if $($(1)),$(1)='$(subst ','\'',$($(1)))')

# A wolfssl= entry in DEP_VERSION skips the WOLFSSL_DIR lookup for wolfcrypt
# too, since gen-sbom gives wolfcrypt that wolfssl version.
define wolfssl_compliance_tooling_sbom_rule
.PHONY: $(1)
$(1): $($(2)PREREQS)
$(SBOM_TAB)@test -n "$($(2)NAME)" || { echo "ERROR: set $(2)NAME"; exit 1; }
$(SBOM_TAB)@if [ "$($(2)NO_ARTIFACT_HASH)" = "1" ]; then \
        test -z "$(strip $($(2)SRCS))$($(2)LIB)" || \
            { echo "ERROR: $(2)NO_ARTIFACT_HASH stands alone. Do not set $(2)SRCS or $(2)LIB."; exit 1; }; \
    else \
        test -n "$(strip $($(2)SRCS))$($(2)LIB)" || \
            { echo "ERROR: set $(2)SRCS or $(2)LIB"; exit 1; }; \
        $(if $(and $(strip $($(2)SRCS)),$($(2)LIB)),{ echo "ERROR: set $(2)SRCS or $(2)LIB but not both"; exit 1; };) \
    fi
$(SBOM_TAB)@set -e; \
    trap 'rm -f "$(call wolfssl_compliance_tooling_stage,$(1),srcs)" "$(call wolfssl_compliance_tooling_stage,$(1),cflags)"' EXIT INT TERM HUP; \
    if [ -n "$(strip $($(2)SRCS))" ]; then \
        printf '%s\n' $($(2)SRCS) > "$(call wolfssl_compliance_tooling_stage,$(1),srcs)"; \
    fi; \
    $(if $(call wolfssl_compliance_tooling_cflags_mode,$(2)),printf '%s\n' $$($(2)CFLAGS) > "$(call wolfssl_compliance_tooling_stage,$(1),cflags)";) \
    dep_ver=""; \
    has_wolfssl=""; \
    has_wolfcrypt=""; \
    if [ -n "$($(2)DEP_VERSION)" ]; then \
        for dv in $($(2)DEP_VERSION); do \
            dep_ver="$$$$dep_ver --dep-version $$$$dv"; \
            case "$$$$dv" in \
                wolfssl=) has_wolfssl="" ;; \
                wolfssl=?*) has_wolfssl=1 ;; \
                wolfcrypt=) has_wolfcrypt="" ;; \
                wolfcrypt=?*) has_wolfcrypt=1 ;; \
            esac; \
        done; \
    fi; \
    wv="$($(2)WOLFSSL_VERSION)"; \
    want_wolfssl=""; \
    want_wolfcrypt=""; \
    if [ "$($(2)DEP_WOLFSSL)" = "yes" ] || [ "$($(2)DEP_WOLFSSL)" = "1" ]; then \
        want_wolfssl=1; \
    fi; \
    if [ "$($(2)DEP_WOLFCRYPT)" = "yes" ] || [ "$($(2)DEP_WOLFCRYPT)" = "1" ]; then \
        want_wolfcrypt=1; \
    fi; \
    if [ -z "$$$$wv" ] && [ -n "$$$$has_wolfssl" ]; then \
        want_wolfssl=""; \
        want_wolfcrypt=""; \
    fi; \
    if [ -n "$$$$has_wolfcrypt" ]; then \
        want_wolfcrypt=""; \
    fi; \
    if [ -n "$$$$want_wolfssl$$$$want_wolfcrypt" ] && [ -z "$$$$wv" ] && \
        [ -n "$(WOLFSSL_DIR)" ]; then \
        if [ -f "$(WOLFSSL_DIR)/wolfssl/version.h" ]; then \
            wv=`sed -n 's/.*LIBWOLFSSL_VERSION_STRING[[:space:]]*"\([^"]*\)".*/\1/p' \
                "$(WOLFSSL_DIR)/wolfssl/version.h" | head -1`; \
        fi; \
        if [ -z "$$$$wv" ] && [ -f "$(WOLFSSL_DIR)/configure.ac" ]; then \
            wv=`sed -n 's/^AC_INIT(\[[^]]*\],\[\([^]]*\)\].*/\1/p' \
                "$(WOLFSSL_DIR)/configure.ac" | head -1`; \
        fi; \
        if [ -z "$$$$wv" ]; then \
            echo "ERROR: cannot read the wolfSSL version from" >&2; \
            echo "       $(WOLFSSL_DIR): no wolfssl/version.h or configure.ac." >&2; \
            echo "       Set $(2)WOLFSSL_VERSION=X.Y.Z or fix WOLFSSL_DIR." >&2; \
            exit 1; \
        fi; \
    fi; \
    if [ -n "$$$$wv" ] && [ -n "$$$$want_wolfssl" ]; then \
        dep_ver="$$$$dep_ver --dep-version wolfssl=$$$$wv"; \
    fi; \
    if [ -n "$$$$wv" ] && [ -n "$$$$want_wolfcrypt" ]; then \
        dep_ver="$$$$dep_ver --dep-version wolfcrypt=$$$$wv"; \
    fi; \
    $$(if $$(strip $$($(2)TRUST_PKG_CONFIG)),$$(foreach v,PKG_CONFIG PKG_CONFIG_PATH PKG_CONFIG_LIBDIR,$$(call wolfssl_compliance_tooling_env,$$(v)))) \
    CRA_PYTHON="$(CRA_PYTHON)" HOSTCC="$(or $($(2)HOSTCC),$(HOSTCC))" \
    "$(or $($(2)DRIVER),$(SBOM_DRIVER))" \
        --name "$($(2)NAME)" \
        --root "$(or $($(2)ROOT),$(SBOM_ROOT))" \
        --license-file "$(or $($(2)LICENSE_FILE),$(SBOM_LICENSE_FILE))" \
        --skip-missing \
        $(if $(filter 1,$($(2)NO_ARTIFACT_HASH)),--no-artifact-hash) \
        $(if $(filter 1,$($(2)NO_ARTIFACT_HASH)),, \
            $(if $(strip $($(2)SRCS)),--srcs-file "$(call wolfssl_compliance_tooling_stage,$(1),srcs)")) \
        $(if $(filter 1,$($(2)NO_ARTIFACT_HASH)),, \
            $(if $($(2)LIB),--lib "$($(2)LIB)")) \
        $(if $(filter 1,$($(2)SOURCE_ONLY)),--source-only) \
        $(if $(call wolfssl_compliance_tooling_cflags_mode,$(2)),--cflags-file "$(call wolfssl_compliance_tooling_stage,$(1),cflags)") \
        $(if $($(2)SETTINGS_H),--settings-h "$($(2)SETTINGS_H)") \
        $(foreach d,$($(2)INCLUDE_DIRS),--include-dir "$(d)") \
        $(if $($(2)OPTIONS_H),--options-h "$($(2)OPTIONS_H)") \
        $(if $($(2)USER_SETTINGS),--user-settings "$($(2)USER_SETTINGS)") \
        $(foreach d,$($(2)USER_SETTINGS_INCLUDES),--user-settings-include "$(d)") \
        $(foreach d,$($(2)USER_SETTINGS_DEFINES),--user-settings-define "$(d)") \
        $(if $($(2)COMPONENT_TYPE),--component-type "$($(2)COMPONENT_TYPE)") \
        $(if $($(2)COPYRIGHT_START),--copyright-start "$($(2)COPYRIGHT_START)") \
        $(if $($(2)LICENSE_OVERRIDE),--license-override '$($(2)LICENSE_OVERRIDE)') \
        $(if $($(2)LICENSE_TEXT),--license-text "$($(2)LICENSE_TEXT)") \
        $(if $($(2)VERSION),--version "$($(2)VERSION)") \
        $(if $($(2)VERSION_FILE),--version-file "$($(2)VERSION_FILE)") \
        $(if $($(2)VERSION_MACRO),--version-macro "$($(2)VERSION_MACRO)") \
        $(if $($(2)DEP_WOLFSSL),--dep-wolfssl "$($(2)DEP_WOLFSSL)") \
        $(if $($(2)DEP_WOLFCRYPT),--dep-wolfcrypt "$($(2)DEP_WOLFCRYPT)") \
        $(if $($(2)DEP_OPENSSL),--dep-openssl "$($(2)DEP_OPENSSL)") \
        $(if $($(2)DEP_LIBZ),--dep-libz "$($(2)DEP_LIBZ)") \
        $(if $($(2)DEP_LIBCURL),--dep-libcurl "$($(2)DEP_LIBCURL)") \
        $(if $($(2)DEP_LIBWEBSOCKETS),--dep-libwebsockets "$($(2)DEP_LIBWEBSOCKETS)") \
        $(if $($(2)DOCUMENT_NAMESPACE),--document-namespace "$($(2)DOCUMENT_NAMESPACE)") \
        $(if $($(2)CRYPTO_ONLY),--crypto-only "$($(2)CRYPTO_ONLY)") \
        $(foreach p,$($(2)MACRO_PREFIX),--macro-prefix "$(p)") \
        $(foreach k,$($(2)TRUST_PKG_CONFIG),--trust-pkg-config "$(k)") \
        $$$$dep_ver \
        $(if $(or $($(2)GEN),$(GEN_SBOM)),--gen-sbom "$(or $($(2)GEN),$(GEN_SBOM))") \
        $(if $($(2)CDX_OUT),--cdx-out "$($(2)CDX_OUT)") \
        $(if $($(2)SPDX_OUT),--spdx-out "$($(2)SPDX_OUT)")
endef

# Products vendored before the rename still call wolfglass_sbom_rule.
# Use a recursive reference, not $(value): $(call) must expand $(1) and $(2).
wolfglass_sbom_rule = $(wolfssl_compliance_tooling_sbom_rule)

SBOM_TARGET ?= sbom
$(eval $(call wolfssl_compliance_tooling_sbom_rule,$(SBOM_TARGET),SBOM_))
