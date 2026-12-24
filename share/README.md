# wolfssl-compliance-tooling SBOM files

These are the SBOM files that a product vendors from
[wolfssl-compliance-tooling](https://github.com/wolfSSL/wolfssl-compliance-tooling).
The source is the `share/` folder of that repository. A product keeps a copy in
`tools/sbom/`, together with the pin files (`VERSION` and
`.wolfssl-compliance-tooling-rev`). Do not edit the copy in a product.

To change the pin, run the sync tool from a checkout of
wolfssl-compliance-tooling. The tool is not vendored into the product:

    <tooling-checkout>/tools/wolfssl-compliance-tooling-sync --dest <product> --prune

Add `--check` to find drift, including lost executable bits, without a copy.

## Contents

| File | Role |
|---|---|
| `sbom-driver.py` | The product-neutral SBOM engine (Python). |
| `sbom-driver` | Thin shell wrapper that runs `sbom-driver.py`. |
| `validate_sbom.py` | Structural validator for CI (`--name-prefix`). |
| `frontends/compdb_sbom.py` | Extractor for any `compile_commands.json`. |
| `frontends/iar_sbom.py` | Extractor for an IAR Embedded Workbench `.ewp`. |
| `frontends/included_sources.py` | Finds the source files a compile command compiles in through `#include` (`compdb_sbom.py --included-sources`). |
| `frontends/zephyr_sbom.py` | Zephyr module, from a west build's `compile_commands.json`. |
| `frontends/header_sbom.py` | Extractor for builds with no compile database: a VS `.vcxproj` or an Arduino-style options header. |
| `frontends/config_scan.py` | Shared scan mechanics for the frontends' port detection (`--auto-settings`, `--auto-config`). |
| `build/sbom.mk` | Shared plain-Make fragment and `wolfssl_compliance_tooling_sbom_rule` macro. |
| `build/sbom.cmake` | Shared CMake helper: `wolfssl_compliance_tooling_add_sbom()`. |
| `build/sbom-with-sde.cmake` | Runs the driver with `SOURCE_DATE_EPOCH`, after the `STAGE_TARGET` install. |
| `build/sbom-validate.cmake` | `VALIDATE` step: pyspdxtools check and SPDX tag-value file. |
| `build/sbom-fail.cmake` | Target body when python3 or pyspdxtools is missing. |
| `build/install-sbom.cmake`, `build/uninstall-sbom.cmake`, `build/sbom-paths.cmake` | `install-sbom` and `uninstall-sbom`. |
| `gen-sbom` | The vendored SBOM generator. |
| `sbom.am` | Shared autotools fragment. |

## The driver contract

Every front end produces a composition input and a config input and hands them to
the driver.

Composition (pick one):

- `--srcs-file PATH`: the source files compiled into the artifact (tier E).
- `--lib PATH`: the built library to hash (tier R/L/S).
- `--no-artifact-hash`: record a placeholder checksum when no hashable
  artefact exists (a FIPS canister or a kernel module). Do not pass `--lib`
  or `--srcs-file` with it. gen-sbom accepts one checksum source. Never
  substitute a source list for a certified artifact.

Config (choose one):

- `--cflags-file PATH` - raw CFLAGS, one token per line, read with no quoting or
  escaping; surrounding whitespace and blank lines are dropped. The driver
  expands the `-D` tokens through the host compiler. The Make, CMake, compdb
  and IAR frontends write this file.
- `--cflags="..."` - deprecated. The same CFLAGS as one string, split on
  whitespace, so a quoted `-D` value with a space in it is split apart. Use the
  `=` form so a leading-dash value is not read as a flag.
- `--options-h PATH`: a pre-expanded flat `#define` header, used verbatim.
- `--user-settings PATH`: path to `wolfssl/wolfcrypt/settings.h`. Also pass
  `--user-settings-include DIR` (the directory that contains `user_settings.h`)
  and `--user-settings-define WOLFSSL_USER_SETTINGS`. The autotools fragment
  takes `SBOM_USER_SETTINGS`, `SBOM_USER_SETTINGS_INCLUDES` and
  `SBOM_USER_SETTINGS_DEFINES`.
- `--source-only`: no build-config macros (for example a Kconfig-driven build).

`--imacros PATH` (repeatable) adds a forced include header -- a build's
`-imacros`/`-include` file, such as a Kconfig-generated `autoconf.h` -- to
the capture, so a settings header's `#ifdef CONFIG_*` blocks take the same
branch they take in the real build. The frontends pass the forced headers
they found.

A product that shares one `user_settings.h` with wolfSSL captures wolfSSL's
macros along with its own. Pass `--macro-prefix PREFIX` (repeatable; Make and
autotools `SBOM_MACRO_PREFIX`, CMake `MACRO_PREFIX`) to record only the macros
whose name starts with that prefix, for example `WOLFCERT_`. `--crypto-only auto`
still reads the full capture.

Dependency (for linkers and bindings): `--dep-wolfssl`, `--dep-wolfcrypt`,
`--dep-openssl`, `--dep-libz`, `--dep-libcurl`, `--dep-libwebsockets` and
`--dep-version` are passed through only when the generator supports them.
libcurl carries both NVD CPEs (`haxx:curl` and `haxx:libcurl`): SPDX lists
both, while CycloneDX puts the second in `evidence.identity`, which scanners
matching on `cpe` do not read.

libwebsockets has no NVD CPE, so its PURL is its only identifier. Its version
keeps only `X.Y.Z` (a leading `v` is accepted), because `libwebsockets.pc`
appends a build hash that can carry the builder's user and host name. A build
of an exact `vX.Y.Z` tag records that tag. A prerelease (`-rc1`, an rc tag) or
a fourth number leaves the version unrecorded, and in a
`--dep-version libwebsockets=` value it is an error. Releases before 4.0 get
the licence `NOASSERTION`.

A dependency version that only pkg-config reports describes the host's
installed copy, so it is withheld (no version, PURL or CPE) unless
`--trust-pkg-config KEY` names that dependency (Make and autotools
`SBOM_TRUST_PKG_CONFIG=KEY...`). Name a dependency only when the build found
it through pkg-config. gen-sbom runs `$PKG_CONFIG` when set; autotools and
Make pass the build's `PKG_CONFIG`, `PKG_CONFIG_PATH` and
`PKG_CONFIG_LIBDIR`. CMake has no trust option, because
`pkg_check_modules()` also searches `CMAKE_PREFIX_PATH`, which a later lookup
cannot repeat; pass the version it found with `DEP_VERSION`. A gen-sbom
older than 1.13 records every pkg-config version, so the driver and
autotools refuse a trust list with one and warn when it records a
dependency. Each dependency records how its version was resolved in
`wolfssl:sbom:dep-version-source`: `explicit`, `pkg-config`, `inherited` or
`unresolved`. wolfcrypt takes the source of the wolfssl version it inherits.

Copyright: the line reads `Copyright (C) <start>-<build year> <supplier>`, or
the start year alone when the build year is not later, as with an old
`SOURCE_DATE_EPOCH`. `--copyright-start` (Make, autotools:
`SBOM_COPYRIGHT_START`; CMake: `COPYRIGHT_START`) sets the first year, which
defaults to 2006 and may not be later than the build year or the current year,
whichever is later.

Timestamp: `SOURCE_DATE_EPOCH` sets the creation time and the build year. When
it is not set and `--root` is passed, the driver uses the last commit time of
the checkout that tracks that directory, so Make, CMake and a front end that
passes `--root` give one checkout the same time. With no `--root`, or a tree
that git does not track, gen-sbom uses the current time.

The driver captures macros with the host compiler, so the SBOM is reproducible
across toolchains. It scrubs absolute host paths from the captured macros unless
you pass `--no-scrub`.

The shared driver is product-neutral and calls the `gen-sbom` file in the same
directory. Pass `--gen-sbom` only when you want to override that copy.

## Port detection

The frontends can find a port's configuration instead of being told:

- `compdb_sbom.py --auto-settings`: finds the port's settings header among
  the build's `-I` directories and forced headers, and captures it with the
  forced headers' `--imacros`. A build whose database names neither a
  settings header nor any `--tls-macro`/`--backend-macro` define fails, so a
  guessed dependency is never recorded silently.
- `zephyr_sbom.py --auto-config`: resolves the module's Kconfig
  `CONFIG_<MODULE>_SETTINGS_FILE` symbol and accepts the first candidate
  that looks like a settings header. Where the capture cannot settle a
  macro (a Kconfig symbol, or a header that pulls Zephyr's own headers),
  the proof comes from the build's text; a header the host compiler can
  preprocess is settled by the capture.
- `--dep-wolfssl auto` (compdb and zephyr frontends): infers the dependency
  from the captured macros instead of requiring an explicit `yes`/`no`.
- `header_sbom.py --vcxproj` / `--options-h`: runs the capture for builds
  with no compile database -- a VS project (skipping `ExcludedFromBuild`
  sources, resolving `$(ProjectDir)` and `$(ProjectName)`), or an
  Arduino-style flat options header.

The scan never changes a build the frontend was already given: without
`--auto-settings`, `compdb_sbom.py` forwards exactly the capture inputs the
database names.

## The manifest contract

A product does not copy logic. It describes itself:

- Make: set `SBOM_NAME`, `SBOM_SRCS`, `SBOM_CFLAGS`, and a version
  (`SBOM_VERSION`, or `SBOM_VERSION_FILE` + `SBOM_VERSION_MACRO`), then
  `include tools/sbom/build/sbom.mk`. For a second target, instantiate
  `$(eval $(call wolfssl_compliance_tooling_sbom_rule,<target>,<prefix>))`.
  If the product's configuration lives in a `user_settings.h`, also set
  `SBOM_SETTINGS_H` (and `SBOM_INCLUDE_DIRS` if that header needs paths the
  CFLAGS do not already carry). `SBOM_CFLAGS` alone records the literal `-D`
  set and nothing it derives, which for a gated header means the SBOM
  describes a configuration nobody built.
- CMake: `include(tools/sbom/build/sbom.cmake)` and call `wolfssl_compliance_tooling_add_sbom()`
  with `NAME`, `VERSION_FILE`, `VERSION_MACRO`, `TARGETS`, `DEFS`, `LICENSE`.
  The same call adds `install-sbom` and `uninstall-sbom`. They copy the
  CycloneDX and SPDX files to `CMAKE_INSTALL_DOCDIR` (or
  `share/doc/<NAME>`) under the install or staging prefix, or to a
  `CMAKE_INSTALL_FULL_DOCDIR` the project set itself, and read `DESTDIR` when
  the target runs.
  Pass `CDX_OUT` / `SPDX_OUT`
  when the file name is not `<name>-<version>` (wolfBoot's config tag).
  To hash the installed library and validate the SPDX file as `make sbom`
  does, pass `STAGE_TARGET <library target>` and `VALIDATE`. Then
  `install-sbom` also installs the tag-value file. The staging installs only
  that target's binaries, through a private `EXCLUDE_FROM_ALL` install
  component in a build directory of its own, so no other target has to be
  built, no other install rule runs and `install_manifest.txt` is left alone. The hash is that of a plain
  `install(TARGETS)`; a product that changes the installed file, with
  `install(CODE)` or `install(FILES)`, passes `LIB` instead. A product that
  packages per component with CPack sets `CPACK_COMPONENTS_ALL`. A missing
  python3 or pyspdxtools does not fail configure; the `sbom` target fails when
  it is built. A product that writes the tag-value file in its own later
  target can pass `NO_INSTALL` and call
  `wolfssl_compliance_tooling_add_sbom_install(DEPENDS sbom TV ...)` after
  that target exists.
  `SBOM_GEN` is the canonical generator override; `GEN_SBOM` remains a legacy
  alias for compatibility.
- Autotools: set the `SBOM_*` variables and `include tools/sbom/sbom.am`.
- Zephyr: call `wolfssl_compliance_tooling_add_sbom(TARGETS
  ${ZEPHYR_CURRENT_LIBRARY} ...)` from the module's own CMakeLists, after its
  last `zephyr_library_sources()`, so the SBOM records the source set west
  actually built. Without that hook, run `zephyr_sbom.py` on the build's
  `compile_commands.json` with `--root` set to the module, and pass
  `--user-settings` with the module's settings header to record its
  configuration. A module that adds its sources with `target_sources(app
  ...)`, as wolfTPM does, needs `--target app`.

Keep only true product knowledge in the product: the route-through script, the
module extractor, and the HAL source selector.
