#!/usr/bin/env python3
"""CMake install-sbom / uninstall-sbom and build-time SOURCE_DATE_EPOCH."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "share" / "build"
CMAKE = shutil.which("cmake")


def run(cmd, env=None, cwd=None):
    return subprocess.run(
        cmd, cwd=cwd, env=env, text=True, capture_output=True, check=False)


class InstallScriptTests(unittest.TestCase):
    def setUp(self):
        if not CMAKE:
            self.skipTest("cmake is not installed")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _install(self, extra, destdir=None):
        env = os.environ.copy()
        if destdir is None:
            env.pop("DESTDIR", None)
        else:
            env["DESTDIR"] = destdir
        cmd = [CMAKE, *extra, "-P", str(BUILD / "install-sbom.cmake")]
        return run(cmd, env=env)

    def test_destdir_and_tag_value_and_config_tag_name(self):
        # wolfBoot writes a config tag into the file name. The install copies
        # that name. A missing tag-value file is skipped.
        cdx = self.dir / "wolfboot-stm32h7-1.2.3.cdx.json"
        spdx = self.dir / "wolfboot-stm32h7-1.2.3.spdx.json"
        stale = self.dir / "wolfboot-stm32h7-1.2.3.spdx"
        cdx.write_text("{}\n")
        spdx.write_text("{}\n")
        # A leftover tag-value file must stay out of the install when TV
        # was not passed.
        stale.write_text("stale\n")
        stage = self.dir / "stage"
        # The doc dir is the absolute install path. DESTDIR is prepended.
        doc = Path("/usr/local/share/doc/wolfboot")
        result = self._install([
            f"-DWOLFSSL_COMPLIANCE_TOOLING_INSTALL_DIR={doc}",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_CDX={cdx}",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_SPDX={spdx}",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_TV=",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_NAME=wolfboot",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_BINDIR=" + str(self.dir),
        ], destdir=str(stage))
        self.assertEqual(result.returncode, 0, result.stderr)
        installed = stage / "usr" / "local" / "share" / "doc" / "wolfboot"
        self.assertTrue((installed / cdx.name).is_file())
        self.assertTrue((installed / spdx.name).is_file())
        self.assertFalse((installed / stale.name).exists())

        tv = self.dir / "wolfboot-stm32h7-1.2.3.spdx"
        tv.write_text("SPDX\n")
        result = self._install([
            f"-DWOLFSSL_COMPLIANCE_TOOLING_INSTALL_DIR={doc}",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_CDX={cdx}",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_SPDX={spdx}",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_TV={tv}",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_NAME=wolfboot",
        ], destdir=str(stage))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((installed / tv.name).is_file())

        env = os.environ.copy()
        env["DESTDIR"] = str(stage)
        result = run([
            CMAKE,
            f"-DWOLFSSL_COMPLIANCE_TOOLING_INSTALL_DIR={doc}",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_CDX={cdx}",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_SPDX={spdx}",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_TV={tv}",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_NAME=wolfboot",
            "-P", str(BUILD / "uninstall-sbom.cmake"),
        ], env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((installed / cdx.name).exists())
        self.assertFalse((installed / spdx.name).exists())
        self.assertFalse((installed / tv.name).exists())

    @unittest.skipUnless(os.name == "nt", "drive letters are a Windows rule")
    def test_destdir_drops_the_drive_letter_in_install_and_uninstall(self):
        cdx = self.dir / "w-1.0.cdx.json"
        spdx = self.dir / "w-1.0.spdx.json"
        cdx.write_text("{}\n")
        spdx.write_text("{}\n")
        stage = self.dir / "stage"
        doc = Path(os.environ.get("SystemDrive", "C:") + "/sbom-test/doc")
        args = [
            f"-DWOLFSSL_COMPLIANCE_TOOLING_INSTALL_DIR={doc.as_posix()}",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_CDX={cdx}",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_SPDX={spdx}",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_TV=",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_NAME=w",
        ]
        result = self._install(args, destdir=str(stage))
        self.assertEqual(result.returncode, 0, result.stderr)
        installed = stage / "sbom-test" / "doc"
        self.assertTrue((installed / cdx.name).is_file())
        self.assertIn(str(installed.as_posix()), result.stdout)
        env = os.environ.copy()
        env["DESTDIR"] = str(stage)
        result = run([CMAKE, *args, "-P", str(BUILD / "uninstall-sbom.cmake")],
                     env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((installed / cdx.name).exists())
        self.assertFalse((installed / spdx.name).exists())

    def test_version_header_names_match_the_driver_default(self):
        header = self.dir / "version.h"
        header.write_text('#define LIBWOLFTPM_VERSION_STRING "3.4.5"\n')
        bindir = self.dir / "build"
        bindir.mkdir()
        cdx = bindir / "wolftpm-3.4.5.cdx.json"
        spdx = bindir / "wolftpm-3.4.5.spdx.json"
        cdx.write_text("{}\n")
        spdx.write_text("{}\n")
        doc = self.dir / "doc"
        result = self._install([
            f"-DWOLFSSL_COMPLIANCE_TOOLING_INSTALL_DIR={doc}",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_CDX=",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_SPDX=",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_TV=",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_NAME=wolftpm",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_VERSION=",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_VERSION_FILE={header}",
            "-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_VERSION_MACRO=LIBWOLFTPM_VERSION_STRING",
            f"-DWOLFSSL_COMPLIANCE_TOOLING_SBOM_BINDIR={bindir}",
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((doc / cdx.name).is_file())
        self.assertTrue((doc / spdx.name).is_file())


class SdeScriptTests(unittest.TestCase):
    def setUp(self):
        if not CMAKE:
            self.skipTest("cmake is not installed")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _print_sde(self, root, env):
        code = "import os; print(os.environ.get('SOURCE_DATE_EPOCH',''))"
        return run([
            CMAKE, f"-DSBOM_ROOT={root}",
            "-P", str(BUILD / "sbom-with-sde.cmake"),
            "--", os.sys.executable, "-c", code,
        ], env=env)

    def test_build_time_value_wins_over_git(self):
        env = os.environ.copy()
        env["SOURCE_DATE_EPOCH"] = "111"
        result = self._print_sde(self.dir, env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "111")

    def test_empty_value_uses_git_commit_time(self):
        git = shutil.which("git")
        if not git:
            self.skipTest("git is not installed")
        run([git, "init"], cwd=self.dir)
        run([git, "config", "user.email", "sbom@example.invalid"], cwd=self.dir)
        run([git, "config", "user.name", "sbom"], cwd=self.dir)
        (self.dir / "README").write_text("x\n")
        run([git, "add", "README"], cwd=self.dir)
        run([git, "commit", "-m", "init"], cwd=self.dir)
        stamp = run([git, "log", "-1", "--format=%ct"], cwd=self.dir)
        self.assertEqual(stamp.returncode, 0, stamp.stderr)
        env = os.environ.copy()
        env.pop("SOURCE_DATE_EPOCH", None)
        result = self._print_sde(self.dir, env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), stamp.stdout.strip())

    def test_tracked_subdirectory_uses_the_commit_time(self):
        git = shutil.which("git")
        if not git:
            self.skipTest("git is not installed")
        run([git, "init"], cwd=self.dir)
        run([git, "config", "user.email", "sbom@example.invalid"], cwd=self.dir)
        run([git, "config", "user.name", "sbom"], cwd=self.dir)
        sub = self.dir / "lib"
        sub.mkdir()
        (sub / "x.c").write_text("int x;\n")
        run([git, "add", "lib/x.c"], cwd=self.dir)
        run([git, "commit", "-m", "init"], cwd=self.dir)
        stamp = run([git, "log", "-1", "--format=%ct"], cwd=self.dir)
        env = os.environ.copy()
        env.pop("SOURCE_DATE_EPOCH", None)
        result = self._print_sde(sub, env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), stamp.stdout.strip())

    def test_nested_directory_does_not_use_the_outer_commit(self):
        # A release tarball unpacked inside another checkout must not
        # take that checkout's commit time.
        git = shutil.which("git")
        if not git:
            self.skipTest("git is not installed")
        run([git, "init"], cwd=self.dir)
        run([git, "config", "user.email", "sbom@example.invalid"], cwd=self.dir)
        run([git, "config", "user.name", "sbom"], cwd=self.dir)
        (self.dir / "README").write_text("x\n")
        run([git, "add", "README"], cwd=self.dir)
        run([git, "commit", "-m", "init"], cwd=self.dir)
        nested = self.dir / "unpacked"
        nested.mkdir()
        env = os.environ.copy()
        env.pop("SOURCE_DATE_EPOCH", None)
        result = self._print_sde(nested, env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "")


class HelperConfigureTests(unittest.TestCase):
    def setUp(self):
        if not CMAKE:
            self.skipTest("cmake is not installed")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _configure(self, body, *defs, env=None):
        src = self.dir / "src"
        src.mkdir()
        (src / "CMakeLists.txt").write_text(body)
        (src / "opts.h").write_text("#define DEMO 1\n")
        (src / "LICENSE").write_text("demo\n")
        build = self.dir / "build"
        result = run([
            CMAKE, "-S", str(src), "-B", str(build), "-G", "Unix Makefiles",
            *defs,
        ], env=env)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return build

    def _build_text(self, build):
        parts = []
        for path in build.rglob("*"):
            if path.suffix in {".make", ".cmake"} or path.name == "Makefile":
                parts.append(path.read_text(errors="replace"))
        return "\n".join(parts)

    def test_default_call_records_install_targets(self):
        build = self._configure(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest NONE)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1.2.3
    LIB ${{CMAKE_CURRENT_BINARY_DIR}}/libdemo.a
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE
    INSTALL_DIR ${{CMAKE_CURRENT_BINARY_DIR}}/doc)
""")
        text = self._build_text(build)
        self.assertNotIn("--dep-libz", text)
        self.assertNotIn("--document-namespace", text)
        self.assertIn("sbom-with-sde.cmake", text)
        # CMake before 3.24 treats a separate "--version" after -P as its
        # own flag. The driver version stays one argument.
        self.assertIn("--version=1.2.3", text)
        self.assertNotIn("--version 1.2.3", text)
        self.assertIn("install-sbom", text)
        self.assertIn("uninstall-sbom", text)
        self.assertIn("demo-1.2.3.cdx.json", text)
        # Omitted dependency options must not appear. An unquoted CMake
        # guard would emit a bare --dep-wolfssl.
        self.assertNotIn("--dep-wolfssl", text)
        self.assertNotIn("--dep-openssl", text)
        self.assertNotIn("--dep-libcurl", text)
        self.assertNotIn("--dep-libwebsockets", text)
        self.assertNotIn("--crypto-only", text)

    def test_pkg_check_modules_version_from_cmake_prefix_path(self):
        # pkg_check_modules() finds the SDK copy through CMAKE_PREFIX_PATH
        # only; the SBOM must record that version, not the host's.
        if not shutil.which("pkg-config"):
            self.skipTest("pkg-config is not installed")
        pc = ("prefix=/x\nName: libcurl\nDescription: t\n"
              "Version: {}\nLibs: -lcurl\n")
        host = self.dir / "host-pc"
        host.mkdir()
        (host / "libcurl.pc").write_text(pc.format("7.1.0"))
        sdk = self.dir / "sdk"
        (sdk / "lib" / "pkgconfig").mkdir(parents=True)
        (sdk / "lib" / "pkgconfig" / "libcurl.pc").write_text(
            pc.format("8.1.0"))
        src = self.dir / "src"
        src.mkdir()
        (src / "x.c").write_text("int x(void) { return 1; }\n")
        (src / "LICENSE").write_text("demo\n")
        (src / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest C)
find_package(PkgConfig REQUIRED)
pkg_check_modules(PC_CURL REQUIRED libcurl)
add_library(x STATIC x.c)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME t
    VERSION 1
    TARGETS x
    SOURCE_ONLY
    ROOT ${{CMAKE_CURRENT_SOURCE_DIR}}
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE
    DEP_LIBCURL yes
    DEP_VERSION libcurl=${{PC_CURL_VERSION}})
""")
        env = dict(os.environ, PKG_CONFIG_LIBDIR=str(host))
        env.pop("PKG_CONFIG", None)
        env.pop("PKG_CONFIG_PATH", None)
        build = self.dir / "build"
        configured = run([
            CMAKE, "-S", str(src), "-B", str(build), "-G", "Unix Makefiles",
            f"-DCMAKE_PREFIX_PATH={sdk}",
        ], env=env)
        self.assertEqual(configured.returncode, 0,
                         configured.stderr + configured.stdout)
        built = run([CMAKE, "--build", str(build), "--target", "sbom"],
                    env=env)
        self.assertEqual(built.returncode, 0, built.stderr + built.stdout)
        cdx = json.loads((build / "t-1.cdx.json").read_text())
        self.assertEqual(cdx["components"][0]["version"], "8.1.0")

    def test_transport_dependencies_reach_the_driver(self):
        build = self._configure(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest NONE)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1.2.3
    LIB ${{CMAKE_CURRENT_BINARY_DIR}}/libdemo.a
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE
    DEP_LIBCURL yes
    DEP_LIBWEBSOCKETS no)
""")
        text = self._build_text(build)
        self.assertIn("--dep-libcurl yes", text)
        self.assertIn("--dep-libwebsockets no", text)

    def test_targets_with_lib_fails_at_configure(self):
        for n, (targets, lib, error) in enumerate((
                ("TARGETS x", "${CMAKE_CURRENT_BINARY_DIR}/libx.a",
                 "set TARGETS or LIB, not both"),
                ("TARGETS x", "FOO_LIB-NOTFOUND", "LIB was not found"),
                ("", "FOO_LIB-NOTFOUND", "LIB was not found"))):
            with self.subTest(targets=targets, lib=lib):
                src = self.dir / f"src{n}"
                src.mkdir()
                (src / "x.c").write_text("int x(void) { return 1; }\n")
                (src / "LICENSE").write_text("demo\n")
                (src / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest C)
add_library(x STATIC x.c)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME t
    VERSION 1
    {targets}
    LIB {lib}
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE)
""")
                result = run([
                    CMAKE, "-S", str(src), "-B", str(self.dir / f"build{n}"),
                    "-G", "Unix Makefiles",
                ])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)

    def test_wolftpm_style_install_depends_on_the_public_target(self):
        # The helper target is not the public sbom target. install-sbom
        # must wait for the target that writes the tag-value file.
        build = self._configure(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest NONE)
include("{BUILD / "sbom.cmake"}")
add_custom_target(sbom COMMAND ${{CMAKE_COMMAND}} -E echo public-sbom)
wolfssl_compliance_tooling_add_sbom(
    NAME wolftpm
    VERSION 3.4.5
    TARGET_NAME wolftpm-sbom-gen
    NO_INSTALL
    LIB ${{CMAKE_CURRENT_BINARY_DIR}}/libwolftpm.a
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE
    CDX_OUT ${{CMAKE_CURRENT_BINARY_DIR}}/wolftpm-3.4.5.cdx.json
    SPDX_OUT ${{CMAKE_CURRENT_BINARY_DIR}}/wolftpm-3.4.5.spdx.json)
wolfssl_compliance_tooling_add_sbom_install(
    NAME wolftpm
    DEPENDS sbom
    CDX ${{CMAKE_CURRENT_BINARY_DIR}}/wolftpm-3.4.5.cdx.json
    SPDX ${{CMAKE_CURRENT_BINARY_DIR}}/wolftpm-3.4.5.spdx.json
    TV ${{CMAKE_CURRENT_BINARY_DIR}}/wolftpm-3.4.5.spdx
    INSTALL_DIR ${{CMAKE_CURRENT_BINARY_DIR}}/doc)
""")
        text = self._build_text(build)
        self.assertIn("wolftpm-3.4.5.spdx", text)
        # Makefile2 holds the add_dependencies edge. A match against
        # install-sbom: CMakeFiles/install-sbom is the target's own rule.
        makefile2 = (build / "CMakeFiles" / "Makefile2").read_text()
        self.assertIn(
            "CMakeFiles/install-sbom.dir/all: CMakeFiles/sbom.dir/all",
            makefile2)

    def test_source_only_sbom_target_builds(self):
        # A string search for sbom-with-sde.cmake still passes when the
        # directory prefix is empty. Building the target runs that script.
        src = self.dir / "src"
        src.mkdir()
        (src / "x.c").write_text("int x(void) { return 1; }\n")
        (src / "LICENSE").write_text("demo\n")
        (src / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest C)
add_library(x STATIC x.c)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME t
    VERSION 1
    TARGETS x
    SOURCE_ONLY
    ROOT ${{CMAKE_CURRENT_SOURCE_DIR}}
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE)
""")
        build = self.dir / "build"
        configured = run([
            CMAKE, "-S", str(src), "-B", str(build), "-G", "Unix Makefiles",
        ])
        self.assertEqual(configured.returncode, 0,
                         configured.stderr + configured.stdout)
        built = run([CMAKE, "--build", str(build), "--target", "sbom"])
        self.assertEqual(built.returncode, 0, built.stderr + built.stdout)
        self.assertTrue((build / "t-1.cdx.json").is_file())
        self.assertTrue((build / "t-1.spdx.json").is_file())

    def test_call_from_a_sibling_directory_builds(self):
        # sbom.cmake is included in one subdirectory and the helper is
        # called from another, where its directory variables are unset.
        src = self.dir / "src"
        (src / "inc").mkdir(parents=True)
        (src / "app").mkdir()
        (src / "app" / "x.c").write_text("int x(void) { return 1; }\n")
        (src / "LICENSE").write_text("demo\n")
        (src / "CMakeLists.txt").write_text("""
cmake_minimum_required(VERSION 3.16)
project(sbomtest C)
add_subdirectory(inc)
add_subdirectory(app)
""")
        (src / "inc" / "CMakeLists.txt").write_text(
            f'include("{BUILD / "sbom.cmake"}")\n')
        (src / "app" / "CMakeLists.txt").write_text("""
add_library(x STATIC x.c)
wolfssl_compliance_tooling_add_sbom(
    NAME t
    VERSION 1
    TARGETS x
    SOURCE_ONLY
    ROOT ${CMAKE_SOURCE_DIR}
    LICENSE ${CMAKE_SOURCE_DIR}/LICENSE
    INSTALL_DIR ${CMAKE_BINARY_DIR}/doc)
""")
        build = self.dir / "build"
        configured = run([
            CMAKE, "-S", str(src), "-B", str(build), "-G", "Unix Makefiles",
        ])
        self.assertEqual(configured.returncode, 0,
                         configured.stderr + configured.stdout)
        for target in ("sbom", "install-sbom"):
            built = run([CMAKE, "--build", str(build), "--target", target])
            self.assertEqual(built.returncode, 0, built.stderr + built.stdout)
        self.assertTrue((build / "app" / "t-1.cdx.json").is_file())
        self.assertTrue((build / "doc" / "t-1.cdx.json").is_file())

    def test_call_uses_its_own_directory_copy(self):
        # A subproject that vendors its own copy must not redirect the
        # top project's SBOM to that copy's driver.
        src = self.dir / "src"
        (src / "dep").mkdir(parents=True)
        shutil.copytree(BUILD.parent, src / "dep" / "sbom")
        (src / "x.c").write_text("int x(void) { return 1; }\n")
        (src / "LICENSE").write_text("demo\n")
        (src / "dep" / "CMakeLists.txt").write_text(
            'include("${CMAKE_CURRENT_SOURCE_DIR}/sbom/build/sbom.cmake")\n')
        (src / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest C)
include("{BUILD / "sbom.cmake"}")
add_subdirectory(dep)
add_library(x STATIC x.c)
wolfssl_compliance_tooling_add_sbom(
    NAME t
    VERSION 1
    TARGETS x
    SOURCE_ONLY
    ROOT ${{CMAKE_CURRENT_SOURCE_DIR}}
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE)
""")
        build = self.dir / "build"
        configured = run([
            CMAKE, "-S", str(src), "-B", str(build), "-G", "Unix Makefiles",
        ])
        self.assertEqual(configured.returncode, 0,
                         configured.stderr + configured.stdout)
        text = (build / "CMakeFiles" / "sbom.dir" / "build.make").read_text()
        self.assertIn(str(BUILD / "sbom-with-sde.cmake"), text)
        self.assertIn(str(BUILD.parent / "sbom-driver.py"), text)
        self.assertNotIn(str(src / "dep"), text)

    def test_second_call_keeps_its_install_target_name(self):
        build = self._configure(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest NONE)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    LIB ${{CMAKE_CURRENT_BINARY_DIR}}/libdemo.a
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE)
wolfssl_compliance_tooling_add_sbom(
    NAME extra
    VERSION 1
    TARGET_NAME sbom-extra
    INSTALL_TARGET install-sbom-extra
    UNINSTALL_TARGET uninstall-sbom-extra
    LIB ${{CMAKE_CURRENT_BINARY_DIR}}/libextra.a
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE)
""")
        text = self._build_text(build)
        self.assertIn("install-sbom-extra", text)
        self.assertIn("uninstall-sbom-extra", text)

    def test_macro_prefix_reaches_the_driver(self):
        build = self._configure(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest NONE)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    LIB ${{CMAKE_CURRENT_BINARY_DIR}}/libdemo.a
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE
    MACRO_PREFIX WOLFCERT_ HAVE_)
""")
        text = self._build_text(build)
        self.assertIn("--macro-prefix WOLFCERT_ --macro-prefix HAVE_", text)

    def test_defs_reach_the_driver_one_token_per_line(self):
        build = self._configure(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest NONE)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    LIB ${{CMAKE_CURRENT_BINARY_DIR}}/libdemo.a
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE
    DEFS A=1 "MSG=hello world" -DB A=1)
""")
        self.assertIn("--cflags-file", self._build_text(build))
        files = list(build.glob("_sbom_cflags-sbom-*.txt"))
        self.assertEqual(len(files), 1, files)
        self.assertEqual(files[0].read_text().splitlines(),
                         ["-DA=1", "-DMSG=hello world", "-DB"])

    def _configure_defs(self, name, defs, extra=""):
        src = self.dir / name
        src.mkdir()
        (src / "LICENSE").write_text("demo\n")
        (src / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest NONE)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    LIB ${{CMAKE_CURRENT_BINARY_DIR}}/libdemo.a
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE
    DEFS {defs}{extra})
""")
        return run([CMAKE, "-S", str(src), "-B", str(src / "build"),
                    "-G", "Unix Makefiles"])

    def test_a_defs_element_with_several_flags_warns(self):
        for n, defs in enumerate(['"-DA=1 -DB=2"', '"-DA=1 -O2"',
                                  '"MSG=it\'s -DB=2 \'x\'"']):
            with self.subTest(defs=defs):
                result = self._configure_defs(f"flags{n}", defs)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("looks like several flags",
                              " ".join(result.stderr.split()))

    def test_a_defs_element_with_a_line_break_fails_configure(self):
        result = self._configure_defs("newline", '"A=1\\nB"')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DEFS element", result.stderr)

    def test_a_quoted_flag_inside_a_defs_value_configures(self):
        result = self._configure_defs(
            "quoted", r'"BUILD_FLAGS=\"-O2 -DNDEBUG\""')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("looks like several flags",
                         " ".join(result.stderr.split()))

    def test_empty_defs_write_an_empty_token_file(self):
        result = self._configure_defs(
            "empty", "", "\n    SETTINGS_H ${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
        self.assertEqual(result.returncode, 0, result.stderr)
        build = self.dir / "empty" / "build"
        files = list(build.glob("_sbom_cflags-sbom-*.txt"))
        self.assertEqual(len(files), 1, files)
        self.assertEqual(files[0].read_text(), "")
        text = self._build_text(build)
        self.assertIn("--cflags-file", text)
        self.assertIn("--settings-h", text)

    def test_config_dependent_defs_on_a_multi_config_generator(self):
        if not shutil.which("ninja"):
            self.skipTest("ninja is not installed")
        src = self.dir / "src"
        src.mkdir()
        (src / "LICENSE").write_text("demo\n")
        (src / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.16)
project(sbomtest NONE)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    LIB ${{CMAKE_CURRENT_BINARY_DIR}}/libdemo.a
    LICENSE ${{CMAKE_CURRENT_SOURCE_DIR}}/LICENSE
    DEFS A=1 "$<$<CONFIG:Debug>:DBG>")
""")
        build = self.dir / "build"
        result = run([CMAKE, "-S", str(src), "-B", str(build),
                      "-G", "Ninja Multi-Config"])
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(
            (build / "_sbom_cflags-sbom-Debug.txt").read_text().splitlines(),
            ["-DA=1", "-DDBG"])
        self.assertNotIn(
            "-DDBG",
            (build / "_sbom_cflags-sbom-Release.txt").read_text().splitlines())

FAKE_PYSPDXTOOLS = """#!{python}
import json, sys
args = dict(zip(sys.argv[1::2], sys.argv[2::2]))
doc = json.load(open(args["--infile"]))
if doc.get("spdxVersion") != "SPDX-2.3" or "{fail}" == "yes":
    sys.exit("invalid SPDX")
open(args["--outfile"], "w").write("SPDXVersion: SPDX-2.3\\n")
"""


# ALL_COMPONENTS needs CMake 3.21; before that the hook is in the default
# component, which the staging skips as well.
HOOK = """
if(CMAKE_VERSION VERSION_LESS 3.21)
    install(CODE "message(FATAL_ERROR \\"{0} ran\\")")
else()
    install(CODE "message(FATAL_ERROR \\"{0} ran\\")" ALL_COMPONENTS)
endif()
"""


class HelperBuildTests(unittest.TestCase):
    """Build the sbom and install-sbom targets of a small C project."""

    def setUp(self):
        if not CMAKE:
            self.skipTest("cmake is not installed")
        if not shutil.which("cc"):
            self.skipTest("cc is not installed")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.src = self.dir / "src"
        self.src.mkdir()
        (self.src / "x.c").write_text("int x(void) { return 1; }\n")
        (self.src / "opts.h").write_text("#define DEMO 1\n")
        (self.src / "LICENSE").write_text("demo\n")
        self.build = self.dir / "build"
        self.env = os.environ.copy()
        self.env.pop("DESTDIR", None)
        self.env["SOURCE_DATE_EPOCH"] = "1700000000"

    def _fake_pyspdxtools(self, fail=False):
        tool = self.dir / "pyspdxtools"
        tool.write_text(FAKE_PYSPDXTOOLS.format(
            python=sys.executable, fail="yes" if fail else "no"))
        tool.chmod(0o755)
        return tool

    def _project(self, call, prelude=""):
        (self.src / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.16)
project(demo C)
include(GNUInstallDirs)
{prelude}
add_library(demo SHARED x.c)
install(TARGETS demo
    LIBRARY DESTINATION ${{CMAKE_INSTALL_LIBDIR}}
    ARCHIVE DESTINATION ${{CMAKE_INSTALL_LIBDIR}}
    RUNTIME DESTINATION ${{CMAKE_INSTALL_BINDIR}})
include("{BUILD / "sbom.cmake"}")
{call}
""")

    def _configure(self, *args):
        result = run([
            CMAKE, "-S", str(self.src), "-B", str(self.build),
            "-G", "Unix Makefiles", *args,
        ], env=self.env)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def _build(self, *targets, env=None):
        cmd = [CMAKE, "--build", str(self.build)]
        for target in targets:
            cmd += ["--target", target]
        return run(cmd, env=env or self.env)

    def test_missing_python_fails_at_build_time(self):
        self._project("""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""")
        self._configure("-DCMAKE_DISABLE_FIND_PACKAGE_Python3=ON")
        built = self._build("sbom")
        self.assertNotEqual(built.returncode, 0)
        self.assertIn("python3 was not found", built.stdout + built.stderr)
        installed = self._build("install-sbom")
        self.assertNotEqual(installed.returncode, 0)

    def test_validate_without_pyspdxtools_fails_at_build_time(self):
        # The compiler and make are found first. Then no search path is
        # left, so a pyspdxtools on this host is not found either.
        self._project("""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    VALIDATE
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""", prelude="""
set(CMAKE_FIND_USE_SYSTEM_ENVIRONMENT_PATH OFF)
set(CMAKE_FIND_USE_CMAKE_SYSTEM_PATH OFF)
""")
        self._configure(f"-DPython3_EXECUTABLE={sys.executable}")
        built = self._build("sbom")
        self.assertNotEqual(built.returncode, 0)
        self.assertIn("pyspdxtools was not found",
                      built.stdout + built.stderr)
        self.assertFalse((self.build / "demo-1.cdx.json").exists())

    def test_stage_validate_and_install(self):
        # An absolute libdir must stay inside the staging tree, and a
        # DESTDIR meant for install-sbom must not move the staging.
        abs_libdir = self.dir / "abs-libdir"
        docdir = self.dir / "doc"
        self._project(f"""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    VALIDATE
    PYSPDXTOOLS {self._fake_pyspdxtools()}
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h
    INSTALL_DIR {docdir})
""")
        self._configure(f"-DCMAKE_INSTALL_LIBDIR={abs_libdir}",
                        f"-DCMAKE_INSTALL_PREFIX={self.dir / 'prefix'}")
        self.assertEqual(self._build().returncode, 0)

        dest = self.dir / "dest"
        env = dict(self.env, DESTDIR=str(dest))
        built = self._build("install-sbom", env=env)
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)

        self.assertFalse(abs_libdir.exists())
        self.assertEqual(list(self.build.glob("_sbom_staging*")), [])
        for name in ("demo-1.cdx.json", "demo-1.spdx.json", "demo-1.spdx"):
            self.assertTrue((self.build / name).is_file(), name)
            staged = Path(str(dest) + str(docdir)) / name
            self.assertTrue(staged.is_file(), staged)

        # The recorded hash is the hash of an installed copy.
        real = self.dir / "real"
        installed = run([CMAKE, "--install", str(self.build)],
                        env=dict(self.env, DESTDIR=str(real)))
        self.assertEqual(installed.returncode, 0, installed.stderr)
        libs = [p for p in Path(str(real) + str(abs_libdir)).iterdir()
                if p.is_file() and not p.is_symlink()]
        self.assertEqual(len(libs), 1, libs)
        digest = hashlib.sha256(libs[0].read_bytes()).hexdigest()
        self.assertIn(digest, (self.build / "demo-1.cdx.json").read_text())

    def test_failed_validation_fails_the_target(self):
        self._project(f"""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    VALIDATE
    PYSPDXTOOLS {self._fake_pyspdxtools(fail=True)}
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h)
""")
        self._configure()
        self.assertEqual(self._build().returncode, 0)
        built = self._build("install-sbom")
        self.assertNotEqual(built.returncode, 0)
        self.assertIn("SPDX validation failed", built.stdout + built.stderr)
        self.assertFalse((self.build / "demo-1.spdx").exists())
        self.assertEqual(list(self.build.glob("_sbom_staging*")), [])

    def test_staging_needs_only_the_stage_target(self):
        self._project("""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
add_executable(other main.c)
install(TARGETS other RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
""")
        (self.src / "main.c").write_text("int main(void) { return 0; }\n")
        self._configure()
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertTrue((self.build / "demo-1.cdx.json").is_file())
        self.assertFalse((self.build / "other").exists())
        self.assertEqual(list(self.build.glob("_sbom_staging*")), [])
        self.assertEqual(list(self.build.glob("install_manifest*")), [])

    def test_failed_staging_install_fails_and_cleans_up(self):
        stage = self.dir / "stage"
        result = run([
            CMAKE, f"-DSBOM_STAGE_DIR={stage}",
            f"-DSBOM_STAGE_BUILD_DIR={self.dir / 'missing'}",
            "-DSBOM_STAGE_COMPONENT=_sbom_stage_sbom",
            f"-DSBOM_STAGE_LIB={stage}/lib/libdemo.so",
            "-P", str(BUILD / "sbom-with-sde.cmake"), "--", sys.executable,
            "-c", "pass",
        ], env=self.env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SBOM staging install failed",
                      result.stdout + result.stderr)
        self.assertFalse(stage.exists())

    def test_parallel_staged_targets_do_not_share_a_staging_dir(self):
        self._project("""
foreach(_n a b)
    wolfssl_compliance_tooling_add_sbom(
        NAME demo-${_n}
        VERSION 1
        TARGET_NAME sbom-${_n}
        STAGE_TARGET demo
        NO_INSTALL
        OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
endforeach()
""")
        self._configure()
        self.assertEqual(self._build().returncode, 0)
        installed = run([CMAKE, "--install", str(self.build),
                         "--prefix", str(self.dir / "other")], env=self.env)
        self.assertEqual(installed.returncode, 0, installed.stderr)
        manifest = (self.build / "install_manifest.txt").read_text()
        for _ in range(5):
            built = run([CMAKE, "--build", str(self.build), "-j2",
                         "--target", "sbom-a", "sbom-b"], env=self.env)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        for name in ("demo-a-1.cdx.json", "demo-b-1.cdx.json"):
            self.assertTrue((self.build / name).is_file(), name)
        self.assertEqual(list(self.build.glob("_sbom_staging*")), [])
        self.assertEqual(
            (self.build / "install_manifest.txt").read_text(), manifest)
        self.assertEqual(
            [p.name for p in self.build.glob("install_manifest*")],
            ["install_manifest.txt"])

    def _configure_fails(self, call, message):
        self._project(call)
        result = run([
            CMAKE, "-S", str(self.src), "-B", str(self.build),
            "-G", "Unix Makefiles",
        ], env=self.env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stdout + result.stderr)

    def test_validate_with_spdx_out_without_json_needs_tv_out(self):
        self._configure_fails(f"""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    VALIDATE
    PYSPDXTOOLS {self._fake_pyspdxtools()}
    SPDX_OUT ${{CMAKE_CURRENT_BINARY_DIR}}/b.spdx
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h)
""", "VALIDATE needs TV_OUT")

    def test_stage_target_rejects_targets(self):
        self._configure_fails("""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    TARGETS demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""", "Do not pass LIB or TARGETS")

    def test_staging_keeps_the_install_manifest(self):
        self._project("""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""")
        self._configure(f"-DCMAKE_INSTALL_PREFIX={self.dir / 'prefix'}")
        self.assertEqual(self._build().returncode, 0)
        installed = run([CMAKE, "--install", str(self.build),
                         "--prefix", str(self.dir / "other")], env=self.env)
        self.assertEqual(installed.returncode, 0, installed.stderr)
        manifest = (self.build / "install_manifest.txt").read_text()
        self.assertIn(str(self.dir / "other"), manifest)

        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertEqual(
            (self.build / "install_manifest.txt").read_text(), manifest)
        self.assertEqual(
            [p.name for p in self.build.glob("install_manifest*")],
            ["install_manifest.txt"])

    def test_staging_prefix_with_an_absolute_product_destination(self):
        (self.src / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.16)
project(demo C)
include(GNUInstallDirs)
add_library(demo SHARED x.c)
install(TARGETS demo LIBRARY DESTINATION ${{CMAKE_INSTALL_FULL_LIBDIR}})
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h)
""")
        self._configure(f"-DCMAKE_INSTALL_PREFIX={self.dir / 'prefix'}",
                        f"-DCMAKE_STAGING_PREFIX={self.dir / 'sysroot'}")
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        real = self.dir / "real"
        installed = run([CMAKE, "--install", str(self.build)],
                        env=dict(self.env, DESTDIR=str(real)))
        self.assertEqual(installed.returncode, 0, installed.stderr)
        libs = [p for p in real.rglob("libdemo*")
                if p.is_file() and not p.is_symlink()]
        self.assertEqual(len(libs), 1, libs)
        digest = hashlib.sha256(libs[0].read_bytes()).hexdigest()
        self.assertIn(digest, (self.build / "demo-1.cdx.json").read_text())

    def test_staging_prefix_moves_the_staged_and_installed_files(self):
        staging = self.dir / "sysroot"
        self._project(f"""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    VALIDATE
    PYSPDXTOOLS {self._fake_pyspdxtools()}
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h)
""")
        self._configure(f"-DCMAKE_INSTALL_PREFIX={self.dir / 'prefix'}",
                        f"-DCMAKE_STAGING_PREFIX={staging}")
        self.assertEqual(self._build().returncode, 0)
        dest = self.dir / "dest"
        built = self._build("install-sbom", env=dict(self.env,
                                                     DESTDIR=str(dest)))
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        docdir = Path(str(dest) + str(staging)) / "share" / "doc" / "demo"
        for name in ("demo-1.cdx.json", "demo-1.spdx.json", "demo-1.spdx"):
            self.assertTrue((docdir / name).is_file(), docdir / name)

        real = self.dir / "real"
        installed = run([CMAKE, "--install", str(self.build)],
                        env=dict(self.env, DESTDIR=str(real)))
        self.assertEqual(installed.returncode, 0, installed.stderr)
        libs = [p for p in Path(str(real) + str(staging)).rglob("libdemo*")
                if p.is_file() and not p.is_symlink()]
        self.assertEqual(len(libs), 1, libs)
        digest = hashlib.sha256(libs[0].read_bytes()).hexdigest()
        self.assertIn(digest, (self.build / "demo-1.cdx.json").read_text())

    def _parent_project(self, add_subdirectory):
        parent = self.dir / "parent"
        parent.mkdir()
        (parent / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.16)
project(parent C)
{HOOK.format("parent hook")}
{add_subdirectory}
""")
        return parent

    def test_subproject_stages_without_the_parent(self):
        parent = self._parent_project(f'add_subdirectory("{self.src}" demo)')
        self._project("""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""")
        configured = run([CMAKE, "-S", str(parent), "-B", str(self.build),
                          "-G", "Unix Makefiles"], env=self.env)
        self.assertEqual(configured.returncode, 0,
                         configured.stderr + configured.stdout)
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertTrue((self.build / "demo" / "demo-1.cdx.json").is_file())

    def test_exclude_from_all_subproject_stages(self):
        parent = self._parent_project(
            f'add_subdirectory("{self.src}" demo EXCLUDE_FROM_ALL)')
        self._project("""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""")
        configured = run([CMAKE, "-S", str(parent), "-B", str(self.build),
                          "-G", "Unix Makefiles"], env=self.env)
        self.assertEqual(configured.returncode, 0,
                         configured.stderr + configured.stdout)
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertTrue((self.build / "demo" / "demo-1.cdx.json").is_file())

    def test_alias_stage_target_stages_the_real_target(self):
        self._project("""
add_library(demo::demo ALIAS demo)
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo::demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""")
        self._configure()
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertTrue((self.build / "demo-1.cdx.json").is_file())

    def test_public_header_does_not_warn(self):
        self._project("""
set_target_properties(demo PROPERTIES PUBLIC_HEADER opts.h)
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""")
        result = run([CMAKE, "-S", str(self.src), "-B", str(self.build),
                      "-G", "Unix Makefiles", "-Werror=dev"], env=self.env)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)

    def test_unbuilt_public_header_is_not_staged(self):
        self._project("""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""", prelude="""
set(_h ${CMAKE_CURRENT_BINARY_DIR}/gen.h)
add_custom_command(OUTPUT ${_h} COMMAND ${CMAKE_COMMAND} -E touch ${_h})
add_custom_target(genh ALL DEPENDS ${_h})
""")
        cml = self.src / "CMakeLists.txt"
        cml.write_text(cml.read_text().replace(
            "add_library(demo SHARED x.c)\n",
            "add_library(demo SHARED x.c)\n"
            "set_target_properties(demo PROPERTIES PUBLIC_HEADER ${_h})\n"))
        self._configure()
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertFalse((self.build / "gen.h").exists())

    def test_all_components_rules_beside_the_call_do_not_run(self):
        sub = self.src / "sub"
        sub.mkdir()
        (sub / "CMakeLists.txt").write_text(HOOK.format("child hook"))
        self._project("""
add_subdirectory(sub)
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""", prelude=HOOK.format("sibling hook"))
        self._configure()
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertTrue((self.build / "demo-1.cdx.json").is_file())

    def test_interface_stage_target_is_rejected(self):
        self._configure_fails("""
add_library(iface INTERFACE)
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET iface
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""", "must be a library")

    @unittest.skipUnless(sys.platform == "darwin", "frameworks are Apple-only")
    def test_framework_stage_target_is_rejected(self):
        self._configure_fails("""
set_target_properties(demo PROPERTIES FRAMEWORK TRUE)
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""", "must be a library")

    def _installed_digest(self):
        real = self.dir / "real"
        installed = run([CMAKE, "--install", str(self.build)],
                        env=dict(self.env, DESTDIR=str(real)))
        self.assertEqual(installed.returncode, 0, installed.stderr)
        libs = [p for p in real.rglob("libdemo*")
                if p.is_file() and not p.is_symlink()]
        self.assertEqual(len(libs), 1, libs)
        return hashlib.sha256(libs[0].read_bytes()).hexdigest()

    def test_stage_target_from_another_directory(self):
        lib = self.src / "lib"
        lib.mkdir()
        (lib / "x.c").write_text("int x(void) { return 1; }\n")
        (lib / "CMakeLists.txt").write_text("""
add_library(demo SHARED x.c)
install(TARGETS demo LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
""")
        (self.src / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.16)
project(demo C)
include(GNUInstallDirs)
add_subdirectory(lib)
include("{BUILD / "sbom.cmake"}")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h)
""")
        self._configure(f"-DCMAKE_INSTALL_PREFIX={self.dir / 'prefix'}")
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertIn(self._installed_digest(),
                      (self.build / "demo-1.cdx.json").read_text())

    def test_prefix_set_after_the_call(self):
        self._project(f"""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h)
set(CMAKE_INSTALL_PREFIX "{self.dir / 'late'}")
""")
        self._configure()
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertIn(self._installed_digest(),
                      (self.build / "demo-1.cdx.json").read_text())

    def test_empty_prefix_set_after_the_call(self):
        self._project(f"""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${{CMAKE_CURRENT_SOURCE_DIR}}/opts.h)
set(CMAKE_INSTALL_PREFIX "{self.dir / 'late'}" CACHE PATH "" FORCE)
""")
        self._configure("-DCMAKE_INSTALL_PREFIX=")
        built = self._build("sbom")
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        self.assertIn(self._installed_digest(),
                      (self.build / "demo-1.cdx.json").read_text())

    def test_full_docdir_without_docdir(self):
        self._project("""
set(CMAKE_INSTALL_FULL_DOCDIR "/opt/docs/demo")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    TARGETS demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""")
        cml = self.src / "CMakeLists.txt"
        cml.write_text(cml.read_text().replace("include(GNUInstallDirs)\n",
                                               ""))
        self._configure(f"-DCMAKE_INSTALL_PREFIX={self.dir / 'prefix'}")
        dest = self.dir / "dest"
        built = self._build("install-sbom", env=dict(self.env,
                                                     DESTDIR=str(dest)))
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        docdir = Path(str(dest) + "/opt/docs/demo")
        self.assertTrue((docdir / "demo-1.cdx.json").is_file(),
                        sorted(dest.rglob("*")))

    def test_full_docdir_override_after_gnuinstalldirs(self):
        self._project("""
set(CMAKE_INSTALL_FULL_DOCDIR "/opt/docs/demo")
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    TARGETS demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""")
        self._configure(f"-DCMAKE_INSTALL_PREFIX={self.dir / 'prefix'}")
        dest = self.dir / "dest"
        built = self._build("install-sbom", env=dict(self.env,
                                                     DESTDIR=str(dest)))
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        docdir = Path(str(dest) + "/opt/docs/demo")
        self.assertTrue((docdir / "demo-1.cdx.json").is_file(),
                        sorted(dest.rglob("*")))

    def test_imported_stage_target_is_rejected(self):
        self._configure_fails("""
add_library(imp SHARED IMPORTED)
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET imp
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""", "must be a library")

    def test_skipped_install_rules_are_rejected(self):
        self._project("""
wolfssl_compliance_tooling_add_sbom(
    NAME demo
    VERSION 1
    STAGE_TARGET demo
    OPTIONS_H ${CMAKE_CURRENT_SOURCE_DIR}/opts.h)
""")
        result = run([CMAKE, "-S", str(self.src), "-B", str(self.build),
                      "-G", "Unix Makefiles",
                      "-DCMAKE_SKIP_INSTALL_RULES=ON"], env=self.env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CMAKE_SKIP_INSTALL_RULES",
                      result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
