#!/usr/bin/env python3
"""share/build/sbom.mk: no literal tabs, and the recipes it builds still run."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SBOM_MK = ROOT / "share" / "build" / "sbom.mk"
MAKE = shutil.which("make")

STUB_DRIVER = """#!/bin/sh
prev=
for a in "$@"; do
    printf '%s\\n' "$a"
    if [ "$prev" = --cflags-file ]; then cp "$a" "$STUB_OUT.cflags"; fi
    prev=$a
done > "$STUB_OUT"
printf '%s\n' "PKG_CONFIG=$PKG_CONFIG" > "$STUB_OUT.env"
"""


class NoTabTests(unittest.TestCase):
    def test_sbom_mk_has_no_literal_tab(self):
        # wolfSSL's source check rejects literal tabs in .mk files.
        for number, line in enumerate(
                SBOM_MK.read_text().splitlines(), start=1):
            self.assertNotIn("\t", line, f"sbom.mk:{number} has a tab")


class RecipeTests(unittest.TestCase):
    def setUp(self):
        if not MAKE:
            self.skipTest("make is not installed")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        driver = self.dir / "stub-driver"
        driver.write_text(STUB_DRIVER)
        driver.chmod(0o755)
        self.out = self.dir / "args.txt"

    def _make(self, body, *args, after=""):
        (self.dir / "Makefile").write_text(
            f"SBOM_DRIVER := {self.dir / 'stub-driver'}\n"
            f"{body}\n"
            f"include {SBOM_MK}\n"
            f"{after}\n")
        env = os.environ.copy()
        env.pop("PKG_CONFIG", None)
        env["STUB_OUT"] = str(self.out)
        return subprocess.run(
            [MAKE, "--no-print-directory", *args], cwd=self.dir, env=env,
            text=True, capture_output=True, check=False)

    def _args(self):
        return self.out.read_text().splitlines()

    def _cflags(self):
        return Path(f"{self.out}.cflags").read_text().splitlines()

    def test_default_target_forwards_the_driver_arguments(self):
        result = self._make(
            "SBOM_NAME := demo\n"
            "SBOM_SRCS := a.c b.c\n"
            "SBOM_CFLAGS := -DFOO=1 -DSIZE=$$(( 4 - 1 ))\n"
            "SBOM_VERSION := 1.2.3\n"
            "SBOM_DEP_VERSION := one=1 two=2\n"
            "SBOM_DEP_LIBCURL := yes\n"
            "SBOM_DEP_LIBWEBSOCKETS := no\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._args()
        self.assertEqual(args[:2], ["--name", "demo"])
        self.assertIn("--srcs-file", args)
        # The shell does the arithmetic. Make must not read $(( as a
        # variable reference.
        self.assertIn("--cflags-file", args)
        self.assertEqual(self._cflags(), ["-DFOO=1", "-DSIZE=3"])
        self.assertEqual(args[args.index("--version") + 1], "1.2.3")
        joined = " ".join(args)
        self.assertIn("--dep-version one=1 --dep-version two=2", joined)
        self.assertIn("--dep-libcurl yes", joined)
        self.assertIn("--dep-libwebsockets no", joined)
        self.assertNotIn("--lib", args)

    def test_second_target_from_call(self):
        result = self._make(
            "SBOM_NAME := demo\n"
            "SBOM_LIB := libdemo.a\n"
            "SBOM_HAL_NAME := demo-hal\n"
            "SBOM_HAL_LIB := libhal.a\n",
            "sbom-hal",
            after="$(eval $(call wolfssl_compliance_tooling_sbom_rule,"
                  "sbom-hal,SBOM_HAL_))")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._args()
        self.assertEqual(args[:2], ["--name", "demo-hal"])
        self.assertEqual(args[args.index("--lib") + 1], "libhal.a")

    def test_command_line_sbom_tab_does_not_break_the_rule(self):
        result = self._make(
            "SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n", "SBOM_TAB=x")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--lib", self._args())

    def test_shell_without_printf_stops_with_a_clear_error(self):
        false = shutil.which("false")
        if not false:
            self.skipTest("false is not installed")
        result = self._make(
            "SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n", f"SHELL={false}")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("needs a POSIX shell with printf", result.stderr)

    def test_missing_name(self):
        result = self._make("SBOM_LIB := libdemo.a\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ERROR: set SBOM_NAME", result.stdout)
        self.assertFalse(self.out.exists())

    def test_missing_composition(self):
        result = self._make("SBOM_NAME := demo\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ERROR: set SBOM_SRCS or SBOM_LIB", result.stdout)
        self.assertFalse(self.out.exists())

    def test_no_artifact_hash_stands_alone(self):
        result = self._make(
            "SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
            "SBOM_NO_ARTIFACT_HASH := 1\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SBOM_NO_ARTIFACT_HASH stands alone", result.stdout)
        self.assertFalse(self.out.exists())

    def test_no_artifact_hash_alone(self):
        result = self._make(
            "SBOM_NAME := demo\nSBOM_NO_ARTIFACT_HASH := 1\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._args()
        self.assertIn("--no-artifact-hash", args)
        self.assertNotIn("--lib", args)
        self.assertNotIn("--srcs-file", args)

    def test_empty_cflags_forwarded_with_settings_header(self):
        result = self._make(
            "SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
            "SBOM_SETTINGS_H := cfg.h\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._args()
        self.assertIn("--cflags-file", args)
        self.assertEqual([t for t in self._cflags() if t], [])
        self.assertEqual(args[args.index("--settings-h") + 1], "cfg.h")

    def test_cflags_tokens_split_like_the_compile_recipe(self):
        result = self._make(
            "SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
            "SBOM_CFLAGS := -DA=1 -DMSG=\"hello world\" -D\"__WOLFBOOT\" "
            "-DP=C:\\Users\\ci\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._cflags(),
                         ["-DA=1", "-DMSG=hello world", "-D__WOLFBOOT",
                          "-DP=C:Usersci"])
        self.assertFalse(
            (self.dir / ".sbom-wolfssl-compliance-tooling-cflags.txt").exists())

    def test_target_name_with_a_slash_stages_in_the_current_directory(self):
        result = self._make(
            "SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
            "SBOM_TARGET := out/sbom\nSBOM_CFLAGS := -DA=1\n", "out/sbom")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._cflags(), ["-DA=1"])

    def test_slash_and_underscore_targets_keep_different_stage_files(self):
        rules = (
            "A_NAME := demo\nA_LIB := libdemo.a\nA_CFLAGS := -DA=1\n"
            "B_NAME := demo\nB_LIB := libdemo.a\nB_CFLAGS := -DB=2\n"
            "$(eval $(call wolfssl_compliance_tooling_sbom_rule,out/sbom,A_))\n"
            "$(eval $(call wolfssl_compliance_tooling_sbom_rule,out_sbom,B_))\n"
        )
        result = self._make("SBOM_NAME := unused\n", "out/sbom", after=rules)
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._args()
        path_a = args[args.index("--cflags-file") + 1]
        self.assertEqual(self._cflags(), ["-DA=1"])
        result = self._make("SBOM_NAME := unused\n", "out_sbom", after=rules)
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._args()
        path_b = args[args.index("--cflags-file") + 1]
        self.assertEqual(self._cflags(), ["-DB=2"])
        self.assertIn(".out_.sbom-wolfssl-compliance-tooling-cflags.txt", path_a)
        self.assertIn(".out__sbom-wolfssl-compliance-tooling-cflags.txt", path_b)
        self.assertNotEqual(path_a, path_b)

    def test_conflicting_config_modes_are_left_to_the_driver(self):
        result = self._make(
            "SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
            "SBOM_CFLAGS := -DA=1\nSBOM_OPTIONS_H := opt.h\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._args()
        self.assertIn("--cflags-file", args)
        self.assertIn("--options-h", args)

    def test_options_header_does_not_add_empty_cflags(self):
        result = self._make(
            "SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
            "SBOM_OPTIONS_H := opt.h\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._args()
        self.assertFalse(any(a.startswith("--cflags") for a in args))
        self.assertEqual(args[args.index("--options-h") + 1], "opt.h")

    def _wolfssl_tree(self, files):
        tree = self.dir / "wolfssl"
        (tree / "wolfssl").mkdir(parents=True)
        for name, body in files.items():
            (tree / name).write_text(body)
        return tree

    def test_wolfssl_version_falls_back_to_configure_ac(self):
        tree = self._wolfssl_tree(
            {"configure.ac": "AC_INIT([wolfssl],[5.9.4],[x],[wolfssl])\n"})
        result = self._make(
            f"SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
            f"SBOM_DEP_WOLFSSL := yes\nSBOM_DEP_WOLFCRYPT := yes\n"
            f"WOLFSSL_DIR := {tree}\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        joined = " ".join(self._args())
        self.assertIn("--dep-version wolfssl=5.9.4", joined)
        self.assertIn("--dep-version wolfcrypt=5.9.4", joined)

    def test_wolfssl_dir_without_a_version_fails(self):
        tree = self._wolfssl_tree({})
        rules = (
            "HAL_NAME := demo\nHAL_LIB := libdemo.a\n"
            "HAL_DEP_WOLFSSL := yes\n"
            "$(eval $(call wolfssl_compliance_tooling_sbom_rule,sbom-hal,HAL_))\n"
        )
        result = self._make(f"SBOM_NAME := unused\nWOLFSSL_DIR := {tree}\n",
                            "sbom-hal", after=rules)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot read the wolfSSL version", result.stderr)
        self.assertIn("Set HAL_WOLFSSL_VERSION=X.Y.Z", result.stderr)
        self.assertFalse(self.out.exists())

    def _wolf_versions(self):
        return [a for a in self._args()
                if a.startswith(("wolfssl=", "wolfcrypt="))]

    def test_explicit_wolfssl_version_skips_wolfssl_dir(self):
        # wolfcrypt gets no tree version, so gen-sbom gives it 5.8.0.
        tree = self._wolfssl_tree({})
        result = self._make(
            f"SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
            f"SBOM_DEP_WOLFSSL := yes\nSBOM_DEP_WOLFCRYPT := yes\n"
            f"WOLFSSL_DIR := {tree}\nSBOM_DEP_VERSION := wolfssl=5.8.0\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._wolf_versions(), ["wolfssl=5.8.0"])

    def test_wolfssl_version_variable_still_wins(self):
        # As on master, $(2)WOLFSSL_VERSION follows SBOM_DEP_VERSION.
        base = ("SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
                "SBOM_WOLFSSL_VERSION := 5.9.4\n"
                "SBOM_DEP_VERSION := wolfssl=5.8.0\nSBOM_DEP_WOLFCRYPT := yes\n")
        for wolfssl, want in (("yes", ["wolfssl=5.8.0", "wolfssl=5.9.4",
                                       "wolfcrypt=5.9.4"]),
                              ("no", ["wolfssl=5.8.0", "wolfcrypt=5.9.4"])):
            with self.subTest(dep_wolfssl=wolfssl):
                result = self._make(base + f"SBOM_DEP_WOLFSSL := {wolfssl}\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self._wolf_versions(), want)
        result = self._make(base + "SBOM_DEP_VERSION += wolfcrypt=5.7.0\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._wolf_versions(),
                         ["wolfssl=5.8.0", "wolfcrypt=5.7.0"])

    def test_empty_wolfssl_version_reads_wolfssl_dir(self):
        tree = self._wolfssl_tree(
            {"configure.ac": "AC_INIT([wolfssl],[5.9.4],[x],[wolfssl])\n"})
        result = self._make(
            f"SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
            f"SBOM_DEP_WOLFSSL := yes\nWOLFSSL_DIR := {tree}\n"
            f"SBOM_DEP_VERSION := wolfssl=\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._wolf_versions(),
                         ["wolfssl=", "wolfssl=5.9.4"])

    def test_later_empty_version_reads_wolfssl_dir(self):
        tree = self._wolfssl_tree(
            {"configure.ac": "AC_INIT([wolfssl],[5.9.4],[x],[wolfssl])\n"})
        result = self._make(
            f"SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
            f"SBOM_DEP_WOLFSSL := yes\nSBOM_DEP_WOLFCRYPT := yes\n"
            f"WOLFSSL_DIR := {tree}\nSBOM_DEP_VERSION := wolfssl=5.8.0 "
            f"wolfssl= wolfcrypt=5.8.0 wolfcrypt=\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._wolf_versions()[-2:],
                         ["wolfssl=5.9.4", "wolfcrypt=5.9.4"])

    def test_trust_pkg_config_is_opt_in(self):
        base = "SBOM_NAME := demo\nSBOM_LIB := libdemo.a\n"
        self.assertEqual(self._make(base).returncode, 0)
        self.assertNotIn("--trust-pkg-config", self._args())
        result = self._make(base + "SBOM_TRUST_PKG_CONFIG := wolfssl libz\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._args()
        self.assertEqual(
            [args[i + 1] for i, a in enumerate(args)
             if a == "--trust-pkg-config"], ["wolfssl", "libz"])
        # The build's pkg-config reaches gen-sbom only with a trust list.
        tool = "PKG_CONFIG := /opt/it's/pkg-config\n"
        for trust, want in (("", ""), ("libz", "/opt/it's/pkg-config")):
            with self.subTest(trust=trust):
                result = self._make(
                    base + tool + f"SBOM_TRUST_PKG_CONFIG := {trust}\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(Path(f"{self.out}.env").read_text(),
                                 f"PKG_CONFIG={want}\n")


if __name__ == "__main__":
    unittest.main()
