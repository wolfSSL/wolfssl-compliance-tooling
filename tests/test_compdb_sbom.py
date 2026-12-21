#!/usr/bin/env python3
"""Tests for the compilation-database frontend (share/frontends/compdb_sbom.py)."""

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPDB = os.path.join(REPO, "share", "frontends", "compdb_sbom.py")

# Stands in for sbom-driver and writes its argv, one per line, to STUB_ARGV.
_STUB = """import os, shutil, sys
argv = sys.argv[1:]
with open(os.environ['STUB_ARGV'], 'w') as f:
    f.write('\\n'.join(argv))
if '--cflags-file' in argv:
    shutil.copy(argv[argv.index('--cflags-file') + 1],
                os.environ['STUB_ARGV'] + '.cflags')
"""


class CompdbCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.db = os.path.join(self.d, "compile_commands.json")
        self.stub = os.path.join(self.d, "stub-driver")
        with open(self.stub, "w") as f:
            f.write("#!" + sys.executable + "\n" + _STUB)
        os.chmod(self.stub, 0o755)
        self.argv_path = os.path.join(self.d, "argv.txt")

    def tearDown(self):
        self.tmp.cleanup()

    def write_db(self, entries):
        db = []
        for name, flags in entries:
            src = os.path.join(self.d, name)
            open(src, "w").close()
            db.append({"directory": self.d, "file": name,
                       "arguments": ["cc", *flags, "-c", name]})
        with open(self.db, "w") as f:
            json.dump(db, f)

    def run_compdb(self, *extra):
        return subprocess.run(
            [sys.executable, COMPDB, self.db, "--name", "t",
             "--driver", self.stub, *extra],
            capture_output=True, text=True,
            env=dict(os.environ, STUB_ARGV=self.argv_path))

    def driver_argv(self):
        with open(self.argv_path) as f:
            return f.read().splitlines()

    def driver_cflags(self):
        with open(self.argv_path + ".cflags") as f:
            return f.read().splitlines()


class TestConflictingDefines(CompdbCase):
    def test_different_values_fail(self):
        self.write_db([("a.c", ["-DFOO=10"]), ("b.c", ["-DFOO=2"])])
        r = self.run_compdb("--print-only")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FOO", r.stderr)
        self.assertIn("-DFOO=10", r.stderr)
        self.assertIn("-DFOO=2", r.stderr)
        self.assertIn("a.c", r.stderr)
        self.assertIn("b.c", r.stderr)
        self.assertIn("--include/--exclude", r.stderr)

    def test_bare_define_equals_value_one(self):
        self.write_db([("a.c", ["-DFOO"]), ("b.c", ["-DFOO=1"])])
        r = self.run_compdb("--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_empty_value_conflicts_with_bare_define(self):
        self.write_db([("a.c", ["-DFOO"]), ("b.c", ["-DFOO="])])
        r = self.run_compdb("--print-only")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FOO", r.stderr)

    def test_options_h_ignores_conflicting_defines(self):
        self.write_db([("a.c", ["-DUNIT_ID=1"]), ("b.c", ["-DUNIT_ID=2"])])
        r = self.run_compdb("--options-h", "options.h")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--options-h", self.driver_argv())

    def test_exclude_resolves_conflict(self):
        self.write_db([("a.c", ["-DFOO=10"]), ("b.c", ["-DFOO=2"])])
        r = self.run_compdb("--exclude", r"b\.c$", "--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("-DFOO=10", r.stdout)
        self.assertNotIn("-DFOO=2", r.stdout)

    def test_undef_in_one_entry_is_not_a_conflict(self):
        self.write_db([("a.c", ["-DFOO=1"]), ("b.c", ["-DFOO=1", "-UFOO"])])
        r = self.run_compdb("--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("-DFOO=1", r.stdout)

    def test_partial_defines_are_merged(self):
        self.write_db([("a.c", ["-DFOO=1", "-DONLY_A"]),
                       ("b.c", ["-DFOO=1", "-DONLY_B=2"])])
        r = self.run_compdb("--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("# 2 sources (0 included), 3 defines", r.stdout)
        for tok in ("-DFOO=1", "-DONLY_A", "-DONLY_B=2"):
            self.assertIn(tok, r.stdout)


class TestForwarding(CompdbCase):
    def test_identity_and_dependency_flags_reach_driver(self):
        self.write_db([("a.c", ["-DFOO=1"])])
        r = self.run_compdb(
            "--license-override", "GPL-3.0-or-later",
            "--license-text", "/lic.txt",
            "--supplier", "Example Inc.",
            "--component-type", "firmware",
            "--dep-wolfssl", "yes", "--dep-wolfcrypt", "yes",
            "--dep-openssl", "no",
            "--dep-libcurl", "yes", "--dep-libwebsockets", "no",
            "--dep-version", "wolfssl=5.9.2",
            "--dep-version", "wolfcrypt=5.9.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = self.driver_argv()
        pairs = list(zip(argv, argv[1:]))
        for pair in (("--license-override", "GPL-3.0-or-later"),
                     ("--license-text", "/lic.txt"),
                     ("--supplier", "Example Inc."),
                     ("--component-type", "firmware"),
                     ("--dep-wolfssl", "yes"),
                     ("--dep-wolfcrypt", "yes"),
                     ("--dep-openssl", "no"),
                     ("--dep-libcurl", "yes"),
                     ("--dep-libwebsockets", "no"),
                     ("--dep-version", "wolfssl=5.9.2"),
                     ("--dep-version", "wolfcrypt=5.9.2")):
            self.assertIn(pair, pairs)
        self.assertEqual(self.driver_cflags(), ["-DFOO=1"])

    def test_no_defines_passes_empty_cflags(self):
        self.write_db([("a.c", [])])
        r = self.run_compdb()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--cflags-file", self.driver_argv())
        self.assertEqual(self.driver_cflags(), [])

    def test_spaced_define_stays_one_token(self):
        self.write_db([("a.c", ['-DMSG="hello world"', "-DFOO=1"])])
        r = self.run_compdb()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.driver_cflags(),
                         ["-DFOO=1", '-DMSG="hello world"'])
        argv = self.driver_argv()
        self.assertFalse(
            os.path.exists(argv[argv.index("--cflags-file") + 1]))

    def test_define_with_a_line_break_fails(self):
        self.write_db([("a.c", ["-DMSG=a\nb"])])
        r = self.run_compdb()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("line break", r.stderr)

    def test_options_h_replaces_cflags(self):
        self.write_db([("a.c", ["-DFOO=1"])])
        opts = os.path.join(self.d, "options.h")
        open(opts, "w").close()
        r = self.run_compdb("--options-h", opts)
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = self.driver_argv()
        self.assertIn(("--options-h", opts), list(zip(argv, argv[1:])))
        self.assertFalse(any(a.startswith("--cflags") for a in argv), argv)

    def test_options_h_with_capture_inputs_fails(self):
        self.write_db([("a.c", ["-DFOO=1"])])
        for extra in (["--settings-h", "settings.h"], ["--include-dir", "."]):
            r = self.run_compdb("--options-h", "options.h", *extra)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("--options-h", r.stderr)
            self.assertFalse(os.path.exists(self.argv_path))


class TestRootFilter(CompdbCase):
    def write_outside(self):
        root = os.path.join(self.d, "mod")
        os.mkdir(root)
        open(os.path.join(root, "in.c"), "w").close()
        open(os.path.join(self.d, "app.c"), "w").close()
        with open(self.db, "w") as f:
            json.dump([{"directory": self.d, "file": n,
                        "arguments": ["cc", "-c", n]}
                       for n in ("mod/in.c", "app.c")], f)
        return root

    def test_filtered_out_source_is_not_warned(self):
        root = self.write_outside()
        r = self.run_compdb("--root", root, "--include", "/mod/",
                            "--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("outside --root", r.stderr)
        self.assertIn("in.c", r.stdout)

    def test_selected_source_outside_root_is_warned(self):
        root = self.write_outside()
        r = self.run_compdb("--root", root, "--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("outside --root", r.stderr)
        self.assertNotIn("app.c", r.stdout)

    def test_source_on_another_drive_is_warned(self):
        # Windows commonpath() raises ValueError for paths on two drives.
        root = self.write_outside()
        spec = importlib.util.spec_from_file_location("compdb_sbom", COMPDB)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        real_commonpath = os.path.commonpath

        def commonpath(paths):
            if any(os.path.basename(p) == "app.c" for p in paths):
                raise ValueError("Paths don't have the same drive")
            return real_commonpath(paths)

        out, err = io.StringIO(), io.StringIO()
        argv = [COMPDB, self.db, "--name", "t", "--root", root,
                "--print-only"]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(mod.os.path, "commonpath", commonpath), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            try:
                mod.main()
            except SystemExit as e:
                self.assertIn(e.code, (None, 0), err.getvalue())
        self.assertIn("outside --root", err.getvalue())
        self.assertIn("in.c", out.getvalue())
        self.assertNotIn("app.c", out.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
