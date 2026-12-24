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


class TestAutoSettings(CompdbCase):
    """The port-detection route: --auto-settings finds the build's
    settings header in the database, and --dep-wolfssl auto infers the
    dependency from the captured configuration. Ported from the stub
    compile-database scenarios the wolfMQTT workflow ran against
    scripts/sbom-port.sh."""

    def setUp(self):
        super().setUp()
        # A host-compiler stand-in: it ignores its arguments and prints
        # a fixed '-dM -E' dump, so inference is deterministic.
        self.hostcc = self.make_hostcc(
            "#define ENABLE_MQTT_TLS 1\n")

    def make_hostcc(self, dump):
        path = os.path.join(self.d, "hostcc")
        with open(path, "w") as f:
            f.write("#!/bin/sh\ncat <<'EOF'\n%sEOF\n" % dump)
        os.chmod(path, 0o755)
        return path

    def write(self, rel, text):
        path = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def run_port(self, *extra):
        return self.run_compdb("--name", "wolfmqtt", "--hostcc", self.hostcc,
                               *extra)

    def driver_pair(self, flag):
        argv = self.driver_argv()
        return argv[argv.index(flag) + 1] if flag in argv else None

    def test_esp_idf_settings_header_and_include_order(self):
        # user_settings.h includes <sdkconfig.h>; the -I directories must
        # reach the driver in the order the compile commands list them so
        # the capture resolves sdkconfig.h the same way the build did.
        self.write("cfg/sdkconfig.h", "#define CONFIG_FROM_SDKCONFIG 1\n")
        self.write("idfinc/user_settings.h",
                   "#include <sdkconfig.h>\n"
                   "#define ENABLE_MQTT_TLS\n")
        self.write_db([("a.c", ["-Icfg", "-Iidfinc"])])
        r = self.run_port("--auto-settings", "--tls-macro", "ENABLE_MQTT_TLS",
                          "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        settings = self.driver_pair("--settings-h")
        self.assertEqual(os.path.join(self.d, "idfinc", "user_settings.h"),
                         settings)
        argv = self.driver_argv()
        incs = [argv[i + 1] for i, a in enumerate(argv)
                if a == "--include-dir"]
        self.assertEqual([os.path.join(self.d, "cfg"),
                          os.path.join(self.d, "idfinc")], incs)
        self.assertEqual("yes", self.driver_pair("--dep-wolfssl"))

    def test_curl_backend_keeps_its_own_library(self):
        # -D tokens only, no settings header anywhere: the backend macro
        # cancels the TLS macro for the dependency.
        self.write_db([("a.c", ["-DENABLE_MQTT_TLS", "-DENABLE_MQTT_CURL"])])
        r = self.run_port("--auto-settings", "--tls-macro",
                          "ENABLE_MQTT_TLS", "--backend-macro",
                          "ENABLE_MQTT_CURL", "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIsNone(self.driver_pair("--settings-h"))
        self.assertEqual("no", self.driver_pair("--dep-wolfssl"))

    def test_later_undef_cancels_the_tls_macro(self):
        self.write_db([("a.c", ["-DENABLE_MQTT_TLS",
                                "-UENABLE_MQTT_TLS"])])
        r = self.run_port("--auto-settings", "--tls-macro",
                          "ENABLE_MQTT_TLS", "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual("no", self.driver_pair("--dep-wolfssl"))

    def test_define_to_zero_is_off(self):
        self.write_db([("a.c", ["-DENABLE_MQTT_TLS=0"])])
        r = self.run_port("--auto-settings", "--tls-macro",
                          "ENABLE_MQTT_TLS", "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual("no", self.driver_pair("--dep-wolfssl"))

    def test_inactive_define_in_settings_header_is_not_captured(self):
        # The header carries the macro under an inactive #if; a real
        # preprocessor does not see it, and the stub hostcc prints the
        # dump a correct preprocessor would produce.
        self.write("gated/user_settings.h",
                   "#if 0\n#define ENABLE_MQTT_TLS\n#endif\n"
                   "#define WOLFMQTT_GATED 1\n")
        self.hostcc = self.make_hostcc("#define WOLFMQTT_GATED 1\n")
        self.write_db([("a.c", ["-Igated"])])
        r = self.run_port("--auto-settings", "--tls-macro",
                          "ENABLE_MQTT_TLS", "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.driver_pair("--settings-h").endswith(
            os.path.join("gated", "user_settings.h")))
        self.assertEqual("no", self.driver_pair("--dep-wolfssl"))

    def test_default_header_without_a_hint_is_not_picked(self):
        # A user_settings.h that mentions neither the product nor any
        # configuration macro belongs to another library.
        self.write("other/user_settings.h", "#define OTHER_LIB 1\n")
        self.write_db([("a.c", ["-Iother"])])
        r = self.run_port("--auto-settings")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIsNone(self.driver_pair("--settings-h"))

    def test_named_header_is_accepted_without_a_hint(self):
        self.write("inc/custom-conf.h", "/* nothing relevant */\n")
        self.write_db([("a.c", ["-Iinc"])])
        r = self.run_port("--auto-settings", "--settings-header",
                          "custom-conf.h")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.driver_pair("--settings-h").endswith(
            os.path.join("inc", "custom-conf.h")))

    def test_named_settings_h_wins_over_detection(self):
        # A caller-named --settings-h stays the configuration: with
        # --auto-settings on, detection must neither replace it nor
        # blank it when it finds candidates of its own.
        named = self.write("named/user_settings.h",
                           "#define ENABLE_MQTT_TLS\n")
        self.write("inc/user_settings.h", "#define WOLFMQTT_PORT 1\n")
        self.write_db([("a.c", ["-Iinc", "-Inamed"])])
        r = self.run_port("--auto-settings", "--settings-h", named,
                          "--tls-macro", "ENABLE_MQTT_TLS",
                          "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(named, self.driver_pair("--settings-h"))

    def test_forced_header_wins_over_include_directories(self):
        forced = self.write("build/autoconf.h", "#define WOLFMQTT_CONF 1\n")
        self.write("inc/user_settings.h",
                   "#define WOLFMQTT_OTHER_SETTINGS 1\n")
        self.write_db([("a.c", ["-imacros", forced, "-Iinc"])])
        r = self.run_port("--auto-settings", "--settings-header",
                          "autoconf.h")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(forced, self.driver_pair("--settings-h"))

    def test_system_include_directories_are_not_forwarded(self):
        self.write_db([("a.c", ["-I/usr/include", "-I."])])
        r = self.run_port("--auto-settings")
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = self.driver_argv()
        incs = [argv[i + 1] for i, a in enumerate(argv)
                if a == "--include-dir"]
        self.assertNotIn("/usr/include", incs)

    def test_options_h_route_infers_from_the_header_text(self):
        # The generator records only the options header, so a -D the
        # header lacks adds no component (the old workflow's
        # 'options header ignores -D' scenario).
        opts = self.write("plain-options.h",
                          "#define WOLFMQTT_FROM_OPTIONS 1\n")
        self.write_db([("a.c", ["-DENABLE_MQTT_TLS"])])
        r = self.run_port("--options-h", opts, "--tls-macro",
                          "ENABLE_MQTT_TLS", "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual("no", self.driver_pair("--dep-wolfssl"))

    def test_print_only_reports_detection(self):
        self.write("inc/user_settings.h", "#define WOLFMQTT_PORT 1\n")
        self.write_db([("a.c", ["-Iinc"])])
        r = self.run_port("--auto-settings", "--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[settings]", r.stdout)
        self.assertIn("user_settings.h", r.stdout)

    def test_auto_dep_without_a_macro_fails(self):
        self.write_db([("a.c", [])])
        r = self.run_port("--dep-wolfssl", "auto")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--tls-macro", r.stderr)

    def test_database_includes_are_not_forwarded_without_auto_settings(self):
        # A caller that names its own header keeps exactly the capture it
        # asked for: the database's -I directories ride along only with
        # --auto-settings, so an existing caller cannot get a different
        # SBOM from them.
        self.write("inc/user_settings.h", "#define ENABLE_MQTT_TLS\n")
        self.write_db([("a.c", ["-Iinc"])])
        r = self.run_port("--settings-h",
                          os.path.join(self.d, "inc", "user_settings.h"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("--include-dir", self.driver_argv())

    def test_auto_settings_without_header_or_macro_fails(self):
        # Neither a header nor any named macro: the dependency is
        # unknown, and recording 'no' would say the build has TLS off.
        self.write_db([("a.c", ["-Iinc"])])
        r = self.run_port("--auto-settings", "--tls-macro",
                          "ENABLE_MQTT_TLS", "--dep-wolfssl", "auto")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--dep-wolfssl yes or no", r.stderr)

    def test_backend_macro_only_defaults_to_yes(self):
        # A frontend with no TLS criterion (wolfHSM links wolfCrypt
        # unless a backend replaces it): the module links wolfSSL by
        # default, and only the backend on turns the dependency off.
        self.write_db([("a.c", [])])
        r = self.run_port("--auto-settings", "--backend-macro",
                          "ENABLE_MQTT_CURL", "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual("yes", self.driver_pair("--dep-wolfssl"))
        self.write_db([("a.c", ["-DENABLE_MQTT_CURL"])])
        r = self.run_port("--auto-settings", "--backend-macro",
                          "ENABLE_MQTT_CURL", "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual("no", self.driver_pair("--dep-wolfssl"))

    def test_forced_headers_ride_with_the_capture(self):
        # A settings header's #ifdef CONFIG_... blocks take the wrong
        # branch when the build's -imacros autoconf.h is missing, so the
        # forced headers reach both the inference and the driver.
        autoconf = self.write("build/autoconf.h", "#define CONFIG_GATE 1\n")
        self.write("inc/user_settings.h",
                   "#ifdef CONFIG_GATE\n"
                   "#define ENABLE_MQTT_TLS\n"
                   "#endif\n")
        rec = os.path.join(self.d, "hostcc-argv")
        hostcc = os.path.join(self.d, "hostcc-rec")
        with open(hostcc, "w") as f:
            f.write("#!/bin/sh\n"
                    "printf '%s\\n' \"$@\" > " + rec + "\n"
                    "echo '#define ENABLE_MQTT_TLS 1'\n")
        os.chmod(hostcc, 0o755)
        self.write_db([("a.c", ["-imacros", autoconf, "-Iinc"])])
        r = self.run_compdb("--name", "t", "--hostcc", hostcc,
                            "--auto-settings", "--tls-macro",
                            "ENABLE_MQTT_TLS", "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(rec) as f:
            cap = f.read()
        self.assertIn("-imacros", cap)
        self.assertIn(autoconf, cap)
        argv = self.driver_argv()
        self.assertIn("--imacros", argv)
        self.assertEqual(autoconf, argv[argv.index("--imacros") + 1])

    def test_failing_hostcc_reports_the_flag(self):
        bad = os.path.join(self.d, "hostcc-bad")
        with open(bad, "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(bad, 0o755)
        self.write("inc/user_settings.h", "#define WOLFMQTT_PORT 1\n")
        self.write_db([("a.c", ["-Iinc"])])
        r = self.run_compdb("--name", "wolfmqtt", "--auto-settings",
                            "--hostcc", bad, "--tls-macro", "ENABLE_MQTT_TLS",
                            "--dep-wolfssl", "auto")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--hostcc", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
