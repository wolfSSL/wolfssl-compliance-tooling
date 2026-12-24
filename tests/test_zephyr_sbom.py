#!/usr/bin/env python3
"""Tests for the Zephyr frontend (share/frontends/zephyr_sbom.py).

Focus: the source set must be exactly what the west build compiled into the
module's library, and the settings capture must record the module's
configuration without Kconfig symbols or host built-ins."""

import importlib.util
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZEPHYR = os.path.join(REPO, "share", "frontends", "zephyr_sbom.py")

_spec = importlib.util.spec_from_file_location("zephyr_sbom", ZEPHYR)
zephyr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zephyr)

LIB = "modules/mod/CMakeFiles/..__mod__zephyr.dir/"
APP = "CMakeFiles/app.dir/"

# Stands in for sbom-driver: writes its argv, and the --options-h header it
# was handed, to files named by STUB_OUT.
_STUB = """import os, sys
out = os.environ['STUB_OUT']
with open(out + '.argv', 'w') as f:
    f.write('\\n'.join(sys.argv[1:]))
if '--options-h' in sys.argv:
    src = sys.argv[sys.argv.index('--options-h') + 1]
    with open(src) as f, open(out + '.opts', 'w') as g:
        g.write(src + '\\n' + f.read())
"""


class _ZephyrTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.mod = os.path.join(self.tmp.name, "mod")
        self.build = os.path.join(self.tmp.name, "build")
        os.makedirs(os.path.join(self.mod, "zephyr"))
        os.makedirs(self.build)
        self.write("zephyr/module.yml", "name: mod\n")
        for rel in ("src/core.c", "src/est.c", "src/scep.c", "zephyr/glue.c",
                    "tests/app.c"):
            self.write(rel, "")
        self.outside = os.path.join(self.tmp.name, "other.c")
        open(self.outside, "w").close()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = os.path.join(self.mod, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def write_compdb(self, entries, flags=()):
        db = [{"directory": self.build,
               "file": src if os.path.isabs(src)
               else os.path.join(self.mod, src),
               "arguments": ["cc", *flags, "-c", src],
               "output": out + os.path.basename(src) + ".obj"}
              for src, out in entries]
        path = os.path.join(self.build, "compile_commands.json")
        with open(path, "w") as f:
            json.dump(db, f)
        return path

    def run_frontend(self, *extra):
        return subprocess.run(
            [sys.executable, ZEPHYR, "--name", "mod", "--root", self.mod,
             *extra], capture_output=True, text=True,
            env=dict(os.environ, STUB_OUT=os.path.join(self.tmp.name, "stub")))

    def rels(self, entries):
        return sorted(os.path.relpath(src, self.mod) for src, _ in entries)


class TestModuleName(_ZephyrTest):
    def test_module_yml_name(self):
        self.write("zephyr/module.yml",
                   "build:\n  cmake: zephyr\nname: 'mod'  # pinned\n")
        self.assertEqual(zephyr.module_name(self.mod), "mod")

    def test_directory_name_without_module_yml_name(self):
        self.write("zephyr/module.yml", "build:\n  cmake: zephyr\n")
        self.assertEqual(zephyr.module_name(self.mod), "mod")
        os.rename(self.mod, self.mod + "-x")
        self.assertEqual(zephyr.module_name(self.mod + "-x"), "mod-x")


class TestSourceSelection(_ZephyrTest):
    def test_only_module_library_sources_under_root(self):
        compdb = self.write_compdb([
            ("src/core.c", LIB), ("src/est.c", LIB), ("zephyr/glue.c", LIB),
            ("src/core.c", LIB),
            ("tests/app.c", APP),
            ("src/scep.c", "modules/mod-extra/CMakeFiles/x.dir/"),
            (self.outside, LIB)])
        entries, outside = zephyr.compdb_entries(compdb, self.mod, "mod")
        self.assertEqual(self.rels(entries),
                         ["src/core.c", "src/core.c", "src/est.c",
                          "zephyr/glue.c"])
        self.assertEqual(outside, [self.outside])

    def test_unnormalized_build_directory(self):
        compdb = self.write_compdb([("src/core.c", LIB)])
        with open(compdb) as f:
            db = json.load(f)
        db[0]["directory"] = self.build + "/./"
        with open(compdb, "w") as f:
            json.dump(db, f)
        entries, _ = zephyr.compdb_entries(compdb, self.mod, "mod")
        self.assertEqual(self.rels(entries), ["src/core.c"])

    def test_makefile_generator_layout(self):
        compdb = self.write_compdb([("src/core.c", LIB)])
        with open(compdb) as f:
            db = json.load(f)
        db[0]["directory"] = os.path.join(self.build, "modules", "mod")
        with open(compdb, "w") as f:
            json.dump(db, f)
        entries, _ = zephyr.compdb_entries(compdb, self.mod, "mod")
        self.assertEqual(self.rels(entries), ["src/core.c"])

    def test_missing_output_field_fails(self):
        compdb = self.write_compdb([("src/core.c", LIB)])
        with open(compdb) as f:
            db = json.load(f)
        del db[0]["output"]
        with open(compdb, "w") as f:
            json.dump(db, f)
        with self.assertRaises(zephyr.ParseError):
            zephyr.compdb_entries(compdb, self.mod, "mod")

    def test_no_module_entries_fails(self):
        compdb = self.write_compdb([("src/core.c", APP)])
        r = self.run_frontend("--compdb", compdb, "--print-only")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--module-name", r.stderr)

    def test_target_selects_app_sources(self):
        compdb = self.write_compdb([
            ("src/core.c", APP), ("src/est.c", APP), ("src/scep.c", LIB),
            ("src/core.c", "CMakeFiles/app_extra.dir/"),
            (self.outside, APP)])
        entries, outside = zephyr.compdb_entries(compdb, self.mod, "mod",
                                                 "app")
        self.assertEqual(self.rels(entries), ["src/core.c", "src/est.c"])
        self.assertEqual(outside, [self.outside])
        r = self.run_frontend("--compdb", compdb, "--target", "app",
                              "--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("# mod: 2 sources", r.stdout)

    def test_target_without_entries_fails(self):
        compdb = self.write_compdb([("src/core.c", LIB)])
        r = self.run_frontend("--compdb", compdb, "--target", "app",
                              "--print-only")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("target 'app'", r.stderr)

    def test_source_outside_root_is_warned(self):
        compdb = self.write_compdb([("src/core.c", LIB), (self.outside, LIB)])
        r = self.run_frontend("--compdb", compdb, "--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("outside --root", r.stderr)
        self.assertNotIn("other.c", r.stdout)


class TestCommandSplitting(unittest.TestCase):
    def test_windows_rules(self):
        cmd = ('C:\\sdk\\gcc.exe -DSTR=\\"x\\" -DX="a b" '
               '-I"C:\\My Dir" -c a.c')
        self.assertEqual(zephyr.split_windows_command(cmd), [
            "C:\\sdk\\gcc.exe", '-DSTR="x"', "-DX=a b", "-IC:\\My Dir",
            "-c", "a.c"])
        self.assertEqual(zephyr.split_windows_command('a\\\\"b c" d'),
                         ["a\\b c", "d"])


class TestDefines(unittest.TestCase):
    def entry(self, *flags):
        return ("x.c", {"arguments": ["cc", "-c", "x.c", *flags]})

    def test_bare_define_equals_value_one_and_last_wins(self):
        self.assertEqual(
            zephyr._defines([self.entry("-DA", "-UB", "-DB=2", "-D"),
                             self.entry("-DA=1")]),
            ["-D", "A=1", "-D", "B=2"])

    def test_define_and_undefine_disagree(self):
        with self.assertRaises(zephyr.ParseError):
            zephyr._defines([self.entry("-DA"), self.entry("-UA")])


class TestPullsZephyr(_ZephyrTest):
    def test_directive_whitespace_variants_are_matched(self):
        # Valid C allows whitespace around '#' and 'include' and after
        # the bracket; a miss would hand the header to the host.
        self.assertTrue(zephyr.pulls_zephyr(
            self.write("inc/a.h", "# include  <zephyr/net/socket.h>\n")))
        self.assertTrue(zephyr.pulls_zephyr(
            self.write("inc/b.h", '#include   "zephyr/net/socket.h"\n')))

    def test_plain_text_mention_is_not_a_directive(self):
        self.assertFalse(zephyr.pulls_zephyr(
            self.write("inc/c.h", "// see <zephyr/net/socket.h>\n")))


class TestUserSettings(_ZephyrTest):
    def setUp(self):
        super().setUp()
        self.autoconf = os.path.join(self.build, "autoconf.h")
        with open(self.autoconf, "w") as f:
            f.write("#define CONFIG_MOD_X 1\n")
        self.toolchain = os.path.join(self.build, "toolchain.h")
        with open(self.toolchain, "w") as f:
            f.write("#define TOOLCHAIN_ONLY 1\n")
        self.write("cfg/extra.h", "#define HAVE_Y 2\n")
        self.settings = self.write(
            "zephyr/user_settings.h",
            "#ifdef CONFIG_MOD_X\n#define HAVE_X 1\n#endif\n"
            "#ifdef MOD_DEBUG\n#define HAVE_DEBUG_LOG 1\n#endif\n"
            "#ifdef TOOLCHAIN_ONLY\n#define SAW_TOOLCHAIN 1\n#endif\n"
            "#ifdef __STDC_VERSION__\n#define HAVE_C99 1\n#endif\n"
            "#include SETTINGS_FILE\n")
        self.flags = ["-std=c89", "-DMOD_DEBUG", '-DSETTINGS_FILE="extra.h"',
                      "-imacros", self.autoconf, f"-imacros{self.toolchain}",
                      "-I", os.path.join(self.mod, "cfg"),
                      "-o", "core.c.obj", "-MD", "-MF", "core.c.d"]

    def capture(self, flags, *extra):
        compdb = self.write_compdb([("src/core.c", LIB)], flags)
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--user-settings", self.settings, *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.split("macros from", 1)[1]

    def test_build_compiler_and_flags(self):
        macros = self.capture(self.flags)
        for line in ("#define HAVE_X 1", "#define HAVE_Y 2",
                     "#define HAVE_DEBUG_LOG 1", "#define MOD_DEBUG 1",
                     '#define SETTINGS_FILE "extra.h"',
                     "#define SAW_TOOLCHAIN 1"):
            self.assertIn(line, macros)
        for name in ("CONFIG_MOD_X", "TOOLCHAIN_ONLY", "HAVE_C99",
                     "__STDC__", "__VERSION__"):
            self.assertNotIn(name, macros)

    def test_hostcc_keeps_only_portable_flags(self):
        macros = self.capture(self.flags, "--hostcc", "cc")
        for line in ("#define HAVE_X 1", "#define HAVE_Y 2",
                     "#define MOD_DEBUG 1", "#define HAVE_C99 1"):
            self.assertIn(line, macros)
        self.assertNotIn("SAW_TOOLCHAIN", macros)

    def test_joined_flag_forms(self):
        flags = ["-DMOD_DEBUG", '-DSETTINGS_FILE="extra.h"',
                 f"-imacros{self.autoconf}",
                 f"-I{os.path.join(self.mod, 'cfg')}"]
        macros = self.capture(flags)
        self.assertIn("#define HAVE_X 1", macros)
        self.assertIn("#define HAVE_Y 2", macros)

    def test_command_string_form(self):
        compdb = self.write_compdb([("src/core.c", LIB)], self.flags)
        with open(compdb) as f:
            db = json.load(f)
        db[0]["command"] = shlex.join(db[0].pop("arguments"))
        with open(compdb, "w") as f:
            json.dump(db, f)
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--user-settings", self.settings)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("#define MOD_DEBUG 1", r.stdout)
        self.assertIn('#define SETTINGS_FILE "extra.h"', r.stdout)

    def test_force_included_header_is_still_recorded(self):
        macros = self.capture(self.flags + ["-include", self.settings])
        self.assertIn("#define HAVE_X 1", macros)
        self.assertIn("#define HAVE_Y 2", macros)

    def test_defines_merge_across_entries(self):
        compdb = self.write_compdb([("src/core.c", LIB)], self.flags)
        with open(compdb) as f:
            db = json.load(f)
        other = dict(db[0], file=os.path.join(self.mod, "src/est.c"),
                     output=LIB + "est.c.obj",
                     arguments=db[0]["arguments"] + ["-DEST_ONLY",
                                                     "-UMOD_DEBUG"])
        with open(compdb, "w") as f:
            json.dump(db + [other], f)
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--user-settings", self.settings)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("disagree on MOD_DEBUG", r.stderr)
        other["arguments"] = other["arguments"][:-1]
        with open(compdb, "w") as f:
            json.dump(db + [other], f)
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--user-settings", self.settings)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("#define EST_ONLY 1", r.stdout)
        self.assertIn("#define MOD_DEBUG 1", r.stdout)

    def test_same_source_in_two_targets_disagrees(self):
        compdb = self.write_compdb([("src/core.c", LIB)], self.flags)
        with open(compdb) as f:
            db = json.load(f)
        other = dict(db[0], output=LIB.replace("mod__zephyr", "mod_b")
                     + "core.c.obj",
                     arguments=db[0]["arguments"] + ["-UMOD_DEBUG"])
        with open(compdb, "w") as f:
            json.dump(db + [other], f)
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--user-settings", self.settings)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("disagree on MOD_DEBUG", r.stderr)
        r = self.run_frontend("--compdb", compdb, "--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("# mod: 1 sources", r.stdout)

    def test_header_already_included_as_copy_fails(self):
        text = "#ifndef US_H\n#define US_H\n#define HAVE_X 1\n#endif\n"
        self.write("zephyr/user_settings.h", text)
        copy = os.path.join(self.build, "user_settings.h")
        with open(copy, "w") as f:
            f.write(text)
        compdb = self.write_compdb([("src/core.c", LIB)],
                                   ["-include", copy])
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--user-settings", self.settings)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("adds no macros", r.stderr)

    def test_asm_entry_first_is_skipped(self):
        self.write("src/start.S", "")
        compdb = self.write_compdb([("src/start.S", LIB),
                                    ("src/core.c", LIB)], self.flags)
        with open(compdb) as f:
            db = json.load(f)
        db[0]["arguments"] = ["/nonexistent/as", "-c", "src/start.S"]
        with open(compdb, "w") as f:
            json.dump(db, f)
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--user-settings", self.settings)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("#define HAVE_X 1", r.stdout)

    def test_compiler_launcher_is_skipped(self):
        launcher = os.path.join(self.tmp.name, "ccache")
        with open(launcher, "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(launcher, 0o755)
        compdb = self.write_compdb([("src/core.c", LIB)], self.flags)
        with open(compdb) as f:
            db = json.load(f)
        db[0]["arguments"].insert(0, launcher)
        with open(compdb, "w") as f:
            json.dump(db, f)
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--user-settings", self.settings)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("#define HAVE_X 1", r.stdout)
        self.assertIn("#define MOD_DEBUG 1", r.stdout)

    def test_hostcc_needs_user_settings(self):
        compdb = self.write_compdb([("src/core.c", LIB)])
        r = self.run_frontend("--compdb", compdb, "--hostcc", "cc")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--hostcc only applies", r.stderr)

    def test_response_file_fails(self):
        compdb = self.write_compdb([("src/core.c", LIB)], ["@flags.rsp"])
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--user-settings", self.settings)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("response file", r.stderr)

    def test_missing_compiler_is_an_error(self):
        compdb = self.write_compdb([("src/core.c", LIB)], self.flags)
        with open(compdb) as f:
            db = json.load(f)
        db[0]["arguments"][0] = "/nonexistent/cc"
        with open(compdb, "w") as f:
            json.dump(db, f)
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--user-settings", self.settings)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("ERROR: cannot run", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_options_h_excludes_user_settings(self):
        compdb = self.write_compdb([("src/core.c", LIB)])
        r = self.run_frontend("--compdb", compdb, "--options-h", "o.h",
                              "--user-settings", self.settings)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("only one of", r.stderr)


class TestDriverForwarding(_ZephyrTest):
    def run_main(self, extra, flags=()):
        stub = os.path.join(self.tmp.name, "stub-driver.py")
        with open(stub, "w") as f:
            f.write(f"#!{sys.executable}\n" + _STUB)
        os.chmod(stub, 0o755)
        compdb = self.write_compdb([("src/core.c", LIB)], flags)
        r = self.run_frontend("--compdb", compdb, "--driver", stub, *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.tmp.name, "stub.argv")) as f:
            return f.read().splitlines()

    def test_identity_license_and_dependency_flags(self):
        argv = self.run_main([
            "--license-override", "GPL-3.0-or-later",
            "--license-text", "LICENSE.txt",
            "--supplier", "Example Inc.",
            "--component-type", "firmware",
            "--dep-wolfssl", "yes", "--dep-wolfcrypt", "yes",
            "--dep-openssl", "no",
            "--dep-libcurl", "yes", "--dep-libwebsockets", "no",
            "--dep-version", "wolfssl=5.9.2",
            "--dep-version", "wolfcrypt=5.9.2"])
        pairs = list(zip(argv, argv[1:]))
        for pair in (("--license-override", "GPL-3.0-or-later"),
                     ("--license-text", "LICENSE.txt"),
                     ("--supplier", "Example Inc."),
                     ("--component-type", "firmware"),
                     ("--dep-wolfssl", "yes"),
                     ("--dep-wolfcrypt", "yes"),
                     ("--dep-openssl", "no"),
                     ("--dep-libcurl", "yes"),
                     ("--dep-libwebsockets", "no"),
                     ("--dep-version", "wolfssl=5.9.2"),
                     ("--dep-version", "wolfcrypt=5.9.2"),
                     ("--root", self.mod)):
            self.assertIn(pair, pairs)
        self.assertIn("--source-only", argv)

    def test_header_undefining_tls_turns_the_dependency_off(self):
        # The captured lines are the final state of the -D flags and
        # the settings header together: the header undefines the -D the
        # build passed, so the dependency follows the header, not the
        # flag.
        settings = self.write("zephyr/undef_tls.h",
                              "#undef ENABLE_MQTT_TLS\n")
        argv = self.run_main(
            ["--user-settings", settings, "--tls-macro",
             "ENABLE_MQTT_TLS", "--dep-wolfssl", "auto"],
            ["-DENABLE_MQTT_TLS"])
        self.assertIn(("--dep-wolfssl", "no"), list(zip(argv, argv[1:])))

    def test_options_h_replaces_source_only(self):
        opts = self.write("options.h", "#define HAVE_X 1\n")
        argv = self.run_main(["--options-h", opts])
        self.assertIn(("--options-h", opts), list(zip(argv, argv[1:])))
        self.assertNotIn("--source-only", argv)

    def test_user_settings_header_reaches_driver(self):
        settings = self.write("zephyr/user_settings.h", "#define HAVE_X 1\n")
        argv = self.run_main(["--user-settings", settings], ["-DMOD_DEBUG"])
        self.assertNotIn("--source-only", argv)
        with open(os.path.join(self.tmp.name, "stub.opts")) as f:
            path, text = f.read().split("\n", 1)
        self.assertIn("#define HAVE_X 1", text)
        self.assertIn("#define MOD_DEBUG 1", text)
        self.assertFalse(os.path.exists(path), "temporary header left behind")


class TestAutoConfig(_ZephyrTest):
    """--auto-config finds the module's configuration in the compile
    database instead of taking a named settings header. Ported from the
    stub Zephyr scenarios the wolfMQTT workflow ran against
    scripts/sbom-port.sh."""

    def run_auto(self, extra, flags=()):
        stub = os.path.join(self.tmp.name, "stub-driver.py")
        with open(stub, "w") as f:
            f.write(f"#!{sys.executable}\n" + _STUB)
        os.chmod(stub, 0o755)
        compdb = self.write_compdb([("src/core.c", LIB)], flags)
        r = self.run_frontend("--compdb", compdb, "--driver", stub, *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.tmp.name, "stub.argv")) as f:
            argv = f.read().splitlines()
        opts = ""
        opts_path = os.path.join(self.tmp.name, "stub.opts")
        if os.path.exists(opts_path):
            with open(opts_path) as f:
                opts = f.read()
        return argv, opts

    def test_settings_header_found_via_include_dir(self):
        self.write("inc/user_settings.h",
                   "#define ENABLE_MQTT_TLS\n"
                   "#define WOLFMQTT_PORT_SETTINGS 1\n")
        argv, opts = self.run_auto(
            ["--auto-config", "--tls-macro", "ENABLE_MQTT_TLS",
             "--dep-wolfssl", "auto"],
            flags=["-DWOLFMQTT_ZEPHYR",
                   "-I", os.path.join(self.mod, "inc")])
        # The capture ran on the detected header, and the TLS macro it
        # proved drove the dependency.
        self.assertIn("#define ENABLE_MQTT_TLS", opts)
        self.assertIn("#define WOLFMQTT_PORT_SETTINGS 1", opts)
        self.assertIn(("--dep-wolfssl", "yes"), list(zip(argv, argv[1:])))

    def test_kconfig_settings_file_with_zephyr_header_is_synthesized(self):
        # CONFIG_MOD_TLS lives in autoconf.h and the sample settings
        # header is nested and includes a Zephyr header, so the host
        # compiler must never be asked to preprocess it; the proof from
        # the text scan is recorded in a synthesized flat header.
        autoconf = os.path.join(self.build, "autoconf.h")
        with open(autoconf, "w") as f:
            f.write('#define CONFIG_MOD_TLS 1\n'
                    '#define CONFIG_MOD_SETTINGS_FILE '
                    '"samples/client_tls/user_settings.h"\n')
        self.write("nested/samples/client_tls/user_settings.h",
                   "#include <zephyr/net/socket_select.h>\n"
                   "#define ENABLE_MQTT_TLS\n")
        argv, opts = self.run_auto(
            ["--auto-config", "--tls-macro", "ENABLE_MQTT_TLS",
             "--kconfig-tls-macro", "CONFIG_MOD_TLS", "--backend-macro",
             "ENABLE_MQTT_CURL", "--dep-wolfssl", "auto"],
            flags=["-DWOLFMQTT_ZEPHYR", "-imacros", autoconf,
                   "-I", os.path.join(self.mod, "nested")])
        self.assertIn("#define WOLFMQTT_ZEPHYR 1", opts)
        self.assertIn("#define ENABLE_MQTT_TLS 1", opts)
        self.assertNotIn("WOLFMQTT_PORT_SETTINGS", opts)
        self.assertIn(("--dep-wolfssl", "yes"), list(zip(argv, argv[1:])))

    def test_backend_macro_in_flags_cancels_the_dependency(self):
        argv, opts = self.run_auto(
            ["--auto-config", "--tls-macro", "ENABLE_MQTT_TLS",
             "--backend-macro", "ENABLE_MQTT_CURL", "--dep-wolfssl",
             "auto"],
            flags=["-DENABLE_MQTT_TLS", "-DENABLE_MQTT_CURL"])
        self.assertIn(("--dep-wolfssl", "no"), list(zip(argv, argv[1:])))

    def test_plain_autoconf_without_tls_records_no_dependency(self):
        autoconf = os.path.join(self.build, "autoconf-plain.h")
        with open(autoconf, "w") as f:
            f.write('#define CONFIG_MOD_SETTINGS_FILE '
                    '"samples/client/user_settings.h"\n')
        self.write("nested/samples/client/user_settings.h",
                   "#include <zephyr/net/socket_select.h>\n"
                   "#define NO_FILESYSTEM\n")
        argv, opts = self.run_auto(
            ["--auto-config", "--tls-macro", "ENABLE_MQTT_TLS",
             "--dep-wolfssl", "auto"],
            flags=["-DWOLFMQTT_ZEPHYR", "-imacros", autoconf,
                   "-I", os.path.join(self.mod, "nested")])
        self.assertIn(("--dep-wolfssl", "no"), list(zip(argv, argv[1:])))
        self.assertNotIn("ENABLE_MQTT_TLS", opts)

    def test_default_header_without_a_hint_is_not_captured(self):
        self.write("inc/user_settings.h", "#define OTHER_LIB 1\n")
        argv, opts = self.run_auto(
            ["--auto-config"],
            flags=["-I", os.path.join(self.mod, "inc")])
        self.assertNotIn("OTHER_LIB", opts)
        self.assertIn("--options-h", argv)

    def test_named_header_is_accepted_without_a_hint(self):
        self.write("inc/custom-conf.h",
                   "/* nothing product-specific */\n"
                   "#define CUSTOM_CONF 1\n")
        argv, opts = self.run_auto(
            ["--auto-config", "--settings-header", "custom-conf.h"],
            flags=["-I", os.path.join(self.mod, "inc")])
        self.assertIn("--options-h", argv)

    def test_options_h_replaces_detection(self):
        opts_header = self.write("caller-options.h",
                                 "#define WOLFMQTT_FROM_OPTIONS 1\n")
        argv, opts = self.run_auto(
            ["--auto-config", "--options-h", opts_header, "--tls-macro",
             "ENABLE_MQTT_TLS", "--dep-wolfssl", "auto"],
            flags=["-DENABLE_MQTT_TLS"])
        # The caller's header is the configuration, so the -D the header
        # lacks adds no component.
        self.assertIn(("--options-h", opts_header), list(zip(argv,
                                                           argv[1:])))
        self.assertIn(("--dep-wolfssl", "no"), list(zip(argv, argv[1:])))

    def test_print_only_reports_the_detection(self):
        autoconf = os.path.join(self.build, "autoconf.h")
        with open(autoconf, "w") as f:
            f.write("#define CONFIG_MOD_TLS 1\n")
        compdb = self.write_compdb(
            [("src/core.c", LIB)],
            flags=["-imacros", autoconf])
        r = self.run_frontend("--compdb", compdb, "--print-only",
                              "--auto-config", "--kconfig-tls-macro",
                              "CONFIG_MOD_TLS", "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("synthesized configuration", r.stdout)
        self.assertIn("inferred --dep-wolfssl yes", r.stdout)

    def test_auto_dep_without_a_macro_fails(self):
        compdb = self.write_compdb([("src/core.c", LIB)])
        r = self.run_frontend("--compdb", compdb, "--auto-config",
                              "--dep-wolfssl", "auto", "--print-only")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--tls-macro", r.stderr)

    def test_auto_dep_without_a_configuration_route_fails(self):
        # The source-only route has no configuration to infer from, and
        # 'auto' is not a value the generator accepts.
        compdb = self.write_compdb([("src/core.c", LIB)])
        r = self.run_frontend("--compdb", compdb, "--dep-wolfssl", "auto",
                              "--tls-macro", "ENABLE_MQTT_TLS",
                              "--print-only")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--user-settings", r.stderr)

    def test_detected_header_setting_tls_to_zero_turns_dep_off(self):
        # The capture is the final preprocessed state: the header's 0
        # outvotes the -D the build passed.
        self.write("inc/user_settings.h", "#define ENABLE_MQTT_TLS 0\n")
        argv, _opts = self.run_auto(
            ["--auto-config", "--tls-macro", "ENABLE_MQTT_TLS",
             "--dep-wolfssl", "auto"],
            flags=["-DENABLE_MQTT_TLS", "-I",
                   os.path.join(self.mod, "inc")])
        self.assertIn(("--dep-wolfssl", "no"), list(zip(argv, argv[1:])))

    def test_kconfig_tls_macro_alone_enables_inference(self):
        autoconf = os.path.join(self.build, "autoconf.h")
        with open(autoconf, "w") as f:
            f.write("#define CONFIG_MOD_TLS 1\n")
        compdb = self.write_compdb(
            [("src/core.c", LIB)], flags=["-imacros", autoconf])
        r = self.run_frontend("--compdb", compdb, "--auto-config",
                              "--kconfig-tls-macro", "CONFIG_MOD_TLS",
                              "--dep-wolfssl", "auto", "--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("inferred --dep-wolfssl yes", r.stdout)

    def test_text_proof_does_not_outvote_the_capture(self):
        # The header is preprocessable, so the capture settles it: a TLS
        # define under an inactive #if still matches a text scan, and the
        # dependency must follow the preprocessed state, not the text.
        self.write("inc/user_settings.h",
                   "#if 0\n#define ENABLE_MQTT_TLS\n#endif\n"
                   "#define WOLFMQTT_GATED 1\n")
        argv, opts = self.run_auto(
            ["--auto-config", "--tls-macro", "ENABLE_MQTT_TLS",
             "--dep-wolfssl", "auto"],
            flags=["-I", os.path.join(self.mod, "inc")])
        self.assertIn(("--dep-wolfssl", "no"), list(zip(argv, argv[1:])))

    def test_synthesis_defines_only_the_macros_found(self):
        # One macro of a group being on must not define the rest of the
        # group: only ENABLE_MQTT_CURL was proved.
        argv, opts = self.run_auto(
            ["--auto-config", "--backend-macro", "ENABLE_MQTT_CURL",
             "--backend-macro", "ENABLE_MQTT_CURL_SSL", "--dep-wolfssl",
             "auto"],
            flags=["-DENABLE_MQTT_CURL"])
        self.assertIn("#define ENABLE_MQTT_CURL 1", opts)
        self.assertNotIn("ENABLE_MQTT_CURL_SSL", opts)
        self.assertIn(("--dep-wolfssl", "no"), list(zip(argv, argv[1:])))

    def test_module_kconfig_symbol_accepts_any_basename(self):
        # CONFIG_<MODULE>_SETTINGS_FILE names this module's header
        # whatever it is called: no basename or hint check.
        autoconf = os.path.join(self.build, "autoconf.h")
        with open(autoconf, "w") as f:
            f.write('#define CONFIG_MOD_SETTINGS_FILE '
                    '"conf/wolfmqtt-conf.h"\n')
        self.write("nested/conf/wolfmqtt-conf.h",
                   "#define WOLFMQTT_CONF_ONE 1\n")
        argv, opts = self.run_auto(
            ["--auto-config"],
            flags=["-imacros", autoconf, "-I",
                   os.path.join(self.mod, "nested")])
        self.assertIn("#define WOLFMQTT_CONF_ONE 1", opts)

    def test_detection_stops_at_the_kconfig_named_header(self):
        # The header the module's own Kconfig symbol names pulls Zephyr
        # headers: detection settles on the synthesized route instead of
        # falling through to another library's user_settings.h.
        autoconf = os.path.join(self.build, "autoconf.h")
        with open(autoconf, "w") as f:
            f.write('#define CONFIG_MOD_SETTINGS_FILE "conf/mod_conf.h"\n')
        self.write("nested/conf/mod_conf.h",
                   "#include <zephyr/net/socket.h>\n"
                   "#define MOD_NESTED 1\n")
        self.write("inc/user_settings.h",
                   "#define ENABLE_MQTT_TLS\n")
        argv, opts = self.run_auto(
            ["--auto-config", "--tls-macro", "ENABLE_MQTT_TLS",
             "--dep-wolfssl", "auto"],
            flags=["-imacros", autoconf,
                   "-I", os.path.join(self.mod, "nested"),
                   "-I", os.path.join(self.mod, "inc")])
        self.assertIn(("--dep-wolfssl", "no"), list(zip(argv, argv[1:])))
        self.assertNotIn("ENABLE_MQTT_TLS", opts)

    def test_user_settings_with_kconfig_macro_only(self):
        # --user-settings with only --kconfig-tls-macro: the capture's
        # baseline excludes the forced headers, so the Kconfig symbol is
        # the criterion -- on says yes, off says no.
        stub = os.path.join(self.tmp.name, "stub-driver.py")
        with open(stub, "w") as f:
            f.write(f"#!{sys.executable}\n" + _STUB)
        os.chmod(stub, 0o755)
        settings = self.write("zephyr/user_settings.h",
                              "#define HAVE_X 1\n")
        for symbol, want in (("1", "yes"), ("0", "no")):
            autoconf = os.path.join(self.build, "autoconf.h")
            with open(autoconf, "w") as f:
                f.write(f"#define CONFIG_MOD_TLS {symbol}\n")
            compdb = self.write_compdb(
                [("src/core.c", LIB)], flags=["-imacros", autoconf])
            r = self.run_frontend(
                "--compdb", compdb, "--driver", stub,
                "--user-settings", settings, "--kconfig-tls-macro",
                "CONFIG_MOD_TLS", "--dep-wolfssl", "auto")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(self.tmp.name, "stub.argv")) as f:
                argv = f.read().splitlines()
            self.assertIn(("--dep-wolfssl", want), list(zip(argv,
                                                            argv[1:])))


if __name__ == "__main__":
    unittest.main(verbosity=2)
