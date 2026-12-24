#!/usr/bin/env python3
"""Tests for the shared configuration scanner (share/frontends/config_scan.py).

The scanner owns the mechanics every port-detecting frontend needs:
find a settings header candidate, expand the configuration through the
host compiler, and read one macro out of a header's text or out of a
'-dM -E' dump."""

import importlib.util
import os
import stat
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULE = os.path.join(REPO, "share", "frontends", "config_scan.py")

_spec = importlib.util.spec_from_file_location("config_scan", MODULE)
config_scan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(config_scan)


class TestMacroOn(unittest.TestCase):
    def test_bare_define_is_on(self):
        self.assertTrue(config_scan.macro_on("#define ENABLE_MQTT_TLS\n",
                                             "ENABLE_MQTT_TLS"))

    def test_value_one_is_on(self):
        self.assertTrue(config_scan.macro_on("#define X 1\n", "X"))

    def test_zero_and_n_are_off(self):
        self.assertFalse(config_scan.macro_on("#define X 0\n", "X"))
        self.assertFalse(config_scan.macro_on('#define X "n"\n', "X"))

    def test_name_must_match_exactly(self):
        self.assertFalse(config_scan.macro_on("#define XY 1\n", "X"))
        self.assertFalse(config_scan.macro_on("#define X Y\n", "XY"))

    def test_commented_out_define_is_ignored(self):
        self.assertFalse(
            config_scan.macro_on("/* #define X 1 */\n", "X"))
        self.assertFalse(
            config_scan.macro_on("// #define X 1\n", "X"))
        self.assertFalse(
            config_scan.macro_on("#define X 0 /* zero */\n", "X"))

    def test_define_inside_a_multiline_block_comment_is_ignored(self):
        # The strip runs over the whole text: a '#define' line inside a
        # multiline comment is not an active directive.
        text = "/* start\n#define X 1\nstill comment */\n#define Y 2\n"
        self.assertFalse(config_scan.macro_on(text, "X"))
        self.assertTrue(config_scan.macro_on(text, "Y"))

    def test_quoted_value_does_not_open_a_comment(self):
        self.assertTrue(config_scan.macro_on(
            '#define MSG "a/*b"\n#define X 1\n', "X"))
        self.assertTrue(config_scan.macro_on(
            '#define MSG "a/*b"\n', "MSG"))

    def test_missing_name_is_off(self):
        self.assertFalse(config_scan.macro_on("#define Y 1\n", "X"))


class TestDumpOn(unittest.TestCase):
    def test_dump_define_is_on(self):
        self.assertTrue(config_scan.dump_on("#define X 1\n", "X"))

    def test_dump_zero_is_off(self):
        self.assertFalse(config_scan.dump_on("#define X 0\n", "X"))


class TestFlagOn(unittest.TestCase):
    def test_joined_and_split_forms(self):
        self.assertTrue(config_scan.flag_on(["-DFOO", "-DBAR=1"], "FOO"))
        self.assertTrue(config_scan.flag_on(["-D", "FOO"], "FOO"))
        self.assertTrue(config_scan.flag_on(["-DBAR=1"], "BAR"))

    def test_later_undef_cancels_earlier_define(self):
        self.assertFalse(
            config_scan.flag_on(["-DFOO", "-UFOO"], "FOO"))
        self.assertTrue(config_scan.flag_on(["-UFOO", "-DFOO"], "FOO"))

    def test_undef_of_undefined_is_off(self):
        self.assertFalse(config_scan.flag_on(["-UFOO"], "FOO"))

    def test_zero_value_is_off(self):
        self.assertFalse(config_scan.flag_on(["-DFOO=0"], "FOO"))
        self.assertFalse(config_scan.flag_on(["-D", "FOO=0"], "FOO"))
        self.assertTrue(config_scan.flag_on(["-DFOO=1"], "FOO"))
        self.assertTrue(config_scan.flag_on(["-DFOO"], "FOO"))

    def test_undef_with_value_is_still_the_name(self):
        self.assertFalse(config_scan.flag_on(["-DFOO=1", "-UFOO=x"], "FOO"))


class TestSettingsFileDefines(unittest.TestCase):
    TEXT = ('#define CONFIG_WOLFMQTT_TLS 1\n'
            '#define CONFIG_WOLFMQTT_SETTINGS_FILE "samples/u.h"\n'
            '#define CONFIG_OTHER_SETTINGS_FILE "other.h"\n'
            '#define CONFIG_UNQUOTED_SETTINGS_FILE bare.h\n'
            '#define CONFIG_PLAIN 1\n')

    def test_finds_quoted_paths_in_order(self):
        self.assertEqual(
            config_scan.settings_file_defines(self.TEXT),
            ["samples/u.h", "other.h"])

    def test_unquoted_value_is_skipped(self):
        self.assertNotIn("bare.h", config_scan.settings_file_defines(
            self.TEXT))
        self.assertEqual(config_scan.settings_file_defines(
            "#define CONFIG_X_SETTINGS_FILE bare.h\n"), [])

    def test_name_filter(self):
        self.assertEqual(
            config_scan.settings_file_defines(
                self.TEXT, names=["CONFIG_OTHER_SETTINGS_FILE"]),
            ["other.h"])
        self.assertEqual(
            config_scan.settings_file_defines(self.TEXT,
                                              names=["CONFIG_NOPE"]),
            [])

    def test_symbols_pair_each_define_with_its_path(self):
        self.assertEqual(
            config_scan.settings_file_symbols(self.TEXT),
            [("CONFIG_WOLFMQTT_SETTINGS_FILE", "samples/u.h"),
             ("CONFIG_OTHER_SETTINGS_FILE", "other.h")])


class TestDepOn(unittest.TestCase):
    def test_tls_without_backend_is_yes(self):
        self.assertEqual(config_scan.dep_on(True, False), "yes")

    def test_backend_keeps_its_own_library(self):
        self.assertEqual(config_scan.dep_on(True, True), "no")
        self.assertEqual(config_scan.dep_on(False, False), "no")

    def test_without_a_tls_criterion_the_module_still_links(self):
        # A frontend that names no TLS macro (the wolfHSM shape) has no
        # way to say 'TLS on': the module links wolfSSL by default and
        # only the backend turns it off.
        self.assertEqual(config_scan.dep_on(False, False,
                                            have_tls=False), "yes")
        self.assertEqual(config_scan.dep_on(False, True,
                                            have_tls=False), "no")


class TestIsSystemInclude(unittest.TestCase):
    def test_system_prefixes(self):
        self.assertTrue(config_scan.is_system_include("/usr/include"))
        self.assertTrue(config_scan.is_system_include("/Library/x"))
        self.assertFalse(config_scan.is_system_include("/tmp/x"))
        self.assertFalse(config_scan.is_system_include("relative"))

    def test_prefix_must_end_at_a_separator(self):
        # /usrfoo is not under /usr, and a bare prefix match would call
        # it a system directory.
        self.assertFalse(config_scan.is_system_include("/usrfoo/x"))
        self.assertFalse(config_scan.is_system_include("/Libraryfoo/x"))
        self.assertTrue(config_scan.is_system_include("/usr"))

    def test_root_is_never_a_system_directory(self):
        # The build's own tree can live under a system-looking prefix
        # (containers mount at /usr/src/app): with a root, nothing at or
        # under it is skipped.
        self.assertTrue(config_scan.is_system_include("/usr/src/app/inc"))
        self.assertFalse(config_scan.is_system_include(
            "/usr/src/app/inc", root="/usr/src/app"))
        self.assertFalse(config_scan.is_system_include(
            "/usr/src/app", root="/usr/src/app"))
        self.assertFalse(config_scan.is_system_include(
            "/tmp/x", root="/tmp"))


class TestSettingsHeaderOk(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_explicit_name_is_accepted_on_its_own(self):
        path = self.write("custom.h", "/* nothing relevant */\n")
        self.assertTrue(config_scan.settings_header_ok(
            path, {"custom.h"}, ["WOLFMQTT"]))

    def test_default_name_needs_a_hint_in_the_text(self):
        unrelated = self.write("user_settings.h", "#define OTHER_LIB 1\n")
        self.assertFalse(config_scan.settings_header_ok(
            unrelated, set(), ["WOLFMQTT", "ENABLE_MQTT_TLS"]))
        related = self.write("user_settings.h",
                             "#define ENABLE_MQTT_TLS\n")
        self.assertTrue(config_scan.settings_header_ok(
            related, set(), ["WOLFMQTT", "ENABLE_MQTT_TLS"]))

    def test_non_default_unnamed_is_rejected(self):
        path = self.write("other.h", "#define WOLFMQTT 1\n")
        self.assertFalse(config_scan.settings_header_ok(
            path, set(), ["WOLFMQTT"]))


class TestReadText(unittest.TestCase):
    def test_missing_file_is_empty(self):
        self.assertEqual(config_scan.read_text("/nonexistent/x.h"), "")


class TestPreprocess(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def make_hostcc(self, name, body):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n" + body)
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return path

    def test_missing_compiler_raises(self):
        with self.assertRaises(config_scan.ScanError):
            config_scan.preprocess(os.path.join(self.d, "no-such-cc"),
                                   [], [], None)

    def test_failing_compiler_raises_with_hint(self):
        cc = self.make_hostcc("cc-fail", "echo boom >&2\nexit 1\n")
        with self.assertRaises(config_scan.ScanError) as cm:
            config_scan.preprocess(cc, [], [], None)
        self.assertIn("--hostcc", str(cm.exception))
        self.assertIn("boom", str(cm.exception))

    def test_dump_is_returned_and_arguments_are_ordered(self):
        log = os.path.join(self.d, "args.log")
        cc = self.make_hostcc(
            "cc-dump",
            'for a in "$@"; do echo "$a" >> "%s"; done\n'
            "echo '#define ENABLE_MQTT_TLS 1'\n" % log)
        header = os.path.join(self.d, "settings.h")
        with open(header, "w") as f:
            f.write("/* settings */\n")
        dump = config_scan.preprocess(cc, [os.path.join(self.d, "inc")],
                                      ["-DFOO=1"], header)
        self.assertIn("#define ENABLE_MQTT_TLS 1", dump)
        with open(log) as f:
            args = f.read().splitlines()
        # -dM -E up front, -I before the -D/-U tokens, the settings
        # header via -include, and an empty translation unit
        # (-x c /dev/null) at the end.
        self.assertEqual(args[:3],
                         ["-dM", "-E", "-DWOLFSSL_USER_SETTINGS"])
        self.assertEqual(args[3:5], ["-I", os.path.join(self.d, "inc")])
        self.assertIn("-DFOO=1", args)
        self.assertLess(args.index("-DFOO=1"), args.index("-include"))
        self.assertEqual(args[args.index("-include"):],
                         ["-include", header, "-x", "c", os.devnull])


if __name__ == "__main__":
    unittest.main()