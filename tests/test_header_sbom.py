#!/usr/bin/env python3
"""Tests for the header-config frontend (share/frontends/header_sbom.py).

Focus: the two product routes that carry no compile database -- the
Visual Studio route (sources from a .vcxproj, configuration from a
settings template expanded by the driver's host capture) and the
Arduino-style route (a flat, pre-expanded options header plus a source
glob). Ported from the stub-based port tests the wolfMQTT workflow used
to run against scripts/sbom-port.sh."""

import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND = os.path.join(REPO, "share", "frontends", "header_sbom.py")

_spec = importlib.util.spec_from_file_location("header_sbom", FRONTEND)
header_sbom = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(header_sbom)

# Stands in for sbom-driver: writes its argv, plus the --srcs-file and
# --cflags-file contents it was handed, to files named by STUB_OUT.
_STUB = """import os, shutil, sys
argv = sys.argv[1:]
out = os.environ['STUB_OUT']
with open(out + '.argv', 'w') as f:
    f.write('\\n'.join(argv))
if '--srcs-file' in argv:
    shutil.copy(argv[argv.index('--srcs-file') + 1], out + '.srcs')
if '--cflags-file' in argv:
    shutil.copy(argv[argv.index('--cflags-file') + 1], out + '.cflags')
"""

# A minimal Visual Studio project: two ClCompile items (one with a
# Windows-style path and a backslash), one header item that must be
# ignored, and a duplicate that must be dropped.
_VCXPROJ = """<?xml version="1.0" encoding="utf-8"?>
<Project DefaultTargets="Build">
  <ItemGroup>
    <ClCompile Include="src\\mqtt_client.c" />
    <ClCompile Include="src\\mqtt_packet.c" />
    <ClCompile Include="src\\mqtt_client.c" />
    <ClInclude Include="src\\mqtt_client.h" />
  </ItemGroup>
</Project>
"""


class HeaderCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.stub = os.path.join(self.d, "stub-driver")
        with open(self.stub, "w") as f:
            f.write("#!" + sys.executable + "\n" + _STUB)
        os.chmod(self.stub, 0o755)
        self.out = os.path.join(self.d, "stub")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def run_frontend(self, *extra):
        return subprocess.run(
            [sys.executable, FRONTEND, "--name", "wolfmqtt",
             "--driver", self.stub, *extra],
            capture_output=True, text=True,
            env=dict(os.environ, STUB_OUT=self.out))

    def argv(self):
        with open(self.out + ".argv") as f:
            return f.read().splitlines()

    def srcs(self):
        with open(self.out + ".srcs") as f:
            return [line for line in f.read().splitlines() if line]

    def cflags(self):
        with open(self.out + ".cflags") as f:
            return f.read().splitlines()

    def make_hostcc(self, name, body):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n" + body)
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return path


class TestValidation(HeaderCase):
    def test_exactly_one_config_header(self):
        r = self.run_frontend("--options-h", "x.h", "--settings-h", "y.h",
                              "--srcs-file", "s.txt")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("exactly one of --options-h and --settings-h",
                      r.stderr)

    def test_options_h_with_capture_inputs_fails(self):
        opts = self.write("opts.h", "#define A 1\n")
        r = self.run_frontend("--options-h", opts, "--cflags=-DX",
                              "--srcs-file", "s.txt")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--cflags", r.stderr)

    def test_hostcc_needs_settings_route(self):
        opts = self.write("opts.h", "#define A 1\n")
        r = self.run_frontend("--options-h", opts, "--hostcc", "cc",
                              "--srcs-file", "s.txt")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--hostcc", r.stderr)

    def test_exactly_one_source_kind(self):
        opts = self.write("opts.h", "#define A 1\n")
        r = self.run_frontend("--options-h", opts, "--src-glob", "src/*.c",
                              "--srcs-file", "s.txt")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("exactly one of --srcs-file", r.stderr)

    def test_missing_options_header_fails(self):
        # The old Arduino route refused a missing --options-h.
        r = self.run_frontend("--options-h", os.path.join(self.d, "no.h"),
                              "--src-glob", "src/*.c")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--options-h not found", r.stderr)

    def test_auto_dep_needs_a_macro(self):
        opts = self.write("opts.h", "#define A 1\n")
        r = self.run_frontend("--options-h", opts, "--src-glob", "src/*.c",
                              "--dep-wolfssl", "auto")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--tls-macro", r.stderr)


class TestArduinoRoute(HeaderCase):
    def setUp(self):
        super().setUp()
        self.write("src/mqtt_client.c", "")
        self.write("src/mqtt_packet.c", "")
        self.opts = self.write("build/wolfmqtt/options.h",
                               "#define ENABLE_MQTT_TLS\n"
                               "#define WOLFMQTT_ARDUINO 1\n")

    def arduino(self, *extra):
        return self.run_frontend("--options-h", self.opts, "--src-glob",
                                 "src/*.c", "--root", self.d, *extra)

    def test_sources_come_from_the_glob_and_header_reaches_driver(self):
        r = self.arduino()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            sorted(os.path.basename(s) for s in self.srcs()),
            ["mqtt_client.c", "mqtt_packet.c"])
        argv = self.argv()
        self.assertIn("--options-h", argv)
        self.assertNotIn("--cflags-file", argv)

    def test_dependency_inferred_from_the_header_text(self):
        r = self.arduino("--tls-macro", "ENABLE_MQTT_TLS",
                         "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = self.argv()
        self.assertEqual("yes", argv[argv.index("--dep-wolfssl") + 1])

    def test_backend_macro_keeps_the_backend_library(self):
        opts = self.write("build/tls-curl.h",
                          "#define ENABLE_MQTT_TLS\n"
                          "#define WOLFMQTT_CURL\n")
        r = self.run_frontend("--options-h", opts, "--src-glob", "src/*.c",
                              "--root", self.d, "--tls-macro",
                              "ENABLE_MQTT_TLS", "--backend-macro",
                              "WOLFMQTT_CURL", "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = self.argv()
        self.assertEqual("no", argv[argv.index("--dep-wolfssl") + 1])

    def test_glob_without_matches_fails(self):
        r = self.run_frontend("--options-h", self.opts, "--src-glob",
                              "none/*.c", "--root", self.d)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no source files match", r.stderr)


class TestVisualStudioRoute(HeaderCase):
    def setUp(self):
        super().setUp()
        # The .vcxproj names src\... relative to the project's own
        # directory (mplab/visp/), so the sources live there too: the
        # fixture must not pass over paths that do not exist.
        self.write("mplab/visp/src/mqtt_client.c", "")
        self.write("mplab/visp/src/mqtt_packet.c", "")
        self.proj = self.write("mplab/visp/wolfmqtt.vcxproj", _VCXPROJ)
        self.conf = self.write("wolfmqtt/vs_settings.h",
                               "#define WOLFMQTT_PROPERTY_CB\n")

    def vs(self, *extra):
        return self.run_frontend("--vcxproj", self.proj, "--settings-h",
                                 self.conf, "--cflags=-D_WIN32",
                                 "--include-dir", self.d, *extra)

    def test_vcxproj_sources_reach_the_driver(self):
        r = self.vs()
        self.assertEqual(r.returncode, 0, r.stderr)
        # Full paths, not basenames: every source must exist where the
        # project says it is.
        self.assertEqual(
            sorted(self.srcs()),
            sorted([os.path.join(self.d, "mplab", "visp", "src",
                                 "mqtt_client.c"),
                    os.path.join(self.d, "mplab", "visp", "src",
                                 "mqtt_packet.c")]))
        for s in self.srcs():
            self.assertTrue(os.path.isfile(s), s)

    def test_excluded_sources_are_dropped(self):
        proj = self.write(
            "mplab/visp/excl.vcxproj", """<?xml version="1.0"?>
<Project DefaultTargets="Build">
  <ItemGroup>
    <ClCompile Include="src\\built.c" />
    <ClCompile Include="src\\skipped.c">
      <ExcludedFromBuild Condition="'$(Configuration)|$(Platform)'=='Release|x64'">true</ExcludedFromBuild>
    </ClCompile>
  </ItemGroup>
</Project>
""")
        self.write("mplab/visp/src/built.c", "")
        self.write("mplab/visp/src/skipped.c", "")
        r = self.run_frontend(
            "--vcxproj", proj,
            "--settings-h", self.conf, "--cflags=-D_WIN32")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            [os.path.basename(s) for s in self.srcs()], ["built.c"])
        self.assertIn("excluded from", r.stderr)

    def test_project_dir_macro_resolves_and_unknown_macros_reject(self):
        proj = self.write(
            "mplab/visp/macros.vcxproj", """<?xml version="1.0"?>
<Project DefaultTargets="Build">
  <ItemGroup>
    <ClCompile Include="$(ProjectDir)src\\mqtt_client.c" />
  </ItemGroup>
</Project>
""")
        r = self.run_frontend("--vcxproj", proj, "--settings-h",
                              self.conf, "--cflags=-D_WIN32")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            [os.path.basename(s) for s in self.srcs()],
            ["mqtt_client.c"])

        bad = self.write(
            "mplab/visp/bad.vcxproj", """<?xml version="1.0"?>
<Project DefaultTargets="Build">
  <ItemGroup>
    <ClCompile Include="$(SolutionDir)src\\mqtt_client.c" />
  </ItemGroup>
</Project>
""")
        r = self.run_frontend("--vcxproj", bad, "--settings-h",
                              self.conf)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("$(SolutionDir)", r.stderr)
        self.assertIn("--srcs-file", r.stderr)

    def test_capture_inputs_reach_the_driver(self):
        r = self.vs()
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = self.argv()
        self.assertIn("--settings-h", argv)
        self.assertEqual(self.conf, argv[argv.index("--settings-h") + 1])
        # The driver gets the normalized capture the inference expands:
        # the -D/-U tokens in --cflags order, then the include
        # directories -- --include-dir, the CFLAGS -I dirs, the settings
        # header's own directory -- as -I pairs. No separate
        # --include-dir, which would land after the CFLAGS -I dirs and
        # reverse the inference's order.
        self.assertEqual(["-D_WIN32", "-I", self.d,
                          "-I", os.path.dirname(self.conf)],
                         self.cflags())
        self.assertNotIn("--include-dir", argv)
        # The settings route always passes a cflags file, even when the
        # capture has no -D tokens: the settings header's directory
        # still rides along, so the capture resolves the headers the
        # template includes beside itself.
        r = self.run_frontend("--vcxproj", self.proj, "--settings-h",
                              self.conf, "--driver", self.stub)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--cflags-file", self.argv())
        self.assertEqual(["-I", os.path.dirname(self.conf)], self.cflags())

    def test_undef_token_reaches_inference_and_driver_in_order(self):
        log = os.path.join(self.d, "hostcc.log")
        cc = self.make_hostcc(
            "hostcc",
            'for a in "$@"; do echo "$a" >> "%s"; done\n'
            "echo '#define NOT_TLS 1'\n" % log)
        r = self.run_frontend(
            "--vcxproj", self.proj, "--settings-h", self.conf,
            "--cflags=-DSELECT", "--cflags=-USELECT", "--hostcc", cc,
            "--tls-macro", "ENABLE_MQTT_TLS", "--dep-wolfssl", "auto",
            "--driver", self.stub)
        self.assertEqual(r.returncode, 0, r.stderr)
        # The recording keeps the ordered -D/-U pair, so a -U cancels
        # the -D exactly as inference reads it.
        self.assertEqual(self.cflags()[:2], ["-DSELECT", "-USELECT"])
        with open(log) as f:
            used = f.read().splitlines()
        self.assertIn("-DSELECT", used)
        self.assertIn("-USELECT", used)

    def test_hostcc_is_forwarded_and_used_for_inference(self):
        log = os.path.join(self.d, "hostcc.log")
        cc = self.make_hostcc(
            "hostcc",
            'for a in "$@"; do echo "$a" >> "%s"; done\n'
            "echo '#define ENABLE_MQTT_TLS 1'\n" % log)
        r = self.vs("--hostcc", cc, "--tls-macro", "ENABLE_MQTT_TLS",
                    "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(log) as f:
            used = f.read()
        self.assertIn("vs_settings.h", used)
        argv = self.argv()
        self.assertEqual("yes", argv[argv.index("--dep-wolfssl") + 1])
        self.assertEqual(cc, argv[argv.index("--hostcc") + 1])

    def test_failing_hostcc_stops_the_inference(self):
        bad = self.make_hostcc("hostcc-bad", "exit 1\n")
        r = self.vs("--hostcc", bad, "--tls-macro", "ENABLE_MQTT_TLS",
                    "--dep-wolfssl", "auto")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--hostcc", r.stderr)
        self.assertFalse(os.path.exists(self.out + ".argv"))

    def test_dependency_no_when_the_template_lacks_the_macro(self):
        cc = self.make_hostcc("hostcc-plain",
                              "echo '#define NOT_TLS 1'\n")
        r = self.vs("--hostcc", cc, "--tls-macro", "ENABLE_MQTT_TLS",
                    "--dep-wolfssl", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = self.argv()
        self.assertEqual("no", argv[argv.index("--dep-wolfssl") + 1])


class TestPrintOnly(HeaderCase):
    def test_print_only_lists_sources_without_calling_driver(self):
        self.write("src/a.c", "")
        opts = self.write("opts.h", "#define ENABLE_MQTT_TLS\n")
        r = self.run_frontend("--options-h", opts, "--src-glob", "src/*.c",
                              "--root", self.d, "--print-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("a.c", r.stdout)
        self.assertIn("options-h", r.stdout)
        self.assertFalse(os.path.exists(self.out + ".argv"))


class TestVcxprojParsing(unittest.TestCase):
    def test_no_sources_fails(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "empty.vcxproj")
            with open(path, "w") as f:
                f.write("<Project><ItemGroup>"
                        "<ClInclude Include='a.h'/></ItemGroup></Project>")
            with self.assertRaises(SystemExit) as cm:
                header_sbom.vcxproj_srcs(path)
            self.assertIn("no ClCompile", str(cm.exception))


if __name__ == "__main__":
    unittest.main()