#!/usr/bin/env python3
"""wolfssl-compliance-tooling self-test.

Two layers:

  * Unit tests always run. They need no gen-sbom. They cover the path scrub, the
    version parser, and the structural validator.
  * Integration tests run when gen-sbom is found (vendored, via --gen-sbom,
    GEN_SBOM, or WOLFSSL_DIR). They cover a full generate for the source-embedded and the
    library paths, the path-scrub end to end, byte-reproducibility, and
    feature-detected forwarding of dependency and namespace flags.

Usage:
  tests/test_sbom.py [--gen-sbom PATH]
  GEN_SBOM=/path/to/gen-sbom tests/test_sbom.py
  python3 tests/test_sbom.py
"""

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHARE = os.path.join(REPO, "share")
DRIVER = os.path.join(SHARE, "sbom-driver")
VALIDATE = os.path.join(SHARE, "validate_sbom.py")

_fail = 0


def check(cond, msg):
    global _fail
    if cond:
        print(f"  ok: {msg}")
    else:
        print(f"  FAIL: {msg}", file=sys.stderr)
        _fail += 1


def load_driver_module():
    spec = importlib.util.spec_from_file_location(
        "sbom_driver", os.path.join(SHARE, "sbom-driver.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def unit_tests():
    print("[unit] scrub / version / validate")
    drv = load_driver_module()

    scrubbed = drv.scrub_defines(
        '#define PICO_SDK_PATH "/home/secret/pico-sdk"\n'
        '#define HAVE_AES 1\n')
    check("secret" not in scrubbed, "scrub removes absolute path")
    check("PICO_SDK_PATH" in scrubbed, "scrub keeps the macro name")
    check("HAVE_AES 1" in scrubbed, "scrub keeps non-path macros")

    scrubbed = drv.scrub_defines(
        '#define SDK_PATH "C:\\\\Users\\\\ci\\\\sdk"\n'
        '#define SDK_SHARE "\\\\\\\\server\\\\share\\\\sdk"\n')
    check("Users\\\\ci" not in scrubbed, "scrub removes Windows drive paths")
    check("server\\\\share" not in scrubbed, "scrub removes Windows UNC paths")
    check(scrubbed.count("<redacted-path>") == 2,
          "scrub redacts both Windows absolute paths")

    leaky = ['"/home/john smith/sdk"', '"C:\\Users\\John Smith\\sdk"',
             '/home/john smith/sdk', '"built in /home/john smith" X',
             '"/home/john smith/sdk" X', '--root /home/john smith/sdk',
             '"a \\" /home/john smith"', '/usr/bin/foo --opt 1',
             '"/etc/ssl","x y"', 'C:Usersjohnsdk', '\\buildsrvsharesdk',
             '"from C:Usersci"', '\\buildsrv\\sdk',
             'C:/Program Files (x86)/sdk', 'C:\\Users\\j\\OneDrive - Contoso',
             '/home/john @work/sdk', '"//srv/share/John Smith/sdk"',
             '/1password/John Smith', "'/home/john/sdk'",
             '"\\"/home/john/sdk\\" --x"', '"ratio /2 John Smith"',
             '/~ John/x', '/用户/张 John/sdk', '/2024 Q1/John/sdk',
             'C:\\Users\\j\\My -- John\\sdk', '/home/j/x -old/John',
             '"/home/" "John/sdk"', '/home/"John Smith"/sdk',
             "'\\srvshare John'", 'a\u2028/home/John/sdk',
             'X\t/home/John/sdk', '"/home/anne"-marie/sdk',
             '/2024/"John Smith"/sdk', '/2024 (copy)/John/sdk',
             '/home/john -Smith', '/home/x -- -John', '/!! John/sdk',
             '/home/John "Jack" Smith/sdk', '"/" "home/john"',
             "don't /home/john/sdk", "/Users/o'brien/sdk", "'x' /home/a b",
             '/home/john  smith/sdk', '"a /x/y\\"', '"/2024 - John/sdk"',
             '"//"home/john', '/"opt/My SDK"', 'C:"Program Files"\\sdk',
             "'/'home/john", '/2024 = John/x', '/2024 "John Smith"',
             '"/*/home/john/sdk"', '"\\n/home/john"', '"x" "/home/john"',
             '{"/home/john/sdk"}', 'PREFIX="/home/john/sdk"',
             '"a\\\\" "/home/john"', '///home/john/sdk', '"\\x20/home/john"',
             "'\"' \\srvsharejohn", '"x\'"\'y\' \\srvsharejohn', '/home /john',
             'PREFIX="/home" "/john"', '"\\x9C:\\\\Users\\\\john"',
             '"\\057home/john"', '"a\\\\\\n/home/john"', '"/CN=" "/home/john"',
             '"\\u002fhome/john"', '"\\x43:\\\\Users\\\\john"',
             '/* c *//home/john', 'C:Usersjohnsdk/*:*/',
             '\'ab"cd\' \\srvsharejohn "z"', '"\\042/\\x68ome/john"',
             '"//*/home/john"', '/*c*//home/john', '"\x01/home/john"',
             '-I/home/john', 'L"/home/john"',
             '"SDK installed at /opt"', '"at /" "opt"', '"? C:Usersjohn"',
             '"done?" C:Usersjohnsdk', '/* x ? C:Usersjohn */',
             '/*c*/\\srvsharejohn', '\x01\\srvsharejohn', 'use /tmp',
             'installed at /opt', 'prefix /home', "'installed at /opt'",
             'C:tmp', 'C:opt', 'done? C:Usersjohnsdk', 'c ? C:Usersjohn',
             'X /0xcafe', 'X /8lll', 'X /8lib', 'X /0xdir', '*//opt/sdk']
    check(all(drv.scrub_value(v) == "<redacted-path>" for v in leaky),
          "scrub redacts a value holding a host path as a whole")

    kept = ('#define BANNER "hello world"\n'
            '#define TIME_FMT "H:M:S"\n'
            '#define TAB "\\tabcd"\n'
            '#define OPT 1 /* on */\n'
            '#define R (SIZE /8)\n'
            '#define ARR { N /2, N /4 }\n'
            '#define AVG (SUM /COUNT)\n'
            '#define WORDS (LEN /sizeof(word32))\n'
            '#define BYTES (BITS /8u + N /0x10UL)\n'
            '#define DELIMS "/", "-"\n'
            "#define ESC '\\033'\n"
            '#define WOLFSSL_COMMON_NAME "/CN="\n'
            '#define DN "/C=US/O=wolfSSL/CN=www.wolfssl.com"\n'
            '#define C (SIZE /8) /* bits */\n'
            '#define A$B 1\n'
            '#define API "api/users/list"\n'
            '#define PATTERN "*/src/*.c"\n'
            '#define GLOB "**/assets/*.pem"\n'
            '#define SRCS */src/*.c\n')
    check(drv.scrub_defines(kept) == kept,
          "scrub keeps values that hold no path")
    check(drv.scrub_defines('#define F(a, b) a /home/x\r#define G 1\r') ==
          '#define F(a, b) <redacted-path>\n#define G 1\n',
          "scrub keeps a spaced parameter list and reads CR line ends")
    check(drv.scrub_defines('#define $SDK "/home/john"\n'
                            '#define F(a, /home/j) x\n') ==
          '#define $SDK <redacted-path>\n<redacted-path>\n',
          "scrub reads a macro name and never copies a path in it")
    check(drv.scrub_defines('#define A(x)/home/john\n') ==
          '#define A(x) <redacted-path>\n',
          "scrub reads a body that follows the parameter list directly")
    start = time.monotonic()
    drv.scrub_value("/* don't */ \"" + "\\x1b" * 40 + '"')
    check(time.monotonic() - start < 1,
          "scrub does not backtrack on an unclosed char constant")
    def best(v):
        times = []
        for _ in range(3):
            start = time.monotonic()
            drv.scrub_value(v)
            times.append(time.monotonic() - start)
        return min(times)

    for name, make, n in (
            ("a long initializer",
             lambda n: "{ " + ", ".join("N%d" % i for i in range(n)) + " }",
             1000),
            ("a long string list",
             lambda n: "{ " + ", ".join('"s%d"' % i for i in range(n)) + " }",
             500),
            ("an unclosed comment", lambda n: "/* " * n, 2000),
            ("a star run", lambda n: "*" * n, 4000),
            ("escaped apostrophes", lambda n: "x '" + "a\\'" * n, 2000),
            ("closing parens", lambda n: "x /sizeof(" + ")" * n + "x", 4000),
            ("a digit run", lambda n: "x /" + "1" * n + "x", 4000)):
        small, large = best(make(n)), best(make(4 * n))
        check(large < max(small, 0.005) * 10,
              "scrub reads %s in linear time (%.3fs, then %.3fs)"
              % (name, small, large))
    check(all(drv.scrub_value(v) == v for v in
              ('"\\x110000"', 'L"\\xDEADBEEF"', '"\\x00" "abcdef"')),
          "scrub decodes an escape too large for a character")
    check(drv.scrub_defines('#define X a\u2028/home/John\r\n#define Y 1\n') ==
          '#define X <redacted-path>\n#define Y 1\n',
          "scrub splits defines on newlines only")
    check(drv.scrub_defines('/* a */\r#define S "/home/j"\n/home/k\n') ==
          '/* a */\n#define S <redacted-path>\n<redacted-path>\n',
          "scrub splits on a bare CR and scrubs lines that are not defines")

    with tempfile.TemporaryDirectory() as d:
        vh = os.path.join(d, "version.h")
        with open(vh, "w") as f:
            f.write('#define LIBWOLFBOOT_VERSION_STRING "2.4.0"\n')
        check(drv.read_version(vh, "LIBWOLFBOOT_VERSION_STRING") == "2.4.0",
              "version parser reads the macro")
        check(drv.read_version(vh, "NOPE") == "", "version parser misses cleanly")

    print("[unit] config capture")
    # The capture must see BOTH halves of the configuration: the -D tokens and
    # the settings header that interprets them.  Regression: capturing -D
    # tokens alone against an empty translation unit dropped every derived
    # macro, so a wolfBoot SBOM listed a signing bootloader with no signature
    # algorithm.  The reverse omission (header, no -D) is equally wrong, so
    # both directions are pinned here.
    with tempfile.TemporaryDirectory() as d:
        inc = os.path.join(d, "inc")
        os.mkdir(inc)
        with open(os.path.join(inc, "derived.h"), "w") as f:
            f.write("#ifdef SIGN_ECC256\n"
                    "#define HAVE_ECC 1\n"
                    "#define ECC_CURVE 256\n"
                    "#endif\n")
        settings = os.path.join(d, "settings.h")
        with open(settings, "w") as f:
            f.write("#include <derived.h>\n")

        out = drv.capture_macros("cc", ["-DSIGN_ECC256", f"-I{inc}"],
                                 settings_h=settings)
        check("#define HAVE_ECC 1" in out,
              "capture records macros the settings header derives")
        check("#define ECC_CURVE 256" in out,
              "capture keeps derived macro values")
        check("#define SIGN_ECC256 1" in out,
              "capture still records the -D tokens themselves")

        out = drv.capture_macros("cc", [f"-I{inc}"], settings_h=settings)
        check("HAVE_ECC" not in out,
              "derived macro is absent when its -D gate is absent")

        out = drv.capture_macros("cc", ["-DSIGN_ECC256"])
        check("HAVE_ECC" not in out and "#define SIGN_ECC256 1" in out,
              "no settings header means -D tokens only (back-compatible)")
        out = drv.capture_macros("cc", ["-DSIGN_ECC256", "-D"])
        check("#define SIGN_ECC256 1" in out, "a trailing bare -D is skipped")
        out = drv.capture_macros("cc", ["-D", "-DSIGN_ECC256"])
        check("#define SIGN_ECC256 1" in out,
              "a bare -D before another flag is skipped")
        out = drv.capture_macros("cc", ["-D", "SIGN_ECC256"])
        check("#define SIGN_ECC256 1" in out, "separated '-D NAME' is kept")

        # -I may also arrive out of band, and the separated '-I dir' spelling
        # must work as well as '-Idir'.
        out = drv.capture_macros("cc", ["-DSIGN_ECC256"], settings_h=settings,
                                 include_dirs=[inc])
        check("#define HAVE_ECC 1" in out, "--include-dir feeds the capture")
        out = drv.capture_macros("cc", ["-DSIGN_ECC256", "-I", inc],
                                 settings_h=settings)
        check("#define HAVE_ECC 1" in out, "separated '-I dir' is forwarded")

        # A capture that cannot preprocess must abort, never fall back to a
        # partial dump: a silently truncated config is the failure mode this
        # whole path exists to prevent.
        with open(settings, "w") as f:
            f.write("#include <no-such-header.h>\n")
        try:
            drv.capture_macros("cc", [], settings_h=settings)
            check(False, "capture aborts when the settings header fails")
        except SystemExit:
            check(True, "capture aborts when the settings header fails")

    # CFLAGS arrive already shell-processed, so the split must not re-lex them.
    # shlex would eat the backslashes out of a Windows SDK path.
    win = r'-DPICO_SDK_PATH=C:\Users\ci\sdk -DHAVE_AES'
    check(drv.split_cflags(win) == [r'-DPICO_SDK_PATH=C:\Users\ci\sdk',
                                    '-DHAVE_AES'],
          "cflags split preserves backslashes in Windows paths")
    check(drv.is_absolute_path_token(r'C:\Users\ci\sdk'),
          "a preserved Windows path is still recognised by the scrub")

    # --cflags defaults to None so an explicit empty value is distinct from
    # an omitted flag. A compilation database with no -D flags passes
    # --cflags= and must still generate, including a --settings-h capture.
    print("[unit] empty --cflags")
    with tempfile.TemporaryDirectory() as d:
        stub = os.path.join(d, "stub-gen-sbom.py")
        captured = os.path.join(d, "captured.txt")
        with open(stub, "w", encoding="utf-8") as f:
            f.write(
                "import os, sys\n"
                "argv = sys.argv[1:]\n"
                "text = ''\n"
                "if '--options-h' in argv:\n"
                "    p = argv[argv.index('--options-h') + 1]\n"
                "    with open(p, encoding='utf-8') as src:\n"
                "        text = src.read()\n"
                "with open(os.environ['CAPTURE'], 'w', encoding='utf-8') as out:\n"
                "    out.write(text)\n"
                "sys.exit(0)\n")
        settings = os.path.join(d, "settings.h")
        with open(settings, "w", encoding="utf-8") as f:
            f.write("#define FROM_HEADER 1\n")
        lic = os.path.join(d, "LICENSE")
        with open(lic, "w", encoding="utf-8") as f:
            f.write("MIT\n")
        env = dict(os.environ, CAPTURE=captured)
        base = [sys.executable, os.path.join(SHARE, "sbom-driver.py"),
                "--name", "selftest",
                "--version", "1.0.0", "--license-file", lic,
                "--gen-sbom", stub, "--root", d, "--no-artifact-hash",
                "--cdx-out", "e.cdx.json", "--spdx-out", "e.spdx.json"]
        r = subprocess.run(base, cwd=d, capture_output=True, text=True, env=env)
        check(r.returncode != 0 and "pass one of --cflags" in r.stderr,
              "an omitted config mode still fails")
        r = subprocess.run(base + ["--settings-h", settings],
                           cwd=d, capture_output=True, text=True, env=env)
        check(r.returncode != 0 and "pass one of --cflags" in r.stderr,
              "--settings-h without --cflags still fails")
        check("only used with --cflags" in r.stderr,
              "--settings-h without --cflags warns")
        if os.path.isfile(captured):
            os.remove(captured)
        r = subprocess.run(base + ["--cflags="],
                           cwd=d, capture_output=True, text=True, env=env)
        check(r.returncode == 0,
              "empty --cflags= generates\n" + r.stderr)
        check("no -D flags" in r.stderr,
              "empty --cflags= without --settings-h warns")
        if os.path.isfile(captured):
            os.remove(captured)
        r = subprocess.run(base + ["--cflags=", "--settings-h", settings],
                           cwd=d, capture_output=True, text=True, env=env)
        text = ""
        if os.path.isfile(captured):
            with open(captured, encoding="utf-8") as f:
                text = f.read()
        check(r.returncode == 0 and "#define FROM_HEADER 1" in text,
              "empty --cflags= still captures --settings-h\n" + r.stderr)
        check("only used with --cflags" not in r.stderr,
              "empty --cflags= keeps --settings-h")
        check("no -D flags" not in r.stderr,
              "empty --cflags= with --settings-h does not warn")

        print("[unit] --cflags-file")
        toks = os.path.join(d, "cflags.txt")
        with open(toks, "w", encoding="utf-8") as f:
            f.write("-DMSG=hello world\n\n  -DPAD=1 \n"
                    "-DWIN=C:\\Users\\ci\\sdk\n")
        if os.path.isfile(captured):
            os.remove(captured)
        r = subprocess.run(base + ["--cflags-file", toks],
                           cwd=d, capture_output=True, text=True, env=env)
        text = ""
        if os.path.isfile(captured):
            with open(captured, encoding="utf-8") as f:
                text = f.read()
        check(r.returncode == 0 and "#define MSG hello world" in text,
              "--cflags-file keeps a spaced -D value\n" + r.stderr)
        check("#define PAD 1" in text,
              "--cflags-file strips whitespace around a token")
        check(drv.load_cflags(toks)[-1] == "-DWIN=C:\\Users\\ci\\sdk",
              "--cflags-file keeps backslashes")
        check("WIN" in text and "Users" not in text,
              "scrub redacts a Windows path from --cflags-file")
        with open(toks, "w", encoding="utf-8") as f:
            f.write("-DFF=a\fb\u2028c\n")
        check(drv.load_cflags(toks) == ["-DFF=a\fb\u2028c"],
              "--cflags-file splits lines on newlines only")
        with open(toks, "w", encoding="utf-8") as f:
            f.write("")
        r = subprocess.run(base + ["--cflags-file", toks],
                           cwd=d, capture_output=True, text=True, env=env)
        check(r.returncode == 0 and "no -D flags" in r.stderr,
              "empty --cflags-file generates and warns\n" + r.stderr)
        with open(toks, "w", encoding="utf-8") as f:
            f.write("-D\n-O2\n")
        r = subprocess.run(base + ["--cflags-file", toks],
                           cwd=d, capture_output=True, text=True, env=env)
        check(r.returncode == 0 and "no -D flags" in r.stderr,
              "a bare -D with no define still warns\n" + r.stderr)
        # -U tokens are kept in CFLAGS order: a later -U cancels an
        # earlier -D in the capture, exactly as in the build.
        defs, _incs = drv.parse_cflags(
            ["-DFOO", "-UFOO", "-DBAR=1", "-U", "BAZ"])
        check(defs == ["-DFOO", "-UFOO", "-DBAR=1", "-UBAZ"],
              "parse_cflags keeps -D/-U tokens in order")
        cond = os.path.join(d, "cond.h")
        with open(cond, "w", encoding="utf-8") as f:
            f.write("#ifdef SELECT\n#define FROM_HEADER 1\n#endif\n")
        with open(toks, "w", encoding="utf-8") as f:
            f.write("-DSELECT\n-USELECT\n")
        if os.path.isfile(captured):
            os.remove(captured)
        r = subprocess.run(base + ["--cflags-file", toks,
                                   "--settings-h", cond],
                           cwd=d, capture_output=True, text=True, env=env)
        text = ""
        if os.path.isfile(captured):
            with open(captured, encoding="utf-8") as f:
                text = f.read()
        check(r.returncode == 0 and "FROM_HEADER" not in text,
              "a later -U cancels an earlier -D in the capture\n"
              + r.stderr)
        r = subprocess.run(base + ["--cflags-file", toks, "--cflags=-DX"],
                           cwd=d, capture_output=True, text=True, env=env)
        check(r.returncode != 0 and "not allowed with" in r.stderr,
              "--cflags-file and --cflags are exclusive")
        r = subprocess.run(
            base + ["--cflags-file", os.path.join(d, "missing.txt")],
            cwd=d, capture_output=True, text=True, env=env)
        check(r.returncode != 0 and "does not exist" in r.stderr,
              "a missing --cflags-file fails")

    # Validator: a good CycloneDX passes with the right prefix; a wrong prefix
    # fails.
    with tempfile.TemporaryDirectory() as d:
        good = os.path.join(d, "x.cdx.json")
        with open(good, "w") as f:
            json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6",
                       "metadata": {"component": {"name": "wolftpm",
                                                  "version": "3.9.0",
                                                  "properties": [{"a": "b"}]}}},
                      f)
        rc = subprocess.call([sys.executable, VALIDATE,
                              "--name-prefix", "wolftpm", good],
                             stdout=subprocess.DEVNULL)
        check(rc == 0, "validator accepts a good CycloneDX")
        rc = subprocess.call([sys.executable, VALIDATE,
                              "--name-prefix", "wolfssh", good],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        check(rc != 0, "validator rejects a wrong name prefix")

        # wolfcrypt ships nested inside the wolfssl component, so a
        # --require-dep-version check that read only the top level would call
        # it missing.
        nested = os.path.join(d, "n.cdx.json")
        with open(nested, "w") as f:
            json.dump({
                "bomFormat": "CycloneDX", "specVersion": "1.6",
                "metadata": {"component": {"name": "wolfboot",
                                           "version": "2.9.0",
                                           "properties": [{"a": "b"}]}},
                "components": [{
                    "name": "wolfssl", "version": "5.9.1",
                    "cpe": "cpe:2.3:a:wolfssl:wolfssl:5.9.1:*:*:*:*:*:*:*",
                    "components": [{
                        "name": "wolfcrypt", "version": "5.9.1",
                        "purl": "pkg:github/wolfssl/wolfssl@v5.9.1-stable#wolfcrypt",
                    }],
                }],
            }, f)
        rc = subprocess.call([sys.executable, VALIDATE,
                              "--require-dep-version", "wolfssl",
                              "--require-dep-version", "wolfcrypt", nested],
                             stdout=subprocess.DEVNULL)
        check(rc == 0, "validator finds a nested dependency component")

        no_purl = os.path.join(d, "no-purl.cdx.json")
        with open(no_purl, "w") as f:
            json.dump({
                "bomFormat": "CycloneDX", "specVersion": "1.6",
                "metadata": {"component": {"name": "wolfboot",
                                           "version": "2.9.0",
                                           "properties": [{"a": "b"}]}},
                "components": [{
                    "name": "wolfssl", "version": "5.9.1",
                    "cpe": "cpe:2.3:a:wolfssl:wolfssl:5.9.1:*:*:*:*:*:*:*",
                    "components": [{
                        "name": "wolfcrypt", "version": "5.9.1",
                    }],
                }],
            }, f)
        rc = subprocess.call([sys.executable, VALIDATE,
                              "--require-dep-version", "wolfcrypt", no_purl],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        check(rc != 0, "validator rejects nested wolfcrypt without a PURL")

        no_cpe = os.path.join(d, "no-cpe.cdx.json")
        with open(no_cpe, "w") as f:
            json.dump({
                "bomFormat": "CycloneDX", "specVersion": "1.6",
                "metadata": {"component": {"name": "wolfboot",
                                           "version": "2.9.0",
                                           "properties": [{"a": "b"}]}},
                "components": [{
                    "name": "wolfssl", "version": "5.9.1",
                }],
            }, f)
        rc = subprocess.call([sys.executable, VALIDATE,
                              "--require-dep-version", "wolfssl", no_cpe],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        check(rc != 0, "validator still requires a CPE on wolfssl")

        spdx_na = os.path.join(d, "na.spdx.json")
        with open(spdx_na, "w") as f:
            json.dump({
                "spdxVersion": "SPDX-2.3",
                "name": "wolfhsm",
                "packages": [
                    {"name": "wolfhsm", "versionInfo": "1.5.0"},
                    {"name": "wolfssl", "versionInfo": "NOASSERTION"},
                ],
            }, f)
        rc = subprocess.call([sys.executable, VALIDATE,
                              "--require-dep-version", "wolfssl", spdx_na],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        check(rc != 0, "validator rejects SPDX NOASSERTION versionInfo")
        cdx_na = os.path.join(d, "na.cdx.json")
        with open(cdx_na, "w") as f:
            json.dump({
                "bomFormat": "CycloneDX", "specVersion": "1.6",
                "metadata": {"component": {"name": "wolfhsm",
                                           "version": "1.5.0",
                                           "properties": [{"a": "b"}]}},
                "components": [{
                    "name": "wolfssl", "version": "NOASSERTION",
                    "cpe": "cpe:2.3:a:wolfssl:wolfssl:5.9.1:*:*:*:*:*:*:*",
                }],
            }, f)
        rc = subprocess.call([sys.executable, VALIDATE,
                              "--require-dep-version", "wolfssl", cdx_na],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        check(rc != 0, "validator rejects CycloneDX NOASSERTION version")
        spdx_ok = os.path.join(d, "ok.spdx.json")
        with open(spdx_ok, "w") as f:
            json.dump({
                "spdxVersion": "SPDX-2.3",
                "name": "wolfhsm",
                "packages": [
                    {"name": "wolfhsm", "versionInfo": "1.5.0"},
                    {"name": "wolfssl", "versionInfo": "5.9.4"},
                ],
            }, f)
        rc = subprocess.call([sys.executable, VALIDATE,
                              "--require-dep-version", "wolfssl", spdx_ok],
                             stdout=subprocess.DEVNULL)
        check(rc == 0, "validator accepts a real SPDX dependency version")
        lws = os.path.join(d, "lws.cdx.json")
        with open(lws, "w") as f:
            json.dump({
                "bomFormat": "CycloneDX", "specVersion": "1.6",
                "metadata": {"component": {"name": "wolfmqtt",
                                           "version": "1.21.0",
                                           "properties": [{"a": "b"}]}},
                "components": [{
                    "name": "libwebsockets", "version": "4.3.3",
                    "purl": "pkg:github/warmcat/libwebsockets@v4.3.3",
                }],
            }, f)
        rc = subprocess.call([sys.executable, VALIDATE,
                              "--require-dep-version", "libwebsockets", lws],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        check(rc == 0, "validator accepts libwebsockets with a PURL only")

    print("[unit] user-settings contract")
    driver_py = os.path.join(SHARE, "sbom-driver.py")
    with tempfile.TemporaryDirectory() as d:
        lib = os.path.join(d, "lib.a")
        with open(lib, "wb") as f:
            f.write(b"x")
        settings = os.path.join(d, "settings.h")
        with open(settings, "w") as f:
            f.write("/* settings */\n")
        base = [sys.executable, driver_py, "--name", "selftest",
                "--version", "1.0.0", "--lib", lib, "--user-settings", settings]
        r = subprocess.run(base, capture_output=True, text=True)
        check(r.returncode != 0 and "--user-settings-include" in r.stderr,
              "user-settings requires an include directory")
        r = subprocess.run(base + ["--user-settings-include", d],
                           capture_output=True, text=True)
        check(r.returncode != 0 and "WOLFSSL_USER_SETTINGS" in r.stderr,
              "user-settings requires WOLFSSL_USER_SETTINGS")

    print("[unit] checksum source")
    with tempfile.TemporaryDirectory() as d:
        lib = os.path.join(d, "lib.a")
        with open(lib, "wb") as f:
            f.write(b"x")
        srcs = os.path.join(d, "srcs.txt")
        with open(srcs, "w") as f:
            f.write("a.c\n")
        base = [sys.executable, driver_py, "--name", "selftest",
                "--version", "1.0.0", "--cflags=-DHAVE_AES"]
        r = subprocess.run(base + ["--lib", lib, "--srcs-file", srcs],
                           capture_output=True, text=True)
        check(r.returncode != 0
              and "pass one of --lib or --srcs-file" in r.stderr,
              "lib and srcs-file together are rejected")
        r = subprocess.run(base + ["--no-artifact-hash", "--lib", lib],
                           capture_output=True, text=True)
        check(r.returncode != 0 and "stands alone" in r.stderr,
              "no-artifact-hash rejects --lib")
        r = subprocess.run(base + ["--no-artifact-hash", "--srcs-file", srcs],
                           capture_output=True, text=True)
        check(r.returncode != 0 and "stands alone" in r.stderr,
              "no-artifact-hash rejects --srcs-file")
        r = subprocess.run(base, capture_output=True, text=True)
        check(r.returncode != 0
              and "--lib, --srcs-file or --no-artifact-hash" in r.stderr,
              "a missing checksum source names all three options")

        make = shutil.which("make")
        if make:
            with open(os.path.join(d, "Makefile"), "w") as f:
                f.write("SBOM_NAME = t\nSBOM_VERSION = 1\n"
                        "SBOM_DRIVER = false\n"
                        f"include {os.path.join(SHARE, 'build', 'sbom.mk')}\n")
            r = subprocess.run([make, "-C", d, "sbom", "SBOM_SRCS=a.c",
                                "SBOM_LIB=" + lib],
                               capture_output=True, text=True)
            check(r.returncode != 0 and "but not both" in r.stdout + r.stderr,
                  "sbom.mk rejects SBOM_SRCS with SBOM_LIB")


def find_gen_sbom(explicit):
    if explicit and os.path.isfile(explicit):
        return explicit
    env = os.environ.get("GEN_SBOM")
    if env and os.path.isfile(env):
        return env
    vendored = os.path.join(SHARE, "gen-sbom")
    if os.path.isfile(vendored):
        return vendored
    wd = os.environ.get("WOLFSSL_DIR")
    if wd:
        cand = os.path.join(wd, "scripts", "gen-sbom")
        if os.path.isfile(cand):
            return cand
    return None


def run_driver(workdir, gen_sbom, extra, env=None):
    cmd = [DRIVER, "--name", "selftest", "--version", "1.0.0",
           "--license-file", os.path.join(workdir, "LICENSE"),
           "--gen-sbom", gen_sbom, "--root", workdir] + extra
    return subprocess.run(cmd, cwd=workdir, capture_output=True, text=True,
                          env=env)


def write_stub_generator(path):
    """A generator whose --help omits the feature-detected flags.

    The driver must skip --document-namespace, --dep-libz, and --dep-version
    when the generator does not advertise them, and must still run.
    """
    with open(path, "w", encoding="utf-8") as f:
        f.write(
            "import os, sys\n"
            "if '--help' in sys.argv:\n"
            "    sys.stdout.write('usage: stub\\n')\n"
            "    sys.exit(0)\n"
            "with open(os.environ['STUB_ARGV'], 'w', encoding='utf-8') as out:\n"
            "    out.write('\\n'.join(sys.argv))\n"
            "sys.exit(0)\n"
        )


def integration_tests(gen_sbom):
    print(f"[integration] gen-sbom = {gen_sbom}")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "LICENSE"), "w") as f:
            f.write("MIT License\n")
        a = os.path.join(d, "a.c")
        b = os.path.join(d, "b.c")
        for p in (a, b):
            with open(p, "w") as f:
                f.write("int f(void){return 0;}\n")
        srcs = os.path.join(d, "srcs.txt")
        with open(srcs, "w") as f:
            f.write(a + "\n" + b + "\n")

        # Source-embedded path with a path-valued define.
        r = run_driver(d, gen_sbom, [
            "--srcs-file", srcs,
            "--cflags=-DHAVE_AES -DPICO_SDK_PATH=/home/secret/sdk",
            "--cdx-out", "e.cdx.json", "--spdx-out", "e.spdx.json"])
        check(r.returncode == 0, "source-embedded generate succeeds")
        cdx = os.path.join(d, "e.cdx.json")
        check(os.path.isfile(cdx), "CycloneDX written")
        check(os.path.isfile(os.path.join(d, "e.spdx.json")), "SPDX written")
        if os.path.isfile(cdx):
            text = open(cdx).read()
            check("secret" not in text, "no host path leaks into the SBOM")
            check("PICO_SDK_PATH" in text, "config macro name retained")
            rc = subprocess.call([sys.executable, VALIDATE,
                                  "--name-prefix", "selftest", cdx],
                                 stdout=subprocess.DEVNULL)
            check(rc == 0, "generated CycloneDX validates")

        # Library path (tier R/L/S): hash a built artifact.
        lib = os.path.join(d, "libselftest.a")
        with open(lib, "wb") as f:
            f.write(b"!<arch>\n" + b"\x00" * 64)
        r = run_driver(d, gen_sbom, [
            "--lib", lib, "--cflags=-DHAVE_AES",
            "--cdx-out", "l.cdx.json", "--spdx-out", "l.spdx.json"])
        check(r.returncode == 0, "library generate succeeds")

        # A relative --settings-h resolves like -include: cwd, then -I in
        # CFLAGS, then --include-dir.
        for sub, macro in (("a", "PICK_A"), ("b", "PICK_B")):
            os.makedirs(os.path.join(d, sub, "cfg"))
            with open(os.path.join(d, sub, "cfg", "s.h"), "w") as f:
                f.write(f"#ifdef SEL\n#define {macro} 1\n#endif\n")
        for extra, want, label in (
                (["--include-dir", os.path.join(d, "b")], "PICK_B",
                 "relative --settings-h found under --include-dir"),
                ([f"--cflags=-DSEL -I{os.path.join(d, 'a')}",
                  "--include-dir", os.path.join(d, "b")], "PICK_A",
                 "relative --settings-h prefers the CFLAGS -I")):
            if not any(e.startswith("--cflags") for e in extra):
                extra = ["--cflags=-DSEL"] + extra
            r = run_driver(d, gen_sbom, [
                "--srcs-file", srcs, "--settings-h", "cfg/s.h", *extra,
                "--cdx-out", "s.cdx.json", "--spdx-out", "s.spdx.json"])
            text = open(os.path.join(d, "s.cdx.json")).read() \
                if r.returncode == 0 else r.stderr
            check(r.returncode == 0 and want in text, label)
        r = run_driver(d, gen_sbom, [
            "--srcs-file", srcs, "--cflags=-DSEL", "--settings-h", "cfg/s.h",
            "--cdx-out", "s.cdx.json", "--spdx-out", "s.spdx.json"])
        check(r.returncode != 0, "unresolvable relative --settings-h fails")

        # Reproducibility: same inputs + SOURCE_DATE_EPOCH => byte-identical.
        env = dict(os.environ, SOURCE_DATE_EPOCH="1700000000")
        outs = []
        for i in (1, 2):
            cmd = [DRIVER, "--name", "selftest", "--version", "1.0.0",
                   "--license-file", os.path.join(d, "LICENSE"),
                   "--gen-sbom", gen_sbom, "--root", d,
                   "--srcs-file", srcs, "--cflags=-DHAVE_AES",
                   "--cdx-out", f"r{i}.cdx.json", "--spdx-out", f"r{i}.spdx.json"]
            subprocess.run(cmd, cwd=d, env=env, capture_output=True, text=True)
            p = os.path.join(d, f"r{i}.cdx.json")
            outs.append(open(p).read() if os.path.isfile(p) else f"<missing {i}>")
        check(outs[0] == outs[1], "byte-reproducible CycloneDX")

        # Feature-detected forwarding. The real generator advertises the
        # flags, so the dependency version and the namespace must land in
        # the document. A stub whose --help omits them must still succeed,
        # and those flags must not appear on its command line.
        ns = "https://example.com/sbom/selftest-1.0.0"
        r = run_driver(d, gen_sbom, [
            "--lib", lib, "--cflags=-DHAVE_AES",
            "--dep-libz", "yes",
            "--dep-version", "libz=1.2.13",
            "--document-namespace", ns,
            "--cdx-out", "fwd.cdx.json", "--spdx-out", "fwd.spdx.json"])
        check(r.returncode == 0,
              "advertised dependency and namespace flags generate\n"
              + r.stderr)
        fwd = os.path.join(d, "fwd.spdx.json")
        if r.returncode == 0 and os.path.isfile(fwd):
            spdx = json.load(open(fwd, encoding="utf-8"))
            check(spdx.get("documentNamespace") == ns,
                  "document namespace is forwarded")
            blob = json.dumps(spdx)
            check("zlib" in blob and "1.2.13" in blob,
                  "libz name and version are forwarded")

        stub = os.path.join(d, "stub-gen-sbom.py")
        write_stub_generator(stub)
        argv_path = os.path.join(d, "stub-argv.txt")
        env = dict(os.environ, STUB_ARGV=argv_path)
        r = run_driver(d, stub, [
            "--lib", lib, "--cflags=-DHAVE_AES",
            "--dep-libz", "yes",
            "--dep-version", "libz=1.2.13",
            "--document-namespace", ns,
            "--cdx-out", "stub.cdx.json", "--spdx-out", "stub.spdx.json"],
            env=env)
        check(r.returncode == 0,
              "unsupported generator flags are skipped\n" + r.stderr)
        argv = []
        if os.path.isfile(argv_path):
            argv = open(argv_path, encoding="utf-8").read().splitlines()
        check("--dep-libz" not in argv, "omitted --dep-libz is not forwarded")
        check("--dep-version" not in argv,
              "omitted --dep-version is not forwarded")
        check("--document-namespace" not in argv,
              "omitted --document-namespace is not forwarded")
        check("--lib" in argv, "the library checksum source is still forwarded")

        # --no-artifact-hash is the checksum source and stands alone.
        # gen-sbom rejects it together with --lib or --srcs-file.
        r = run_driver(d, stub, [
            "--lib", lib, "--srcs-file", srcs, "--cflags=-DHAVE_AES"])
        check(r.returncode != 0
              and "pass one of --lib or --srcs-file" in r.stderr,
              "lib and srcs-file together are rejected\n" + r.stderr)
        if os.path.isfile(argv_path):
            os.remove(argv_path)
        r = run_driver(d, stub, [
            "--no-artifact-hash", "--cflags=-DHAVE_AES",
            "--cdx-out", "nah.cdx.json", "--spdx-out", "nah.spdx.json"],
            env=env)
        check(r.returncode == 0, "no-artifact-hash reaches the generator\n"
              + r.stderr)
        argv = []
        if os.path.isfile(argv_path):
            argv = open(argv_path, encoding="utf-8").read().splitlines()
        check("--no-artifact-hash" in argv, "--no-artifact-hash is forwarded")
        check("--lib" not in argv and "--srcs-file" not in argv,
              "no-artifact-hash does not forward a second checksum source")
        r = run_driver(d, stub, [
            "--lib", lib, "--no-artifact-hash", "--cflags=-DHAVE_AES"],
            env=env)
        check(r.returncode != 0 and "stands alone" in r.stderr,
              "no-artifact-hash rejects --lib\n" + r.stderr)

        settings = os.path.join(d, "settings.h")
        with open(settings, "w", encoding="utf-8") as f:
            f.write("/* settings */\n")
        if os.path.isfile(argv_path):
            os.remove(argv_path)
        r = run_driver(d, stub, [
            "--lib", lib,
            "--user-settings", settings,
            "--user-settings-include", d,
            "--user-settings-define", "WOLFSSL_USER_SETTINGS",
            "--cdx-out", "us.cdx.json", "--spdx-out", "us.spdx.json"],
            env=env)
        check(r.returncode == 0, "settings.h route is forwarded\n" + r.stderr)
        argv = []
        if os.path.isfile(argv_path):
            argv = open(argv_path, encoding="utf-8").read().splitlines()
        check(settings in argv, "settings.h path is forwarded")
        check("--user-settings-include" in argv,
              "user-settings include directory is forwarded")
        check("WOLFSSL_USER_SETTINGS" in argv,
              "WOLFSSL_USER_SETTINGS is forwarded")

        r = run_driver(d, gen_sbom, [
            "--lib", lib, "--cflags=-DHAVE_AES -DWOLFCERT_SCEP",
            "--macro-prefix", "WOLFCERT_",
            "--cdx-out", "pfx.cdx.json", "--spdx-out", "pfx.spdx.json"])
        check(r.returncode == 0, "macro prefix generates\n" + r.stderr)
        pfx = os.path.join(d, "pfx.cdx.json")
        if r.returncode == 0 and os.path.isfile(pfx):
            props = {p["name"] for p in json.load(
                open(pfx, encoding="utf-8"))["metadata"]["component"]
                ["properties"]}
            check("wolfssl:build:WOLFCERT_SCEP" in props,
                  "prefixed macro is recorded")
            check("wolfssl:build:HAVE_AES" not in props,
                  "unprefixed macro is dropped")
        if os.path.isfile(argv_path):
            os.remove(argv_path)
        r = run_driver(d, stub, [
            "--lib", lib, "--cflags=-DHAVE_AES", "--macro-prefix", "WOLFCERT_",
            "--cdx-out", "stub2.cdx.json", "--spdx-out", "stub2.spdx.json"],
            env=env)
        argv = []
        if os.path.isfile(argv_path):
            argv = open(argv_path, encoding="utf-8").read().splitlines()
        check(r.returncode == 0 and "--macro-prefix" not in argv,
              "--macro-prefix is not forwarded to a generator without it")
        check("no --macro-prefix support" in r.stderr,
              "dropping --macro-prefix prints a note")

        make = shutil.which("make")
        if make:
            mk_argv = os.path.join(d, "mk-argv.txt")
            mk_driver = os.path.join(d, "mk-driver")
            with open(mk_driver, "w") as f:
                f.write(f"#!/bin/sh\nprintf '%s\\n' \"$@\" > '{mk_argv}'\n")
            os.chmod(mk_driver, 0o755)
            with open(os.path.join(d, "Makefile"), "w") as f:
                f.write("SBOM_NAME = t\nSBOM_VERSION = 1\n"
                        f"SBOM_LIB = {lib}\nSBOM_DRIVER = {mk_driver}\n"
                        "SBOM_MACRO_PREFIX = WOLFCERT_ HAVE_\n"
                        f"include {os.path.join(SHARE, 'build', 'sbom.mk')}\n")
            r = subprocess.run([make, "-C", d, "sbom"],
                               capture_output=True, text=True)
            argv = []
            if os.path.isfile(mk_argv):
                argv = open(mk_argv, encoding="utf-8").read().splitlines()
            pairs = list(zip(argv, argv[1:]))
            check(r.returncode == 0
                  and ("--macro-prefix", "WOLFCERT_") in pairs
                  and ("--macro-prefix", "HAVE_") in pairs,
                  "sbom.mk forwards SBOM_MACRO_PREFIX\n" + r.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen-sbom", default="")
    args = ap.parse_args()

    unit_tests()
    gen_sbom = find_gen_sbom(args.gen_sbom)
    if gen_sbom:
        integration_tests(gen_sbom)
    else:
        print("[integration] SKIP: gen-sbom not found "
              "(vendored copy missing; set GEN_SBOM or WOLFSSL_DIR)")

    if _fail:
        print(f"\n{_fail} check(s) FAILED", file=sys.stderr)
        sys.exit(1)
    print("\nAll checks passed.")


if __name__ == "__main__":
    main()
