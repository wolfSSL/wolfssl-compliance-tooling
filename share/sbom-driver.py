#!/usr/bin/env python3
"""wolfssl-compliance-tooling SBOM driver - the product-neutral SBOM engine.

This is the generalized form of wolfBoot's tools/scripts/wolfboot-sbom.sh. It is
product-neutral: the name, version, root, generator, and license are all
arguments. Nothing product-specific is hard-coded. Any product front end
(autotools, CMake, plain Make, IAR, or a compilation database) produces the
inputs and hands them to this driver.

The driver covers every product tier:

  * Library (tier R/L/S): hash the built library with --lib.
  * Source-embedded (tier E, e.g. wolfBoot): hash a source set with --srcs-file.
  * As-built / FIPS / kernel module: pass --no-artifact-hash alone. The
    driver sends that flag to gen-sbom. Do not pass --lib or --srcs-file
    with it: gen-sbom accepts one checksum source and records a placeholder.
    Never substitute a source list for a certified artifact.
  * Linker / binding: record a declared dependency with --dep-wolfssl and
    friends (feature-detected against the generator).

Config (choose one):
  --cflags "..."     Raw CFLAGS. -D tokens are expanded through the host
                     compiler and scrubbed of absolute paths. An empty value
                     is a configuration with no -D tokens. Pair it with
                     --settings-h so the capture also sees the header those
                     tokens are interpreted by. CFLAGS with no -D token
                     and no --settings-h warn on stderr and still generate.
                     Omit --cflags to choose another config mode.
                     Deprecated: the string is split on whitespace, so a
                     quoted -D value with a space in it is torn apart.
  --cflags-file PATH
                     CFLAGS one token per line, read without any quoting
                     or escaping. Surrounding whitespace and blank lines
                     are dropped. Otherwise the same as --cflags.
  --options-h PATH   A pre-expanded flat #define header, used verbatim (scrubbed).
  --user-settings P  Path to wolfssl/wolfcrypt/settings.h. Also pass
                     --user-settings-include and
                     --user-settings-define WOLFSSL_USER_SETTINGS. The
                     generator walks settings.h; a user_settings.h path
                     alone records only the literals in that file.
  --source-only      No build-config macros (e.g. a Kconfig-driven build).

The macro capture runs the HOST compiler (never the cross compiler), so the SBOM
is byte-reproducible across toolchains: gcc, clang, IAR, armcl, ccrx, and xc32
all converge to the same document for the same config.

Reproducibility: captured macros are scrubbed of absolute host paths before they
reach gen-sbom (for example -DPICO_SDK_PATH=/home/you/pico-sdk from arch.mk). Use
--no-scrub to disable (debug only).
"""

import argparse
import functools
import os
import re
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
# gen-sbom's DEP_META keys; each has a --dep-KEY flag.
DEP_KEYS = ("wolfssl", "wolfcrypt", "openssl", "libz", "libcurl",
            "libwebsockets")

_ABS_PATH_POSIX = re.compile(r'^/+[^\s*/,;)\]}=]')
_ABS_PATH_WINDOWS_DRIVE = re.compile(r'^[A-Za-z]:[\\/]')
_ABS_PATH_WINDOWS_UNC = re.compile(r'^\\\\')
# Paths a recipe shell stripped of backslashes: C:Usersx, \srvshare.
_STRIPPED_DRIVE = re.compile(r'^[A-Za-z]:[^:\s]+$')
_STRIPPED_UNC = re.compile(r'^\\[^\s"]{4,}$')
# A char constant holds four characters at most, but gcc only warns.
_LITERALS = tuple(re.compile(r'"(?:[^"\\]|\\.)*"?|' + c) for c in (
    r"'(?:[^'\\]|\\(?:x[0-9A-Fa-f]+|[0-7]{1,3}|.)){0,4}'",
    r"'(?:[^'\\]|\\.)*'?"))
_ADJACENT_STRINGS = re.compile(r'"\s*"')
_QUOTE = re.compile(r'\\?["\']')
# C reads every hex digit of an escape, but one may be a drive letter.
_ESCAPES = tuple(re.compile(r'\\(?:[0-7]{1,3}|x' + h
                            + r'|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)')
                 for h in ('[0-9A-Fa-f]+', '[0-9A-Fa-f]*?(?=[A-Fa-f]:)'))
# Decoded characters kept: a slash, a slash or backslash, any printable.
_KEEP = (lambda c: c == "/", lambda c: c in "/\\",
         lambda c: c.isprintable() and not c.isspace())
_COMMENT = re.compile(r'/\*+|\*+/')
_COMMENT_START = re.compile(r'^(?:/\*+|\*+/)+')
_COMMENT_MARK = re.compile(r'/\*+|\*+/?')
# A home directory anywhere in a value, as the CI host-path grep matches it.
_USER_DIR = re.compile(r'/home/|/Users/|/root/|(?i::[\\/]+users[\\/])')
# An X.509 name such as "/CN=" or "/C=US/O=wolfSSL" is not a path.
_NAME_PART = re.compile(r'(?:/\w+=[^/\s]*)+')
# A divisor such as /8u, /0x1F, /COUNT or /sizeof(x). Other lowercase
# names are directories.
_INT_SUFFIX = r'(?:[uU](?:ll|LL|[lL])?|(?:ll|LL|[lL])[uU]?)?'
_DIVISOR = re.compile(r'/(?:(?:[0-9]+|0[xX][0-9A-F]+)' + _INT_SUFFIX
                      + r'|[A-Z0-9_]+|sizeof\([^/\\\s)]*\))[),;]*')
_OPERATOR = re.compile(r'^(?:[+*%&|^<>=?:,;)\]}]|-(?![A-Za-z]))[^/\\]*$')
_DEFINE = re.compile(r'^#define\s+([\w$]+(?:\([\w$\s,.]*\))?)'
                     r'(?:(?:(?<=\))\s*|\s+)(.*))?$')


def is_absolute_path_token(token):
    """Return True when a macro token looks like an absolute host path."""
    return bool(
        _ABS_PATH_POSIX.match(token) or
        _ABS_PATH_WINDOWS_DRIVE.match(token) or
        _ABS_PATH_WINDOWS_UNC.match(token)
    )


def _is_divisor(words, i):
    """Return True when words[i] divides, as in {N /2, N /4} or (X /8)."""
    w = words[i]
    if i == 0 or not _DIVISOR.fullmatch(w):
        return False
    if not re.search(r"[\w)\]]$", words[i - 1]):
        return False
    nxt = words[i + 1] if i + 1 < len(words) else ""
    return (w[-1] in ",;" or not nxt or bool(_OPERATOR.match(nxt))
            or bool(re.fullmatch(r"/\*+", nxt)))


def _unescape(esc, keep):
    """Decode one C escape, turning a character keep rejects into a space."""
    code = ord(esc[1])
    if esc[1] in "01234567":
        code = int(esc[1:], 8)
    elif esc[1] in "xuU" and len(esc) > 2:
        code = int(esc[2:], 16)
    elif esc[1] not in "\\/'\"":
        return " "
    char = chr(code) if code < 0x110000 else " "
    return char if keep(char) else " "


def _blank_markers(text):
    """Replace leftover comment markers with a space. One left-to-right pass."""
    return _COMMENT_MARK.sub(
        lambda m: m.group(0) if m.group(0)[0] == m.group(0)[-1] == "*"
        else " ", text)


def _drop_comments(text):
    """Blank finished block comments in one left-to-right pass.

    An unclosed marker stays in the tail. The search continues after
    each finished comment.
    """
    parts = []
    i = 0
    while True:
        start = text.find("/*", i)
        if start < 0:
            parts.append(text[i:])
            break
        parts.append(text[i:start])
        end = text.find("*/", start + 2)
        if end < 0:
            parts.append(text[start:])
            break
        parts.append(" ")
        i = end + 2
    return _blank_markers("".join(parts))


def _path_word(words, i, divide):
    w = _COMMENT_START.sub("", words[i])
    for w in (w, w.lstrip("\"'\\")):
        drive = re.split(r"/\*|//", w)[0]
        if ((is_absolute_path_token(w) or _STRIPPED_DRIVE.match(drive))
                and not _NAME_PART.fullmatch(w)
                and not (divide and _is_divisor(words, i))):
            return True
    return False


def _holds_path(text, divide=True):
    uncommented = _drop_comments(text)
    for words in (text.split(), uncommented.split()):
        # A divisor never shares a value with another slash-bearing word.
        ok = divide and not any("/" in t or "\\" in t for t in words
                                if not _DIVISOR.fullmatch(t)
                                and not _COMMENT.fullmatch(t))
        if any(_path_word(words, i, ok) for i in range(len(words))):
            return True
    return False


def _views(val):
    """Return the readings of val that scrub_value checks for a path."""
    plain = "".join(c if c.isprintable() else " " for c in val)
    views = (_QUOTE.sub(" ", plain),
             _QUOTE.sub("", _ADJACENT_STRINGS.sub("", plain)))
    return views + tuple(e.sub(lambda m, k=k: _unescape(m.group(0), k), v)
                         for v in views for e in _ESCAPES for k in _KEEP)


def _strings(val, lit):
    """Return the string literals of val, with any other word as a comma."""
    out, end = [], 0
    for m in lit.finditer(val):
        if m.group(0)[0] == '"':
            out += [re.sub(r"\S+", ",", val[end:m.start()]), m.group(0)]
            end = m.end()
    return "".join(out)


def scrub_value(val):
    """Redact a macro value that holds an absolute host path, as a whole.

    A path may hold spaces, quotes or dashes, so no part of the value is kept.
    """
    # A quote may end a word or sit inside a path, and C joins adjacent
    # literals, so each reading is checked, raw and with escapes decoded.
    if _USER_DIR.search(val) or any(_USER_DIR.search(v) or _holds_path(v)
                                    for v in _views(val)):
        return "<redacted-path>"
    # Inside a string literal, /opt is a directory and never a divisor.
    if '"' in val and any(_holds_path(v, divide=False) for lit in _LITERALS
                          for v in _views(_strings(val, lit))):
        return "<redacted-path>"
    # A stripped UNC path counts outside literals only, where a leading
    # backslash is not an escape such as "\tabcd".
    plain = "".join(c if c.isprintable() else " " for c in val)
    for lit in _LITERALS:
        bare = lit.sub(" ", plain)
        if any(_STRIPPED_UNC.match(w.lstrip("'"))
               for t in (bare, _drop_comments(bare)) for w in t.split()):
            return "<redacted-path>"
    return val


def scrub_defines(text):
    """Redact absolute host paths from a flat #define header text.

    A macro value that is (or contains) an absolute path would otherwise make
    the SBOM machine-specific and leak the local file system. The macro name is
    kept, so the configuration record stays complete.
    """
    out = []
    # Split on line breaks only: a value may hold U+2028 or a form feed.
    lines = re.split(r"\r\n|\r|\n", text)
    if lines and lines[-1] == "":
        lines.pop()
    for line in lines:
        m = _DEFINE.match(line)
        if not m:
            out.append(scrub_value(line) if line else line)
            continue
        name, val = m.group(1), m.group(2) or ""
        if val == "":
            out.append(line)
            continue
        out.append("#define " + name + " " + scrub_value(val))
    return "\n".join(out) + "\n"


def read_version(version_file, version_macro):
    """Read a version string from a header, e.g. LIBWOLFBOOT_VERSION_STRING."""
    # An empty macro would make re.escape('') a zero-width prefix, so the pattern
    # degrades to the first quoted string in the header (a copyright year, an
    # unrelated define) -- return "" rather than a silently wrong version.
    if not version_macro:
        return ""
    if not version_file or not os.path.isfile(version_file):
        return ""
    pat = re.compile(re.escape(version_macro) + r'\s*"([^"]*)"')
    with open(version_file, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = pat.search(line)
            if m:
                return m.group(1)
    return ""


def find_gen_sbom(explicit):
    """Locate gen-sbom: explicit arg, a sibling vendored copy, then WOLFSSL_DIR."""
    if explicit:
        return explicit
    sibling = os.path.join(SCRIPT_DIR, "gen-sbom")
    if os.path.isfile(sibling):
        return sibling
    wolfssl_dir = os.environ.get("WOLFSSL_DIR")
    if wolfssl_dir:
        cand = os.path.join(wolfssl_dir, "scripts", "gen-sbom")
        if os.path.isfile(cand):
            return cand
    return sibling  # report the sibling path in the error message


@functools.lru_cache(maxsize=None)
def _gen_sbom_help(python, gen_sbom):
    try:
        res = subprocess.run([python, gen_sbom, "--help"],
                             capture_output=True, text=True, check=False)
    except OSError:
        return ""
    return res.stdout + res.stderr


def gen_sbom_supports(python, gen_sbom, flag):
    """Return True if the generator advertises a flag in its --help."""
    return flag in _gen_sbom_help(python, gen_sbom)


def default_source_date_epoch(root):
    """Return the last commit time of the checkout that tracks root, or "".

    Uses the same rule as build/sbom-with-sde.cmake and sbom.am: root must
    hold tracked files, so a tarball unpacked inside another checkout does
    not take that checkout's time.
    """
    def git(args, capture):
        # ls-files prints every tracked path and only its status is used.
        # Leave both streams unread, so a file name this locale cannot
        # decode does not raise UnicodeDecodeError.
        try:
            res = subprocess.run(
                ["git", "-C", root, *args],
                stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=capture, check=False)
        except OSError:
            return None
        if res.returncode != 0:
            return None
        return res.stdout.strip() if capture else ""

    if git(["ls-files", "--error-unmatch", "--", "."], False) is None:
        return ""
    return git(["log", "-1", "--format=%ct"], True) or ""


def split_cflags(cflags):
    """Split a deprecated --cflags string on whitespace.

    The caller's shell has already removed the quoting, so shlex would strip
    a second layer: quotes, and the backslashes in C:\\Users\\ci\\sdk. A plain
    split still breaks a spaced value such as -DMSG="hello world" or
    -I"/opt/my sdk/inc" into two tokens; --cflags-file keeps it whole.
    """
    return cflags.split()


def load_cflags(cflags_file):
    """Read one CFLAGS token per line, stripped; blank lines are skipped."""
    with open(cflags_file, encoding="utf-8", errors="replace") as f:
        return [t.strip() for t in f.read().split("\n") if t.strip()]


def parse_cflags(toks):
    """Return the -D/-U flags and the -I/-isystem flags of a CFLAGS token
    list.

    The -D and -U tokens stay in their CFLAGS order: the host compiler
    applies them in sequence, so a later -U cancels an earlier -D of the
    same name, exactly as the build's own compile did."""
    defs, incs = [], []
    i = 0
    while i < len(toks):
        t = toks[i]
        if t in ("-D", "-U"):
            # Separated "-D NAME"/"-U NAME"; a bare flag before another
            # flag or at the end has no name and is skipped.
            if i + 1 < len(toks) and not toks[i + 1].startswith("-"):
                defs.append(t + toks[i + 1])
                i += 1
        elif t.startswith("-D") or t.startswith("-U"):
            defs.append(t)
        elif t in ("-I", "-isystem", "-include") and i + 1 < len(toks):
            # Separated form: keep -I/-isystem, but never a second -include
            # (capture_macros adds the only one we want).
            if t != "-include":
                incs += [t, toks[i + 1]]
            i += 1
        elif t.startswith("-I"):
            incs.append(t)
        i += 1
    return defs, incs


def capture_macros(hostcc, toks, settings_h="", include_dirs=(),
                   imacros=()):
    """Expand a build configuration through the host compiler's -dM -E.

    The capture must see BOTH inputs that determine the configuration:

      * the ``-D``/``-U`` tokens from CFLAGS, which select features
        (``-DWOLFBOOT_SIGN_ECC256``), kept in order so a later ``-U``
        cancels an earlier ``-D`` of the same name as the build did, and
      * the settings header those tokens are interpreted by, reached via
        ``-include``.

    ``imacros`` are the headers the build forces with ``-imacros`` (a
    generated ``autoconf.h`` and friends): a settings header's
    ``#ifdef CONFIG_...`` blocks take the wrong branch when they are
    missing from the capture.

    Feeding only one of them yields a confident, well-formed, wrong document.
    With no ``-include``, the compiler reads an empty translation unit and the
    dump is just the ``-D`` list plus compiler built-ins, so every macro the
    settings header derives is missing. With no ``-D`` tokens, every ``#if``
    in that header is evaluated against an empty configuration and the dump
    describes a product nobody built -- wolfBoot's user_settings.h gates
    HAVE_ECC on WOLFBOOT_SIGN_ECC256, so a capture missing the latter silently
    reports a secure bootloader with no signature algorithm.

    ``-I`` and ``-isystem`` from CFLAGS are forwarded so the ``-include``
    header can resolve the product headers it pulls in (user_settings.h,
    target.h). Every other flag is dropped: they describe code generation,
    not configuration, and cross-toolchain flags would break the host cc.
    """
    defs, incs = parse_cflags(toks)
    for d in include_dirs:
        incs += ["-I", d]

    cmd = [hostcc, "-dM", "-E", "-DWOLFSSL_USER_SETTINGS", *incs, *defs]
    for m in imacros:
        cmd += ["-imacros", m]
    if settings_h:
        cmd += ["-include", settings_h]
    cmd += ["-x", "c", os.devnull]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    except OSError:
        sys.exit(f"ERROR: '{hostcc} -dM -E' failed; install a host C compiler "
                 f"or set --hostcc.")
    except subprocess.CalledProcessError as e:
        detail = (e.stderr or "").strip()
        hint = ""
        if settings_h:
            hint = (f"\n       The capture includes '{settings_h}'. Check that "
                    f"--include-dir covers the headers it pulls in.")
        sys.exit(f"ERROR: '{hostcc} -dM -E' failed while capturing the build "
                 f"configuration.{hint}\n{detail}")
    return res.stdout


def check_user_settings(args):
    """Require the generator's three settings.h inputs, or none of them.

    gen-sbom --user-settings is wolfssl/wolfcrypt/settings.h. settings.h
    includes user_settings.h only when WOLFSSL_USER_SETTINGS is defined and
    the include path can find that header. Forwarding a user_settings.h path
    by itself records the literals in that file and drops every macro
    settings.h derives.
    """
    if not args.user_settings:
        if args.user_settings_include or args.user_settings_define:
            sys.exit("ERROR: --user-settings-include and "
                     "--user-settings-define require --user-settings.")
        return
    if not os.path.isfile(args.user_settings):
        sys.exit(f"ERROR: --user-settings '{args.user_settings}' "
                 f"does not exist.")
    if not args.user_settings_include:
        sys.exit("ERROR: --user-settings requires --user-settings-include "
                 "(the directory that contains user_settings.h).")
    names = [item.split("=", 1)[0] for item in args.user_settings_define]
    if "WOLFSSL_USER_SETTINGS" not in names:
        sys.exit("ERROR: --user-settings requires "
                 "--user-settings-define WOLFSSL_USER_SETTINGS.")


def load_srcs(srcs_file, skip_missing):
    """Read the source list; optionally drop paths that do not exist."""
    kept, dropped = [], 0
    with open(srcs_file, encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if skip_missing and not os.path.isfile(s):
                print(f"WARNING: skipping missing source: {s}", file=sys.stderr)
                dropped += 1
                continue
            kept.append(s)
    if not kept:
        sys.exit("ERROR: no source files remain for the SBOM.")
    if dropped:
        print(f"  (--skip-missing dropped {dropped} file(s))", file=sys.stderr)
    return kept


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)

    # Composition (one of --lib / --srcs-file / --no-artifact-hash;
    # --source-only needs srcs).
    ap.add_argument("--lib", default="",
                    help="Path to the built library to hash (tier R/L/S).")
    ap.add_argument("--srcs-file", default="",
                    help="File listing compiled-in sources (tier E).")
    ap.add_argument("--no-artifact-hash", action="store_true",
                    help="Record a placeholder checksum. Stands alone: do not "
                         "pass --lib or --srcs-file. For a FIPS canister or a "
                         "kernel module when no hashable artefact exists.")

    # Config (choose one).
    grp = ap.add_mutually_exclusive_group()
    grp.add_argument("--cflags", default=None,
                     help="Build CFLAGS; -D tokens expanded through the host "
                          "cc. An empty value is a configuration with no -D "
                          "tokens. No -D token and no --settings-h warns. "
                          "Omit this flag to choose another config mode. "
                          "Deprecated in favour of --cflags-file.")
    grp.add_argument("--cflags-file", default=None, metavar="PATH",
                     help="Build CFLAGS one token per line, with no quoting "
                          "or escaping. Surrounding whitespace and blank lines "
                          "are dropped. Otherwise the same as --cflags.")
    ap.add_argument("--imacros", action="append", default=[],
                    help="A header the build forces with -imacros (a "
                         "generated autoconf.h and friends), preprocessed "
                         "before --settings-h. Repeatable; only feeds the "
                         "--cflags capture.")
    ap.add_argument("--settings-h", default="",
                    help="Settings header -include'd during the CFLAGS "
                         "capture, so macros the header derives from the -D "
                         "set are recorded. Required for any product whose "
                         "configuration lives in a user_settings.h.")
    ap.add_argument("--include-dir", action="append", default=[],
                    metavar="DIR",
                    help="Extra -I path for the CFLAGS capture (repeatable). "
                         "-I/-isystem already present in CFLAGS are forwarded "
                         "automatically.")
    grp.add_argument("--options-h", default="",
                     help="A pre-expanded flat #define header, used verbatim.")
    grp.add_argument("--user-settings", default="",
                     help="Path to wolfssl/wolfcrypt/settings.h. Also pass "
                          "--user-settings-include and "
                          "--user-settings-define WOLFSSL_USER_SETTINGS.")
    ap.add_argument("--user-settings-include", action="append", default=[],
                    metavar="DIR",
                    help="Include directory for --user-settings (repeatable). "
                         "Point it at the directory that contains "
                         "user_settings.h.")
    ap.add_argument("--user-settings-define", action="append", default=[],
                    metavar="NAME[=VALUE]",
                    help="Predefine for --user-settings (repeatable). Pass "
                         "WOLFSSL_USER_SETTINGS so settings.h includes "
                         "user_settings.h.")
    grp.add_argument("--source-only", action="store_true",
                     help="Source-inventory SBOM with no build-config macros.")
    ap.add_argument("--macro-prefix", action="append", default=[],
                    metavar="PREFIX",
                    help="Record only configuration macros whose name starts "
                         "with PREFIX (repeatable). Passed through only if "
                         "the generator supports it.")

    # Identity.
    ap.add_argument("--name", required=True, help="Package name in the SBOM.")
    ap.add_argument("--version", default="")
    ap.add_argument("--version-file", default="")
    ap.add_argument("--version-macro", default="")
    ap.add_argument("--supplier", default="wolfSSL Inc.")
    ap.add_argument("--component-type", default="",
                    help="CycloneDX component.type, mirrored to SPDX "
                         "primaryPackagePurpose. Use firmware for a "
                         "bootloader. Passed through only if the generator "
                         "supports it.")
    ap.add_argument("--copyright-start", default="",
                    help="First year of the copyright line. Passed through "
                         "only if the generator supports it.")
    ap.add_argument("--license-file", default="")
    ap.add_argument("--license-override", default="")
    ap.add_argument("--license-text", default="")
    ap.add_argument("--document-namespace", default="",
                    help="SPDX documentNamespace override.")

    # Dependencies (feature-detected against the generator).
    ap.add_argument("--dep-wolfssl", default="")
    ap.add_argument("--dep-wolfcrypt", default="")
    ap.add_argument("--dep-openssl", default="")
    ap.add_argument("--dep-libz", default="",
                    help="yes|no. Record zlib. Pass the product's real "
                         "build option; gen-sbom defaults to no.")
    ap.add_argument("--dep-libcurl", default="",
                    help="yes|no. Record libcurl (wolfMQTT's curl backend).")
    ap.add_argument("--dep-libwebsockets", default="",
                    help="yes|no. Record libwebsockets (wolfMQTT's WebSocket "
                         "support).")
    ap.add_argument("--dep-version", action="append", default=[],
                    help="Dependency version, e.g. wolfssl=5.9.2 (repeatable).")
    ap.add_argument("--trust-pkg-config", action="append", default=[],
                    metavar="KEY",
                    help="Record the version pkg-config reports for KEY "
                         "(repeatable), when pkg-config located the library "
                         "the build linked.")
    ap.add_argument("--crypto-only", default="",
                    help="auto|yes|no. Whether only the wolfCrypt subset of "
                         "the wolfSSL release is compiled in. The generator "
                         "defaults to auto, reading WOLFCRYPT_ONLY out of the "
                         "captured configuration; state it explicitly when "
                         "the front end captures no macros (--source-only).")

    # Outputs and environment.
    ap.add_argument("--cdx-out", default="")
    ap.add_argument("--spdx-out", default="")
    ap.add_argument("--gen-sbom", default="")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--hostcc", default=os.environ.get("HOSTCC", "cc"))
    ap.add_argument("--root", default="")
    ap.add_argument("--skip-missing", action="store_true")
    ap.add_argument("--no-scrub", action="store_true")
    args = ap.parse_args()

    root = os.path.abspath(args.root) if args.root else os.getcwd()
    license_file = args.license_file or os.path.join(root, "LICENSE")

    version = args.version or read_version(args.version_file, args.version_macro)
    if not version:
        sys.exit("ERROR: could not determine version; pass --version or "
                 "--version-file with --version-macro.")

    if args.no_artifact_hash:
        if args.lib or args.srcs_file:
            sys.exit("ERROR: --no-artifact-hash stands alone. "
                     "Do not pass --lib or --srcs-file.")
    elif args.lib and args.srcs_file:
        sys.exit("ERROR: pass one of --lib or --srcs-file.")
    elif not args.lib and not args.srcs_file:
        sys.exit("ERROR: pass one of --lib, --srcs-file or "
                 "--no-artifact-hash.")
    if args.source_only and not args.srcs_file:
        sys.exit("ERROR: --source-only needs --srcs-file.")
    if args.srcs_file and not os.path.isfile(args.srcs_file):
        sys.exit(f"ERROR: --srcs-file '{args.srcs_file}' does not exist.")
    if args.lib and not os.path.isfile(args.lib):
        sys.exit(f"ERROR: --lib '{args.lib}' does not exist.")
    check_user_settings(args)

    gen_sbom = find_gen_sbom(args.gen_sbom)
    if not os.path.isfile(gen_sbom):
        sys.exit(f"ERROR: gen-sbom not found at '{gen_sbom}'. Pass --gen-sbom "
                 f"/path/to/wolfssl/scripts/gen-sbom or set WOLFSSL_DIR.")

    cdx_out = args.cdx_out or f"{args.name}-{version}.cdx.json"
    spdx_out = args.spdx_out or f"{args.name}-{version}.spdx.json"

    tmp_files = []
    try:
        cmd = [args.python, gen_sbom,
               "--name", args.name,
               "--version", version,
               "--supplier", args.supplier,
               "--license-file", license_file,
               "--cdx-out", cdx_out,
               "--spdx-out", spdx_out]

        # Composition. gen-sbom accepts exactly one checksum source.
        # --no-artifact-hash is that source and stands alone.
        src_count = 0
        if args.no_artifact_hash:
            cmd += ["--no-artifact-hash"]
        else:
            if args.srcs_file:
                srcs = load_srcs(args.srcs_file, args.skip_missing)
                fd, srcs_path = tempfile.mkstemp(
                    prefix="wolfssl-compliance-tooling-srcs-", suffix=".txt")
                os.close(fd)
                tmp_files.append(srcs_path)
                with open(srcs_path, "w", encoding="utf-8") as f:
                    f.write("\n".join(srcs) + "\n")
                cmd += ["--srcs-file", srcs_path]
                src_count = len(srcs)
            if args.lib:
                cmd += ["--lib", args.lib]

        # Config.
        cflags_mode = (args.cflags is not None
                       or args.cflags_file is not None)
        if args.settings_h and not cflags_mode:
            # --settings-h only feeds the --cflags capture. Ignoring it in
            # silence is how a product ends up believing it recorded a
            # configuration it never captured. An empty --cflags= is a real
            # configuration, so it still reaches the capture below.
            print("WARNING: --settings-h is only used with --cflags-file "
                  "or --cflags; ignoring it here.", file=sys.stderr)
        if args.user_settings:
            cmd += ["--user-settings", args.user_settings]
            for inc in args.user_settings_include:
                cmd += ["--user-settings-include", inc]
            for define in args.user_settings_define:
                cmd += ["--user-settings-define", define]
        else:
            if args.source_only:
                defines_text = ""
            elif args.options_h:
                if not os.path.isfile(args.options_h):
                    sys.exit(f"ERROR: --options-h '{args.options_h}' does not exist.")
                with open(args.options_h, encoding="utf-8", errors="replace") as f:
                    defines_text = f.read()
            elif cflags_mode:
                if args.cflags_file is not None:
                    if not os.path.isfile(args.cflags_file):
                        sys.exit(f"ERROR: --cflags-file '{args.cflags_file}' "
                                 f"does not exist.")
                    toks = load_cflags(args.cflags_file)
                else:
                    toks = split_cflags(args.cflags)
                # CMake always passes CFLAGS, including when DEFS is empty.
                # That is a real configuration when --settings-h is set. With
                # neither -D flags nor a settings header, warn instead of
                # recording a silent empty configuration.
                if (not any(d.startswith("-D")
                            for d in parse_cflags(toks)[0])
                        and not args.settings_h):
                    print("WARNING: CFLAGS hold no -D flags and --settings-h "
                          "is unset; the capture has no configuration.",
                          file=sys.stderr)
                # A relative path is left to the compiler's -include search.
                if (os.path.isabs(args.settings_h)
                        and not os.path.isfile(args.settings_h)):
                    sys.exit(f"ERROR: --settings-h '{args.settings_h}' "
                             f"does not exist.")
                defines_text = capture_macros(
                    args.hostcc, toks,
                    settings_h=args.settings_h,
                    include_dirs=args.include_dir,
                    imacros=args.imacros)
            else:
                sys.exit("ERROR: pass one of --cflags-file, --cflags, "
                         "--options-h, --user-settings, or --source-only.")
            if not args.no_scrub and not args.source_only:
                defines_text = scrub_defines(defines_text)
            fd, defines_path = tempfile.mkstemp(prefix="wolfssl-compliance-tooling-defs-", suffix=".h")
            os.close(fd)
            tmp_files.append(defines_path)
            with open(defines_path, "w", encoding="utf-8") as f:
                f.write(defines_text)
            cmd += ["--options-h", defines_path]

        # License overrides.
        if args.license_override:
            cmd += ["--license-override", args.license_override]
        if args.license_text:
            cmd += ["--license-text", args.license_text]
        if args.document_namespace and gen_sbom_supports(
                args.python, gen_sbom, "--document-namespace"):
            cmd += ["--document-namespace", args.document_namespace]

        if args.component_type and gen_sbom_supports(
                args.python, gen_sbom, "--component-type"):
            cmd += ["--component-type", args.component_type]

        if args.copyright_start and gen_sbom_supports(
                args.python, gen_sbom, "--copyright-start"):
            cmd += ["--copyright-start", args.copyright_start]

        # Dependencies, only if the generator supports them.
        if args.dep_wolfssl and gen_sbom_supports(args.python, gen_sbom, "--dep-wolfssl"):
            cmd += ["--dep-wolfssl", args.dep_wolfssl]
        if args.dep_wolfcrypt and gen_sbom_supports(
                args.python, gen_sbom, "--dep-wolfcrypt"):
            cmd += ["--dep-wolfcrypt", args.dep_wolfcrypt]
        if args.dep_openssl and gen_sbom_supports(args.python, gen_sbom, "--dep-openssl"):
            cmd += ["--dep-openssl", args.dep_openssl]
        if args.dep_libz and gen_sbom_supports(args.python, gen_sbom, "--dep-libz"):
            cmd += ["--dep-libz", args.dep_libz]
        for key, value in (("libcurl", args.dep_libcurl),
                           ("libwebsockets", args.dep_libwebsockets)):
            flag = "--dep-" + key
            if not value:
                continue
            if gen_sbom_supports(args.python, gen_sbom, flag):
                cmd += [flag, value]
            elif value.strip().lower() == "yes":
                print(f"NOTE: this gen-sbom has no {flag} support; the "
                      "dependency will not be recorded.", file=sys.stderr)
        if args.dep_version and gen_sbom_supports(args.python, gen_sbom, "--dep-version"):
            # Drop a version only for a dependency the generator predates.
            for dv in args.dep_version:
                key = dv.split("=", 1)[0].strip()
                if key not in DEP_KEYS or gen_sbom_supports(
                        args.python, gen_sbom, "--dep-" + key):
                    cmd += ["--dep-version", dv]
        if gen_sbom_supports(args.python, gen_sbom, "--trust-pkg-config"):
            for key in args.trust_pkg_config:
                cmd += ["--trust-pkg-config", key]
        elif args.trust_pkg_config:
            sys.exit("ERROR: this gen-sbom has no --trust-pkg-config support "
                     "and would record every dependency version pkg-config "
                     "reports. Use a gen-sbom of 1.13 or later.")
        elif any(flag.startswith("--dep-") and value.strip().lower() == "yes"
                 for flag, value in zip(cmd, cmd[1:])):
            print("WARNING: this gen-sbom has no --trust-pkg-config support; "
                  "it records the pkg-config version of any dependency "
                  "without a --dep-version.", file=sys.stderr)
        if args.macro_prefix:
            if gen_sbom_supports(args.python, gen_sbom, "--macro-prefix"):
                for prefix in args.macro_prefix:
                    cmd += ["--macro-prefix", prefix]
            else:
                print("NOTE: this gen-sbom has no --macro-prefix support; "
                      "every captured macro will be recorded.",
                      file=sys.stderr)
        if args.crypto_only and gen_sbom_supports(
                args.python, gen_sbom, "--crypto-only"):
            cmd += ["--crypto-only", args.crypto_only]

        print(f"SBOM: name={args.name} version={version}")
        if args.lib:
            print(f"  library: {args.lib}"
                  + (" (as-built, no re-hash)" if args.no_artifact_hash else ""))
        if src_count:
            print(f"  sources: {src_count} file(s)")
        print(f"  outputs: {cdx_out}  {spdx_out}")

        # Only an explicit --root selects the checkout. The working
        # directory is not one: a front end run from inside another
        # checkout would otherwise take that checkout's time.
        env = None
        if args.root and not os.environ.get("SOURCE_DATE_EPOCH"):
            sde = default_source_date_epoch(root)
            if sde:
                env = dict(os.environ, SOURCE_DATE_EPOCH=sde)

        rc = subprocess.call(cmd, env=env)
    finally:
        for f in tmp_files:
            try:
                os.remove(f)
            except OSError:
                pass

    if rc == 0:
        print(f"SBOM written: {cdx_out}  {spdx_out}")
    sys.exit(rc)


if __name__ == "__main__":
    main()
