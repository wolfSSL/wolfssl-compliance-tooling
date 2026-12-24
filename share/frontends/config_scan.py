#!/usr/bin/env python3
"""Product-neutral configuration scanning shared by the SBOM frontends.

Port detection is the same work whether the compile database comes from a
Zephyr west build, an ESP-IDF build, or any other compile_commands.json:

  * find the build's settings header among the compile commands'
    -include, -imacros and -I/-isystem directories,
  * expand the configuration through the host compiler's -dM -E,
  * read one macro out of a header's text or out of that dump.

The frontends own the product facts (which macro names mean "TLS is on"
and "a backend replaces wolfSSL", which header basenames to look for);
this module owns the mechanics. It is imported by zephyr_sbom.py,
compdb_sbom.py and header_sbom.py. Nothing here is product-specific.
"""

import os
import subprocess

# Settings-header basenames looked for when the caller names none. A
# candidate with a default name must mention the product or one of the
# configuration macro names in its text, so a user_settings.h belonging
# to another library that happens to sit on an include path is not
# mistaken for the product's.
DEFAULT_SETTINGS_HEADERS = ("user_settings.h",)

# Include directories below these are system directories: the host
# compiler finds their headers on its own, and forwarding them into a
# capture would drag the host's own libc configuration in.
SYSTEM_PREFIXES = ("/usr", "/Library", "/Applications")


class ScanError(Exception):
    """A settings-header scan or a macro capture cannot proceed."""


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _strip_comments(text):
    """Remove // and /* */ comments from C text, keeping the line structure
    and quoted macro values intact.

    The strip runs over the whole text, not line by line: a '#define' line
    inside a multiline /* ... */ comment is not an active directive, and a
    per-line split would treat it as one. Quote and escape state is tracked
    so a value such as -DMSG=\"a/*b\" survives."""
    out = []
    i, n = 0, len(text)
    in_block = False
    quote = None
    while i < n:
        c = text[i]
        if in_block:
            if text.startswith("*/", i):
                in_block = False
                i += 2
            elif c == "\n":
                out.append(c)
                i += 1
            else:
                i += 1
            continue
        if quote is not None:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ('"', "'"):
            quote = c
            out.append(c)
            i += 1
            continue
        if text.startswith("/*", i):
            in_block = True
            i += 2
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _define_parts(text, name=None, suffix=None):
    """Yield the value part of each literal '#define NAME ...' line whose
    name matches (equality, or a suffix when name is None)."""
    for raw in _strip_comments(text).splitlines():
        parts = raw.strip().split()
        if len(parts) < 2 or parts[0] != "#define":
            continue
        if name is not None and parts[1] != name:
            continue
        if suffix is not None and not parts[1].endswith(suffix):
            continue
        yield parts[1], (parts[2] if len(parts) >= 3 else "")


def macro_on(text, name):
    """True when text carries a literal '#define name ...' whose value is
    not 0 or "n".

    A text scan, not a preprocessor scan: a define under an inactive #if
    still matches. Dependency inference therefore uses preprocess() and
    dump_on(); this is only for proof from what a preprocessor cannot
    vouch for -- the flat, generated Kconfig symbols in forced headers
    such as autoconf.h, headers that include Zephyr headers and must
    never reach the host compiler, and pre-expanded options headers."""
    for _got, val in _define_parts(text, name=name):
        if val.strip().strip('"') not in ("0", "n"):
            return True
    return False


def settings_file_symbols(text):
    """(macro name, path) pairs for every literal '#define NAME "path"'
    whose name ends in _SETTINGS_FILE - the Kconfig convention for
    pointing at a settings header (CONFIG_WOLFMQTT_SETTINGS_FILE and
    friends)."""
    out = []
    for got, val in _define_parts(text, suffix="_SETTINGS_FILE"):
        val = val.strip()
        if len(val) >= 2 and val[0] == '"' and val.endswith('"'):
            out.append((got, val[1:-1]))
    return out


def settings_file_defines(text, names=None):
    """Values of every literal '#define NAME "path"' whose name ends in
    _SETTINGS_FILE. When names is given, only those macro names match."""
    return [val for got, val in settings_file_symbols(text)
            if names is None or got in names]


def dump_on(dump, name):
    """True when a '-dM -E' dump defines name to something other than 0
    or "n"."""
    for _got, val in _define_parts(dump, name=name):
        if val.strip().strip('"') not in ("0", "n"):
            return True
    return False


def _val_on(value):
    """True when a -D value counts as the macro being on (anything but
    0 or "n")."""
    return value.strip().strip('"') not in ("0", "n")


def flag_on(tokens, name):
    """True when the net state of a -D/-U token list leaves name defined
    to something other than 0 or "n". The compiler applies -D/-U in
    order, so a later -U cancels an earlier -D."""
    on = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-D", "-U") and i + 1 < len(tokens):
            got, sep, val = tokens[i + 1].partition("=")
            if got == name:
                on = tok == "-D" and (not sep or _val_on(val))
            i += 2
            continue
        if tok[:2] in ("-D", "-U"):
            got, sep, val = tok[2:].partition("=")
            if tok.startswith("-D") and got == name:
                on = not sep or _val_on(val)
            elif tok.startswith("-U") and got == name:
                on = False
        i += 1
    return on


def preprocess(hostcc, include_dirs, define_tokens, header=None,
               imacros=()):
    """Expand one empty translation unit through 'hostcc -dM -E' and
    return the dump. The command mirrors sbom-driver's macro capture:
    -I directories, then the -D/-U tokens, then the -imacros headers the
    build forces (autoconf.h and friends: a settings header's #ifdef
    CONFIG_... blocks take the wrong branch without them), then
    -include of the settings header, so inference and recording see the
    same configuration."""
    cmd = [hostcc, "-dM", "-E", "-DWOLFSSL_USER_SETTINGS"]
    for inc in include_dirs:
        cmd += ["-I", inc]
    cmd.extend(define_tokens)
    for m in imacros:
        cmd += ["-imacros", m]
    if header:
        cmd += ["-include", header]
    cmd += ["-x", "c", os.devnull]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as e:
        raise ScanError(f"cannot run '{hostcc}': {e}")
    if r.returncode:
        detail = (r.stderr or "").strip()
        raise ScanError(f"'{hostcc} -dM -E' failed; pass --hostcc or set "
                        f"HOSTCC." + (f"\n{detail}" if detail else ""))
    return r.stdout


def dep_on(tls, backend, have_tls=True):
    """The --dep-wolfssl value for a configuration. A backend such as
    curl keeps the TLS macros and links its own library instead, so a
    configuration with a backend on references no wolfSSL symbol.

    have_tls says whether the caller named any TLS criterion at all. A
    frontend that only knows backends (wolfHSM links wolfCrypt unless
    WOLFHSM_CFG_NO_CRYPTO is set) has no TLS macro to look for, so the
    module links wolfSSL by default and only a backend on turns the
    dependency off."""
    if not have_tls:
        return "no" if backend else "yes"
    return "yes" if tls and not backend else "no"


def is_system_include(path, root=None):
    """True when path is a system include directory the host compiler
    finds on its own. The prefix must end at a path separator, so
    '/usrfoo' is not a system directory, and nothing at or under root is
    one: a container build that lives under /usr/src still has headers
    of its own there that the capture must see."""
    if root:
        rp, rr = os.path.realpath(path), os.path.realpath(root)
        if rp == rr or rp.startswith(rr + os.sep):
            return False
    return any(path == p or path.startswith(p + os.sep)
               for p in SYSTEM_PREFIXES)


def settings_header_ok(path, explicit_names, hints):
    """Accept a candidate settings header.

    A basename the caller named with --settings-header is specific enough
    to accept on its own. A default basename (user_settings.h) must also
    mention the product or one of the configuration macro names in its
    text (hints), so an unrelated library's user_settings.h on the same
    include path is not picked up."""
    base = os.path.basename(path)
    if base in explicit_names:
        return True
    if base not in DEFAULT_SETTINGS_HEADERS:
        return False
    text = read_text(path)
    return any(hint in text for hint in hints)
