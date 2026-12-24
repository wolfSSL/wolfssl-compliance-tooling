#!/usr/bin/env python3
"""Generate an SBOM from a Clang compilation database (compile_commands.json).

This is the universal IDE/toolchain fallback and is product-neutral. Any build
that can emit a compilation database gives an exact, ground-truth list of the
files that were compiled and the -D configuration they were compiled with,
independent of the build system or compiler. That covers cases with no Make or
CMake SBOM path:

  * CMake builds            (-DCMAKE_EXPORT_COMPILE_COMMANDS=ON)
  * TI Code Composer Studio (armcl, via `bear -- make ...`)
  * Microchip MPLAB X       (xc32, via `bear -- make ...`)
  * Renesas e2studio / CCRX (via a build wrapper that records commands)
  * Xilinx SDK / Vitis      (via `bear -- make ...`)

A source a file compiles in through #include, such as wolfSSL's
src/ssl_api_*.c, is not an entry of its own. `--included-sources` adds those
by rerunning the selected commands with -M, which needs a gcc- or clang-style
compiler and runs the compilers the database names.

`--auto-settings` finds the build's settings header in the database instead
of requiring the caller to name it: the forced `-include`/`-imacros` headers
first, then the `-I`/`-isystem` directories in the order the compile commands
list them (so a settings header that includes sdkconfig.h sees it), skipping
system directories. The header, those directories, and the build's other
forced headers (-imacros autoconf.h and friends, so #ifdef CONFIG_... blocks
in the settings header take the build's branch) are forwarded to the driver's
capture, and with `--dep-wolfssl auto` the wolfSSL dependency is inferred by
expanding the configuration through the host compiler: `--tls-macro` on and no
`--backend-macro` on (a backend such as curl keeps the TLS macros and links
its own library instead). When detection finds neither a settings header nor
any of the named macros, the run stops instead of silently recording
`--dep-wolfssl no`. The database scan runs only with `--auto-settings`, so a
caller that names its own header keeps exactly the capture it asked for.

The extracted sources + defines are handed to the shared driver (sbom-driver),
so the resulting CycloneDX 1.6 / SPDX 2.3 SBOM is identical in shape to the Make,
CMake, and IAR paths.

Usage:
  compdb_sbom.py --name NAME build/compile_commands.json [options]
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile

SRC_EXTS = ('.c', '.cc', '.cpp', '.cxx', '.s', '.asm')
# Only these are preprocessed, so only these are rerun with -M.
SCAN_EXTS = ('.c', '.cc', '.cpp', '.cxx', '.S')

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
# The shared driver is the sibling of this frontends/ directory.
DEFAULT_DRIVER = os.path.join(os.path.dirname(SCRIPT_DIR), "sbom-driver")
sys.path.insert(0, SCRIPT_DIR)
from config_scan import (  # noqa: E402
    DEFAULT_SETTINGS_HEADERS, dep_on, dump_on, flag_on, is_system_include,
    macro_on, preprocess, read_text, settings_header_ok)
# Aliased: the --included-sources branch imports a same-named exception
# from included_sources, and a local import would shadow this one for the
# whole of main().
from config_scan import ScanError as ConfigScanError  # noqa: E402

# The compile-command options that decide a build's configuration.
_CFG_OPTS = ('-I', '-isystem', '-include', '-imacros', '-D', '-U')


def entry_tokens(entry):
    if entry.get('arguments'):
        return list(entry['arguments'])
    if entry.get('command'):
        try:
            return shlex.split(entry['command'])
        except ValueError:
            return entry['command'].split()
    return []


def file_id(path):
    st = os.stat(path)
    return st.st_dev, st.st_ino


def macro_name(d):
    """Macro name of a -D/-U operand: the text before the first '=' or '(',
    so a function-like 'F(a)=a' is keyed as 'F'."""
    return re.split(r'[=(]', d, maxsplit=1)[0]


def define_value(d):
    """A -D operand with the implicit '=1' of a bare -DNAME made explicit."""
    return d if '=' in d else d + '=1'


def extract_defines(tokens):
    """Net -D macros for one compile command, honouring a later -U that cancels
    an earlier -D of the same name (the compiler applies them in order, so a
    macro undefined on the command line was not compiled in)."""
    active = {}   # macro name -> full 'NAME' or 'NAME=VALUE' token; last -D wins
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == '-D' and i + 1 < len(tokens):
            d = tokens[i + 1]
            active[macro_name(d)] = d
            i += 2
            continue
        if t.startswith('-D'):
            d = t[2:]
            active[macro_name(d)] = d
            i += 1
            continue
        if t == '-U' and i + 1 < len(tokens):
            active.pop(macro_name(tokens[i + 1]), None)
            i += 2
            continue
        if t.startswith('-U'):
            active.pop(macro_name(t[2:]), None)
            i += 1
            continue
        i += 1
    return list(active.values())


def option_pairs(tokens):
    """Yield (option, argument) for the configuration options of one
    compile command, with the joined forms (-Ipath, -DNAME=1, -UFOO)
    split. Argument None for a bare flag."""
    i = 0
    while i < len(tokens):
        t = tokens[i]
        hit = False
        for o in _CFG_OPTS:
            if t == o:
                arg = tokens[i + 1] if i + 1 < len(tokens) else None
                yield o, arg
                i += 2 if arg is not None else 1
                hit = True
                break
            if t.startswith(o) and len(t) > len(o):
                yield o, t[len(o):]
                i += 1
                hit = True
                break
        if not hit:
            i += 1


def scan_entries(picked, args, root):
    """Walk the selected compile commands and return
    (settings_header_or_None, include_dirs, forced_headers).

    include_dirs are the -I/-isystem directories in the order the commands
    list them, system directories dropped and duplicates kept out, so the
    driver's capture resolves a settings header's own #includes the same
    way the build did.

    forced_headers are the -include/-imacros headers the commands force,
    deduplicated in command order: a settings header's #ifdef CONFIG_...
    blocks take the wrong branch when the build's autoconf.h is missing
    from the capture, so they ride along with it.

    A settings header is looked for in the forced -include/-imacros
    headers first, then in the include directories of each command; the
    first acceptable candidate wins. A caller-named --settings-header
    name is accepted on its own; a default basename (user_settings.h)
    must also mention the product or a --tls-macro/--backend-macro name
    in its text, so a user_settings.h belonging to another library on the
    same include path is not picked up."""
    names = set(args.settings_header)
    hints = [args.name.upper()]
    hints += [m.upper() for m in args.tls_macro + args.backend_macro]
    inc_dirs = []
    forced = []
    seen = set()
    settings = None
    for _fpath, entry in picked:
        directory = entry.get('directory') or root
        entry_includes = []
        for opt, arg in option_pairs(entry_tokens(entry)):
            if arg is None:
                continue
            if opt in ('-I', '-isystem'):
                inc = arg if os.path.isabs(arg) else os.path.join(directory, arg)
                inc = os.path.abspath(inc)
                entry_includes.append(inc)
                if is_system_include(inc, root) or inc in seen:
                    continue
                seen.add(inc)
                inc_dirs.append(inc)
            elif opt in ('-include', '-imacros'):
                path = (arg if os.path.isabs(arg)
                        else os.path.join(directory, arg))
                if not os.path.isfile(path):
                    continue
                path = os.path.abspath(path)
                if path not in forced:
                    forced.append(path)
                if settings is None and settings_header_ok(
                        path, names, hints):
                    settings = path
        if settings is None:
            for inc in entry_includes:
                if is_system_include(inc, root):
                    continue
                for base in sorted(names | set(DEFAULT_SETTINGS_HEADERS)):
                    path = os.path.join(inc, base)
                    if os.path.isfile(path) and settings_header_ok(
                            path, names, hints):
                        settings = os.path.abspath(path)
                        break
                if settings:
                    break
    return settings, inc_dirs, forced


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('compdb', help='Path to compile_commands.json')
    ap.add_argument('--name', required=True, help='Package name for the SBOM.')
    ap.add_argument('--include', action='append', default=[],
                    help='Keep sources whose path matches this regex '
                         '(re.search, repeatable).')
    ap.add_argument('--exclude', action='append', default=[],
                    help='Drop sources whose path matches this regex '
                         '(re.search, repeatable).')
    ap.add_argument('--driver', default=DEFAULT_DRIVER,
                    help='Path to the shared sbom-driver.')
    ap.add_argument('--gen-sbom', default=None)
    ap.add_argument('--version', default=None)
    ap.add_argument('--version-file', default=None)
    ap.add_argument('--version-macro', default=None)
    ap.add_argument('--root', default=None)
    ap.add_argument('--license-file', default=None)
    ap.add_argument('--copyright-start', default=None)
    ap.add_argument('--license-override', default=None)
    ap.add_argument('--license-text', default=None)
    ap.add_argument('--supplier', default=None)
    ap.add_argument('--component-type', default=None)
    ap.add_argument('--dep-wolfssl', default=None,
                    help="yes, no, or auto: infer from --tls-macro and "
                         "--backend-macro against the captured "
                         "configuration.")
    ap.add_argument('--dep-wolfcrypt', default=None)
    ap.add_argument('--dep-openssl', default=None)
    ap.add_argument('--dep-libcurl', default=None)
    ap.add_argument('--dep-libwebsockets', default=None)
    ap.add_argument('--dep-version', action='append', default=[],
                    help='Dependency version, e.g. wolfssl=5.9.2 (repeatable).')
    ap.add_argument('--options-h', default=None,
                    help='Pre-expanded #define header recorded instead of the '
                         '-D set from the database.')
    # A compilation database lists the -D tokens the compiler was given, not
    # the macros a settings header derives from them. Without these two the
    # capture reads an empty translation unit and the recorded configuration
    # is the -D list alone.
    ap.add_argument('--settings-h', default=None,
                    help='Settings header to -include during macro capture '
                         '(e.g. wolfssl/wolfcrypt/settings.h).')
    ap.add_argument('--include-dir', action='append', default=[],
                    help='Include directory for the capture (repeatable), '
                         'typically the directory holding user_settings.h.')
    ap.add_argument('--auto-settings', action='store_true',
                    help='Detect the settings header from the database '
                         '(forced -include/-imacros headers first, then '
                         'the -I/-isystem directories in command order; '
                         'see the module docstring). Skipped when '
                         '--options-h or --settings-h is given.')
    ap.add_argument('--settings-header', action='append', default=[],
                    help='Settings-header basename to look for with '
                         '--auto-settings (repeatable). Default: '
                         'user_settings.h, accepted only when its text '
                         'mentions the product or a --tls-macro/'
                         '--backend-macro name.')
    ap.add_argument('--tls-macro', action='append', default=[],
                    help='Macro that means the build links wolfSSL '
                         '(repeatable).')
    ap.add_argument('--backend-macro', action='append', default=[],
                    help='Macro that replaces the wolfSSL dependency with '
                         'a backend such as curl (repeatable).')
    ap.add_argument('--hostcc', default=None,
                    help='Host compiler for the --dep-wolfssl auto capture '
                         "(default: $HOSTCC, else cc). Also forwarded to "
                         'the driver.')
    ap.add_argument('--crypto-only', default=None,
                    help='auto|yes|no, forwarded to the generator.')
    ap.add_argument('--cdx-out', default=None)
    ap.add_argument('--spdx-out', default=None)
    ap.add_argument('--srcs-out', default=None)
    ap.add_argument('--print-only', action='store_true')
    ap.add_argument('--included-sources', action='store_true',
                    help='Rerun the compile commands with -M and add the '
                         'source files they #include. Runs the compilers '
                         'the database names; needs one that supports -M.')
    args = ap.parse_args()

    if args.options_h and (args.settings_h or args.include_dir):
        sys.exit("ERROR: --settings-h and --include-dir only feed the -D "
                 "capture; drop them when passing --options-h.")
    infer = args.dep_wolfssl == 'auto'
    if infer and not (args.tls_macro or args.backend_macro):
        sys.exit("ERROR: --dep-wolfssl auto needs --tls-macro and/or "
                 "--backend-macro to infer from.")
    if not os.path.isfile(args.compdb):
        sys.exit(f"ERROR: compilation database not found: {args.compdb}")
    with open(args.compdb) as f:
        try:
            db = json.load(f)
        except json.JSONDecodeError as e:
            sys.exit(f"ERROR: cannot parse {args.compdb}: {e}")

    inc = [re.compile(p) for p in args.include]
    exc = [re.compile(p) for p in args.exclude]

    # When --root is given, only hash sources inside it; a compile_commands.json
    # is untrusted input, so a crafted entry naming an absolute path outside the
    # product must not pull an unrelated file (and its path) into the SBOM.
    root_abs = os.path.realpath(args.root) if args.root else None

    srcs, seen, selected = [], set(), []
    picked = []      # every selected (source, entry), for the settings scan
    defined = {}     # macro name -> (token, first file that set it)
    conflicts = {}   # macro name -> {token: example file}
    for entry in db:
        fpath = entry.get('file')
        if not fpath:
            continue
        directory = entry.get('directory', os.getcwd())
        if not os.path.isabs(fpath):
            fpath = os.path.join(directory, fpath)
        fpath = os.path.normpath(fpath)
        if not fpath.lower().endswith(SRC_EXTS):
            continue
        if inc and not any(r.search(fpath) for r in inc):
            continue
        if exc and any(r.search(fpath) for r in exc):
            continue
        if root_abs:
            real = os.path.realpath(fpath)
            try:
                inside = os.path.commonpath([real, root_abs]) == root_abs
            except ValueError:
                inside = False
            if not inside:
                sys.stderr.write(
                    f"WARNING: skipping source outside --root: {fpath}\n")
                continue
        for d in extract_defines(entry_tokens(entry)):
            name = macro_name(d)
            if name not in defined:
                defined[name] = (d, fpath)
            elif define_value(defined[name][0]) != define_value(d):
                vals = conflicts.setdefault(
                    name, {defined[name][0]: defined[name][1]})
                vals.setdefault(d, fpath)
        picked.append((fpath, entry))
        if not os.path.isfile(fpath):
            continue
        if fpath not in seen:
            seen.add(fpath)
            srcs.append(fpath)
        ext = os.path.splitext(fpath)[1]
        if ext in SCAN_EXTS or ext.lower() in SCAN_EXTS:
            selected.append((fpath, entry))

    if not srcs:
        sys.exit("ERROR: no matching source files found in compilation database")

    if conflicts and not args.options_h:
        lines = ["ERROR: the selected compile commands disagree on these "
                 "macros:"]
        for name in sorted(conflicts):
            lines.append(f"  {name}:")
            for tok, src in sorted(conflicts[name].items()):
                lines.append(f"    -D{tok}  (e.g. {src})")
        lines.append("Narrow the set with --include/--exclude so one SBOM "
                     "records one configuration.")
        sys.exit("\n".join(lines))

    included = []
    if args.included_sources:
        sys.path.insert(0, SCRIPT_DIR)
        from included_sources import (  # noqa: E402
            ScanError as IncludedScanError, included_sources)
        try:
            scan_root = root_abs or os.path.commonpath(
                [os.path.dirname(s) for s in srcs])
        except ValueError:
            sys.exit("ERROR: sources share no common directory; pass --root")
        known = {file_id(s) for s in srcs}
        names = {os.path.basename(s): s for s in srcs}
        scanned = set()
        for fpath, entry in selected:
            tokens = entry_tokens(entry)
            key = (fpath, entry.get('directory'), tuple(tokens))
            if key in scanned:
                continue
            scanned.add(key)
            if not tokens:
                sys.stderr.write(f"WARNING: no compile command for {fpath}; "
                                 f"its #include'd sources are not scanned\n")
                continue
            try:
                found = included_sources(
                    tokens, entry.get('directory', os.getcwd()), fpath,
                    scan_root, SRC_EXTS)
            except IncludedScanError as e:
                sys.exit(f"ERROR: {e}")
            for path in found:
                if (not os.path.isfile(path) or file_id(path) in known
                        or (inc and not any(r.search(path) for r in inc))
                        or (exc and any(r.search(path) for r in exc))):
                    continue
                name = os.path.basename(path)
                if name in names:
                    sys.exit(f"ERROR: {path}, #include'd by {fpath}, has the "
                             f"same basename as {names[name]}; --exclude "
                             f"one of them")
                known.add(file_id(path))
                names[name] = path
                included.append(path)
        srcs += included

    defines = sorted(tok for tok, _src in defined.values())

    # Settings-header detection and the dependency inference read the same
    # scan: the include directories of the selected commands. A caller-named
    # --settings-h stays the configuration even when detection is on. The
    # inference reads the merged -D tokens the driver records, not a flat
    # -D/-U stream: independent translation units are not one ordered
    # command, so a -U in one file must not cancel a -D in another the way
    # the database happens to order them. --options-h replaces the -D
    # capture, so it short-circuits both.
    # The database scan only runs with --auto-settings: a caller that
    # names its own header keeps exactly the capture it asked for, and
    # cannot get a different SBOM from the database's -I directories.
    settings = args.settings_h
    cap_includes, forced_headers = [], []
    if args.auto_settings and not args.options_h:
        detected, cap_includes, forced_headers = scan_entries(
            picked, args, args.root or os.getcwd())
        if settings is None:
            settings = detected
    cap_defs = ['-D' + d for d in defines]

    # The one include list the inference expands and the driver records,
    # in one order: the caller's --include-dir first (an existing
    # caller's order is preserved), then the database's -I/-isystem
    # directories, the settings header's own directory and --root. A
    # --print-only 'yes' and the real run therefore resolve the same
    # headers.
    cap_incs = list(args.include_dir)
    if args.auto_settings and not args.options_h:
        for inc in cap_includes:
            if inc not in cap_incs:
                cap_incs.append(inc)
        if settings:
            for extra in (os.path.dirname(os.path.abspath(settings)),
                          os.path.abspath(args.root) if args.root
                          else None):
                if extra and extra not in cap_incs:
                    cap_incs.append(extra)

    dep_wolfssl = args.dep_wolfssl
    if infer:
        if args.options_h:
            # The generator records only this header, so the dependency
            # follows the header: a -D on the compile line that the header
            # lacks adds no component.
            text = read_text(args.options_h)
            tls = any(macro_on(text, m) for m in args.tls_macro)
            backend = any(macro_on(text, m) for m in args.backend_macro)
            dep_wolfssl = dep_on(tls, backend,
                                 have_tls=bool(args.tls_macro))
        else:
            hostcc = args.hostcc or os.environ.get('HOSTCC') or 'cc'
            if settings:
                try:
                    dump = preprocess(
                        hostcc, cap_incs, cap_defs, settings,
                        imacros=[f for f in forced_headers
                                 if f != settings])
                except ConfigScanError as e:
                    sys.exit(f"ERROR: {e}")
                tls = any(dump_on(dump, m) for m in args.tls_macro)
                backend = any(dump_on(dump, m) for m in args.backend_macro)
            else:
                tls = any(flag_on(cap_defs, m) for m in args.tls_macro)
                backend = any(flag_on(cap_defs, m)
                              for m in args.backend_macro)
                if args.auto_settings and args.tls_macro \
                        and not (tls or backend):
                    # A TLS criterion was named, no header was found, and
                    # the build never mentions the named macros: the TLS
                    # state is unknown, and 'no' would silently record it
                    # as a build with TLS off. A macro the build mentions
                    # but nets off (a later -U or =0) is a decision, not
                    # an unknown -- so the mention check reads the raw
                    # commands, not the merged net defines, where an -U
                    # leaves no trace. With no TLS criterion at all the
                    # module links wolfSSL by default (dep_on's rule),
                    # which is a decision, not an unknown.
                    mentioned = set()
                    for _f, entry in picked:
                        for opt, arg in option_pairs(entry_tokens(entry)):
                            if opt in ('-D', '-U') and arg:
                                mentioned.add(arg.partition('=')[0])
                    if not any(m in mentioned for m
                               in args.tls_macro + args.backend_macro):
                        sys.exit(
                            "ERROR: --auto-settings found no settings "
                            "header and no --tls-macro/--backend-macro "
                            "macro in the build's defines; the wolfSSL "
                            "dependency is unknown. Pass --dep-wolfssl "
                            "yes or no.")
            dep_wolfssl = dep_on(tls, backend,
                                 have_tls=bool(args.tls_macro))

    if args.print_only:
        print(f"# {len(srcs)} sources ({len(included)} included), "
              f"{len(defines)} defines")
        if settings:
            print(f"\n[settings] {settings}")
        if infer:
            print(f"\n# inferred --dep-wolfssl {dep_wolfssl}")
        print("\n[defines]")
        for d in defines:
            print(f"  -D{d}")
        print("\n[sources]")
        for s in srcs:
            print(f"  {s}")
        return

    bad = [d for d in defines if '\n' in d or '\r' in d]
    if bad and not args.options_h:
        sys.exit(f"ERROR: define {bad[0]!r} holds a line break")

    srcs_out, tmps = args.srcs_out, []
    if not srcs_out:
        fd, srcs_out = tempfile.mkstemp(prefix='wolfssl-compliance-tooling-compdb-srcs-', suffix='.txt')
        os.close(fd)
        tmps.append(srcs_out)
    with open(srcs_out, 'w') as f:
        f.write('\n'.join(srcs) + '\n')

    if args.options_h:
        config = ['--options-h', args.options_h]
    else:
        fd, cflags_out = tempfile.mkstemp(
            prefix='wolfssl-compliance-tooling-compdb-cflags-', suffix='.txt')
        tmps.append(cflags_out)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(''.join(f'-D{d}\n' for d in defines))
        config = ['--cflags-file', cflags_out]
    cmd = [args.driver, '--srcs-file', srcs_out, *config,
           '--name', args.name]
    for flag, val in (('--version', args.version),
                      ('--version-file', args.version_file),
                      ('--version-macro', args.version_macro),
                      ('--root', args.root),
                      ('--license-file', args.license_file),
                      ('--copyright-start', args.copyright_start),
                      ('--license-override', args.license_override),
                      ('--license-text', args.license_text),
                      ('--supplier', args.supplier),
                      ('--component-type', args.component_type),
                      ('--dep-wolfssl', dep_wolfssl),
                      ('--dep-wolfcrypt', args.dep_wolfcrypt),
                      ('--dep-openssl', args.dep_openssl),
                      ('--dep-libcurl', args.dep_libcurl),
                      ('--dep-libwebsockets', args.dep_libwebsockets),
                      ('--settings-h', settings),
                      ('--hostcc', args.hostcc),
                      ('--crypto-only', args.crypto_only),
                      ('--gen-sbom', args.gen_sbom),
                      ('--cdx-out', args.cdx_out),
                      ('--spdx-out', args.spdx_out)):
        if val:
            cmd += [flag, val]
    for inc in cap_incs:
        cmd += ['--include-dir', inc]
    for m in forced_headers:
        if m != settings:
            cmd += ['--imacros', m]
    for dv in args.dep_version:
        cmd += ['--dep-version', dv]

    print(f"compdb SBOM: {len(srcs)} sources ({len(included)} included), "
          f"{len(defines)} defines")
    try:
        rc = subprocess.call(cmd)
    finally:
        for tmp in tmps:
            if os.path.exists(tmp):
                os.remove(tmp)
    sys.exit(rc)


if __name__ == '__main__':
    main()
