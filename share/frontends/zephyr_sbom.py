#!/usr/bin/env python3
"""Generate an SBOM for a Zephyr module from a west build.

A Zephyr module compiles its sources into a Zephyr application through
`zephyr_library_sources(...)`, built by Zephyr/west rather than by the
product's own Makefile or CMake. So neither the Make nor the CMake SBOM target
sees those sources.

The most accurate route is to call the CMake helper from the module's own
CMakeLists after its last `zephyr_library_sources()`,
`wolfssl_compliance_tooling_add_sbom(TARGETS ${ZEPHYR_CURRENT_LIBRARY} ...)`.
Without that hook, this frontend reads the compile_commands.json that CMake
writes when west configures the build. The module's sources are the entries
under `--root` whose object Zephyr placed in the module's library directory,
`<build>/modules/<module name>/`. That set follows Kconfig and any CMake logic
the module uses, and it leaves out application files inside the module tree.
A module that adds its sources to another target, for example with
`target_sources(app ...)`, has no library directory. For that module, pass
`--target app` to take the objects of that target under `--root`.

The configuration is Kconfig-driven, so by default this produces a
source-inventory SBOM. `--user-settings` records the module's -D flags and the
macros its settings header defines, preprocessed by the build's own compiler
with the module's compile command. `--options-h` records a flat `#define`
header instead.

`--auto-config` finds the configuration in the compile database instead of
requiring the caller to name the settings header: it scans the commands'
forced `-include`/`-imacros` headers (autoconf.h and friends) for Kconfig
`*_SETTINGS_FILE` indirection and for the TLS/backend macros named with
`--tls-macro`/`--backend-macro`, then the `-I` directories for a settings
header. A header the host compiler cannot preprocess (one that includes
Zephyr headers) is never handed to it; the proof from the text scan is
recorded instead. When no preprocessor-safe settings header exists, the -D
macros are recorded in a synthesized flat header. With `--dep-wolfssl auto`
the wolfSSL dependency follows that proof.

Usage:
  zephyr_sbom.py --name NAME --compdb build/compile_commands.json \\
                 --root MODULE [--user-settings HEADER] [options]
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DRIVER = os.path.join(os.path.dirname(SCRIPT_DIR), "sbom-driver")
sys.path.insert(0, SCRIPT_DIR)
from included_sources import _compiler_index  # noqa: E402
from config_scan import (  # noqa: E402
    DEFAULT_SETTINGS_HEADERS, ScanError, dep_on, dump_on, flag_on,
    is_system_include, macro_on, read_text, settings_file_defines,
    settings_header_ok)

SRC_EXTS = ('.c', '.cc', '.cpp', '.cxx', '.s', '.asm')
_ARG_OPTS = ('-D', '-U', '-I', '-iquote', '-isystem', '-idirafter',
             '-imacros', '-include', '-o', '-MF', '-MT', '-MQ', '-x')
_NO_DUMP = ('-o', '-MF', '-MT', '-MQ', '-x', '-c', '-M', '-MM', '-MD', '-MMD',
            '-MP')
_HOST_OPTS = ('-D', '-U', '-I', '-iquote')


class ParseError(Exception):
    pass


def module_name(root):
    """The Zephyr module name: module.yml's name, else the directory name."""
    for yml in ('module.yml', 'module.yaml'):
        path = os.path.join(root, 'zephyr', yml)
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as f:
                    lines = f.readlines()
            except (OSError, UnicodeDecodeError) as e:
                raise ParseError(f"cannot read {path}: {e}")
            for line in lines:
                m = re.match(r'name:\s*([^\s#]+)', line)
                if m:
                    return m.group(1).strip('"\'')
            break
    return os.path.basename(os.path.normpath(root))


def compdb_entries(compdb, root, name, target=None):
    """Return the module library's compile commands as [(source, entry)]
    for sources under root, plus the library sources outside it.

    With target, take the objects of that CMake target instead, for a
    module that adds its sources to another target such as app."""
    try:
        with open(compdb) as f:
            db = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise ParseError(f"cannot read {compdb}: {e}")
    root = os.path.realpath(root) + os.sep
    target_dir = (os.sep + os.path.join('CMakeFiles', target + '.dir') + os.sep
                  if target else None)
    picked, outside, seen = [], [], set()
    for e in db:
        if 'output' not in e:
            raise ParseError(f"{compdb} has no 'output' field; it needs "
                             "CMake 3.20 or later")
        if not e.get('file'):
            continue
        directory = e.get('directory', '')
        out = os.path.normpath(os.path.join(directory, e['output']))
        src = os.path.normpath(os.path.join(directory, e['file']))
        if target_dir:
            in_target = target_dir in out
        else:
            lib_dir = os.path.normpath(
                os.path.join(directory, 'modules', name)) + os.sep
            in_target = out.startswith(lib_dir)
        if not in_target or not src.lower().endswith(SRC_EXTS):
            continue
        if os.path.realpath(src).startswith(root):
            picked.append((src, e))
        elif src not in seen:
            seen.add(src)
            outside.append(src)
    return picked, outside


def split_windows_command(cmd):
    """Split a command line the way CommandLineToArgvW does."""
    args, cur, have, quoted, i = [], [], False, False, 0
    while i < len(cmd):
        c = cmd[i]
        if c == '\\':
            n = len(cmd[i:]) - len(cmd[i:].lstrip('\\'))
            i += n
            if cmd[i:i + 1] == '"':
                cur.append('\\' * (n // 2))
                if n % 2:
                    cur.append('"')
                    i += 1
            else:
                cur.append('\\' * n)
            have = True
        elif c == '"':
            quoted, have, i = not quoted, True, i + 1
        elif c in ' \t' and not quoted:
            if have:
                args.append(''.join(cur))
                cur, have = [], False
            i += 1
        else:
            cur.append(c)
            have, i = True, i + 1
    if have:
        args.append(''.join(cur))
    return args


def _entry_tokens(entry):
    if entry.get('arguments'):
        toks = list(entry['arguments'])
    else:
        cmd = entry.get('command', '')
        try:
            toks = (split_windows_command(cmd) if os.name == 'nt'
                    else shlex.split(cmd))
        except ValueError as e:
            raise ParseError(f"cannot split the compile command of "
                             f"{entry.get('file')}: {e}")
    if not toks:
        raise ParseError(f"empty compile command for {entry.get('file')}")
    return toks[_compiler_index(toks):]


def _dump_macros(cc, flags, directory):
    try:
        r = subprocess.run([cc, '-dM', '-E', *flags, '-x', 'c', os.devnull],
                           cwd=directory or None, capture_output=True,
                           text=True)
    except OSError as e:
        raise ParseError(f"cannot run '{cc}': {e}")
    if r.returncode:
        raise ParseError(f"'{cc} -dM -E' failed:\n{r.stderr.strip()}")
    macros = {}
    for line in r.stdout.splitlines():
        m = re.match(r'#define (\S+)', line)
        if m:
            macros[m.group(1)] = line
    return macros


def _options(entry):
    """Yield (option, argument) pairs of a compile command after the
    compiler, with argument None for a flag and option None for a source."""
    toks = _entry_tokens(entry)
    i = 1
    while i < len(toks):
        t = toks[i]
        if t.startswith('@'):
            raise ParseError(f"response file {t} in the compile command of "
                             f"{entry.get('file')} is not supported")
        if t in _ARG_OPTS and i + 1 < len(toks):
            yield t, toks[i + 1]
            i += 2
            continue
        joined = next((o for o in _ARG_OPTS
                       if t.startswith(o) and t != o), None)
        if joined:
            yield joined, t[len(joined):]
        elif t.startswith('-'):
            yield t, None
        else:
            yield None, t
        i += 1


def _same_file(path, directory, settings_h):
    full = os.path.join(directory or '', path)
    return os.path.realpath(full) == os.path.realpath(settings_h)


def _defines(entries):
    """Merge the net -D/-U state of every entry into one -D/-U list, or
    raise ParseError when two entries disagree on a macro."""
    merged = {}
    for src, entry in entries:
        state = {}
        for opt, arg in _options(entry):
            if arg is None:
                continue
            if opt == '-D':
                name = re.split(r'[=(]', arg, maxsplit=1)[0]
                state[name] = arg if '=' in arg else arg + '=1'
            elif opt == '-U':
                state[arg] = None
        for name, value in state.items():
            if name in merged and merged[name][0] != value:
                raise ParseError(
                    f"the module's compile commands disagree on {name}: "
                    f"{merged[name][1]} and {src}")
            merged.setdefault(name, (value, src))
    flags = []
    for name in sorted(merged):
        value = merged[name][0]
        flags += ['-U', name] if value is None else ['-D', value]
    return flags


def capture_user_settings(entries, settings_h, hostcc=None):
    """Return the #define lines the module's -D flags and settings_h add.

    The capture runs the first C entry's compiler and flags, with the -D and
    -U flags merged across all C entries. With hostcc it runs that compiler
    with only the -D, -U, -I, -iquote and autoconf.h flags."""
    c_entries = [(src, e) for src, e in entries
                 if not src.lower().endswith(('.s', '.asm'))] or entries
    entry = c_entries[0][1]
    directory = entry.get('directory')
    base = []
    for opt, arg in _options(entry):
        if opt is None or opt in _NO_DUMP or opt in ('-D', '-U'):
            continue
        if opt in ('-include', '-imacros') and _same_file(arg, directory,
                                                          settings_h):
            continue
        if hostcc and opt not in _HOST_OPTS and not (
                opt == '-imacros' and os.path.basename(arg) == 'autoconf.h'):
            continue
        base += [opt] if arg is None else [opt, arg]
    cc = hostcc or _entry_tokens(entry)[0]
    defs = _defines(c_entries)
    before = _dump_macros(cc, base, directory)
    with_defs = _dump_macros(cc, base + defs, directory)
    after = _dump_macros(
        cc, base + defs + ['-include', os.path.abspath(settings_h)],
        directory)
    if after == with_defs:
        raise ParseError(f"{settings_h} adds no macros; the compile command "
                         f"may already include it or a copy of it")
    return sorted(line for name, line in after.items()
                  if before.get(name) != line)


def pulls_zephyr(path):
    """True when a header includes Zephyr headers the host compiler cannot
    resolve, so it must not be preprocessed on the host.

    Matched as a preprocessor directive, not as a literal string: valid C
    allows whitespace around the '#' and the keyword and after the bracket
    ('# include  <zephyr/net/socket.h>'), and a miss would hand such a
    header to the host compiler anyway."""
    return re.search(r'#\s*include\s*[<"]\s*zephyr/', read_text(path)) \
        is not None


def synthesize_options(flags, tls, backend, tls_macros, backend_macros):
    """A flat #define header carrying the module's -D macros, plus the
    TLS/backend macros a text scan proved but the compile line does not
    carry (a CONFIG_ TLS symbol and a nested settings header are not -D
    flags)."""
    lines = ['/* macros from the compile commands */', '']
    defined = set()
    i = 0
    while i < len(flags):
        if flags[i] == '-D' and i + 1 < len(flags):
            token = flags[i + 1]
            name, sep, val = token.partition('=')
            if not sep:
                val = '1'
            lines += ['#undef %s' % name, '#define %s %s' % (name, val), '']
            defined.add(name)
            i += 2
        else:
            i += 1
    for macros, on in ((tls_macros, tls), (backend_macros, backend)):
        if not on:
            continue
        for name in macros:
            if name not in defined:
                lines += ['#undef %s' % name, '#define %s 1' % name, '']
    return '\n'.join(lines) + '\n'


def auto_config(entries, args):
    """Detect the module's configuration from its compile commands.

    Returns (settings, synth_text, tls_f, backend_f, tls_t, backend_t):
    exactly one of settings (a header the host compiler can preprocess)
    and synth_text (a flat header synthesized from the -D macros) is not
    None. The proof is split by source: tls_f/backend_f come from the -D
    flags and apply when there is no capture to supersede them, while
    tls_t/backend_t come from header text (the forced headers and any
    accepted settings candidate, including one that pulls Zephyr headers
    and so cannot be preprocessed) and always count.
    """
    flags = _defines(entries)
    root = os.path.realpath(args.root)
    hints = [args.name.upper()]
    hints += [m.upper() for m in args.tls_macro + args.backend_macro]
    names = set(args.settings_header)

    includes, forced = [], []
    for _src, entry in entries:
        directory = entry.get('directory') or root
        for opt, arg in _options(entry):
            if not arg:
                continue
            path = (arg if os.path.isabs(arg)
                    else os.path.normpath(os.path.join(directory, arg)))
            if opt == '-I':
                if path not in includes:
                    includes.append(path)
            elif opt in ('-include', '-imacros') and os.path.isfile(path):
                if path not in forced:
                    forced.append(path)

    tls_f = any(flag_on(flags, m) for m in args.tls_macro)
    backend_f = any(flag_on(flags, m) for m in args.backend_macro)
    tls_t = backend_t = False

    def note(path):
        # An accepted candidate proves its macros from its text even when
        # it pulls Zephyr headers and cannot become the captured settings:
        # rejecting the header must not discard the proof it carries.
        nonlocal settings, tls_t, backend_t
        if not (os.path.isfile(path) and settings_header_ok(path,
                                                            names, hints)):
            return
        text = read_text(path)
        if any(macro_on(text, m)
               for m in args.kconfig_tls_macro + args.tls_macro):
            tls_t = True
        if any(macro_on(text, m) for m in args.backend_macro):
            backend_t = True
        if settings is None and not pulls_zephyr(path):
            settings = path

    settings = None
    for path in forced:
        text = read_text(path)
        if any(macro_on(text, m)
               for m in args.kconfig_tls_macro + args.tls_macro):
            tls_t = True
        if any(macro_on(text, m) for m in args.backend_macro):
            backend_t = True
        for rel in settings_file_defines(text):
            candidates = [os.path.join(inc, rel) for inc in includes]
            candidates.append(os.path.join(root, 'zephyr', rel))
            candidates.append(os.path.join(root, rel))
            for cand in candidates:
                note(cand)
            if settings:
                break
        note(path)
    if settings is None:
        seen = set()
        for inc in includes:
            if inc in seen or is_system_include(inc):
                continue
            seen.add(inc)
            for base in sorted(names | set(DEFAULT_SETTINGS_HEADERS)):
                note(os.path.join(inc, base))
                if settings:
                    break
            if settings:
                break

    if settings is not None:
        return settings, None, tls_f, backend_f, tls_t, backend_t
    return None, synthesize_options(flags, tls_f or tls_t,
                                    backend_f or backend_t,
                                    args.tls_macro, args.backend_macro), \
        tls_f, backend_f, tls_t, backend_t


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--name', required=True, help='Package name for the SBOM.')
    ap.add_argument('--compdb', required=True,
                    help="The west build's compile_commands.json.")
    ap.add_argument('--root', required=True, help='The module directory.')
    ap.add_argument('--module-name', default=None,
                    help='Zephyr module name. Default: the name in '
                         'zephyr/module.yml, else the --root directory name.')
    ap.add_argument('--target', default=None,
                    help='CMake target that compiles the module sources, '
                         'e.g. app for a module that calls '
                         'target_sources(app ...). Default: the module '
                         'library.')
    ap.add_argument('--user-settings', default=None,
                    help="The module's settings header, captured with the "
                         "module's compile flags.")
    ap.add_argument('--hostcc', default=None,
                    help='Capture --user-settings with this host compiler '
                         'instead of the build\'s compiler and target flags.')
    ap.add_argument('--options-h', default=None,
                    help='Flat #define header to record as the build '
                         'configuration, instead of --source-only.')
    ap.add_argument('--auto-config', action='store_true',
                    help='Detect the configuration from the compile '
                         'database: scan the forced -include/-imacros '
                         'headers and the -I directories for a settings '
                         'header (see the module docstring). Skipped when '
                         '--user-settings or --options-h is given.')
    ap.add_argument('--settings-header', action='append', default=[],
                    help='Settings-header basename to look for with '
                         '--auto-config (repeatable). Default: '
                         'user_settings.h, accepted only when its text '
                         'mentions the product or a --tls-macro/'
                         '--backend-macro name.')
    ap.add_argument('--tls-macro', action='append', default=[],
                    help='Macro that means the module links wolfSSL '
                         '(repeatable), read from the -D flags, the forced '
                         'headers and the settings capture.')
    ap.add_argument('--backend-macro', action='append', default=[],
                    help='Macro that replaces the wolfSSL dependency with a '
                         'backend such as curl (repeatable).')
    ap.add_argument('--kconfig-tls-macro', action='append', default=[],
                    help='Kconfig TLS symbol such as CONFIG_WOLFMQTT_TLS '
                         '(repeatable), read from the forced headers such '
                         'as autoconf.h. When one is on, the --tls-macro '
                         'names are recorded in the configuration.')
    ap.add_argument('--driver', default=DEFAULT_DRIVER)
    ap.add_argument('--gen-sbom', default=None)
    ap.add_argument('--version', default=None)
    ap.add_argument('--version-file', default=None)
    ap.add_argument('--version-macro', default=None)
    ap.add_argument('--supplier', default=None)
    ap.add_argument('--component-type', default=None)
    ap.add_argument('--license-file', default=None)
    ap.add_argument('--copyright-start', default=None)
    ap.add_argument('--license-override', default=None)
    ap.add_argument('--license-text', default=None)
    ap.add_argument('--dep-wolfssl', default=None,
                    help="yes, no, or auto: infer from --tls-macro and "
                         "--backend-macro against the detected "
                         "configuration.")
    ap.add_argument('--dep-wolfcrypt', default=None)
    ap.add_argument('--dep-openssl', default=None)
    ap.add_argument('--dep-libcurl', default=None)
    ap.add_argument('--dep-libwebsockets', default=None)
    ap.add_argument('--dep-version', action='append', default=[],
                    help='Dependency version, e.g. wolfssl=5.9.2 '
                         '(repeatable).')
    # In source-only mode the generator cannot read WOLFCRYPT_ONLY and will
    # say so unless the operator states it here.
    ap.add_argument('--crypto-only', default=None,
                    help='auto|yes|no, forwarded to the generator.')
    ap.add_argument('--cdx-out', default=None)
    ap.add_argument('--spdx-out', default=None)
    ap.add_argument('--srcs-out', default=None)
    ap.add_argument('--print-only', action='store_true')
    args = ap.parse_args()

    if args.user_settings and args.options_h:
        sys.exit("ERROR: pass only one of --user-settings and --options-h.")
    if args.hostcc and not (args.user_settings or args.auto_config):
        sys.exit("ERROR: --hostcc only applies to --user-settings and "
                 "--auto-config.")
    for path, what in ((args.compdb, 'compilation database'),
                       (args.user_settings, '--user-settings')):
        if path and not os.path.isfile(path):
            sys.exit(f"ERROR: {what} not found: {path}")
    infer = args.dep_wolfssl == 'auto'
    if infer and not (args.tls_macro or args.backend_macro
                      or args.kconfig_tls_macro):
        sys.exit("ERROR: --dep-wolfssl auto needs --tls-macro, "
                 "--kconfig-tls-macro and/or --backend-macro to infer "
                 "from.")
    if infer and not (args.user_settings or args.auto_config
                      or args.options_h):
        # The source-only route has no configuration to infer from, and
        # 'auto' is not a value the generator accepts.
        sys.exit("ERROR: --dep-wolfssl auto needs --user-settings, "
                 "--auto-config or --options-h to infer from.")

    settings = None       # captured macro lines for the --options-h handoff
    synth_text = None     # synthesized flat header (auto-config)
    dep_wolfssl = args.dep_wolfssl
    try:
        name = args.module_name or module_name(args.root)
        entries, outside = compdb_entries(args.compdb, args.root, name,
                                          args.target)
        if not entries:
            what = (f"target '{args.target}'" if args.target
                    else f"module '{name}'")
            sys.exit(f"ERROR: {args.compdb} has no compile commands for "
                     f"{what} from sources under {args.root}; "
                     f"check --root, --module-name and --target.")
        if args.user_settings:
            settings = capture_user_settings(entries, args.user_settings,
                                             args.hostcc)
            if infer:
                # The captured lines are the final preprocessed state of
                # the -D flags and the settings header together, so a
                # header that undefines the TLS macro or sets it to 0
                # turns the dependency off; the flag state alone must not
                # outvote it.
                diff = '\n'.join(settings)
                tls = any(dump_on(diff, m) for m in args.tls_macro)
                backend = any(dump_on(diff, m) for m in args.backend_macro)
                dep_wolfssl = dep_on(tls, backend)
        elif args.auto_config and not args.options_h:
            # --options-h replaces detection: the caller's header is the
            # configuration, exactly as with --user-settings.
            (detected, synth_text, tls_f, backend_f,
             tls_t, backend_t) = auto_config(entries, args)
            if detected is not None:
                hostcc = (args.hostcc or os.environ.get('HOSTCC') or 'cc')
                settings = capture_user_settings(entries, detected, hostcc)
            if infer:
                if detected is not None:
                    # Same final-state rule as --user-settings; the
                    # header-text proof (a Kconfig TLS symbol or a macro
                    # from a settings header the host cannot preprocess)
                    # stays, because the capture's baseline already
                    # includes the forced headers.
                    diff = '\n'.join(settings)
                    tls = (any(dump_on(diff, m) for m in args.tls_macro)
                           or tls_t)
                    backend = (any(dump_on(diff, m)
                                   for m in args.backend_macro)
                               or backend_t)
                else:
                    tls = tls_f or tls_t
                    backend = backend_f or backend_t
                dep_wolfssl = dep_on(tls, backend)
        elif args.options_h and infer:
            # The generator records only this header, so the dependency
            # follows the header: a -D on the compile line that the header
            # lacks adds no component.
            text = read_text(args.options_h)
            tls = any(macro_on(text, m)
                      for m in args.tls_macro + args.kconfig_tls_macro)
            backend = any(macro_on(text, m) for m in args.backend_macro)
            dep_wolfssl = dep_on(tls, backend)
    except (ParseError, ScanError) as e:
        sys.exit(f"ERROR: {e}")
    if outside:
        sys.stderr.write(
            f"WARNING: {len(outside)} source(s) of module '{name}' lie "
            f"outside --root (excluded):\n")
        for s in outside:
            sys.stderr.write(f"  - {s}\n")
    srcs = list(dict.fromkeys(src for src, _ in entries))

    if args.print_only:
        print(f"# {args.name}: {len(srcs)} sources")
        for s in srcs:
            print(f"  {s}")
        if settings is not None:
            print(f"\n# {len(settings)} macros from {args.user_settings}")
            for line in settings:
                print(f"  {line}")
        if synth_text is not None:
            print("\n# synthesized configuration")
            for line in synth_text.splitlines():
                print(f"  {line}")
        if infer:
            print(f"\n# inferred --dep-wolfssl {dep_wolfssl}")
        return

    tmps = []
    try:
        srcs_out = args.srcs_out
        if not srcs_out:
            fd, srcs_out = tempfile.mkstemp(
                prefix='wolfssl-compliance-tooling-zephyr-srcs-',
                suffix='.txt')
            os.close(fd)
            tmps.append(srcs_out)
        try:
            with open(srcs_out, 'w') as f:
                f.write('\n'.join(srcs) + '\n')
        except OSError as e:
            sys.exit(f"ERROR: cannot write {srcs_out}: {e}")

        cmd = [args.driver, '--srcs-file', srcs_out, '--name', args.name,
               '--root', args.root]
        if settings is not None or synth_text is not None:
            fd, opts = tempfile.mkstemp(
                prefix='wolfssl-compliance-tooling-zephyr-defs-', suffix='.h')
            tmps.append(opts)
            with os.fdopen(fd, 'w') as f:
                if settings is not None:
                    f.write('\n'.join(settings) + '\n')
                else:
                    f.write(synth_text)
            cmd += ['--options-h', opts]
        elif args.options_h:
            cmd += ['--options-h', args.options_h]
        else:
            cmd += ['--source-only']
        for flag, val in (('--version', args.version),
                          ('--version-file', args.version_file),
                          ('--version-macro', args.version_macro),
                          ('--supplier', args.supplier),
                          ('--component-type', args.component_type),
                          ('--license-file', args.license_file),
                          ('--copyright-start', args.copyright_start),
                          ('--license-override', args.license_override),
                          ('--license-text', args.license_text),
                          ('--dep-wolfssl', dep_wolfssl),
                          ('--dep-wolfcrypt', args.dep_wolfcrypt),
                          ('--dep-openssl', args.dep_openssl),
                          ('--dep-libcurl', args.dep_libcurl),
                          ('--dep-libwebsockets', args.dep_libwebsockets),
                          ('--crypto-only', args.crypto_only),
                          ('--gen-sbom', args.gen_sbom),
                          ('--cdx-out', args.cdx_out),
                          ('--spdx-out', args.spdx_out)):
            if val:
                cmd += [flag, val]
        for dv in args.dep_version:
            cmd += ['--dep-version', dv]

        kind = ("user-settings" if settings is not None
                else "synthesized" if synth_text is not None
                else "options-h" if args.options_h else "source-inventory")
        print(f"Zephyr module SBOM: {len(srcs)} sources ({kind})")
        try:
            rc = subprocess.call(cmd)
        except OSError as e:
            sys.exit(f"ERROR: cannot run {args.driver}: {e}")
    finally:
        for t in tmps:
            if os.path.exists(t):
                os.remove(t)
    sys.exit(rc)


if __name__ == '__main__':
    main()
