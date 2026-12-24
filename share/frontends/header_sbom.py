#!/usr/bin/env python3
"""Generate an SBOM for a build that produces no compile database.

Two product routes land here, and both hand a header-carried configuration
and a source list to the shared driver (sbom-driver):

  * Visual Studio (.sln / .vcxproj). The project XML names the compiled
    sources; the configuration is a settings template (e.g.
    wolfmqtt/vs_settings.h) plus preprocessor flags (--cflags -D_WIN32).
    `--vcxproj` parses the ClCompile items -- skipping items marked
    <ExcludedFromBuild>, resolving $(ProjectDir)/$(ProjectName) and
    rejecting any other unresolved $(...) macro rather than hashing a
    literal path -- and the driver's capture expands the template with
    the host compiler. On native Windows the driver runs as Python
    (the /bin/sh wrapper is not executable there).

  * Arduino-style generated options headers. The build writes a flat,
    pre-expanded options header (e.g. wolfmqtt/options.h); the sources are
    the product's source tree, named with `--src-glob`.

With `--dep-wolfssl auto` the wolfSSL dependency is inferred from the
configuration: `--tls-macro` on and no `--backend-macro` on. A backend
such as curl keeps the TLS macros and links its own library instead. The
inference expands a settings template through the host compiler (the same
command the driver's capture uses); a flat options header is already
expanded, so it is text-scanned instead.

Usage:
  header_sbom.py --name NAME --vcxproj proj.vcxproj \\
      --settings-h conf/settings.h --cflags=-D_WIN32 --include-dir . \\
      --tls-macro ENABLE_MQTT_TLS --dep-wolfssl auto [options]

A --cflags token starts with a dash, so pass it as --cflags=TOKEN.

  header_sbom.py --name NAME --options-h build/options.h \\
      --src-glob 'src/*.c' --root . \\
      --tls-macro ENABLE_MQTT_TLS --dep-wolfssl auto [options]
"""

import argparse
import glob as globmod
import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
# The shared driver is the sibling of this frontends/ directory.
DEFAULT_DRIVER = os.path.join(os.path.dirname(SCRIPT_DIR), "sbom-driver")
sys.path.insert(0, SCRIPT_DIR)
from config_scan import (  # noqa: E402
    ScanError, dep_on, dump_on, macro_on, preprocess, read_text)

SRC_EXTS = ('.c', '.cc', '.cpp', '.cxx', '.s', '.asm')


def vcxproj_srcs(path):
    """The compiled sources a .vcxproj names: every ClCompile item with a
    source extension that the project does not exclude, resolved against
    the project's directory, in document order without duplicates.

    $(ProjectDir) and $(ProjectName) resolve against the project file;
    any other $(...) macro (typically $(SolutionDir)) cannot be resolved
    from the project alone, so the run stops rather than hash a literal
    path that was never compiled. An item carrying <ExcludedFromBuild>
    is dropped: the project does not say which configuration the caller
    builds, and a source excluded from the built configuration must not
    enter the source hash."""
    tree = ET.parse(path)
    proj = os.path.abspath(path)
    base = os.path.dirname(proj)
    stem = os.path.splitext(os.path.basename(proj))[0]
    unresolved, srcs, seen = [], [], set()
    for item in tree.getroot().iter():
        if not item.tag.endswith('ClCompile'):
            continue
        inc = item.get('Include')
        if not inc:
            continue
        excl = item.find('ExcludedFromBuild')
        if excl is not None and (excl.text or '').strip().lower() == 'true':
            if excl.get('Condition'):
                print(f"WARNING: {path}: {inc} is excluded from "
                      f"{excl.get('Condition')}; dropped from the source "
                      f"list.", file=sys.stderr)
            continue
        rel = inc.replace('\\', '/')
        if '$(' in rel:
            rel = rel.replace('$(ProjectDir)',
                              base.replace('\\', '/') + '/')
            rel = rel.replace('$(ProjectName)', stem)
        if '$(' in rel:
            unresolved.append(inc)
            continue
        if not rel.lower().endswith(SRC_EXTS):
            continue
        full = os.path.normpath(
            rel if os.path.isabs(rel) else os.path.join(base, rel))
        if full not in seen:
            seen.add(full)
            srcs.append(full)
    if unresolved:
        sys.exit(f"ERROR: {path} names ClCompile sources with "
                 f"unresolvable macros ({', '.join(unresolved)}); MSBuild "
                 f"resolves them per solution. Pass the sources with "
                 f"--srcs-file instead.")
    if not srcs:
        sys.exit(f"ERROR: {path} names no ClCompile source files.")
    return srcs


def driver_argv(driver):
    """The driver invocation for this platform. The default driver is a
    /bin/sh wrapper, which native Windows cannot execute -- and the Visual
    Studio route is exactly the one that runs there -- so on Windows run
    the Python engine the wrapper would pick, with the current
    interpreter."""
    if os.name == 'nt':
        engine = os.path.join(os.path.dirname(driver), 'sbom-driver.py')
        if os.path.isfile(engine):
            return [sys.executable, engine]
    return [driver]


def glob_srcs(root, patterns):
    """Sources matching each pattern under --root (an absolute pattern is
    used as given), sorted for a stable source list."""
    srcs = set()
    for pat in patterns:
        full = pat if os.path.isabs(pat) else os.path.join(root or '.', pat)
        srcs.update(globmod.glob(full, recursive=True))
    srcs = sorted(s for s in srcs
                  if os.path.isfile(s) and s.lower().endswith(SRC_EXTS))
    if not srcs:
        sys.exit("ERROR: no source files match --src-glob under "
                 f"{root or '.'}.")
    return srcs


def cflags_tokens(cflags):
    """Split --cflags tokens into the -D/-U tokens and the -I/-isystem
    directories the capture needs, keeping the order within each kind."""
    defs, incs = [], []
    i = 0
    while i < len(cflags):
        t = cflags[i]
        if t in ('-D', '-U', '-I', '-isystem') and i + 1 < len(cflags):
            if t in ('-D', '-U'):
                defs.append(t + cflags[i + 1])
            else:
                incs.append(cflags[i + 1])
            i += 2
            continue
        if t.startswith('-D') or t.startswith('-U'):
            defs.append(t)
        elif t.startswith('-I') or t.startswith('-isystem'):
            incs.append(t[2:] if t.startswith('-I') else t[len('-isystem'):])
        i += 1
    return defs, incs


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--name', required=True, help='Package name for the SBOM.')
    grp = ap.add_argument_group('configuration (pick one)')
    grp.add_argument('--options-h', default=None,
                    help='Flat, pre-expanded #define header the build '
                         'generates (the Arduino route). Required for that '
                         'route; the dependency inference reads it as '
                         'written.')
    grp.add_argument('--settings-h', default=None,
                    help='Settings template to -include during the host '
                         'capture (the Visual Studio route).')
    ap.add_argument('--cflags', action='append', default=[],
                    help='Preprocessor flag for the capture, one token per '
                         'occurrence (repeatable), e.g. -D_WIN32. Pair with '
                         '--settings-h.')
    ap.add_argument('--include-dir', action='append', default=[],
                    help='Include directory for the capture (repeatable).')
    ap.add_argument('--hostcc', default=None,
                    help="Host compiler for the --dep-wolfssl auto capture "
                         "(default: $HOSTCC, else cc). Also forwarded to "
                         "the driver.")
    grp = ap.add_argument_group('sources (pick one)')
    grp.add_argument('--srcs-file', default=None,
                     help='File with one source path per line.')
    grp.add_argument('--src-glob', action='append', default=[],
                     help='Glob for the sources under --root (repeatable), '
                          "e.g. 'src/*.c'.")
    grp.add_argument('--vcxproj', action='append', default=[],
                     help='Visual Studio project file to take the ClCompile '
                          'sources from (repeatable).')
    ap.add_argument('--driver', default=DEFAULT_DRIVER)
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
                         "--backend-macro against the configuration.")
    ap.add_argument('--dep-wolfcrypt', default=None)
    ap.add_argument('--dep-openssl', default=None)
    ap.add_argument('--dep-libcurl', default=None)
    ap.add_argument('--dep-libwebsockets', default=None)
    ap.add_argument('--tls-macro', action='append', default=[],
                    help='Macro that means the build links wolfSSL '
                         '(repeatable).')
    ap.add_argument('--backend-macro', action='append', default=[],
                    help='Macro that replaces the wolfSSL dependency with a '
                         'backend such as curl (repeatable).')
    ap.add_argument('--dep-version', action='append', default=[],
                    help='Dependency version, e.g. wolfssl=5.9.2 '
                         '(repeatable).')
    ap.add_argument('--crypto-only', default=None,
                    help='auto|yes|no, forwarded to the generator.')
    ap.add_argument('--cdx-out', default=None)
    ap.add_argument('--spdx-out', default=None)
    ap.add_argument('--print-only', action='store_true')
    args = ap.parse_args()

    if bool(args.options_h) == bool(args.settings_h):
        sys.exit("ERROR: pass exactly one of --options-h and --settings-h.")
    if args.options_h and (args.cflags or args.include_dir):
        sys.exit("ERROR: --cflags and --include-dir only feed the "
                 "--settings-h capture; drop them with --options-h.")
    if args.hostcc and args.options_h:
        sys.exit("ERROR: --hostcc only applies to the --settings-h route.")
    if sum(bool(x) for x in (args.srcs_file, args.src_glob,
                             args.vcxproj)) != 1:
        sys.exit("ERROR: pass exactly one of --srcs-file, --src-glob and "
                 "--vcxproj.")
    infer = args.dep_wolfssl == 'auto'
    if infer and not (args.tls_macro or args.backend_macro):
        sys.exit("ERROR: --dep-wolfssl auto needs --tls-macro and/or "
                 "--backend-macro to infer from.")
    for path, what in ((args.options_h, '--options-h'),
                       (args.settings_h, '--settings-h'),
                       (args.srcs_file, '--srcs-file')):
        if path and not os.path.isfile(path):
            sys.exit(f"ERROR: {what} not found: {path}")

    # Sources.
    if args.vcxproj:
        srcs = []
        for proj in args.vcxproj:
            for s in vcxproj_srcs(proj):
                if s not in srcs:
                    srcs.append(s)
    elif args.src_glob:
        srcs = glob_srcs(args.root, args.src_glob)
    else:
        srcs = [line.strip() for line in
                read_text(args.srcs_file).splitlines() if line.strip()]

    # Configuration and the dependency.
    dep_wolfssl = args.dep_wolfssl
    if args.options_h:
        # The header is already expanded, so the dependency follows it as
        # written; a -D the build did not record there adds no component.
        text = read_text(args.options_h)
        tls = any(macro_on(text, m) for m in args.tls_macro)
        backend = any(macro_on(text, m) for m in args.backend_macro)
        if infer:
            dep_wolfssl = dep_on(tls, backend,
                                 have_tls=bool(args.tls_macro))
        kind = 'options-h'
    else:
        # defs and incs are the normalized capture the inference expands
        # and the driver records: the -D/-U tokens in --cflags order, and
        # the include directories -- --include-dir, the -I/-isystem
        # directories of --cflags, and the settings header's own
        # directory -- in that order.
        defs, incs = cflags_tokens(args.cflags)
        incs = args.include_dir + incs
        if args.settings_h:
            incs.append(os.path.dirname(os.path.abspath(args.settings_h)))
        if infer:
            hostcc = args.hostcc or os.environ.get('HOSTCC') or 'cc'
            try:
                dump = preprocess(hostcc, incs, defs,
                                  os.path.abspath(args.settings_h))
            except ScanError as e:
                sys.exit(f"ERROR: {e}")
            tls = any(dump_on(dump, m) for m in args.tls_macro)
            backend = any(dump_on(dump, m) for m in args.backend_macro)
            dep_wolfssl = dep_on(tls, backend,
                                 have_tls=bool(args.tls_macro))
        kind = 'settings-h'

    if args.print_only:
        print(f"# {args.name}: {len(srcs)} sources ({kind})")
        for s in srcs:
            print(f"  {s}")
        if infer:
            print(f"\n# inferred --dep-wolfssl {dep_wolfssl}")
        return

    tmps = []
    try:
        fd, srcs_out = tempfile.mkstemp(
            prefix='wolfssl-compliance-tooling-header-srcs-', suffix='.txt')
        tmps.append(srcs_out)
        with os.fdopen(fd, 'w') as f:
            f.write('\n'.join(srcs) + '\n')

        cmd = driver_argv(args.driver) + [
            '--srcs-file', srcs_out, '--name', args.name]
        if args.options_h:
            cmd += ['--options-h', args.options_h]
        else:
            # The driver only reads --settings-h through the cflags
            # capture, so an (even empty) --cflags-file is always passed.
            fd, cflags_out = tempfile.mkstemp(
                prefix='wolfssl-compliance-tooling-header-cflags-',
                suffix='.txt')
            tmps.append(cflags_out)
            # One token per line, and an empty capture stays an empty
            # file: a lone newline would read back as one empty token.
            # The tokens are the normalized ones the inference expanded,
            # so the driver's capture and the inference resolve the same
            # headers: the -D/-U tokens in --cflags order (a later -U
            # cancels an earlier -D, as the build's compile did), then
            # the include directories as -I pairs in the inference's
            # order. No separate --include-dir: the driver would place
            # those after the CFLAGS -I directories, reversing the order
            # the inference used.
            toks = defs + [t for d in incs for t in ('-I', d)]
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.write(''.join(tok + '\n' for tok in toks))
            cmd += ['--cflags-file', cflags_out,
                    '--settings-h', os.path.abspath(args.settings_h)]
            if args.hostcc:
                cmd += ['--hostcc', args.hostcc]
        if args.root:
            cmd += ['--root', args.root]
        for flag, val in (('--version', args.version),
                          ('--version-file', args.version_file),
                          ('--version-macro', args.version_macro),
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
                          ('--crypto-only', args.crypto_only),
                          ('--gen-sbom', args.gen_sbom),
                          ('--cdx-out', args.cdx_out),
                          ('--spdx-out', args.spdx_out)):
            if val:
                cmd += [flag, val]
        for dv in args.dep_version:
            cmd += ['--dep-version', dv]

        print(f"header SBOM: {len(srcs)} sources ({kind})")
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
